package kukunext

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/prismyard/kukunochi/internal/state"
)

const (
	TrialsSchema = "kuku.next.trials.v1"
	// A fully failing disjoint split tree already costs 4*n-2 samples.
	// At five items this exceeds the default 16, even without overlap.
	// Choose by input size so changing a budget never rewrites the plan.
	splitLimit = 4
)

// Observations are consumed in request order. A result is a report from
// an external trial in a disposable copy, never a check or landing receipt.
type TrialLog struct {
	Schema  string        `json:"schema"`
	Results []TrialResult `json:"results"`
}
type TrialResult struct {
	Trial    string `json:"trial_sha256"`
	Tree     string `json:"tree"`
	Outcome  string `json:"outcome"`
	CostMS   int64  `json:"cost_ms"`
	Evidence string `json:"evidence_sha256"`
}
type Trial struct {
	ID         string       `json:"trial_sha256"`
	Parent     string       `json:"parent_sha256,omitempty"`
	Purpose    string       `json:"purpose"`
	Members    []string     `json:"members"`
	EstimateMS int64        `json:"estimate_ms"`
	Result     *TrialResult `json:"result,omitempty"`
}
type Finding struct {
	Kind    string   `json:"kind"`
	Trial   string   `json:"trial_sha256"`
	Members []string `json:"members"`
}

// IsolationReport describes observed outcome patterns. The log carries no
// failure signature, so ANY_FAIL counts every reported FAIL and a common
// cause remains unverified. Only OBSERVED_PATTERNS publishes findings.
type IsolationReport struct {
	Window              *QueueWindow `json:"window,omitempty"`
	RootTreeBinding     string       `json:"root_tree_binding"`
	FailureCriterion    string       `json:"failure_criterion"`
	CommonCauseVerified bool         `json:"common_cause_verified"`
	Strategy            string       `json:"strategy"`
	SearchScope         string       `json:"search_scope"`
	Detail              string       `json:"detail,omitempty"`
	BudgetOverrun       bool         `json:"budget_overrun"`
	Status              string       `json:"status"`
	MaxTrials           int          `json:"max_trials"`
	BudgetMS            int64        `json:"budget_ms"`
	SpentMS             int64        `json:"spent_ms"`
	Trials              []Trial      `json:"trials"`
	Next                *Trial       `json:"next,omitempty"`
	Findings            []Finding    `json:"findings"`
}
type trialPlanner struct {
	s       Snapshot
	basis   string
	log     TrialLog
	report  IsolationReport
	pending []Finding
	seen    map[string]bool
	err     error
}

func DecodeTrials(raw []byte) (TrialLog, error) {
	var log TrialLog
	if len(raw) > 256<<10 || state.Decode(raw, &log) != nil || log.Schema != TrialsSchema || len(log.Results) > 128 {
		return TrialLog{}, errors.New("expected a closed kuku.next.trials.v1 document with at most 128 results")
	}
	return log, nil
}

// Isolate deterministically replays a bounded transcript. It never starts a
// job, creates a room or infers success from an omitted result. The caller
// receives at most one next trial and must apply the remaining time budget.
func Isolate(s Snapshot, log TrialLog, maxTrials int, budgetMS int64) (IsolationReport, error) {
	if err := s.Validate(); err != nil {
		return IsolationReport{}, err
	}
	if err := snapshotOrder(s); err != nil {
		return IsolationReport{}, err
	}
	if maxTrials < 1 || maxTrials > 128 || budgetMS < 1 || budgetMS > 86400000 || log.Schema != TrialsSchema || len(log.Results) > maxTrials {
		return IsolationReport{}, errors.New("invalid trial count, transcript or cost limit")
	}
	p := trialPlanner{s: s, basis: s.Digest(), log: log, seen: map[string]bool{}, report: IsolationReport{
		Window: s.Window.copy(), RootTreeBinding: "CALLER_DECLARED", FailureCriterion: "ANY_FAIL",
		MaxTrials: maxTrials, BudgetMS: budgetMS, Trials: []Trial{}, Findings: []Finding{},
	}}
	if len(s.Items) > splitLimit {
		p.report.Strategy = "CLOSED_PREFIX"
		p.report.SearchScope = "Sample one failing boundary and its prerequisite closure. Earlier failures and other branches may remain untested."
	} else {
		p.report.Strategy = "CLOSED_SPLITS"
		p.report.SearchScope = "Explore small closed splits. A failing prefix can leave a dependent suffix and other failures untested."
	}
	if len(s.Items) == 1 {
		p.report.RootTreeBinding = "SNAPSHOT_ITEM_REQUIRED"
	}
	if s.Window.blocker() != "" {
		p.report.Status = "HELD"
	}
	var ids []string
	for _, v := range s.Items {
		ids = append(ids, v.ID)

		if v.State == "HOLD" {
			p.report.Status = "HELD"
		} else if v.State != "RED" && v.State != "GREEN" && p.report.Status != "HELD" {
			p.report.Status = "INCONCLUSIVE"
		}
	}
	if p.report.Status == "" {
		root, ok := p.request(ids, "", "COMPOSITION")
		if ok {
			if root.Result.Outcome == "PASS" {
				p.report.Status = "OBSERVED_PASS"
			} else if len(ids) > splitLimit {
				p.narrowPrefix(root)
			} else {
				p.narrow(root)
			}
		}
	}
	if p.err != nil {
		return IsolationReport{}, p.err
	}
	if len(p.report.Trials) != len(log.Results) {
		return IsolationReport{}, errors.New("unused or out-of-order trial evidence")
	}
	if p.report.Status == "" {

		p.publish()
	}
	return p.report, nil
}

// A split can pass on one branch even though a strict subset failed on
// another. That is not a contradictory observation of the same members,
// but the larger group cannot claim that its tested subsets all passed.
func (p *trialPlanner) publish() {
	for _, f := range p.pending {
		if p.failedSubset(f.Members) {
			p.report.Detail = "A group was withheld because a smaller tested subset failed on another branch."
			continue
		}
		p.report.Findings = append(p.report.Findings, f)
	}
	p.report.Status = "OBSERVED_PATTERNS"
	if len(p.report.Findings) == 0 {
		p.report.Status = "INCONCLUSIVE"
	}
}

func (p *trialPlanner) failedSubset(group []string) bool {
	for _, trial := range p.report.Trials {
		if trial.Result.Outcome != "FAIL" || len(trial.Members) >= len(group) {
			continue
		}
		inside := true
		for _, id := range trial.Members {
			if !slices.Contains(group, id) {
				inside = false
				break
			}
		}
		if inside {
			return true
		}
	}
	return false
}

func (p *trialPlanner) request(ids []string, parent, purpose string) (Trial, bool) {
	q := Trial{Parent: parent, Purpose: purpose, Members: ids}
	for _, v := range p.s.Items {
		if slices.Contains(ids, v.ID) {
			if v.CostMS < 1 {
				p.err = errors.New("isolation requires positive cost estimates")
				return Trial{}, false
			}
			q.EstimateMS += v.CostMS
		}
	}
	n := len(p.report.Trials)
	if n >= p.report.MaxTrials || q.EstimateMS > p.report.BudgetMS-p.report.SpentMS {
		p.report.Status = "BUDGET_EXHAUSTED"
		return Trial{}, false
	}
	q.ID = fingerprint(struct {
		Schema   string
		Snapshot string
		Prior    []Trial
		Request  Trial
	}{"kuku.next.trial.v1", p.basis, p.report.Trials, q})
	if n >= len(p.log.Results) {
		p.report.Next = &q
		p.report.Status = "NEEDS_TRIAL"
		return q, false
	}
	v := p.log.Results[n]
	if v.Trial != q.ID || !state.Hex(v.Tree, 40) || !state.Hex(v.Evidence, 64) || p.seen[v.Evidence] || v.CostMS <= 0 || v.CostMS > 86400000 {
		p.err = fmt.Errorf("trial %d has a different request, invalid result or reused evidence", n+1)
		return q, false
	}
	switch v.Outcome {
	case "PASS", "FAIL", "UNAVAILABLE", "CANCELLED", "UNSTABLE", "HOLD":
	default:
		p.err = fmt.Errorf("trial %d has unknown outcome", n+1)
		return q, false
	}
	p.seen[v.Evidence] = true
	q.Result = &v
	// Only the original single train has a known composition tree. A new
	// subset of a larger queue can have a different tree from any one item.
	var inconsistent string
	if n == 0 && len(p.s.Items) == 1 && v.Tree != p.s.Items[0].Tree {
		inconsistent = "COMPOSITION_CHANGED"
	}

	for _, prior := range p.report.Trials {
		if !slices.Equal(prior.Members, ids) {
			continue
		}
		if prior.Result.Tree != v.Tree {
			inconsistent = "COMPOSITION_CHANGED"
			break
		}
		if prior.Result.Outcome != v.Outcome {
			inconsistent = "UNSTABLE"
		}
	}
	p.report.SpentMS += v.CostMS

	p.report.BudgetOverrun = p.report.SpentMS > p.report.BudgetMS
	p.report.Trials = append(p.report.Trials, q)
	switch {
	case v.Outcome == "HOLD":
		p.report.Status = "HELD"
	case v.Outcome == "UNSTABLE":
		p.report.Status = "UNSTABLE"
	case v.Outcome != "FAIL" && v.Outcome != "PASS":
		p.report.Status = "INCONCLUSIVE"
	case inconsistent != "":
		p.report.Status = inconsistent
	case p.report.BudgetOverrun:
		p.report.Status = "BUDGET_EXCEEDED"
	default:
		return q, true
	}
	return q, false
}

// A valid trial preserves the original order and all direct and transitive
// prerequisites. Shared prerequisites may occur in both halves.
func (p *trialPlanner) closure(ids []string) []string {
	keep := map[string]bool{}
	for _, id := range ids {
		keep[id] = true
	}
	for i := len(p.s.Items) - 1; i >= 0; i-- {
		v := p.s.Items[i]
		if keep[v.ID] {
			for _, id := range v.DependsOn {
				keep[id] = true
			}
			for _, id := range v.Parents {
				keep[id] = true
			}
		}
	}
	var ordered []string
	for _, v := range p.s.Items {
		if keep[v.ID] {
			ordered = append(ordered, v.ID)
		}
	}
	return ordered
}

// The first half is already closed because the queue is topological. When
// closing the second half restores the entire group and the first half passed,
// move the cut right until two proper closed sets cover the group. At most
// two more trials are needed here, regardless of the number of candidate cuts.
func (p *trialPlanner) remainingSubsets(ids []string, firstPassed bool) [][]string {
	mid := len(ids) / 2
	for cut := mid; cut < len(ids); cut++ {
		right := p.closure(ids[cut:])
		if len(right) < len(ids) {
			if cut == mid {
				return [][]string{right}
			}
			return [][]string{right, slices.Clone(ids[:cut])}
		}
		if !firstPassed {

			return nil
		}
	}

	if len(ids)-1 > mid {
		return [][]string{slices.Clone(ids[:len(ids)-1])}
	}
	return nil
}

// narrowPrefix brackets one observed failing transition. Every prefix is
// closed because snapshotOrder was checked. Zero is a sentinel, never a
// synthetic PASS. An observed PASS raises low; a repeated FAIL lowers high.
// This preserves an actual failing endpoint even for nonmonotone outcomes.
// We make no inference about the intervals discarded on either side.
//
// For at most 64 items the bracket contracts in at most six probes. With
// the initial repeat and at most one repeat per probe, that's 14 trials.
// A nonsingleton final high requires at least one PASS, saving one repeat.
// Its remaining closure probes therefore still fit the default 16 trials.
// A lower user cap or the time budget can always stop the search earlier.
func (p *trialPlanner) narrowPrefix(high Trial) {
	if _, ok := p.request(high.Members, high.ID, "REPEAT"); !ok {
		return
	}
	low := 0
	for len(high.Members)-low > 1 {
		mid := low + (len(high.Members)-low)/2
		candidate, ok := p.request(slices.Clone(high.Members[:mid]), high.ID, "SUBSET")
		if !ok {
			return
		}
		if candidate.Result.Outcome == "PASS" {
			low = mid
			continue
		}
		if _, ok := p.request(candidate.Members, candidate.ID, "REPEAT"); !ok {
			return
		}
		high = candidate
	}

	ids := high.Members
	required := p.closure(ids[len(ids)-1:])
	if len(required) < len(ids) {
		probe, ok := p.request(required, high.ID, "SUBSET")
		if !ok {
			return
		}
		if probe.Result.Outcome == "FAIL" {
			if _, ok := p.request(required, probe.ID, "REPEAT"); !ok {
				return
			}
			high = probe
			if len(required) > 1 {

				prereqs, ok := p.request(slices.Clone(required[:len(required)-1]), probe.ID, "SUBSET")
				if !ok {
					return
				}
				if prereqs.Result.Outcome == "FAIL" {
					p.report.Status = "INCONCLUSIVE"
					p.report.Detail = "The prerequisites also failed on their own. No narrower failure was confirmed."
					return
				}
			}
		}
	}
	p.remember(high)
}

func (p *trialPlanner) narrow(failed Trial) bool {

	_, ok := p.request(failed.Members, failed.ID, "REPEAT")
	if !ok {
		return false
	}

	ids := failed.Members
	if len(ids) > 1 {
		first, ok := p.request(slices.Clone(ids[:len(ids)/2]), failed.ID, "SUBSET")
		if !ok {
			return false
		}
		var reds []Trial
		if first.Result.Outcome == "FAIL" {
			reds = append(reds, first)
		}
		for _, subset := range p.remainingSubsets(ids, first.Result.Outcome == "PASS") {
			t, ok := p.request(subset, failed.ID, "SUBSET")
			if !ok {
				return false
			}
			if t.Result.Outcome == "FAIL" {
				reds = append(reds, t)
			}
		}
		if len(reds) > 0 {
			for _, red := range reds {
				if !p.narrow(red) {
					return false
				}
			}
			return true
		}
	}
	p.remember(failed)
	return true
}

func (p *trialPlanner) remember(failed Trial) {
	ids := failed.Members
	kind := "SINGLETON_FAILED_TWICE"
	if len(ids) > 1 {
		kind = "GROUP_FAIL_TESTED_SUBSETS_PASS"
	}

	for _, f := range p.pending {
		if slices.Equal(f.Members, ids) {
			return
		}
	}
	p.pending = append(p.pending, Finding{Kind: kind, Trial: failed.ID, Members: slices.Clone(ids)})
}

func (r IsolationReport) Text() string {
	var b strings.Builder
	b.WriteString(r.Window.describe())
	fmt.Fprintf(&b, "Isolation · %s · %d/%d trials · %d/%d ms reported\n", r.Status, len(r.Trials), r.MaxTrials, r.SpentMS, r.BudgetMS)
	fmt.Fprintf(&b, "%s · %s\n", r.Strategy, r.SearchScope)
	if r.Detail != "" {
		fmt.Fprintln(&b, r.Detail)
	}
	if r.BudgetOverrun && r.Status != "BUDGET_EXCEEDED" {
		fmt.Fprintln(&b, "Reported cost also exceeded the time budget.")
	}
	if r.RootTreeBinding == "SNAPSHOT_ITEM_REQUIRED" {
		b.WriteString("The original tree must match the single snapshot item.\n")
	} else {
		b.WriteString("The caller declares the original multi-item composition tree.\n")
	}
	b.WriteString("Any FAIL counts. Patterns cover only the reported trials. A common cause and minimality remain unverified.\n")
	for _, v := range r.Trials {
		fmt.Fprintf(&b, "  %-12s %-12s %s\n", v.Purpose, v.Result.Outcome, strings.Join(v.Members, " + "))
	}
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "  %s  %s\n", f.Kind, strings.Join(f.Members, " + "))
	}
	if r.Next != nil {
		fmt.Fprintf(&b, "Next %s · %s · estimated %d ms · %d ms remaining\ntrial_sha256 %s\n", r.Next.Purpose, strings.Join(r.Next.Members, " + "), r.Next.EstimateMS, r.BudgetMS-r.SpentMS, r.Next.ID)
		if r.Next.Purpose == "COMPOSITION" {
			b.WriteString("Supply the original recorded result. Splitting requires a known failure.\n")
		} else {
			b.WriteString("Supply the result from an isolated copy. No trial was executed.\n")
		}
	}
	return b.String()
}
