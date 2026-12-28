package kukunext

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/state"
)

// Reports explain the observed data only. In particular a queue row is not
// evidence that a held effect has been reconciled or that a tip is current.
type Explanation struct {
	Window        *QueueWindow     `json:"window,omitempty"`
	ProfileSHA256 string           `json:"profile_sha256,omitempty"`
	Base          string           `json:"base,omitempty"`
	Operation     string           `json:"operation,omitempty"`
	Source        string           `json:"source"`
	FirstBlocker  string           `json:"first_blocker,omitempty"`
	HoldIDs       []string         `json:"holds,omitempty"`
	Rows          []ExplanationRow `json:"rows"`
}
type ExplanationRow struct {
	ID                        string        `json:"id"`
	Sequence                  int           `json:"sequence"`
	Revision                  int           `json:"revision"`
	Observed                  string        `json:"observed"`
	ExecutionMode             string        `json:"execution_mode,omitempty"`
	SourceQualificationSHA256 string        `json:"source_qualification_sha256,omitempty"`
	ReportedDurationMS        *int64        `json:"reported_duration_ms,omitempty"`
	DeliberateRed             bool          `json:"deliberate_red,omitempty"`
	Heads                     []string      `json:"heads"`
	Plan                      string        `json:"plan_sha256"`
	Qualification             string        `json:"qualification_sha256,omitempty"`
	Predecessor               string        `json:"predecessor_sha256,omitempty"`
	Requires                  []string      `json:"requires,omitempty"`
	Requirements              []Requirement `json:"requirements,omitempty"`
	Problems                  []string      `json:"problems,omitempty"`
	Affected                  []string      `json:"affected,omitempty"`
	Saved                     *SavedChecks  `json:"saved_checks,omitempty"`
	History                   []Revision    `json:"history,omitempty"`
	RemedyBy                  string        `json:"remedy_by,omitempty"`
	Next                      string        `json:"next"`
}

func (e *Explanation) finish() {

	reverse := map[string][]string{}
	for _, row := range e.Rows {
		for _, id := range row.Requires {
			reverse[id] = append(reverse[id], row.ID)
		}
	}
	for i := range e.Rows {
		row := &e.Rows[i]
		if len(row.Problems) == 0 {
			row.Next = "Recheck the current base and original evidence under the guard."
			continue
		}
		if e.FirstBlocker == "" {
			e.FirstBlocker = row.ID
		}
		row.RemedyBy = "evidence-owner"
		reason, _, _ := strings.Cut(row.Problems[0], "/")
		switch reason {
		case "EFFECT_UNCERTAIN":
			row.RemedyBy = "operator"
			e.HoldIDs = append(e.HoldIDs, row.ID)
			row.Next = "Keep the hold. The operator must reconcile the original intent and terminal before any replay."
		case "CHECK_FAILED", "FAILED":
			row.RemedyBy = "change-author"
			row.Next = "Inspect the reported failed check on this exact composition."
		case "RECORDED_RED", "DELIBERATE_RED":
			row.Next = "Inspect the original qualification. A red verdict alone does not identify a failed check."
		case "BASIS_CHANGED":
			row.RemedyBy = "queue-owner"
			row.Next = "Recompose and requalify against the current predecessor."
		case "IN_PROGRESS":
			row.RemedyBy = "check-owner"
			row.Next = "Wait for the original check to finish."
		case "REFUSED":
			row.RemedyBy = "queue-owner"
			row.Next = "Review the original refusal and current predecessor before proposing another attempt."
		case "UNAVAILABLE", "CANCELLED":
			row.RemedyBy = "check-owner"
			row.Next = "Check the original runner and its retained output before scheduling another check."
		case "DEPENDENCY_BLOCKED":
			row.RemedyBy = "prerequisite-owner"
			row.Next = "Resolve the named prerequisite and recheck the resulting prefix."
		default:
			row.Next = "Ask the evidence owner for matching plan, revision and result records."
		}
		seen := map[string]bool{row.ID: true}
		todo := []string{row.ID}
		for len(todo) > 0 {
			id := todo[0]
			todo = todo[1:]
			for _, k := range reverse[id] {
				if !seen[k] {
					seen[k] = true
					todo = append(todo, k)
				}
			}
		}
		for _, later := range e.Rows {
			if later.ID != row.ID && seen[later.ID] {
				row.Affected = append(row.Affected, later.ID)
			}
		}
	}
}
func (e Explanation) Text() string {
	var b strings.Builder
	b.WriteString(e.Window.describe())
	fmt.Fprintf(&b, "%s · %d items\n", e.Source, len(e.Rows))
	if e.Base != "" {
		fmt.Fprintf(&b, "Base %.12s · operation %.12s · profile %.12s\n", e.Base, e.Operation, e.ProfileSHA256)
	}
	if len(e.HoldIDs) > 0 {
		fmt.Fprintf(&b, "Hold the whole queue · %s\n", strings.Join(e.HoldIDs, ", "))
	}
	if e.FirstBlocker != "" {
		fmt.Fprintf(&b, "First observed blocker · %s\n", e.FirstBlocker)
	} else {
		b.WriteString("No blocker in the supplied rows. Admission and current validity are unproven.\n")
	}
	for _, r := range e.Rows {
		fmt.Fprintf(&b, "\n%02d  %s  r%d  %s\n", r.Sequence, r.ID, r.Revision, r.Observed)
		fmt.Fprintf(&b, "    plan %.12s", r.Plan)
		if r.Qualification != "" {
			fmt.Fprintf(&b, "  qualification %.12s", r.Qualification)
		}
		if len(r.Requires) > 0 {
			fmt.Fprintf(&b, "  requires %s", strings.Join(r.Requires, ", "))
		}
		b.WriteByte('\n')
		if len(r.History) > 1 {
			b.WriteString("    history")
			for _, v := range r.History {
				fmt.Fprintf(&b, "  r%d %s", v.Number, v.State)
			}
			b.WriteByte('\n')
		}
		if r.Saved != nil {
			fmt.Fprintf(&b, "    physical base %.12s · expected trunk %.12s · operation %.12s · profile %.12s\n", r.Saved.PhysicalBase, r.Saved.ExpectedTrunk, r.Saved.Operation, r.Saved.ProfileSHA256)
			fmt.Fprintf(&b, "    candidate %.12s · tree %.12s · checks %.12s · %s\n", r.Saved.Candidate, r.Saved.Tree, r.Saved.CheckSetSHA256, r.Saved.Observation)
		}
		if r.ExecutionMode != "" {
			fmt.Fprintf(&b, "    reported execution %s\n", r.ExecutionMode)
		}
		if r.SourceQualificationSHA256 != "" {
			fmt.Fprintf(&b, "    origin %.12s unverified · duration belongs to original execution\n", r.SourceQualificationSHA256)
		}
		if r.ReportedDurationMS != nil {
			fmt.Fprintf(&b, "    reported interval %d ms\n", *r.ReportedDurationMS)
		}
		if r.DeliberateRed {
			b.WriteString("    deliberate red recorded\n")
		}
		for _, c := range r.Requirements {
			fmt.Fprintf(&b, "    %-16s %s", c.Name, c.Status)
			if c.CheckSHA256 != "" {
				fmt.Fprintf(&b, "  check %.12s", c.CheckSHA256)
			}
			if c.EvidenceSHA256 != "" {
				fmt.Fprintf(&b, "  reported digest %.12s", c.EvidenceSHA256)
			}
			if c.OutputTruncated {
				b.WriteString("  truncated")
			}
			b.WriteByte('\n')
		}
		if len(r.Problems) > 0 {
			fmt.Fprintf(&b, "    %s\n", strings.Join(r.Problems, ", "))
		}
		if len(r.Affected) > 0 {
			fmt.Fprintf(&b, "    affected %s\n", strings.Join(r.Affected, ", "))
		}
		if r.RemedyBy != "" {
			fmt.Fprintf(&b, "    %s · %s\n", r.RemedyBy, r.Next)
		} else {
			fmt.Fprintf(&b, "    %s\n", r.Next)
		}
	}
	return b.String()
}

func Explain(s Snapshot) (Explanation, error) {
	if err := s.Validate(); err != nil {
		return Explanation{}, err
	}
	e := Explanation{Source: "Supplied snapshot · reported observations only, outputs and origins unverified", ProfileSHA256: s.ProfileSHA256, Base: s.Base, Operation: s.Operation}
	states := map[string]bool{}
	for i, item := range s.Items {
		row := ExplanationRow{ID: item.ID, Sequence: i + 1, Revision: item.Revision, Observed: item.State, Heads: []string{item.Head}, Plan: item.PlanSHA256, Qualification: item.QualificationSHA256, Requirements: slices.Clone(item.Requirements)}
		if item.QueueSequence > 0 {
			row.Sequence = item.QueueSequence
		}
		row.ExecutionMode, row.SourceQualificationSHA256 = item.ExecutionMode, item.SourceQualificationSHA256
		row.DeliberateRed = item.DeliberateRed
		if item.ReportedDurationMS != nil {
			duration := *item.ReportedDurationMS
			row.ReportedDurationMS = &duration
		}
		switch item.State {
		case "HOLD":
			row.Problems = append(row.Problems, "EFFECT_UNCERTAIN")
		case "RED":
			row.Problems = append(row.Problems, row.redReason())
		case "STALE":
			row.Problems = append(row.Problems, "BASIS_CHANGED")
		case "UNAVAILABLE":
			if slices.Contains(item.QueueStates, "REFUSED") {
				row.Problems = append(row.Problems, "REFUSED")
			} else {
				row.Problems = append(row.Problems, item.State)
			}
		case "CANCELLED":
			row.Problems = append(row.Problems, item.State)
		case "GREEN":
			if item.QualificationSHA256 == "" {
				row.Problems = append(row.Problems, "MISSING_QUALIFICATION")
			}
			if !slices.ContainsFunc(item.Requirements, func(r Requirement) bool { return r.Status != "NOT_APPLICABLE" }) {
				row.Problems = append(row.Problems, "NO_REQUIREMENTS_REPORTED")
			}
		}
		if item.State != "STALE" && slices.Contains(item.QueueStates, "REQUEUED") {
			row.Problems = append(row.Problems, "BASIS_CHANGED")
		}
		for _, r := range item.Requirements {
			switch r.Status {
			case "NOT_APPLICABLE":
			case "SATISFIED":
				if r.EvidenceSHA256 == "" {
					row.Problems = append(row.Problems, "MISSING_DIGEST/"+r.Name)
				}
			default:
				row.Problems = append(row.Problems, r.Status+"/"+r.Name)
			}
		}
		for _, refs := range [][]string{item.Parents, item.DependsOn} {
			for _, id := range refs {
				if slices.Contains(row.Requires, id) {
					continue
				}
				row.Requires = append(row.Requires, id)
				if !states[id] && !slices.Contains(row.Problems, "DEPENDENCY_BLOCKED") {
					row.Problems = append(row.Problems, "DEPENDENCY_BLOCKED")
				}
			}
		}
		states[item.ID] = len(row.Problems) == 0
		e.Rows = append(e.Rows, row)
	}
	e.finish()
	e.includeWindow(s.Window)
	return e, nil
}

// ExplainQueue inspects immutable revisions in an explicitly supplied copy.
// Never carry through arbitrary reason strings, actor data or local roots.
func ExplainQueue(ctx context.Context, dir string) (Explanation, error) {
	return ExplainSaved(ctx, dir, nil, nil)
}

// ExplainSaved reads a single history and optionally inspects one detached train.
func ExplainSaved(ctx context.Context, dir string, rawPlan, rawRecord []byte) (Explanation, error) {
	return ExplainSelected(ctx, dir, rawPlan, rawRecord, QueueSelection{})
}
func explainHistory(records map[string][]qualification.QueueEntry, rawPlan, rawRecord []byte) (Explanation, error) {
	e, err := explainRows(records, rawPlan, rawRecord)
	return e, historyRefusal(records, err)
}

// A refusal may occur before rows have been projected or sorted. Preserve
// the earliest known hold in the supplied history even in that case.
func historyRefusal(records map[string][]qualification.QueueEntry, err error) error {
	if err == nil {
		return nil
	}
	held, sequence := "", 0
	for id, history := range records {
		for _, v := range history {
			if v.State == "HOLD" && (held == "" || v.Sequence < sequence || v.Sequence == sequence && id < held) {
				held, sequence = id, v.Sequence
			}
		}
	}
	if held != "" && state.Hex(held, 32) {
		return fmt.Errorf("retain historical HOLD on %s and the whole queue · %w", held, err)
	}
	return err
}

func explainRows(records map[string][]qualification.QueueEntry, rawPlan, rawRecord []byte) (Explanation, error) {
	if len(records) > 512 {
		return Explanation{}, errors.New("queue report exceeds 512 trains")
	}
	e := Explanation{Source: "Supplied queue history only · coverage, current eligibility, receipts, outputs and origins unverified", Rows: []ExplanationRow{}}
	owners := map[string][]string{}
	revisions := 0
	ids := make([]string, 0, len(records))
	for id := range records {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		history := records[id]
		if len(history) == 0 {
			return Explanation{}, errors.New("empty revision history")
		}
		revisions += len(history)
		if revisions > 4096 {
			return Explanation{}, errors.New("queue report exceeds 4096 revisions")
		}
		last := history[len(history)-1]
		row := ExplanationRow{ID: id, Sequence: last.Sequence, Revision: last.Revision, Heads: slices.Clone(last.Heads), Plan: last.PlanSHA256, Qualification: last.QualificationSHA256, Observed: last.State}
		if last.PredecessorSHA256 != nil {
			row.Predecessor = *last.PredecessorSHA256
		}
		held, red, refused, conflict := false, false, false, false
		for i, v := range history {
			seenHeads := make(map[string]bool, len(v.Heads))
			for _, h := range v.Heads {
				if !state.Hex(h, 40) || seenHeads[h] {
					return Explanation{}, errors.New("invalid or repeated queue candidate")
				}
				seenHeads[h] = true
			}
			if v.PredecessorSHA256 != nil && !state.Hex(*v.PredecessorSHA256, 64) {
				return Explanation{}, errors.New("invalid queue predecessor")
			}
			row.History = append(row.History, Revision{v.Revision, v.State, v.PlanSHA256, v.QualificationSHA256})
			if i > 0 {
				prev := history[i-1]
				if !possibleSuccessor(prev.State, v.State) || (prev.QualificationSHA256 != "" && prev.QualificationSHA256 != v.QualificationSHA256) {
					conflict = true
				}
			}
			switch v.State {
			case "HOLD":
				held = true
			case "RED":
				red = true
			case "REFUSED":
				refused = true
			}
			if v.PlanSHA256 != row.Plan || v.Sequence != row.Sequence || !slices.Equal(v.Heads, row.Heads) ||
				v.Room != last.Room || v.CallerRoot != last.CallerRoot || !sameValue(v.PredecessorSHA256, last.PredecessorSHA256) ||
				v.QualificationSHA256 != "" && v.QualificationSHA256 != row.Qualification {
				conflict = true
			}
		}
		if held {
			row.Problems = append(row.Problems, "EFFECT_UNCERTAIN")
		}
		if history[0].State != "QUALIFYING" || history[0].QualificationSHA256 != "" {
			row.Problems = append(row.Problems, "INVALID_PREPARATION")
		}
		if last.Room != "train-"+id || filepath.Base(last.CallerRoot) != last.Room || filepath.Clean(last.CallerRoot) != last.CallerRoot {
			row.Problems = append(row.Problems, "CALLER_CONFLICT")
		}
		if conflict {
			row.Problems = append(row.Problems, "CONFLICTING_REVISIONS")
		}
		if refused {
			row.Problems = append(row.Problems, "REFUSED")
		}
		if red {
			row.Problems = append(row.Problems, "RECORDED_RED")
		}
		switch last.State {
		case "QUALIFYING":
			row.Problems = append(row.Problems, "IN_PROGRESS")
		case "REQUEUED":
			row.Problems = append(row.Problems, "BASIS_CHANGED")
		case "QUALIFIED", "LANDED", "HOLD", "RED", "REFUSED":
		default:
			return Explanation{}, errors.New("unknown queue observation")
		}
		if row.Qualification != "" {
			owners[row.Qualification] = append(owners[row.Qualification], id)
		}
		e.Rows = append(e.Rows, row)
	}
	sort.Slice(e.Rows, func(i, j int) bool { return e.Rows[i].Sequence < e.Rows[j].Sequence })
	if rawPlan != nil || rawRecord != nil {
		if err := e.inspect(records, rawPlan, rawRecord); err != nil {
			return Explanation{}, err
		}
	}
	cycles := predecessorCycles(e.Rows, owners)
	consistent := map[string]bool{}
	for i := range e.Rows {
		row := &e.Rows[i]
		if i > 0 && !sequenceFollows(e.Rows[i-1].Sequence, row.Sequence) {
			row.Problems = append(row.Problems, "QUEUE_SEQUENCE_GAP")
		}
		if row.Qualification != "" && len(owners[row.Qualification]) != 1 {
			row.Problems = append(row.Problems, "AMBIGUOUS_QUALIFICATION")
		}
		if row.Predecessor != "" {
			names := owners[row.Predecessor]
			switch {
			case !state.Hex(row.Predecessor, 64) || len(names) != 1 || cycles[row.ID]:
				row.Problems = append(row.Problems, "PREDECESSOR_UNPROVEN")
			default:
				ready, earlier := consistent[names[0]]
				if !earlier {
					row.Problems = append(row.Problems, "PREDECESSOR_OUT_OF_ORDER")
					break
				}
				row.Requires = []string{names[0]}
				if !ready {
					row.Problems = append(row.Problems, "DEPENDENCY_BLOCKED")
				}
			}
		}
		consistent[row.ID] = len(row.Problems) == 0
	}
	e.finish()
	return e, nil
}

func (r ExplanationRow) redReason() string {
	for _, check := range r.Requirements {
		if check.Status == "FAILED" && check.EvidenceSHA256 != "" {
			return "CHECK_FAILED"
		}
	}
	if r.DeliberateRed {
		return "DELIBERATE_RED"
	}
	return "RECORDED_RED"
}

// Each uniquely owned predecessor points to one train. Mark the loop itself
// so even its backward links are distinguished from blocked prerequisites.
func predecessorCycles(rows []ExplanationRow, owners map[string][]string) map[string]bool {
	parent := map[string]string{}
	for _, row := range rows {
		if ids := owners[row.Predecessor]; len(ids) == 1 {
			parent[row.ID] = ids[0]
		}
	}
	visited, cyclic := map[string]string{}, map[string]bool{}
	for _, row := range rows {
		if visited[row.ID] != "" {
			continue
		}
		id := row.ID
		for id != "" && visited[id] == "" {
			visited[id] = row.ID
			id = parent[id]
		}
		if id != "" && visited[id] == row.ID {
			for !cyclic[id] {
				cyclic[id] = true
				id = parent[id]
			}
		}
	}
	return cyclic
}
