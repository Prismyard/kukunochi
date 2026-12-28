package kukunext

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// SimulationReport compares each requested window to a width-one replay of
// the same history. Prefixes identify model inputs, never repository objects.
type SimulationReport struct {
	Window                *QueueWindow    `json:"window,omitempty"`
	Schema                string          `json:"schema"`
	SnapshotSHA256        string          `json:"snapshot_sha256"`
	Authority             bool            `json:"authority"`
	Detailed              bool            `json:"detailed"`
	CostOnlyGreens        []string        `json:"cost_only_greens"`
	Assumptions           []string        `json:"assumptions"`
	Runs                  []SimulationRun `json:"runs"`
	DecisionDiscrepancies int             `json:"decision_discrepancies"`
}

// SimulationDelta compares the same scenario against a width-one replay.
// Each value is requested minus serial. A negative duration means less time.
// Percentiles require usable greens. A decision mismatch suppresses the delta.
type SimulationDelta struct {
	ElapsedMS      int64  `json:"elapsed_ms"`
	WorkerMS       int64  `json:"worker_ms"`
	WastedWorkerMS int64  `json:"wasted_worker_ms"`
	P50MS          *int64 `json:"p50_ms"`
	P95MS          *int64 `json:"p95_ms"`
	Over180s       int    `json:"over_180s"`
}

type SimulationRun struct {
	DeltaFromSerial     *SimulationDelta     `json:"delta_from_serial"`
	Scenario            string               `json:"scenario"`
	Width               int                  `json:"width"`
	ElapsedMS           int64                `json:"elapsed_ms"`
	WorkerMS            int64                `json:"worker_ms"`
	WastedWorkerMS      int64                `json:"wasted_worker_ms"`
	Landed              int                  `json:"landed"`
	Over180s            int                  `json:"over_180s"`
	P50MS               *int64               `json:"p50_ms"`
	P95MS               *int64               `json:"p95_ms"`
	LandsPerComputeHour *float64             `json:"lands_per_compute_hour"`
	Invalidated         int                  `json:"invalidated"`
	Requeues            int                  `json:"requeues"`
	MaxRequeueDepth     int                  `json:"max_requeue_depth"`
	Discrepancies       []string             `json:"decision_discrepancies"`
	Movements           []SimulationMovement `json:"movements"`
	AttemptCount        int                  `json:"attempt_count"`
	Attempts            []SimulationAttempt  `json:"attempts,omitempty"`
	Decisions           []SimulationDecision `json:"decisions"`
}

type SimulationMovement struct {
	AtMS         int64  `json:"at_ms"`
	Kind         string `json:"kind"`
	BeforeSHA256 string `json:"before_sha256"`
	AfterSHA256  string `json:"after_sha256"`
}

// Attempts are append-only in dispatch order. A superseded completion keeps
// its observed state, time and cost even if it arrives after its replacement.
type SimulationAttempt struct {
	ID            string `json:"id"`
	Number        int    `json:"number"`
	ParentSHA256  string `json:"parent_sha256"`
	PrefixSHA256  string `json:"prefix_sha256"`
	State         string `json:"state"`
	StartMS       int64  `json:"start_ms"`
	FinishMS      int64  `json:"finish_ms"`
	InvalidatedMS int64  `json:"invalidated_ms,omitempty"`
	InvalidatedBy string `json:"invalidated_by,omitempty"`
}

type SimulationDecision struct {
	ID           string `json:"id"`
	Outcome      string `json:"outcome"`
	BlockedBy    string `json:"blocked_by,omitempty"`
	Attempt      int    `json:"attempt,omitempty"`
	PrefixSHA256 string `json:"prefix_sha256,omitempty"`
	AtMS         int64  `json:"at_ms"`
}

const (
	simQueue    = "SUPPLIED"
	simMovement = "BASE_AWAY_BACK"
	simPolicy   = "POLICY_CHANGE"
)

// Simulate does no I/O. All arrivals are at t=0. Every time advance consumes
// a completion or an external event. At most n*(n+1)/2 + 2*n jobs are issued
// per run, so 64 items and the validated daily cost bound fit easily in int64.
func Simulate(s Snapshot, widths []int) (SimulationReport, error) {
	return simulate(s, widths, true)
}

// SimulateSummary discards each completed run's individual attempts after
// checking serial agreement. Decisions, movement and costs remain visible.
func SimulateSummary(s Snapshot, widths []int) (SimulationReport, error) {
	return simulate(s, widths, false)
}

func simulate(s Snapshot, widths []int, detailed bool) (SimulationReport, error) {
	if err := s.Validate(); err != nil {
		return SimulationReport{}, err
	}
	if err := snapshotOrder(s); err != nil {
		return SimulationReport{}, err
	}
	if len(widths) == 0 || len(widths) > 64 {
		return SimulationReport{}, errors.New("simulation requires 1 to 64 distinct widths")
	}
	var seen [65]bool
	for _, w := range widths {
		if w < 1 || w > 64 || seen[w] {
			return SimulationReport{}, errors.New("simulation widths must be distinct integers from 1 through 64")
		}
		seen[w] = true
	}
	m := simModel{snapshot: s, index: make(map[string]int), hold: -1}

	m.root = fingerprint([]string{"kuku.next.root.v1", s.Base, s.Operation, s.ProfileSHA256, s.ToolchainSHA256})
	for i, item := range s.Items {
		if item.CostMS <= 0 {
			return SimulationReport{}, fmt.Errorf("%s requires a positive simulation cost", item.ID)
		}
		m.index[item.ID] = i
		if item.State == "HOLD" && m.hold < 0 {
			m.hold = i
		}

		item.DependsOn = slices.Clone(item.DependsOn)
		slices.Sort(item.DependsOn)
		item.State = ""
		item.CostMS = 0
		m.inputs = append(m.inputs, fingerprint(item))
	}
	report := SimulationReport{CostOnlyGreens: []string{}, Window: s.Window.copy(), Detailed: detailed, Schema: "kuku.next.simulation.v1", SnapshotSHA256: s.Digest(), Assumptions: []string{
		"Simulation only. All items arrive at zero. Width caps both workers and outstanding prefixes. One instantaneous writer rechecks in queue order. LANDED means a modeled admission only.",
		"Every attempt pays the supplied cost and repeats the supplied outcome. GREEN with no applicable requirements is a cost-only input assumption, even when explain flags missing evidence. Qualification digests bind inputs only. Changed policy and recomposition may change real outcomes.",
		"Parents and declared dependencies require prior admission. HOLD freezes the line before dispatch. RED and CANCELLED discard the speculative suffix regardless of requirement labels. Only GREEN is gated by declared requirements. An unmet GREEN requirement, STALE or UNAVAILABLE stops the writer.",
		"Stress histories change the base or policy at the first completion of the queue head before any write. The base returns one millisecond later under another operation.",
		"Usable-green percentiles use nearest rank over admission times from arrival. Waste counts all superseded work through completion. Depth counts discarded outstanding prefixes per event. n/a means no samples.",
	}}
	for _, item := range s.Items {
		if item.State == "GREEN" && !slices.ContainsFunc(item.Requirements, func(r Requirement) bool { return r.Status != "NOT_APPLICABLE" }) {
			report.CostOnlyGreens = append(report.CostOnlyGreens, item.ID)
		}
	}
	attempts := 0
	for _, scenario := range []string{simQueue, simMovement, simPolicy} {
		serial, err := m.replay(scenario, 1)
		if err != nil {
			return SimulationReport{}, err
		}
		for _, w := range widths {
			run := serial
			if w != 1 {
				run, err = m.replay(scenario, w)
				if err != nil {
					return SimulationReport{}, err
				}
			}
			for i, d := range run.Decisions {
				ref := serial.Decisions[i]
				if d.ID != ref.ID || d.Outcome != ref.Outcome || d.BlockedBy != ref.BlockedBy || d.PrefixSHA256 != ref.PrefixSHA256 {
					run.Discrepancies = append(run.Discrepancies, d.ID)
				}
			}
			report.DecisionDiscrepancies += len(run.Discrepancies)
			run.DeltaFromSerial = run.delta(serial)
			run.AttemptCount = len(run.Attempts)
			if detailed {
				attempts += run.AttemptCount
				if attempts > 32768 {
					return SimulationReport{}, errors.New("detail exceeds 32768 attempts, use --summary or request fewer widths")
				}
			} else {
				run.Attempts = nil
			}
			report.Runs = append(report.Runs, run)
		}
	}
	return report, nil
}

func (r SimulationRun) delta(serial SimulationRun) *SimulationDelta {
	if len(r.Discrepancies) != 0 || r.Scenario != serial.Scenario || serial.Width != 1 {
		return nil
	}
	diff := func(a, b *int64) *int64 {
		if a == nil || b == nil {
			return nil
		}
		v := *a - *b
		return &v
	}
	return &SimulationDelta{
		ElapsedMS: r.ElapsedMS - serial.ElapsedMS, WorkerMS: r.WorkerMS - serial.WorkerMS,
		WastedWorkerMS: r.WastedWorkerMS - serial.WastedWorkerMS, Over180s: r.Over180s - serial.Over180s,
		P50MS: diff(r.P50MS, serial.P50MS), P95MS: diff(r.P95MS, serial.P95MS),
	}
}

type simModel struct {
	snapshot Snapshot
	index    map[string]int
	hold     int
	root     string
	inputs   []string
}

func (m simModel) prefix(parent string, i int) string {
	return fingerprint([]string{"kuku.next.prefix.v1", parent, m.inputs[i]})
}

// Window indexes identify individual attempts, not just IDs. Running
// invalidated attempts stay in workers until their original finish event.
type simLine struct {
	SimulationRun
	prefix          string
	window, workers []int
	issued          []int
}

func (q *simLine) discard(cause string) {
	q.MaxRequeueDepth = max(q.MaxRequeueDepth, len(q.window))
	for _, slot := range q.window {
		a := &q.Attempts[slot]
		a.InvalidatedBy = cause
		a.InvalidatedMS = q.ElapsedMS
		q.WastedWorkerMS += a.FinishMS - a.StartMS
		q.Invalidated++
	}
	q.window = nil
}

func (q *simLine) stop(items []Item, blocker string) {
	for _, item := range items[len(q.Decisions):] {
		d := SimulationDecision{ID: item.ID, Outcome: "BLOCKED", BlockedBy: blocker, AtMS: q.ElapsedMS}
		if item.State == "HOLD" {
			d.Outcome, d.BlockedBy = "HOLD", ""
		}
		q.Decisions = append(q.Decisions, d)
	}
}

func (m simModel) blocker(q *simLine, item Item) string {

	earliest := len(q.Decisions)
	for _, links := range [][]string{item.DependsOn, item.Parents} {
		for _, id := range links {
			j := m.index[id]
			if j < earliest && q.Decisions[j].Outcome != "LANDED" {
				earliest = j
			}
		}
	}
	if earliest < len(q.Decisions) {
		return q.Decisions[earliest].ID
	}
	return ""
}

func (m simModel) dispatch(q *simLine) {
	for len(q.workers) < q.Width && len(q.window) < q.Width {
		i := len(q.Decisions) + len(q.window)
		if i == len(m.inputs) {
			break
		}
		item := m.snapshot.Items[i]
		if blocker := m.blocker(q, item); blocker != "" {

			if len(q.window) != 0 {
				break
			}
			q.Decisions = append(q.Decisions, SimulationDecision{ID: item.ID, Outcome: "BLOCKED", BlockedBy: blocker, AtMS: q.ElapsedMS})
			continue
		}
		parent := q.prefix
		if n := len(q.window); n > 0 {
			parent = q.Attempts[q.window[n-1]].PrefixSHA256
		}
		q.issued[i]++
		if q.issued[i] > 1 {
			q.Requeues++
		}
		slot := len(q.Attempts)
		q.Attempts = append(q.Attempts, SimulationAttempt{ID: item.ID, Number: q.issued[i], ParentSHA256: parent,
			PrefixSHA256: m.prefix(parent, i), State: item.State, StartMS: q.ElapsedMS, FinishMS: q.ElapsedMS + item.CostMS})
		q.WorkerMS += item.CostMS
		q.window = append(q.window, slot)
		q.workers = append(q.workers, slot)
	}
}

func simVerdict(item Item) string {
	if item.State != "GREEN" {
		return item.State
	}
	for _, r := range item.Requirements {
		switch r.Status {
		case "SATISFIED":
			if r.EvidenceSHA256 == "" {
				return "REQUIREMENT_MISSING_DIGEST"
			}
		case "NOT_APPLICABLE":
		default:
			return "REQUIREMENT_" + r.Status
		}
	}
	return "LANDED"
}

// The sole writer consumes the ready part of the exact current prefix.
// A suffix result cannot be used to skip a running or uncertain predecessor.
func (m simModel) commitReady(q *simLine) error {
	for len(q.window) > 0 {
		a := q.Attempts[q.window[0]]
		if a.FinishMS > q.ElapsedMS {
			break
		}
		i := len(q.Decisions)
		item := m.snapshot.Items[i]
		if a.InvalidatedBy != "" || a.ID != item.ID || a.Number != q.issued[i] || a.ParentSHA256 != q.prefix ||
			a.PrefixSHA256 != m.prefix(q.prefix, i) || m.blocker(q, item) != "" {
			return errors.New("simulation writer rejected a superseded or mismatched prefix")
		}
		q.window = q.window[1:]
		verdict := simVerdict(item)
		q.Decisions = append(q.Decisions, SimulationDecision{ID: item.ID, Outcome: verdict, Attempt: a.Number,
			PrefixSHA256: a.PrefixSHA256, AtMS: q.ElapsedMS})
		if verdict == "LANDED" {
			q.prefix = a.PrefixSHA256
			q.Landed++
			if q.ElapsedMS > 180000 {
				q.Over180s++
			}
			continue
		}
		q.discard("ITEM/" + item.ID)
		if verdict != "RED" && verdict != "CANCELLED" {
			q.stop(m.snapshot.Items, item.ID)
		}
		break
	}
	return nil
}

func (m simModel) replay(scenario string, width int) (SimulationRun, error) {
	items := m.snapshot.Items
	q := simLine{SimulationRun: SimulationRun{Scenario: scenario, Width: width, Movements: []SimulationMovement{}, Discrepancies: []string{}},
		prefix: m.root, issued: make([]int, len(items))}
	if outside := m.snapshot.Window.blocker(); outside != "" {
		q.stop(items, outside)
		return q.SimulationRun, nil
	}
	if m.hold >= 0 {
		q.stop(items, items[m.hold].ID)
		return q.SimulationRun, nil
	}
	var events []SimulationMovement
	first := items[0].CostMS
	switch scenario {
	case simMovement:
		events = []SimulationMovement{{Kind: "BASE_AWAY", AtMS: first}, {Kind: "BASE_RESTORED", AtMS: first + 1}}
	case simPolicy:
		events = []SimulationMovement{{Kind: "PROFILE_CHANGED", AtMS: first}}
	}
	for {
		m.dispatch(&q)
		if len(q.workers) == 0 {
			break
		}
		next := q.Attempts[q.workers[0]].FinishMS
		for _, slot := range q.workers {
			next = min(next, q.Attempts[slot].FinishMS)
		}
		if len(events) > 0 {
			next = min(next, events[0].AtMS)
		}
		q.ElapsedMS = next
		busy := q.workers[:0]
		for _, slot := range q.workers {
			if q.Attempts[slot].FinishMS > next {
				busy = append(busy, slot)
			}
		}
		q.workers = busy
		if len(events) > 0 && events[0].AtMS == next {
			e := events[0]
			events = events[1:]
			e.BeforeSHA256 = q.prefix
			e.AfterSHA256 = fingerprint([]string{"kuku.next.external.v1", m.root, q.prefix, e.Kind})
			q.discard(e.Kind)
			q.prefix = e.AfterSHA256
			q.Movements = append(q.Movements, e)
		}
		if err := m.commitReady(&q); err != nil {
			return SimulationRun{}, err
		}
	}
	if len(q.Decisions) != len(items) || len(q.window) != 0 || len(events) != 0 {
		return SimulationRun{}, errors.New("simulation ended with unresolved events")
	}
	// The ordered writer already produced nondecreasing usable times.
	var usable []int64
	for _, d := range q.Decisions {
		if d.Outcome == "LANDED" {
			usable = append(usable, d.AtMS)
		}
	}
	if n := len(usable); n > 0 {
		q.P50MS = &usable[(50*n-1)/100]
		q.P95MS = &usable[(95*n-1)/100]
	}
	if q.WorkerMS > 0 {
		rate := 3600000 * float64(q.Landed) / float64(q.WorkerMS)
		q.LandsPerComputeHour = &rate
	}
	return q.SimulationRun, nil
}

func (r SimulationReport) Text() string {
	var out strings.Builder
	out.WriteString(r.Window.describe())
	fmt.Fprintf(&out, "simulation %s authority=false decision_discrepancies=%d\n", r.SnapshotSHA256, r.DecisionDiscrepancies)
	for _, note := range r.Assumptions {
		fmt.Fprintln(&out, note)
	}
	if len(r.CostOnlyGreens) != 0 {
		fmt.Fprintf(&out, "Cost-only GREEN inputs without applicable checks · %s\n", strings.Join(r.CostOnlyGreens, ", "))
	}
	fmt.Fprintln(&out, "Deltas subtract width 1 in the same scenario. Negative time means less. No width is recommended.")
	ms := func(v *int64) string {
		if v == nil {
			return "n/a"
		}
		return fmt.Sprint(*v)
	}
	for _, run := range r.Runs {
		rate := "n/a"
		if run.LandsPerComputeHour != nil {
			rate = fmt.Sprintf("%.3f", *run.LandsPerComputeHour)
		}
		fmt.Fprintf(&out, "%s width=%d landed=%d over_180s=%d p50_ms=%s p95_ms=%s elapsed_ms=%d worker_ms=%d wasted_worker_s=%.3f lands_per_compute_hour=%s invalidated=%d requeues=%d max_requeue_depth=%d discrepancies=%d\n",
			run.Scenario, run.Width, run.Landed, run.Over180s, ms(run.P50MS), ms(run.P95MS), run.ElapsedMS, run.WorkerMS, float64(run.WastedWorkerMS)/1000, rate, run.Invalidated, run.Requeues, run.MaxRequeueDepth, len(run.Discrepancies))
		if d := run.DeltaFromSerial; d != nil {
			fmt.Fprintf(&out, "  delta_from_serial elapsed_ms=%d worker_ms=%d wasted_worker_ms=%d p50_ms=%s p95_ms=%s over_180s=%d\n", d.ElapsedMS, d.WorkerMS, d.WastedWorkerMS, ms(d.P50MS), ms(d.P95MS), d.Over180s)
		} else {
			fmt.Fprintln(&out, "  delta_from_serial withheld")
		}
		for _, e := range run.Movements {
			fmt.Fprintf(&out, "  %s at_ms=%d\n", e.Kind, e.AtMS)
		}
		for _, d := range run.Decisions {
			fmt.Fprintf(&out, "  %s %s at_ms=%d", d.ID, d.Outcome, d.AtMS)
			if d.BlockedBy != "" {
				fmt.Fprintf(&out, " blocked_by=%s", d.BlockedBy)
			}
			out.WriteByte('\n')
		}
	}
	return out.String()
}
