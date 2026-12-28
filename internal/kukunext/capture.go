package kukunext

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/prismyard/kukunochi/internal/plan"
	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/state"
)

// Capture turns a supplied private queue window into an editable observation. Each
// item represents a train candidate, not an individual member of that train.
// Read one queue copy, then content-addressed objects. Never consult a profile
// directory, current repository, runner or receipt root.
func Capture(ctx context.Context, queue, plans, records string, includePaths bool) (Snapshot, error) {
	return CaptureSelected(ctx, queue, plans, records, includePaths, QueueSelection{})
}

// captureHistory consumes only the supplied, previously read window. Failure
// to join one train cannot remove a hold on another train from the diagnostic.
func captureHistory(ctx context.Context, histories map[string][]qualification.QueueEntry, plans, records string, includePaths bool) (snapshot Snapshot, err error) {
	defer func() { err = historyRefusal(histories, err) }()
	if ctx.Err() != nil {
		return Snapshot{}, errors.New("capture cancelled")
	}
	if len(histories) < 1 || len(histories) > 64 {
		return Snapshot{}, errors.New("capture requires a supplied window of 1 to 64 trains")
	}
	e, err := explainRows(histories, nil, nil)
	if err != nil {
		return Snapshot{}, err
	}
	s := Snapshot{Schema: SnapshotSchema}
	type previous struct {
		key       plan.Predecessor
		id        string
		depth     int
		qualified bool
	}
	byQualification := map[string]previous{}
	byRowID := map[string]previous{}
	trees := map[string]string{}
	var repository string
	var tools qualification.ToolchainBinding
	for i, row := range e.Rows {
		if ctx.Err() != nil {
			return Snapshot{}, errors.New("capture cancelled")
		}
		fail := func(why string) (Snapshot, error) { return Snapshot{}, fmt.Errorf("train %s · %s", row.ID, why) }
		if row.Qualification == "" {
			return fail("missing qualification, use explain on the queue copy")
		}
		raw, err := state.Read(plans, row.Plan+".json", plan.MaxBytes)
		if err != nil {
			return fail("cannot read saved plan")
		}
		p, err := plan.Decode(raw, row.Plan)
		if err != nil {
			return fail("saved plan failed native decoding")
		}
		raw, err = state.Read(records, row.Qualification+".json", qualification.MaxBytes)
		if err != nil {
			return fail("cannot read saved qualification")
		}
		rec, err := qualification.DecodeRecord(raw, row.Qualification)
		if err != nil {
			return fail("saved qualification failed native decoding")
		}
		v := p.View()
		history := histories[row.ID]
		if err = inspectRow(&row, history[len(history)-1], p, v, rec); err != nil {
			return fail(err.Error())
		}
		q := rec.View()
		for _, problem := range row.Problems {
			switch problem {
			case "EFFECT_UNCERTAIN", "REFUSED", "BASIS_CHANGED", "DEPENDENCY_BLOCKED":
			case "PREDECESSOR_UNPROVEN":
				return fail("predecessor missing or ambiguous · include the full qualified chain in the capture window")
			case "PREDECESSOR_OUT_OF_ORDER":
				return fail("predecessor must appear earlier in the supplied queue")
			case "CHECK_FAILED", "RECORDED_RED", "DELIBERATE_RED":
				if q.Result != "RED" {
					return fail("reported verdict contradicts queue history")
				}
			default:
				if q.Result != "RED" || !(strings.HasPrefix(problem, "FAILED/") || strings.HasPrefix(problem, "MISSING/")) {
					return fail("inconsistent saved cohort, use explain on the queue copy")
				}
			}
		}
		if i == 0 {
			s.Base, s.Operation = v.Train.PhysicalBase, v.Operation
			s.ProfileSHA256, s.ToolchainSHA256 = v.ProfileSHA256, q.Toolchain.SHA256
			repository, tools = v.Repository, q.Toolchain
		}
		if repository != v.Repository || s.Base != v.Train.PhysicalBase || s.ProfileSHA256 != v.ProfileSHA256 || tools != q.Toolchain {
			return fail("mixed repository, physical base, policy or toolchain")
		}
		if prior, ok := trees[v.Expected.Trunk]; ok && prior != v.BaseTree {
			return fail("reported base tree differs from earlier observation")
		}
		trees[v.Expected.Trunk] = v.BaseTree
		if _, seen := trees[v.Candidate]; seen {
			return fail("duplicate or previously used train candidate")
		}
		trees[v.Candidate] = v.CandidateTree
		item := Item{ID: row.ID, QueueSequence: row.Sequence, Revision: row.Revision, Head: v.Candidate, Tree: v.CandidateTree,
			State: q.Result, PlanSHA256: row.Plan, QualificationSHA256: row.Qualification, HistorySHA256: fingerprint(history),
			Requirements: row.Requirements, ReportedDurationMS: row.ReportedDurationMS, ExecutionMode: row.ExecutionMode,
			SourceQualificationSHA256: row.SourceQualificationSHA256, DeliberateRed: row.DeliberateRed}
		if row.ExecutionMode != "reused" {
			item.CostMS = *row.ReportedDurationMS
		}
		for _, revision := range row.History {
			item.QueueStates = append(item.QueueStates, revision.State)
		}

		switch {
		case slices.Contains(item.QueueStates, "HOLD"):
			item.State = "HOLD"
		case slices.Contains(item.QueueStates, "REFUSED"):
			item.State = "UNAVAILABLE"
		case row.Observed == "REQUEUED" && q.Result == "GREEN":
			item.State = "STALE"
		}
		depth := 0
		if v.Predecessor != nil {
			prior, ok := byQualification[row.Predecessor]
			if !ok || prior.key != *v.Predecessor || !prior.qualified || prior.depth >= v.Profile.MaxStackDepth {
				return fail("predecessor is missing, unqualified, different or beyond the depth limit · include the full qualified chain in the capture window")
			}
			depth = prior.depth + 1
			item.DependsOn = []string{prior.id}
		} else if v.PendingPredecessor != nil {
			prior, ok := byRowID[v.PendingPredecessor.RowID]
			if !ok ||
				prior.id != v.PendingPredecessor.RowID ||
				prior.key.PlanSHA256 != v.PendingPredecessor.PlanSHA256 ||
				prior.key.Carrier != v.PendingPredecessor.Carrier ||
				prior.key.Base != v.PendingPredecessor.Base ||
				prior.depth >= v.Profile.MaxStackDepth {
				return fail("pending predecessor is missing, out of order, different or beyond the depth limit · include the full stacked chain in the capture window")
			}
			depth = prior.depth + 1
			item.DependsOn = []string{prior.id}
		}
		if includePaths {
			deletes := map[string]bool{}
			for _, path := range v.Deletes {
				deletes[path] = true
			}
			for _, path := range v.ChangedPaths {
				kind := "touch"
				if deletes[path] {
					kind = "delete"
				}
				item.Changes = append(item.Changes, Change{Path: path, Kind: kind})
			}
		}
		prev := previous{key: *qualification.PredecessorOf(rec), id: row.ID, depth: depth,
			qualified: q.Result == "GREEN" && len(history) >= 2 && history[1].State == "QUALIFIED"}
		byQualification[row.Qualification] = prev
		byRowID[row.ID] = prev
		s.Items = append(s.Items, item)
	}
	if ctx.Err() != nil {
		return Snapshot{}, errors.New("capture cancelled")
	}
	if err := s.Validate(); err != nil {
		return Snapshot{}, err
	}
	return s, nil
}
