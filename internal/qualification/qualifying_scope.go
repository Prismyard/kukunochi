package qualification

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/plan"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
)

func (s PredecessorStore) resolveQualifyingMembers(ctx context.Context, reader jj.Reader, p *plan.Plan, profile plan.Profile) ([]*Record, bool, error) {
	members := []*Record{}
	hasPendingQualifying := false
	link := p.View().Predecessor
	var pending *plan.PendingPredecessor
	if link == nil {
		pending = p.View().PendingPredecessor
	}
	base := p.View().Expected.Trunk
	seen := map[string]bool{}
	seenPending := map[string]bool{}
	var histories map[string][]QueueEntry
	for link != nil || pending != nil {
		if len(members) >= profile.MaxStackDepth {
			return nil, false, predecessorFailure("qualification chain depth or cycle")
		}
		if link != nil {
			if seen[link.QualificationSHA256] {
				return nil, false, predecessorFailure("qualification chain depth or cycle")
			}
			seen[link.QualificationSHA256] = true
			r, err := ReadRecord(filepath.Join(s.Qualifications, link.QualificationSHA256+".json"))
			if err != nil {
				return nil, false, predecessorFailure("qualification member unreadable")
			}
			v := r.View()
			if base != v.Candidate || link.Carrier != v.Candidate || link.PlanSHA256 != v.PlanSHA256 || link.Base != v.Base {
				return nil, false, predecessorFailure("qualification exact link differs")
			}
			memberPlan, err := s.Plans.Load(v.PlanSHA256)
			if err != nil {
				return nil, false, err
			}
			if err := ValidateQueuedPredecessor(ctx, reader, r, memberPlan, profile); err != nil {
				return nil, false, err
			}
			members = append(members, r)
			base = v.Base
			link = v.Predecessor
			pending = nil
			if link == nil {
				pending = memberPlan.View().PendingPredecessor
			}
			continue
		}
		if seenPending[pending.RowID] {
			return nil, false, predecessorFailure("qualification chain depth or cycle")
		}
		seenPending[pending.RowID] = true
		if histories == nil {
			var err error
			histories, err = ReadQueueHistory(ctx, s.queueRoot())
			if err != nil {
				return nil, false, predecessorFailure("unreadable queue history: " + err.Error())
			}
		}
		rows := histories[pending.RowID]
		if len(rows) == 0 {
			return nil, false, predecessorFailure("pending predecessor row missing from queue")
		}
		latest := rows[len(rows)-1]
		if latest.PlanSHA256 != pending.PlanSHA256 {
			return nil, false, predecessorFailure("pending predecessor plan digest differs from queue row")
		}
		memberPlan, err := s.Plans.Load(pending.PlanSHA256)
		if err != nil {
			return nil, false, err
		}
		mpv := memberPlan.View()
		if mpv.Candidate != pending.Carrier || mpv.Expected.Trunk != pending.Base || base != mpv.Candidate {
			return nil, false, predecessorFailure("qualification exact link differs")
		}
		switch latest.State {
		case "LANDED", "QUALIFIED":
			if !recordHex(latest.QualificationSHA256, 64) {
				return nil, false, predecessorFailure("pending predecessor row missing qualification digest")
			}
			r, err := ReadRecord(filepath.Join(s.Qualifications, latest.QualificationSHA256+".json"))
			if err != nil {
				return nil, false, predecessorFailure("qualification member unreadable")
			}
			v := r.View()
			if v.Result != "GREEN" || v.PlanSHA256 != pending.PlanSHA256 || v.Candidate != pending.Carrier || v.Base != pending.Base {
				return nil, false, predecessorFailure("pending predecessor qualification differs from link")
			}
			if err := ValidateQueuedPredecessor(ctx, reader, r, memberPlan, profile); err != nil {
				return nil, false, err
			}
			if seen[r.Digest()] {
				return nil, false, predecessorFailure("qualification chain depth or cycle")
			}
			seen[r.Digest()] = true
			members = append(members, r)
		case "QUALIFYING":

			hasPendingQualifying = true
			members = append(members, nil)
		default:
			return nil, false, predecessorFailure("pending predecessor row is " + latest.State)
		}
		base = pending.Base
		link = mpv.Predecessor
		pending = nil
		if link == nil {
			pending = mpv.PendingPredecessor
		}
	}
	return members, hasPendingQualifying, nil
}

// RecheckQualifyingScope permits only the already LANDED oldest prefix while
// checks run ahead of the queue. It constructs no seal and grants no fold:
// RebindQueued still requires every predecessor and every full transition.
func (s PredecessorStore) RecheckQualifyingScope(ctx context.Context, reader jj.Reader, captured *jj.LandingScope, p *plan.Plan, profile plan.Profile) (operation string, err error) {
	if p == nil || (p.View().Predecessor == nil && p.View().PendingPredecessor == nil) {
		return reader.RecheckLandingScope(ctx, captured)
	}
	if profile.MaxStackDepth < 1 || profile.MaxStackDepth > 8 || s.Plans == nil {
		return "", predecessorFailure("qualification queue policy")
	}
	members, hasPendingQualifying, err := s.resolveQualifyingMembers(ctx, reader, p, profile)
	if err != nil {
		return "", err
	}

	store, err := receipt.OpenStore(s.Policy.ReceiptRoot)
	if err != nil {
		return "", err
	}
	defer store.Close()
	var release func() error
	for {
		release, err = store.Acquire(ctx)
		if err == nil {
			break
		}
		if !errors.Is(err, receipt.ErrLockHeld) {
			return "", err
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
	defer func() { err = errors.Join(err, release()) }()
	snapshot, err := store.Snapshot()
	if err != nil {
		return "", err
	}
	report := receipt.ValidateSnapshot(snapshot, s.Policy)
	if report.PairState != receipt.PairClear && report.PairState != receipt.PairNoLocalEvidence {
		return "", predecessorFailure("receipt HOLD during coherent qualification observation")
	}
	if hasPendingQualifying {

		members, _, err = s.resolveQualifyingMembers(ctx, reader, p, profile)
		if err != nil {
			return "", err
		}
	}
	chain := [][]jj.LandingTransition{}
	missing := false
	for i := len(members) - 1; i >= 0; i-- {
		if members[i] == nil {
			missing = true
			continue
		}
		entries, err := os.ReadDir(s.Annex)
		if err != nil && !os.IsNotExist(err) {
			return "", err
		}
		found := false
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			raw, err := state.Read(s.Annex, entry.Name(), 64<<10)
			if err != nil {
				return "", err
			}
			a, err := DecodeAnnex(raw)
			if err != nil {
				return "", err
			}
			if a.QualificationSHA256 != nil && *a.QualificationSHA256 == members[i].Digest() {
				found = true
			}
		}
		if !found {
			missing = true
			continue
		}
		if missing {
			return "", predecessorFailure("landed chain is not an oldest prefix")
		}
		a, err := ReadPredecessorAnnex(ctx, reader, s.Annex, snapshot, s.Policy, members[i])
		if err != nil {
			return "", err
		}
		chain = append(chain, a.Transitions)
	}
	if len(chain) == 0 {
		return reader.RecheckLandingScope(ctx, captured)
	}
	return reader.RecheckLandingScopeAfter(ctx, captured, chain)
}
