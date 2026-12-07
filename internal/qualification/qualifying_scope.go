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

func (s PredecessorStore) RecheckQualifyingScope(ctx context.Context, reader jj.Reader, captured *jj.LandingScope, p *plan.Plan, profile plan.Profile) (operation string, err error) {
	if p == nil || p.View().Predecessor == nil {
		return reader.RecheckLandingScope(ctx, captured)
	}
	if profile.MaxStackDepth < 1 || profile.MaxStackDepth > 8 || s.Plans == nil {
		return "", predecessorFailure("qualification queue policy")
	}
	members := []*Record{}
	link := p.View().Predecessor
	base := p.View().Expected.Trunk
	seen := map[string]bool{}
	for link != nil {
		if len(members) >= profile.MaxStackDepth || seen[link.QualificationSHA256] {
			return "", predecessorFailure("qualification chain depth or cycle")
		}
		seen[link.QualificationSHA256] = true
		r, err := ReadRecord(filepath.Join(s.Qualifications, link.QualificationSHA256+".json"))
		if err != nil {
			return "", predecessorFailure("qualification member unreadable")
		}
		v := r.View()
		if base != v.Candidate || link.Carrier != v.Candidate || link.PlanSHA256 != v.PlanSHA256 || link.Base != v.Base {
			return "", predecessorFailure("qualification exact link differs")
		}
		memberPlan, err := s.Plans.Load(v.PlanSHA256)
		if err != nil {
			return "", err
		}
		if err := ValidateQueuedPredecessor(ctx, reader, r, memberPlan, profile); err != nil {
			return "", err
		}
		members = append(members, r)
		base = v.Base
		link = v.Predecessor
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
	chain := [][]jj.LandingTransition{}
	missing := false
	for i := len(members) - 1; i >= 0; i-- {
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

