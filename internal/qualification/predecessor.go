package qualification

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"

	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/plan"
	"github.com/prismyard/kukunochi/internal/receipt"
)

type PredecessorStore struct {
	Qualifications string
	Annex          string
	Plans          *plan.Store
	Policy         receipt.ValidationPolicy
	prepared       map[string]preparedPredecessor
}

type preparedPredecessor struct {
	record, plan, profile string
}

func VerifyFoldTrainEvidence(planRoot, stateRoot, repository, receipts, planSHA, qualificationSHA, head, candidate, base string) error {
	plans, err := plan.OpenStore(planRoot, repository, receipts)
	if err != nil {
		return err
	}
	loaded, loadErr := plans.Load(planSHA)
	closeErr := plans.Close()
	if loadErr != nil {
		return loadErr
	}
	if closeErr != nil {
		return closeErr
	}
	v := loaded.View()
	if v.Train == nil || len(v.Train.Composition.Heads) != 1 || v.Train.Composition.Heads[0] != head || v.Train.Composition.Candidate != candidate || v.Train.Composition.Base != base || v.Candidate != candidate || v.Expected.Trunk != base || v.Repository != repository {
		return fmt.Errorf("linked train plan differs from frozen attempt")
	}
	record, err := ReadRecord(filepath.Join(stateRoot, "qualifications", qualificationSHA+".json"))
	if err != nil {
		return err
	}
	q := record.View()
	if q.PlanSHA256 != planSHA || q.Candidate != candidate || q.Base != base || q.ProfileSHA256 != v.ProfileSHA256 || q.Result != "GREEN" {
		return fmt.Errorf("linked qualification differs from frozen attempt")
	}
	return nil
}

func predecessorFailure(detail string) error { return fmt.Errorf("PREDECESSOR: %s", detail) }

func (s PredecessorStore) members(ctx context.Context, reader jj.Reader, record *Record, profile plan.Profile, preparing bool) ([]*Record, error) {
	if profile.MaxStackDepth < 1 || profile.MaxStackDepth > 8 || s.Plans == nil {
		return nil, predecessorFailure("bounded Profile and exact plan store required")
	}
	seen := map[string]bool{record.Digest(): true}
	profileSHA, err := plan.ProfileDigest(profile)
	if err != nil {
		return nil, predecessorFailure("invalid Profile")
	}
	members := []*Record{}
	link := record.View().Predecessor
	successorBase := record.View().Base
	for link != nil {
		if len(members) >= profile.MaxStackDepth || seen[link.QualificationSHA256] {
			return nil, predecessorFailure("depth or repeated qualification")
		}
		seen[link.QualificationSHA256] = true
		member, err := ReadRecord(filepath.Join(s.Qualifications, link.QualificationSHA256+".json"))
		if err != nil {
			return nil, predecessorFailure("unreadable member")
		}
		v := member.View()
		if link.PlanSHA256 != v.PlanSHA256 || link.Carrier != v.Candidate || link.Base != v.Base || successorBase != v.Candidate {
			return nil, predecessorFailure("broken exact base/carrier link")
		}
		p, err := s.Plans.Load(v.PlanSHA256)
		if err != nil {
			return nil, predecessorFailure("unreadable member plan")
		}
		identity := preparedPredecessor{record: string(member.CanonicalJSON()), plan: string(p.CanonicalJSON()), profile: profileSHA}
		if s.prepared != nil && !preparing {
			if prior, ok := s.prepared[member.Digest()]; !ok || prior != identity {
				return nil, predecessorFailure("member differs from prepared execution evidence")
			}
		} else {
			_, _, err = rebindValidated(ctx, reader, member, p, profile, func(context.Context, *plan.Plan, RecordInput, []string) (*Scope, error) { return nil, nil })
			if err != nil {
				return nil, predecessorFailure("member static predicate: " + err.Error())
			}
			if preparing {
				s.prepared[member.Digest()] = identity
			}
		}
		members = append(members, member)
		link = v.Predecessor
		successorBase = v.Base
	}
	return members, nil
}

func (s PredecessorStore) resolve(ctx context.Context, reader jj.Reader, record *Record, profile plan.Profile) ([][]jj.LandingTransition, error) {
	members, err := s.members(ctx, reader, record, profile, false)
	if err != nil {
		return nil, err
	}
	snapshot, err := receipt.ReadRootSnapshot(s.Policy.ReceiptRoot, 0)
	if err != nil {
		return nil, predecessorFailure("unreadable receipt root")
	}
	chain := [][]jj.LandingTransition{}
	for i := len(members) - 1; i >= 0; i-- {
		a, err := ReadPredecessorAnnex(ctx, reader, s.Annex, snapshot, s.Policy, members[i])
		if err != nil {
			return nil, err
		}
		chain = append(chain, a.Transitions)
	}
	if len(chain) == 0 {
		return nil, predecessorFailure("empty chain")
	}
	return chain, nil
}

func RebindQueued(ctx context.Context, reader jj.Reader, record *Record, p *plan.Plan, profile plan.Profile, store PredecessorStore) (*Scope, *Seal, error) {
	if record == nil || record.View().Predecessor == nil {
		return Rebind(ctx, reader, record, p, profile)
	}
	return rebindValidated(ctx, reader, record, p, profile, func(ctx context.Context, p *plan.Plan, v RecordInput, carriers []string) (*Scope, error) {
		captured, err := reconstructScope(ctx, reader, p, v, carriers)
		if err != nil {
			return nil, err
		}

		store.prepared = make(map[string]preparedPredecessor)
		if _, err := store.members(ctx, reader, record, profile, true); err != nil {
			return nil, err
		}

		return &Scope{operation: captured.Operation(), candidate: captured.Candidate(), recheck: func(ctx context.Context) (string, error) {
			chain, err := store.resolve(ctx, reader, record, profile)
			if err != nil {
				return "", err
			}
			op, err := reader.RecheckLandingScopeAfter(ctx, captured, chain)
			if err != nil {
				return "", predecessorFailure(err.Error())
			}
			return op, nil
		}}, nil
	})
}

func PredecessorOf(record *Record) *Predecessor {
	if record == nil {
		return nil
	}
	v := record.View()
	return &Predecessor{QualificationSHA256: record.Digest(), PlanSHA256: v.PlanSHA256, Carrier: v.Candidate, Base: v.Base}
}

func ValidateQueuedPredecessor(ctx context.Context, reader jj.Reader, record *Record, p *plan.Plan, profile plan.Profile) error {
	_, _, err := rebindValidated(ctx, reader, record, p, profile, func(context.Context, *plan.Plan, RecordInput, []string) (*Scope, error) { return nil, nil })
	if err != nil {
		return predecessorFailure(err.Error())
	}
	if !reflect.DeepEqual(record.View().Predecessor, p.View().Predecessor) {
		return predecessorFailure("record and plan predecessor differ")
	}
	return nil
}

