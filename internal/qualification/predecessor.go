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

// PredecessorStore names exact source-bound stores, never caller-provided
// projection assertions. Static execution evidence is prepared before the
// generation lock; its receipt/transition joins are rederived while held.
type PredecessorStore struct {
	Qualifications string
	Annex          string
	QueueRoot      string
	Plans          *plan.Store
	Policy         receipt.ValidationPolicy
	prepared       map[string]preparedPredecessor
}

type preparedPredecessor struct {
	record, plan, profile string
}

// VerifyFoldTrainEvidence binds a pre-intent link to retained, content-addressed
// qualification and its exact sealed composition; it grants no landing.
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

func (s PredecessorStore) queueRoot() string {
	if s.QueueRoot != "" {
		return s.QueueRoot
	}
	return filepath.Join(filepath.Dir(s.Qualifications), "queue")
}

func (s PredecessorStore) resolvePendingMember(ctx context.Context, pending *plan.PendingPredecessor, histories map[string][]QueueEntry) (map[string][]QueueEntry, *Record, error) {
	if pending == nil {
		return histories, nil, predecessorFailure("missing pending predecessor")
	}
	if histories == nil {
		var err error
		histories, err = ReadQueueHistory(ctx, s.queueRoot())
		if err != nil {
			return nil, nil, predecessorFailure("unreadable queue history: " + err.Error())
		}
	}
	rows := histories[pending.RowID]
	if len(rows) == 0 {
		return histories, nil, predecessorFailure("pending predecessor row missing from queue")
	}
	latest := rows[len(rows)-1]
	if latest.State != "LANDED" {
		return histories, nil, predecessorFailure("pending predecessor row is not LANDED (state=" + latest.State + ")")
	}
	if latest.PlanSHA256 != pending.PlanSHA256 {
		return histories, nil, predecessorFailure("pending predecessor plan digest differs from queue row")
	}
	if !recordHex(latest.QualificationSHA256, 64) {
		return histories, nil, predecessorFailure("pending predecessor row missing qualification digest")
	}
	member, err := ReadRecord(filepath.Join(s.Qualifications, latest.QualificationSHA256+".json"))
	if err != nil {
		return histories, nil, predecessorFailure("unreadable pending predecessor member")
	}
	if member.View().Result != "GREEN" {
		return histories, nil, predecessorFailure("pending predecessor qualification is not GREEN")
	}
	return histories, member, nil
}

func (s PredecessorStore) members(ctx context.Context, reader jj.Reader, record *Record, profile plan.Profile, preparing bool) ([]*Record, error) {
	return s.membersForPlan(ctx, reader, record, nil, profile, preparing)
}

func (s PredecessorStore) membersForPlan(ctx context.Context, reader jj.Reader, record *Record, rootPlan *plan.Plan, profile plan.Profile, preparing bool) ([]*Record, error) {
	if profile.MaxStackDepth < 1 || profile.MaxStackDepth > 8 || s.Plans == nil {
		return nil, predecessorFailure("bounded Profile and exact plan store required")
	}
	seen := map[string]bool{record.Digest(): true}
	seenPending := map[string]bool{}
	profileSHA, err := plan.ProfileDigest(profile)
	if err != nil {
		return nil, predecessorFailure("invalid Profile")
	}
	members := []*Record{}
	link := record.View().Predecessor
	var pending *plan.PendingPredecessor
	if link == nil && rootPlan != nil {
		pending = rootPlan.View().PendingPredecessor
	}
	var histories map[string][]QueueEntry
	successorBase := record.View().Base
	for link != nil || pending != nil {
		if len(members) >= profile.MaxStackDepth {
			return nil, predecessorFailure("depth or repeated qualification")
		}
		var member *Record
		var wantPlan, wantCarrier, wantBase string
		if link != nil {
			if seen[link.QualificationSHA256] {
				return nil, predecessorFailure("depth or repeated qualification")
			}
			seen[link.QualificationSHA256] = true
			member, err = ReadRecord(filepath.Join(s.Qualifications, link.QualificationSHA256+".json"))
			if err != nil {
				return nil, predecessorFailure("unreadable member")
			}
			wantPlan, wantCarrier, wantBase = link.PlanSHA256, link.Carrier, link.Base
		} else {
			if seenPending[pending.RowID] {
				return nil, predecessorFailure("depth or repeated pending predecessor")
			}
			seenPending[pending.RowID] = true
			histories, member, err = s.resolvePendingMember(ctx, pending, histories)
			if err != nil {
				return nil, err
			}
			if seen[member.Digest()] {
				return nil, predecessorFailure("depth or repeated qualification")
			}
			seen[member.Digest()] = true
			wantPlan, wantCarrier, wantBase = pending.PlanSHA256, pending.Carrier, pending.Base
		}
		v := member.View()
		if wantPlan != v.PlanSHA256 || wantCarrier != v.Candidate || wantBase != v.Base || successorBase != v.Candidate {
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
		pending = nil
		if link == nil {
			pending = p.View().PendingPredecessor
		}
		successorBase = v.Base
	}
	return members, nil
}

func (s PredecessorStore) resolve(ctx context.Context, reader jj.Reader, record *Record, profile plan.Profile) ([][]jj.LandingTransition, error) {
	return s.resolveForPlan(ctx, reader, record, nil, profile)
}

func (s PredecessorStore) resolveForPlan(ctx context.Context, reader jj.Reader, record *Record, rootPlan *plan.Plan, profile plan.Profile) ([][]jj.LandingTransition, error) {
	members, err := s.membersForPlan(ctx, reader, record, rootPlan, profile, false)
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

// RebindQueued reconstructs RB3 at the recorded capture, retaining the full
// projection and ancestry proof. Its deferred recheck resolves and validates
// the complete predecessor chain only inside GuardedFold's generation lock.
// For speculatively stacked trains carrying a PendingPredecessor on the plan,
// it requires the predecessor's queue row to be LANDED and validates its
// qualification record and receipt-bound annex.
func RebindQueued(ctx context.Context, reader jj.Reader, record *Record, p *plan.Plan, profile plan.Profile, store PredecessorStore) (*Scope, *Seal, error) {
	hasPending := p != nil && p.View().PendingPredecessor != nil
	if record == nil || (record.View().Predecessor == nil && !hasPending) {
		return Rebind(ctx, reader, record, p, profile)
	}
	return rebindValidated(ctx, reader, record, p, profile, func(ctx context.Context, p *plan.Plan, v RecordInput, carriers []string) (*Scope, error) {
		captured, err := reconstructScope(ctx, reader, p, v, carriers)
		if err != nil {
			return nil, err
		}

		store.prepared = make(map[string]preparedPredecessor)
		if _, err := store.membersForPlan(ctx, reader, record, p, profile, true); err != nil {
			return nil, err
		}

		return &Scope{operation: captured.Operation(), candidate: captured.Candidate(), recheck: func(ctx context.Context) (string, error) {
			chain, err := store.resolveForPlan(ctx, reader, record, p, profile)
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

// ValidateQueuedPredecessor checks static execution evidence and exact links
// before spending another suite; LANDED evidence is intentionally not required
// while a successor is composing and qualifying ahead of its predecessor.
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
