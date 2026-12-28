package kukutrain

import (
	"context"
	"errors"
	"reflect"

	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
)

// Recover only closes an interrupted ticket. In particular it never invokes
// a checker, copies a commit, writes an ordinary pair or calls a ref mover.
// The generation excludes an in-progress effect. Invalidating the head also
// fences a checker still running outside the lock.
func Recover(ctx context.Context, ref, id, head string) (s Status, err error) {
	if !state.Hex(id, 64) || !state.Hex(head, 64) {
		return s, ErrTrainEvidence
	}
	f, e := openFlight(ctx, ref)
	if e != nil {
		return s, e
	}
	defer func() { err = errors.Join(err, f.binding.Close()) }()
	err = f.underLock(ctx, func(store *receipt.Store, held *receipt.GenerationLease) error {
		prior, e := f.journal.Status(id)
		if e != nil || prior.Head != head {
			return errors.Join(ErrTrainStale, e)
		}
		root, e := f.history()
		if e != nil {
			return e
		}
		term, link, e := f.proveInterrupted(ctx, prior, root)
		if e != nil {
			return e
		}
		records := map[string][]byte{}
		for _, r := range root.Records {
			records[r.Name] = r.Raw
		}
		if len(records) > 0 {
			if e = store.ConfirmDurableRecords(records); e != nil {
				return e
			}
		}
		if e = f.binding.Recheck(ctx); e != nil {
			return e
		}
		again, e := f.history()
		if e != nil || !reflect.DeepEqual(root, again) {
			return errors.Join(ErrTrainStale, e)
		}
		end, settled, e := f.proveInterrupted(ctx, prior, again)
		if e != nil || end != term || link != settled {
			return errors.Join(ErrTrainStale, e)
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		if link != "" {
			s, e = f.journal.ResolveObserved(held, id, head, term, link)
		} else {
			s, e = f.journal.Resolve(held, id, head, term)
		}
		return e
	})
	return s, err
}

func (f *flight) proveInterrupted(ctx context.Context, s Status, root receipt.RootSnapshot) (string, string, error) {
	step, pos := s.NextStep()
	if pos == 0 {
		return "", "", ErrTrainStale
	}

	if s.Ticket.CopyConsent != "" && s.Second == "" {
		return "", "", ErrTrainEvidence
	}
	if s.PlanHead == "" && s.State != "QUEUED" {
		return "", "", ErrTrainEvidence
	}
	obs := kukulocal.ReadOnlyObserver(f.binding.Configuration, f.binding.Reader)
	now, err := obs.ObserveTip(ctx)
	if err != nil {
		return "", "", err
	}
	origin, err := kukulocal.TipOriginObserved(ctx, f.binding.Configuration, now, f.binding.Reader)
	if err != nil || origin != kukulocal.TipLanded && origin != kukulocal.TipAtInit {
		return "", "", errors.Join(ErrTrainEvidence, err)
	}
	pairs, err := receipt.ClassifyPairs(root)
	if err != nil {
		return "", "", err
	}
	var priorID string
	if pos == 2 {
		first := s.Steps[0]
		for _, p := range pairs {
			if state.Digest(p.Terminal.Raw) == step.Predecessor {
				if _, err = terminal(root, f.policy, f.journal.Identity.Generation, p.Transaction, step.Predecessor, first, s.Ticket.Actor); err != nil {
					return "", "", err
				}
				priorID = p.Transaction
			}
		}
		if priorID == "" {
			return "", "", ErrTrainEvidence
		}
	}
	if s.PlanHead != "" {
		tx := land.TrainTransaction(s.PlanHead)
		if tx == "" || step.PhysicalSHA256 == "" {
			return "", "", ErrTrainEvidence
		}
		for _, p := range pairs {
			if p.Transaction != tx {
				continue
			}
			var intent receipt.LocalIntent
			var t receipt.LocalTerminal
			var link string
			if p.Settlement.Name != "" {

				intent, t, err = receipt.HeldLocalInput(p, f.policy)
				link = state.Digest(p.Settlement.Raw)
			} else {
				intent, t, err = receipt.DecodeLocalPair(p.Intent.Raw, p.Terminal.Raw, f.policy)
			}
			if err != nil || p.Family != receipt.FamilyLocalRef || intent.Transaction != tx ||
				intent.SettingsSHA256 != f.journal.Identity.Generation || intent.Actor != s.Ticket.Actor ||
				intent.Expected != step.Expected || intent.PolicyBase != step.Expected || intent.Candidate != step.Candidate ||
				intent.RollbackOf != "" || intent.QualifyOnly || intent.Qualified.CandidateTree != step.Tree ||
				len(intent.Qualified.CandidateParents) != 1 || intent.Qualified.CandidateParents[0] != step.Expected ||
				pos == 2 && intent.PreviousTransaction != priorID {
				return "", "", errors.Join(ErrTrainEvidence, err)
			}
			if t.State == "REFUSED_BEFORE_MUTATION" && !t.MutationTried {
				break
			}
			if t.Observed == nil || !t.MutationTried || link == "" && t.State != "LANDED" || now.Primary != step.Candidate ||
				f.verifyGit(step, true) != nil {
				return "", "", ErrTrainEvidence
			}
			req := land.LocalRequest{Expected: step.Expected, Candidate: step.Candidate}
			if e := obs.VerifyHistory(ctx, req, intent.Qualified, *t.Observed, true); e != nil {
				return "", "", e
			}
			if e := obs.VerifyHistory(ctx, req, *t.Observed, now, false); e != nil {
				return "", "", e
			}
			return state.Digest(p.Terminal.Raw), link, nil
		}
		if e := f.verifyGit(step, false); e != nil {
			return "", "", e
		}
	}

	if now.Primary != step.Expected || pos == 2 && f.verifyGit(s.Steps[0], true) != nil {
		return "", "", ErrTrainEvidence
	}
	return "", "", nil
}
