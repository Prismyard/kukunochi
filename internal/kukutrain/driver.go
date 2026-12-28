package kukutrain

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/prismyard/kukunochi/internal/kukubranch"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/receipt"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

var ErrWidth = errors.New("only serial width 1 is available; width 2 is disabled")

type flight struct {
	binding *kukulocal.Binding
	backend land.Backend
	journal Journal
	policy  receipt.ValidationPolicy
	current Status
}

func openFlight(ctx context.Context, ref string) (*flight, error) {
	b, err := kukulocal.Open(ctx, ref)
	if err != nil {
		return nil, err
	}
	d := b.Configuration.View()
	obs := kukulocal.ReadOnlyObserver(b.Configuration, b.Reader)
	backend, err := kukulocal.NewJJBackend(b)
	if err != nil || d.Policy != "wild" || d.StonesMode() != settings.StonesOff || obs.PhysicalGit == nil {
		return nil, errors.Join(ErrTrainEvidence, err, b.Close())
	}
	id := backend.Identity()
	return &flight{binding: b, backend: backend, journal: Journal{Root: JournalRoot(id.ReceiptRoot), Identity: Identity(id)},
		policy: receipt.ValidationPolicy{ReceiptRoot: id.ReceiptRoot, RepositoryRoot: id.Repository, PrimaryReference: id.Line, HistoricalMain: d.HistoricalMain}}, nil
}

// Read returns evidence only. No observation token escapes the submitter.
func Read(ctx context.Context, ref, id string, export bool) (s Status, raw []byte, err error) {
	f, e := openFlight(ctx, ref)
	if e != nil {
		return s, nil, e
	}
	defer func() { err = errors.Join(err, f.binding.Close()) }()
	s, err = f.journal.Status(id)
	if err != nil || !export {
		return
	}
	raw, err = f.journal.Export(id)
	if err == nil {
		_, err = VerifyExport(raw, id, s.Head)
	}
	return
}

func (f *flight) underLock(ctx context.Context, body func(*receipt.Store, *receipt.GenerationLease) error) (err error) {
	store, e := receipt.OpenStore(f.policy.ReceiptRoot)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	release, e := store.Acquire(ctx)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, release()) }()
	held, e := store.HeldLease()
	if e != nil {
		return e
	}
	if e = f.binding.Recheck(ctx); e != nil {
		return e
	}
	return body(store, held)
}

func (f *flight) history() (receipt.RootSnapshot, error) {
	root, err := receipt.ReadRootSnapshot(f.policy.ReceiptRoot, 16<<20)
	if err != nil {
		return root, err
	}
	report := receipt.ValidateSnapshot(root, f.policy)
	if report.PairState != receipt.PairNoLocalEvidence && report.PairState != receipt.PairClear {
		return root, errors.Join(ErrTrainEvidence, report.Err)
	}
	return root, nil
}

// A predecessor digest names a real, freshly re-read ordinary landing
// for this generation. Queue exports cannot substitute for local evidence.
func terminal(root receipt.RootSnapshot, p receipt.ValidationPolicy, generation, transaction, digest string, step Step, actor string) (receipt.LocalTerminal, error) {
	pairs, err := receipt.ClassifyPairs(root)
	if err != nil {
		return receipt.LocalTerminal{}, err
	}
	for _, pair := range pairs {
		if pair.Family != receipt.FamilyLocalRef || pair.Transaction != transaction || pair.Settlement.Name != "" || state.Digest(pair.Terminal.Raw) != digest {
			continue
		}
		i, t, e := receipt.DecodeLocalPair(pair.Intent.Raw, pair.Terminal.Raw, p)
		if e == nil && i.Transaction == transaction && i.SettingsSHA256 == generation && i.Actor == actor && i.Expected == step.Expected && i.Candidate == step.Candidate && i.RollbackOf == "" && i.Qualified.CandidateTree == step.Tree && t.State == "LANDED" && len(i.Qualified.CandidateParents) == 1 && i.Qualified.CandidateParents[0] == step.Expected {
			return t, nil
		}
	}
	return receipt.LocalTerminal{}, ErrTrainEvidence
}

func (f *flight) fence(proof land.BackendSnapshot) land.TrainFence {
	return func(ctx context.Context, lease *receipt.GenerationLease, r land.LocalRequest, o land.LocalObservation, prev string, root receipt.RootSnapshot) error {
		s := f.current
		if e := f.journal.Recheck(lease, s); e != nil {
			return e
		}
		step, pos := s.NextStep()
		if err := f.verifyGit(step, false); err != nil {
			return err
		}
		if Identity(proof.Identity) != f.journal.Identity || proof.JJ == nil || r.Expected != step.Expected || r.Candidate != step.Candidate || r.Actor != s.Ticket.Actor ||
			o.CandidateTree != step.Tree || r.PolicyBase != r.Expected || proof.Expected != r.Expected || proof.Candidate != r.Candidate || proof.Parent != r.Expected || proof.Tree != step.Tree {
			return ErrTrainEvidence
		}
		if pos == 2 {
			prior := s.Steps[0]
			t, e := terminal(root, f.policy, proof.Identity.Generation, prev, step.Predecessor, prior, r.Actor)
			if e != nil {
				return e
			}
			observer := kukulocal.ReadOnlyObserver(f.binding.Configuration, f.binding.Reader)
			if e = observer.VerifyHistory(ctx, r, *t.Observed, o, false); e != nil {
				return e
			}
		}
		if _, e := f.backend.Recheck(ctx, lease, proof); e != nil {
			return e
		}
		return f.journal.Recheck(lease, s)
	}
}

func (f *flight) save(next Status, err error) error {
	if err == nil {
		f.current = next
	}
	return err
}

func (f *flight) stop(held *receipt.GenerationLease, outcome string, cause error) error {
	return errors.Join(cause, f.save(f.journal.Finish(held, f.current, outcome, "")))
}

func (f *flight) plan(ctx context.Context, store *receipt.Store, held *receipt.GenerationLease) (land.BackendSnapshot, error) {
	var zero land.BackendSnapshot
	if e := f.journal.Recheck(held, f.current); e != nil {
		return zero, e
	}
	if _, e := f.history(); e != nil {
		return zero, f.stop(held, "REFUSED", e)
	}
	step, pos := f.current.NextStep()
	hist, e := kukulocal.ReadGitHistory(f.policy.RepositoryRoot, f.policy.PrimaryReference)
	if e != nil || hist.To != step.Expected {
		return zero, f.stop(held, "REFUSED", errors.Join(ErrTrainEvidence, e))
	}
	if pos == 2 {
		if e = f.verifyGit(f.current.Steps[0], true); e != nil {
			return zero, f.stop(held, "HOLD", e)
		}
	}
	t := f.current.Ticket
	if len(t.Inputs) == 2 && len(f.current.Steps) == 0 {
		req := kukubranch.TrainPair{Expected: t.Expected, First: t.Inputs[0], Second: t.Inputs[1]}
		if t.CopyConsent != "" {
			req.CopyConsent = &kukubranch.TrainOrder{Expected: t.Expected, First: t.Inputs[0], Second: t.Inputs[1]}
		}
		stack, e := kukubranch.PrepareTrainPair(ctx, f.binding, store, req)
		if e != nil {
			if errors.Is(e, kukubranch.ErrTrainCopyUncertain) {
				return zero, f.stop(held, "HOLD", e)
			}
			return zero, f.stop(held, "REFUSED", e)
		}
		if e = f.save(f.journal.Compose(held, f.current, stack.Applied, stack.AppliedTree)); e != nil {
			return zero, e
		}
	}
	candidate := step.Original
	if pos == 2 {
		candidate = f.current.Second
	}
	proof, e := f.backend.Observe(ctx, step.Expected, candidate)
	if e != nil || proof.JJ == nil || proof.Parent != step.Expected || Identity(proof.Identity) != f.journal.Identity {
		return zero, f.stop(held, "REFUSED", errors.Join(ErrTrainEvidence, e))
	}
	if _, e = f.backend.Recheck(ctx, held, proof); e != nil {
		return zero, f.stop(held, "REFUSED", e)
	}
	step.PhysicalSHA256 = hist.Digest
	if e = f.verifyGit(step, false); e != nil {
		return zero, f.stop(held, "REFUSED", e)
	}
	return proof, f.save(f.journal.Plan(held, f.current, candidate, proof.Tree, hist.Digest))
}

func resultDisposition(r land.LocalResult, rc int) string {
	if rc == 0 && r.State == "LANDED" && r.IntentPublished && r.MutationTried && r.TerminalPublished && state.Hex(r.TerminalSHA256, 64) {
		return "LANDED"
	}
	if rc != 0 && !r.IntentPublished && !r.MutationTried && !r.TerminalPublished && (r.State == "" || r.State == "REFUSED_BEFORE_MUTATION") {
		return "REFUSED"
	}
	return "HOLD"
}

// Run admits a maximum of two commits, one at a time. A process death
// leaves the original revision for inspection. No restart path re-enters
// a planned effect, even when an ordinary terminal can be found.
func Run(ctx context.Context, ref string, t Ticket, width int, diag io.Writer) (s Status, err error) {
	if width != 1 {
		return s, ErrWidth
	}
	if diag == nil || len(t.Inputs) < 1 || len(t.Inputs) > 2 || len(t.Actor) > 128 {
		return s, ErrTrainEvidence
	}
	f, e := openFlight(ctx, ref)
	if e != nil {
		return s, e
	}
	defer func() { s = f.current; err = errors.Join(err, f.binding.Close()) }()
	id, e := f.journal.TicketID(t)
	if e != nil {
		return s, e
	}
	if _, e = fmt.Fprintln(diag, "ticket", id); e != nil {
		return s, e
	}
	var fresh bool
	e = f.underLock(ctx, func(_ *receipt.Store, held *receipt.GenerationLease) error {

		if _, e := f.history(); e != nil {
			if prior, read := f.journal.Status(id); read == nil {
				f.current = prior
				return nil
			}
			return e
		}
		var e error
		f.current, fresh, e = f.journal.Enqueue(held, t)
		return e
	})
	if e != nil || !fresh {
		return f.current, e
	}
	for range t.Inputs {
		var proof land.BackendSnapshot
		e = f.underLock(ctx, func(store *receipt.Store, held *receipt.GenerationLease) error {
			var e error
			proof, e = f.plan(ctx, store, held)
			return e
		})
		if e != nil {
			return f.current, e
		}
		r, rc := kukulocal.LandTrainStep(ctx, ref, proof.Candidate, proof.Expected, t.Actor, f.current.PlanHead, f.fence(proof), guardruntime.Streams{Stdout: diag, Stderr: diag})
		e = f.underLock(ctx, func(_ *receipt.Store, held *receipt.GenerationLease) error {
			if e := f.journal.Recheck(held, f.current); e != nil {
				return e
			}
			outcome := resultDisposition(r, rc)
			if outcome != "LANDED" {
				return f.stop(held, outcome, fmt.Errorf("ordinary land ended %s (exit %d)", r.State, rc))
			}
			root, e := f.history()
			if e != nil {
				return f.stop(held, "HOLD", e)
			}
			step, _ := f.current.NextStep()
			if r.TransactionID != land.TrainTransaction(f.current.PlanHead) {
				return f.stop(held, "HOLD", ErrTrainEvidence)
			}
			if _, e = terminal(root, f.policy, proof.Identity.Generation, r.TransactionID, r.TerminalSHA256, step, t.Actor); e != nil {
				return f.stop(held, "HOLD", e)
			}
			if e = f.verifyGit(step, true); e != nil {
				return f.stop(held, "HOLD", e)
			}
			return f.save(f.journal.Finish(held, f.current, "LANDED", r.TerminalSHA256))
		})
		if e != nil {
			return f.current, e
		}
	}
	return f.current, nil
}

// During checks, including re-admission, no raw ref-log change is valid.
// After the primary move require exactly one new edge on the pinned prefix.
func (f *flight) verifyGit(step Step, moved bool) error {
	hist, err := kukulocal.ReadGitHistory(f.policy.RepositoryRoot, f.policy.PrimaryReference)
	if err != nil || step.PhysicalSHA256 == "" {
		return errors.Join(ErrTrainEvidence, err)
	}
	if moved {
		if hist.PreviousDigest != step.PhysicalSHA256 || hist.From != step.Expected || hist.To != step.Candidate {
			return ErrTrainEvidence
		}
	} else if hist.Digest != step.PhysicalSHA256 || hist.To != step.Expected {
		return ErrTrainEvidence
	}
	return nil
}
