package kukufold

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

// RetainedFold contains ONLY canonical shared records. Origin is the last
// substantive event of the same intent when Live.Event is hold. No new fold
// record, terminal vocabulary or serialized request is introduced here.
type RetainedFold struct {
	Live   boughpublic.Live
	Origin boughpublic.Event
}

// FoldHistory is the read-only store/native owner join for exact retained
// requests, phase/proof history and completed old generations. Implementations
// must validate original request custody, the complete canonical event chain,
// exact generation/project, held predecessor and all native/duty proof joins.
// A historical result is usable only when its exact operation is complete.
// It must not reconstruct a new command or accept an arbitrary imported proof.
// The current public Snapshot API alone cannot supply historical proof payloads.
type FoldHistory interface {
	ReadFold(context.Context, boughpublic.Roots, boughpublic.Snapshot, boughpublic.Generation, state.Reference) (RetainedFold, error)
}

// RetainedFoldVerifier is the read-only native/duty owner, separate from the
// storage-integrity reader. It validates retained proof payloads and original
// correlations without preparing, executing or resuming any transaction.
type RetainedFoldVerifier interface {
	VerifyRetainedFold(context.Context, RetainedFold) error
}

// CanonicalFoldHistory consumes the sole shared bounded history reader. A
// missing proof owner refuses; local record integrity alone is never promoted
// to evidence that a protected operation or network duty completed.
type CanonicalFoldHistory struct{ Verifier RetainedFoldVerifier }

func (h CanonicalFoldHistory) ReadFold(ctx context.Context, roots boughpublic.Roots, snapshot boughpublic.Snapshot, key boughpublic.Generation, ref state.Reference) (RetainedFold, error) {
	if h.Verifier == nil {
		return RetainedFold{}, errors.New("retained native/duty proof verifier unavailable")
	}
	row, origin, fault := boughpublic.ReadRetainedOperation(ctx, roots, snapshot, key, ref.SHA256)
	if fault != nil {
		return RetainedFold{}, fault
	}
	raw, err := state.Encode(row.Intent)
	sha := state.Digest(raw)
	want := state.Reference{Path: filepath.Join(roots.Boughs, "public-v1/requests", sha+".json"), SHA256: sha}
	if err != nil || ref != want {
		return RetainedFold{}, errors.New("retained record is not its exact canonical request handle")
	}
	result := RetainedFold{Live: row, Origin: origin}
	if err := h.Verifier.VerifyRetainedFold(ctx, result); err != nil {
		return RetainedFold{}, err
	}
	return result, nil
}

func (e Engine) loadCurrent(ctx context.Context, key boughpublic.Generation, ref state.Reference) (RetainedFold, error) {
	s, err := e.snapshot(ctx)
	if err != nil {
		return RetainedFold{}, err
	}
	row, err := selected(s, key)
	if err != nil || row.Event.IntentSHA256 != ref.SHA256 {
		return RetainedFold{}, errors.Join(errors.New("exact retained operation is not current"), err)
	}
	return RetainedFold{Live: row, Origin: row.Event}, nil
}

func (e Engine) validateRetained(current RetainedFold, key boughpublic.Generation, ref state.Reference) error {
	row, i := current.Live, current.Live.Intent
	want, err := e.intentReference(i)
	if err != nil || want != ref || i.Kind != "fold" || row.Key != key || i.Bough != key || row.Event.Bough != key || row.Event.IntentSHA256 != ref.SHA256 || i.ProjectID != row.Formation.ProjectID || i.ProfileReference != e.ProfileReference || i.ProfileSHA256 != e.Configuration.Digest() {
		return errors.Join(errors.New("recovery record is not this exact project, generation, operation and profile"), err)
	}
	if row.Event.Phase == "hold" {
		if current.Origin.Phase == "hold" || current.Origin.Phase == "complete" || current.Origin.IntentSHA256 != ref.SHA256 || current.Origin.Bough != key || current.Origin.Base != row.Event.Base || current.Origin.Head != row.Event.Head || current.Origin.Epoch != row.Event.Epoch {
			return errors.New("held original phase is unverified")
		}
		raw, err := state.Encode(current.Origin)
		if err != nil || state.Digest(raw) != row.Event.PreviousEvent {
			return errors.New("held predecessor is not the exact retained canonical event")
		}
	} else if !reflect.DeepEqual(current.Origin, row.Event) {
		return errors.New("retained origin differs from its current event")
	}
	return nil
}

// Recover resumes this original retained request only. NAME is checked against
// that original formation, so name reuse cannot redirect recovery to a new one.
func (e Engine) Recover(ctx context.Context, name string, key boughpublic.Generation, ref state.Reference) (result FoldResult, err error) {
	result = FoldResult{State: "HELD", Bough: key, Record: referenceText(ref)}
	if err = e.validate(ctx); err != nil {
		return result, err
	}
	if e.History == nil {
		return result, errors.Join(ErrFoldHeld, errors.New("validated retained fold history owner is unavailable"))
	}
	operation, err := e.Locks.Operation(ctx, key)
	if err != nil || operation == nil {
		return result, errors.Join(ErrFoldHeld, errors.New("original operation lease unavailable"), err)
	}
	defer func() { err = errors.Join(err, operation.Close()) }()
	s, err := e.snapshot(ctx)
	if err != nil {
		return result, errors.Join(ErrFoldHeld, err)
	}
	current, err := e.History.ReadFold(ctx, e.Roots, s, key, ref)
	if err != nil {
		return result, errors.Join(ErrFoldHeld, err)
	}
	if err = e.validateRetained(current, key, ref); err != nil || current.Live.Formation.Name != name {
		return result, errors.Join(ErrFoldHeld, errors.New("original formation name differs"), err)
	}
	if current.Live.Event.Phase == "complete" {
		return completed(current, ref, e.primaryReceipt(ctx, current.Live, ref)), nil
	}
	row, err := selected(s, key)
	if err != nil || row.Intent != current.Live.Intent || !reflect.DeepEqual(row.Event, current.Live.Event) {
		return result, errors.Join(ErrFoldHeld, errors.New("unfinished original operation is no longer current"), err)
	}
	return e.drive(ctx, current, ref, nil, nil)
}

func (e Engine) primaryReceipt(ctx context.Context, row boughpublic.Live, ref state.Reference) string {
	if owner, ok := e.Native.(interface {
		PrimaryReceipt(context.Context, boughpublic.Live, state.Reference) string
	}); ok {
		return owner.PrimaryReceipt(ctx, row, ref)
	}
	return ""
}

func completed(current RetainedFold, ref state.Reference, nativeReceipt string) FoldResult {
	state := "COMPLETE"
	i := current.Live.Intent
	if current.Live.Event.Epoch == i.Epoch {
		state = "NO_OP"
	}
	return FoldResult{State: state, Phase: "complete", Record: referenceText(ref), Receipt: nativeReceipt, Bough: i.Bough, Primary: i.Candidate, PrimaryProven: true, Epoch: current.Live.Event.Epoch}
}

func (e Engine) binding(ctx context.Context, current RetainedFold, ref state.Reference, phase string) (PhaseBinding, error) {
	s, err := e.snapshot(ctx)
	if err != nil {
		return PhaseBinding{}, err
	}
	row, err := selected(s, current.Live.Key)
	if err != nil || row.Intent != current.Live.Intent || !reflect.DeepEqual(row.Event, current.Live.Event) {
		return PhaseBinding{}, errors.Join(errors.New("original operation changed before native phase"), err)
	}
	network, err := e.Admission.Recheck(ctx, e.Configuration, s, row, row.Intent, phase)
	if err != nil {
		return PhaseBinding{}, err
	}
	network = network || e.Configuration.View().StonesMode() != settings.StonesOff
	return PhaseBinding{Intent: row.Intent, IntentSHA256: ref.SHA256, Phase: phase, Network: network}, nil
}

func validPayload(raw []byte) bool { return len(raw) > 0 && len(raw) <= boughpublic.RecordLimit }
func validatePreparation(binding PhaseBinding, prepared Preparation) error {
	if prepared.Binding != binding || !validPayload(prepared.Native) || binding.Phase == "primary" && !validPayload(prepared.Qualification) || binding.Phase == "successor" && len(prepared.Qualification) != 0 {
		return errors.New("native preparation differs from the complete retained phase request")
	}
	return nil
}
func validateOutcome(binding PhaseBinding, outcome PhaseOutcome) error {
	if outcome.Binding != binding || !outcome.Proven || !validPayload(outcome.Native) || binding.Network && (!validPayload(outcome.Apply) || !validPayload(outcome.Release)) || len(outcome.Apply) > boughpublic.RecordLimit || len(outcome.Release) > boughpublic.RecordLimit {
		return errors.New("exact native phase, durable apply or accepted RELEASE is unproven")
	}
	return nil
}

func (e Engine) drive(ctx context.Context, current RetainedFold, ref state.Reference, composed *Composition, checks *kukulocal.BoughCheckRun) (result FoldResult, err error) {
	result = FoldResult{State: "HELD", Bough: current.Live.Key, Record: referenceText(ref), Primary: current.Live.Intent.Candidate, Phase: current.Live.Event.Phase, Epoch: current.Live.Event.Epoch}
	if err = e.validateRetained(current, current.Live.Key, ref); err != nil {
		return result, errors.Join(ErrFoldHeld, err)
	}
	defer func() {
		result.Phase, result.Epoch = current.Origin.Phase, current.Live.Event.Epoch
		if err != nil {
			e.hold(ctx, current, ref)
			if result.PrimaryProven {
				result.State = "PRIMARY_PROVEN_ROTATION_PENDING"
			}
			err = errors.Join(ErrFoldHeld, err)
		}
	}()
	var primary, successor *PhaseOutcome

	for edge := 0; edge < 8; edge++ {
		phase := current.Origin.Phase
		result.Phase, result.Epoch = phase, current.Live.Event.Epoch
		if phase == "complete" {
			nativeReceipt := result.Receipt
			if nativeReceipt == "" {
				nativeReceipt = e.primaryReceipt(ctx, current.Live, ref)
			}
			return completed(current, ref, nativeReceipt), nil
		}
		if err = ctx.Err(); err != nil {
			return result, err
		}
		if phase != "reserved" && phase != "primary_initiated" && primary == nil {

			observedPhase := "primary"
			if phase == "successor_initiated" || phase == "successor_proven" {
				observedPhase = "successor"
			}
			binding, bindErr := e.binding(ctx, current, ref, observedPhase)
			if bindErr != nil {
				return result, bindErr
			}
			if observedPhase == "successor" {
				proof, recoverErr := e.Native.Recover(ctx, binding, current)
				if proofErr := validateOutcome(binding, proof); recoverErr != nil || proofErr != nil {
					return result, errors.Join(recoverErr, proofErr)
				}
				successor = &proof

				binding.Phase = "primary"
			}
			proof, recoverErr := e.Native.Recover(ctx, binding, current)
			if proofErr := validateOutcome(binding, proof); recoverErr != nil || proofErr != nil {
				return result, errors.Join(recoverErr, proofErr)
			}
			primary, result.PrimaryProven = &proof, true
			if proof.Receipt != "" {
				result.Receipt = proof.Receipt
			}
		}
		switch phase {
		case "reserved":
			if composed == nil {
				var run kukulocal.BoughCheckRun
				composed, run, err = e.check(ctx, current.Live, current.Live.Intent.ExpectedMain, current.Live.Intent.ExpectedBough)
				if err != nil {
					return result, err
				}
				defer func() { err = errors.Join(err, composed.Close()) }()
				checks = &run
			}
			if composed.Candidate() != current.Live.Intent.Candidate || composed.Tree() != current.Live.Intent.CheckedTree || checks == nil {
				return result, errors.New("recovered private composition differs from the original intent")
			}
			binding, bindErr := e.binding(ctx, current, ref, "primary")
			if bindErr != nil {
				return result, bindErr
			}
			if composed.NoTreeChange() {
				prepared, proof, nativeErr := e.Native.Integrated(ctx, binding, *checks)
				if nativeErr != nil {
					return result, nativeErr
				}
				if err = errors.Join(validatePreparation(binding, prepared), validateOutcome(binding, proof)); err != nil {
					return result, err
				}
				primary, result.PrimaryProven = &proof, true
				if proof.Receipt != "" {
					result.Receipt = proof.Receipt
				}
				noOp := current.Live.Event.Base == binding.Intent.Candidate && binding.Intent.ExpectedBough == binding.Intent.Candidate && binding.Intent.ExpectedMain == binding.Intent.Candidate
				nextPhase := "primary_proven"
				if noOp {
					nextPhase = "complete"
				}
				current, err = e.step(ctx, current, ref, nextPhase, phaseAttachments(proof.Native, prepared.Qualification, &proof))
				if err != nil {
					return result, err
				}
				continue
			}
			prepared, nativeErr := e.Native.Prepare(ctx, binding, composed, checks)
			if nativeErr != nil {
				return result, nativeErr
			}
			if err = validatePreparation(binding, prepared); err != nil {
				return result, err
			}
			if err = composed.Verify(ctx); err != nil {
				return result, err
			}
			current, err = e.step(ctx, current, ref, "primary_initiated", phaseAttachments(prepared.Native, prepared.Qualification, nil))
			if err != nil {
				return result, err
			}
			proof, nativeErr := e.Native.Execute(ctx, prepared)
			proofErr := validateOutcome(binding, proof)
			if proofErr == nil {
				primary, result.PrimaryProven = &proof, true
				if proof.Receipt != "" {
					result.Receipt = proof.Receipt
				}
				current, err = e.step(ctx, current, ref, "primary_proven", phaseAttachments(proof.Native, nil, &proof))
			}
			if nativeErr != nil || proofErr != nil || err != nil {
				return result, errors.Join(nativeErr, proofErr, err)
			}
		case "primary_initiated":
			binding, bindErr := e.binding(ctx, current, ref, "primary")
			if bindErr != nil {
				return result, bindErr
			}
			proof, nativeErr := e.Native.Recover(ctx, binding, current)
			if proofErr := validateOutcome(binding, proof); nativeErr != nil || proofErr != nil {
				return result, errors.Join(nativeErr, proofErr)
			}
			primary, result.PrimaryProven = &proof, true
			if proof.Receipt != "" {
				result.Receipt = proof.Receipt
			}
			current, err = e.step(ctx, current, ref, "primary_proven", phaseAttachments(proof.Native, nil, &proof))
		case "primary_proven":
			current, err = e.step(ctx, current, ref, "epoch_closed", nil)
		case "epoch_closed":
			binding, bindErr := e.binding(ctx, current, ref, "successor")
			if bindErr != nil {
				return result, bindErr
			}
			prepared, nativeErr := e.Native.Prepare(ctx, binding, nil, nil)
			if nativeErr != nil {
				return result, nativeErr
			}
			if err = validatePreparation(binding, prepared); err != nil {
				return result, err
			}
			current, err = e.step(ctx, current, ref, "successor_initiated", phaseAttachments(prepared.Native, nil, nil))
			if err != nil {
				return result, err
			}
			proof, nativeErr := e.Native.Execute(ctx, prepared)
			proofErr := validateOutcome(binding, proof)
			if proofErr == nil {
				successor = &proof
				current, err = e.step(ctx, current, ref, "successor_proven", phaseAttachments(proof.Native, nil, &proof))
			}
			if nativeErr != nil || proofErr != nil || err != nil {
				return result, errors.Join(nativeErr, proofErr, err)
			}
		case "successor_initiated", "successor_proven":
			if successor == nil {
				binding, bindErr := e.binding(ctx, current, ref, "successor")
				if bindErr != nil {
					return result, bindErr
				}
				proof, nativeErr := e.Native.Recover(ctx, binding, current)
				if proofErr := validateOutcome(binding, proof); nativeErr != nil || proofErr != nil {
					return result, errors.Join(nativeErr, proofErr)
				}
				successor = &proof
			}
			nextPhase := "complete"
			if phase == "successor_initiated" {
				nextPhase = "successor_proven"
			}
			current, err = e.step(ctx, current, ref, nextPhase, phaseAttachments(successor.Native, nil, successor))
		default:
			return result, fmt.Errorf("unsupported original fold phase %q", phase)
		}
		if err != nil {
			return result, err
		}
	}
	return result, errors.New("fold phase ladder exceeded its bounded length")
}

// A failed publication retains the last confirmed cursor. It never erases
// knowledge of an actual native effect or fabricates the next durable phase.
func (e Engine) step(ctx context.Context, current RetainedFold, ref state.Reference, phase string, proofs []boughpublic.Attachment) (RetainedFold, error) {
	next, err := e.advance(ctx, current, ref, phase, proofs)
	if err != nil {
		return current, err
	}
	return next, nil
}
