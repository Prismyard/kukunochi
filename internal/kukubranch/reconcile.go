package kukubranch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

func reconcile(ctx context.Context, binding *kukulocal.Binding, guard *receipt.Store, store *state.Store, configuration settings.Configuration, d settings.DTO, configurationDigest string, r Request, h *history, result *Result, setResult func()) error {
	if h.count == 0 {
		return errors.New("purpose group does not exist; create it explicitly")
	}
	if len(h.latest.Delegate) != 0 {
		result.Delegate = append(json.RawMessage(nil), h.latest.Delegate...)
	}
	result.Composed = h.latest.Composed
	result.Survival = h.latest.Survival
	if h.latest.ProfileSHA256 != configurationDigest {
		return errors.New("branch record profile differs from the selected immutable profile")
	}
	if h.latest.Action == "reconcile" && h.latest.PreviousSHA256 == r.RecordSHA256 {
		if h.latest.State != "PROMOTED" && h.latest.State != "REFUSED" {
			return errors.New("reconciled branch record does not have a terminal outcome")
		}
		var stateValue, landed string
		var err error
		if h.latest.BoughReceipt != "" || effectiveDestination(h.latest.Destination) != "trunk" {
			_, stateValue, landed, err = verifyRetainedBoughOutcome(ctx, binding, guard, configuration, d, h.latest)
		} else {
			_, stateValue, landed, err = verifyRetainedOutcome(ctx, binding, guard, d, configurationDigest, r.Name, h.latest)
		}
		if err != nil {
			return err
		}
		if stateValue != h.latest.State || (stateValue == "PROMOTED" && landed != h.latest.LandedCandidate) || (stateValue == "REFUSED" && h.latest.LandedCandidate != "") {
			return errors.New("re-verified promotion outcome differs from the reconciled branch record")
		}
		return nil
	}
	if r.RecordSHA256 != h.digest {
		return errors.New("branch record digest does not match the latest retained record")
	}
	if h.latest.State == "PROMOTING" {
		return errors.New("branch promotion has not recorded a returned delegate; retain HOLD and inspect")
	}
	if h.latest.Action != "promote" || h.latest.State != "UNKNOWN" {
		return errors.New("branch does not end in an unresolved promote UNKNOWN record")
	}
	var op, stateValue, landed string
	var err error
	if h.latest.BoughReceipt != "" || effectiveDestination(h.latest.Destination) != "trunk" {
		op, stateValue, landed, err = verifyRetainedBoughOutcome(ctx, binding, guard, configuration, d, h.latest)
	} else {
		op, stateValue, landed, err = verifyRetainedOutcome(ctx, binding, guard, d, configurationDigest, r.Name, h.latest)
	}
	if err != nil {
		return err
	}
	exit := *h.latest.DelegateExit
	next := h.latest
	next.Action = "reconcile"
	next.Operation = op
	next.State = stateValue
	next.LandedCandidate = landed
	next.BoughReceipt = h.latest.BoughReceipt
	next.Members = slices.Clone(h.latest.Members)
	next.Checks = slices.Clone(h.latest.Checks)
	next.Delegate = append(json.RawMessage(nil), h.latest.Delegate...)
	next.DelegateExit = &exit
	err = h.append(store, next)
	setResult()
	return err
}

func verifyRetainedBoughOutcome(ctx context.Context, binding *kukulocal.Binding, guard *receipt.Store, configuration settings.Configuration, d settings.DTO, record Record) (op, stateValue, landed string, err error) {
	if record.DelegateExit == nil || len(record.Delegate) == 0 || !json.Valid(record.Delegate) {
		return "", "UNKNOWN", "", errors.New("unresolved bough promote record lacks a retained delegate result; retain HOLD and inspect")
	}
	if err := recheckGuards(ctx, binding, guard); err != nil {
		return "", "UNKNOWN", "", err
	}
	op, err = binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil {
		return "", "UNKNOWN", "", err
	}
	boughName, isBough := boughNameFromDestination(record.Destination)
	if !isBough {
		return "", "UNKNOWN", "", errors.New("bough reconciliation target is not a valid bough destination")
	}
	snapCtx := ctx
	if configuration.View().StonesMode() == settings.StonesOff {
		snapCtx = qualification.RequireOffDescendantContainment(snapCtx)
	}
	_, snapshot, snapErr := kukulocal.PublicBoughSnapshot(snapCtx, configuration)
	if snapErr != nil {
		return "", "UNKNOWN", "", snapErr
	}
	var intentSHA string
	if record.BoughReceipt != "" {
		ref, parseErr := state.ParseReference(record.BoughReceipt)
		if parseErr != nil {
			return "", "UNKNOWN", "", parseErr
		}
		intentSHA = ref.SHA256
	}
	for _, row := range snapshot.Generations() {
		if row.Formation.Name != boughName {
			continue
		}
		if intentSHA != "" && row.Event.IntentSHA256 == intentSHA {
			if row.Event.Phase == "complete" && row.Event.Head == record.Candidate {
				if err := recheckGuards(ctx, binding, guard); err != nil {
					return "", "UNKNOWN", "", err
				}
				return op, "PROMOTED", record.Candidate, nil
			}
			if row.Event.Phase != "complete" {
				return "", "UNKNOWN", "", fmt.Errorf("bough %q still has unresolved intent %s at phase %s; run kuku bough recover %s --record %s first, then re-run reconcile", boughName, intentSHA, row.Event.Phase, boughName, record.BoughReceipt)
			}
			return "", "UNKNOWN", "", fmt.Errorf("bough %q completed intent %s at head %s rather than expected candidate %s", boughName, intentSHA, row.Event.Head, record.Candidate)
		}
		if row.Event.Phase != "complete" {
			return "", "UNKNOWN", "", fmt.Errorf("bough %q has an unfinished %s operation at phase %s; recover the bough first, then re-run reconcile", boughName, row.Intent.Kind, row.Event.Phase)
		}
		if row.Event.Head == record.Candidate {
			if err := recheckGuards(ctx, binding, guard); err != nil {
				return "", "UNKNOWN", "", err
			}
			return op, "PROMOTED", record.Candidate, nil
		}
	}

	if err := recheckGuards(ctx, binding, guard); err != nil {
		return "", "UNKNOWN", "", err
	}
	return op, "REFUSED", "", nil
}

func verifyRetainedOutcome(ctx context.Context, binding *kukulocal.Binding, guard *receipt.Store, d settings.DTO, configurationDigest, name string, record Record) (op, stateValue, landed string, err error) {
	if record.DelegateExit == nil || len(record.Delegate) == 0 || !json.Valid(record.Delegate) {
		return "", "UNKNOWN", "", errors.New("unresolved promote record lacks a retained delegate result; retain HOLD and inspect")
	}
	if err := recheckGuards(ctx, binding, guard); err != nil {
		return "", "UNKNOWN", "", err
	}
	op, err = binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil {
		return "", "UNKNOWN", "", err
	}
	if err := recheckGuards(ctx, binding, guard); err != nil {
		return "", "UNKNOWN", "", err
	}
	stateValue, landed, err = reconcileOutcome(ctx, binding, guard, d, configurationDigest, op, name, record)
	if err != nil {
		return "", "UNKNOWN", "", err
	}
	if err := recheckGuards(ctx, binding, guard); err != nil {
		return "", "UNKNOWN", "", err
	}
	return op, stateValue, landed, nil
}

func recheckGuards(ctx context.Context, binding *kukulocal.Binding, guard *receipt.Store) error {
	if err := binding.Recheck(ctx); err != nil {
		return err
	}
	return guard.Recheck()
}

func reconcileOutcome(ctx context.Context, binding *kukulocal.Binding, guard *receipt.Store, d settings.DTO, settingsDigest, op, name string, record Record) (string, string, error) {
	prior := Request{
		Action:    "promote",
		Name:      name,
		Candidate: record.Candidate,
		Expected:  record.Expected,
		Actor:     record.Actor,
		Checks:    record.Checks,
	}
	rc := *record.DelegateExit
	raw := append([]byte(nil), record.Delegate...)
	receiptRequest, nativeResult, refused, unwrapErr := promotionNative(ctx, binding.Reader, d, op, prior, rc, raw)
	if unwrapErr != nil {
		if refused {
			return "REFUSED", "", nil
		}
		return "UNKNOWN", "", unwrapErr
	}
	stateValue, _, outcomeErr := promotionOutcome(guard, d, settingsDigest, receiptRequest, rc, nativeResult)
	switch stateValue {
	case "PROMOTED":
		if !state.Hex(receiptRequest.Candidate, 40) {
			return "UNKNOWN", "", errors.New("reconciled promotion lacks an exact landed candidate commit")
		}
		return "PROMOTED", receiptRequest.Candidate, nil
	case "REFUSED":
		return "REFUSED", "", nil
	default:
		if outcomeErr == nil {
			outcomeErr = errors.New("promotion outcome is not proven")
		}
		return "UNKNOWN", "", outcomeErr
	}
}

