package kukubranch

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

func reconcile(ctx context.Context, binding *kukulocal.Binding, guard *receipt.Store, store *state.Store, d settings.DTO, configurationDigest string, r Request, h *history, result *Result, setResult func()) error {
	if h.count == 0 {
		return errors.New("purpose group does not exist; create it explicitly")
	}
	if len(h.latest.Delegate) != 0 {
		result.Delegate = append(json.RawMessage(nil), h.latest.Delegate...)
	}
	if h.latest.ProfileSHA256 != configurationDigest {
		return errors.New("branch record profile differs from the selected immutable profile")
	}
	if h.latest.Action == "reconcile" && h.latest.PreviousSHA256 == r.RecordSHA256 {
		if h.latest.State != "PROMOTED" && h.latest.State != "REFUSED" {
			return errors.New("reconciled branch record does not have a terminal outcome")
		}
		_, stateValue, landed, err := verifyRetainedOutcome(ctx, binding, guard, d, configurationDigest, r.Name, h.latest)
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
	op, stateValue, landed, err := verifyRetainedOutcome(ctx, binding, guard, d, configurationDigest, r.Name, h.latest)
	if err != nil {
		return err
	}
	exit := *h.latest.DelegateExit
	next := h.latest
	next.Action = "reconcile"
	next.Operation = op
	next.State = stateValue
	next.LandedCandidate = landed
	next.Members = slices.Clone(h.latest.Members)
	next.Checks = slices.Clone(h.latest.Checks)
	next.Delegate = append(json.RawMessage(nil), h.latest.Delegate...)
	next.DelegateExit = &exit
	err = h.append(store, next)
	setResult()
	return err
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
	stateValue, outcomeErr := promotionOutcome(guard, d, settingsDigest, receiptRequest, rc, nativeResult)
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

