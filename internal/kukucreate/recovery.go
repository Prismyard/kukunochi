package kukucreate

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"reflect"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/receipt"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
	"github.com/prismyard/kukunochi/internal/state"
)

func (e *Engine) original(ctx context.Context, name string, key boughpublic.Generation, record state.Reference) (boughpublic.Snapshot, boughpublic.Live, boughpublic.Event, error) {
	if record.Path != filepath.Join(e.roots.Boughs, "public-v1", "requests", record.SHA256+".json") || !state.Hex(record.SHA256, 64) {
		return boughpublic.Snapshot{}, boughpublic.Live{}, boughpublic.Event{}, errors.New("recover requires the original immutable public request reference")
	}
	raw, err := record.Read(boughpublic.RecordLimit)
	if err != nil {
		return boughpublic.Snapshot{}, boughpublic.Live{}, boughpublic.Event{}, err
	}
	var intent boughpublic.Intent
	if err = state.Decode(raw, &intent); err != nil {
		return boughpublic.Snapshot{}, boughpublic.Live{}, boughpublic.Event{}, err
	}
	canonical, err := state.Encode(intent)
	if err != nil || !bytes.Equal(canonical, raw) || intent.Bough != key || intent.Kind != "create" {
		return boughpublic.Snapshot{}, boughpublic.Live{}, boughpublic.Event{}, errors.Join(errors.New("original canonical create request differs"), err)
	}
	snapshot, row, origin, err := e.retained(ctx, key, record.SHA256)
	if err != nil || row.Intent != intent || row.Formation.Name != name {
		return snapshot, row, origin, errors.Join(errors.New("retained create name, key or intent differs"), err)
	}
	return snapshot, row, origin, nil
}

// Recover never makes a replacement request. Once initiated, only actual
// retained native chronology can advance this original request; no CAS replays.
func (e *Engine) Recover(ctx context.Context, name string, key boughpublic.Generation, record state.Reference, streams guardruntime.Streams) (result Result, err error) {
	if err = e.ready(ctx); err != nil {
		return result, err
	}
	result = e.result(name)
	if err = e.checkCustody(ctx); err != nil {
		return result, err
	}
	snapshot, row, origin, err := e.original(ctx, name, key, record)
	if err != nil {
		return result, err
	}
	result.Bough, result.Record, result.Phase, result.Head = key, record.Path+"@"+record.SHA256, row.Event.Phase, row.Event.Head
	operation, err := boughpublic.AcquireOperation(e.roots, key)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, operation.Close()); finishResult(&result, err) }()
	var capture *kukulocal.PublicBoughCreateCapture
	if origin.Phase == "reserved" {
		capture, err = e.observation.CaptureCreate(ctx, snapshot, name, row.Intent.ExpectedMain)
		if err != nil {
			return result, err
		}
		if capture.Operation() != row.Intent.Observation || capture.Base().Tree() != row.Intent.CheckedTree {
			return result, errors.New("original reserved create inputs changed; no replacement initiation is permitted")
		}
		if err = e.check(ctx, capture, row.Wall, streams); err != nil {
			return result, err
		}
	}
	store, err := receipt.OpenExistingStore(e.configuration.View().Roots.Receipts)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	release, err := store.Acquire(ctx)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, release()) }()
	held, err := store.HeldLease()
	if err != nil {
		return result, err
	}
	if err = errors.Join(operation.Recheck(), e.clearPrimary(ctx, store)); err != nil {
		return result, err
	}
	snapshot, current, substantive, err := e.original(ctx, name, key, record)
	if err != nil || current.Intent != row.Intent || !reflect.DeepEqual(substantive, origin) || !reflect.DeepEqual(current.Event, row.Event) {
		return result, errors.Join(errors.New("original public recovery phase changed"), err)
	}
	row, origin = current, substantive
	switch origin.Phase {
	case "reserved":
		if err = e.observation.RecheckCreate(ctx, snapshot, capture); err != nil {
			return result, err
		}
		return e.initiate(ctx, store, held, result, row.Intent)
	case "initiated", "applied", "complete":
		proof, err := e.observation.RecoverPublicBoughCreate(ctx, row)
		if err != nil {
			return result, err
		}
		if origin.Phase == "applied" || origin.Phase == "complete" {
			found := false
			for _, handle := range origin.Proofs {
				if handle.Kind == "native" {
					found = handle.Span.SHA256 == state.Digest(proof)
				}
			}
			if !found {
				return result, errors.New("retained native create proof differs from actual chronology")
			}
		}
		if origin.Phase == "complete" {
			result.Phase, result.Head = "complete", row.Intent.Candidate
			return result, nil
		}
		if origin.Phase == "initiated" {
			result, row, err = e.advance(ctx, held, result, row.Intent, "applied", proof)
			if err != nil {
				return result, err
			}
			if err = e.observation.VerifyPublicBoughCreate(ctx, row, proof); err != nil {
				return result, err
			}
		}

		result, row, err = e.advance(ctx, held, result, row.Intent, "complete", proof)
		if err == nil {
			err = e.observation.VerifyPublicBoughCreate(ctx, row, proof)
		}
		if err == nil {
			err = held.Recheck()
		}
		return result, err
	default:
		return result, errors.New("original create is terminally cancelled, retired or has an unsupported recovery phase")
	}
}
