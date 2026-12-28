// Package kukuretire owns the local, never-enrolled public retirement flow.
package kukuretire

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"path/filepath"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/kukuleaf"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukusetup"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

var ErrHeld = errors.New("PUBLIC_BOUGH_RETIRE_HELD")

type Request struct{ Name, Expected, Cascade string }

type Result struct {
	Schema  string                 `json:"schema"`
	State   string                 `json:"state"`
	Name    string                 `json:"name"`
	Bough   boughpublic.Generation `json:"bough"`
	Phase   string                 `json:"phase"`
	Head    string                 `json:"head,omitempty"`
	Record  string                 `json:"record,omitempty"`
	Profile string                 `json:"profile"`
}

type Engine struct {
	cfg         settings.Configuration
	roots       boughpublic.Roots
	profile     state.Reference
	observation *kukulocal.PublicBoughObservation
	duties      boughpublic.DutyVerifier
}

func New(cfg settings.Configuration, roots boughpublic.Roots, profile state.Reference, observation *kukulocal.PublicBoughObservation) (*Engine, error) {
	d := cfg.View()
	if observation == nil || observation.ConfigurationSHA256() != cfg.Digest() || !state.Hex(cfg.Digest(), 64) || profile.SHA256 != cfg.Digest() || d.Policy != "wild" || d.Mode() != settings.LandingLocal || d.StonesMode() != settings.StonesOff || d.RepositoryIdentity == nil || d.ConfigHomeIdentity == nil || roots.State != d.Roots.State || roots.Boughs != d.Roots.Boughs {
		return nil, errors.Join(ErrHeld, errors.New("exact immutable never-enrolled OFF public profile required"))
	}
	raw, err := state.Encode(*d.RepositoryIdentity)
	if err != nil || roots.RepositorySHA256 != state.Digest(raw) {
		return nil, errors.Join(ErrHeld, errors.New("retirement roots differ from the physical profile"), err)
	}
	retained, err := settings.Load(profile)
	if err != nil || !bytes.Equal(retained.Bytes(), cfg.Bytes()) {
		return nil, errors.Join(ErrHeld, errors.New("exact retained retirement profile required"), err)
	}
	return &Engine{cfg, roots, profile, observation, kukusetup.NewOFFDutyVerifier(cfg)}, nil
}

func (e *Engine) profileRef() string { return e.profile.Path + "@" + e.profile.SHA256 }

func (e *Engine) result(name string) Result {
	return Result{Schema: "kukunochi.bough-retire-result.v1", State: "HELD", Name: name, Profile: e.profileRef()}
}

func finish(result *Result, err *error) {
	if *err != nil {
		*err = errors.Join(ErrHeld, *err)
	} else if result.Phase == "retired" {
		result.State = "LOCAL_RETIRED"
	}
}

func (e *Engine) snapshot(ctx context.Context) (boughpublic.Snapshot, error) {
	s, f := boughpublic.ReadSnapshot(ctx, e.roots, e.duties)
	if f != nil {
		return s, f
	}
	return s, nil
}

func (e *Engine) withReceipt(ctx context.Context, fn func(*receipt.Store, *receipt.GenerationLease) error) (err error) {
	d := e.cfg.View()
	store, err := receipt.OpenExistingStore(d.Roots.Receipts)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	release, err := store.Acquire(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, release()) }()
	held, err := store.HeldLease()
	if err != nil {
		return err
	}
	disposition, err := kukusetup.ObservePublicBoughDisposition(ctx, e.cfg, e.profile, held)
	if err != nil || !disposition.Valid() || disposition.Kind() != kukusetup.PublicBoughInitialized {
		return errors.Join(errors.New("existing initialized public custody required"), err)
	}
	snapshot, err := store.Snapshot()
	if err != nil {
		return err
	}
	report := receipt.ValidateSnapshot(snapshot, receipt.ValidationPolicy{ReceiptRoot: d.Roots.Receipts, RepositoryRoot: d.Roots.Repository, PrimaryReference: d.Lines().Primary, HistoricalMain: d.HistoricalMain})
	if report.PairState != receipt.PairClear && report.PairState != receipt.PairNoLocalEvidence {
		return errors.Join(errors.New("primary receipt history is in-flight or uncertain"), report.Err)
	}
	if err := held.Recheck(); err != nil {
		return err
	}
	return fn(store, held)
}

func (e *Engine) Retire(ctx context.Context, request Request) (result Result, err error) {
	defer finish(&result, &err)
	if e == nil || e.observation == nil || ctx == nil || !state.Hex(request.Expected, 40) {
		return result, errors.New("exact current Bough head required")
	}
	result = e.result(request.Name)
	snapshot, err := e.snapshot(ctx)
	if err != nil {
		return result, err
	}
	var selected boughpublic.Live
	for _, row := range snapshot.Generations() {
		if row.Formation.Name == request.Name {
			selected = row
			break
		}
	}
	if selected.Event.Phase != "complete" || selected.Event.Head != request.Expected {
		return result, errors.New("exact current completed Bough generation required; an incomplete retirement needs its original record")
	}
	if request.Cascade != "" && request.Cascade != selected.Key.FormationSHA256 {
		return result, errors.New("cascade formation changed")
	}
	result.Bough, result.Head = selected.Key, selected.Event.Head
	lock, err := boughpublic.AcquireOperation(e.roots, selected.Key)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	capture, err := e.observation.CaptureRetire(ctx, snapshot, selected, request.Expected)
	if err != nil {
		return result, err
	}
	if request.Cascade != "" {
		err = e.withReceipt(ctx, func(store *receipt.Store, held *receipt.GenerationLease) error {
			if err := lock.Recheck(); err != nil {
				return err
			}
			fresh, err := e.snapshot(ctx)
			if err != nil {
				return err
			}
			if err = e.observation.RecheckRetire(ctx, fresh, selected, capture); err != nil {
				return err
			}

			if err := e.observation.Close(); err != nil {
				return err
			}
			return kukuleaf.CloseAttached(ctx, e.cfg, e.profileRef(), request.Cascade, store, true)
		})
		if err != nil {
			return result, err
		}

		next, openErr := kukulocal.NewPublicBoughObservation(ctx, e.cfg, e.roots, e.duties)
		if openErr != nil {
			return result, openErr
		}
		defer func() { err = errors.Join(err, next.Close()) }()
		resumed := *e
		resumed.observation = next
		e = &resumed
		capture, err = e.observation.CaptureRetire(ctx, snapshot, selected, request.Expected)
		if err != nil {
			return result, err
		}
	}
	err = e.withReceipt(ctx, func(store *receipt.Store, held *receipt.GenerationLease) error {
		if err := lock.Recheck(); err != nil {
			return err
		}
		s, err := e.snapshot(ctx)
		if err != nil {
			return err
		}
		if err := e.observation.RecheckRetire(ctx, s, selected, capture); err != nil {
			return err
		}
		if err := kukuleaf.CloseAttached(ctx, e.cfg, e.profileRef(), selected.Key.FormationSHA256, store, false); err != nil {
			return err
		}
		previous, err := state.Encode(selected.Event)
		if err != nil {
			return err
		}
		var ids [32]byte
		if _, err := rand.Read(ids[:]); err != nil {
			return err
		}
		i := boughpublic.Intent{Schema: "kukunochi.bough-intent.v1", Kind: "retire", Bough: selected.Key, Epoch: selected.Event.Epoch, ExpectedBough: request.Expected, ExpectedMain: request.Expected, HostID: hex.EncodeToString(ids[:16]), Nonce: hex.EncodeToString(ids[16:]), Observation: capture.Operation(), PreviousEvent: state.Digest(previous), ProfileReference: e.profileRef(), ProfileSHA256: e.cfg.Digest(), ProjectID: selected.Formation.ProjectID}
		_, result.Record, err = boughpublic.Begin(e.roots, held, s, i, nil, nil)
		if err != nil {
			raw, encodeErr := state.Encode(i)
			if encodeErr == nil && result.Record == "" {
				sha := state.Digest(raw)
				ref := state.Reference{Path: filepath.Join(e.roots.Boughs, "public-v1", "requests", sha+".json"), SHA256: sha}
				if data, readErr := ref.Read(boughpublic.RecordLimit); readErr == nil && bytes.Equal(raw, data) {
					result.Record = ref.Path + "@" + ref.SHA256
				}
			}
			return err
		}
		ref, err := state.ParseReference(result.Record)
		if err != nil {
			return err
		}
		return e.run(ctx, store, held, &result, ref, capture)
	})
	return result, err
}

func (e *Engine) original(ctx context.Context, result *Result, ref state.Reference) (boughpublic.Snapshot, boughpublic.Live, boughpublic.Event, error) {
	if !state.Hex(ref.SHA256, 64) || ref.Path != filepath.Join(e.roots.Boughs, "public-v1", "requests", ref.SHA256+".json") {
		return boughpublic.Snapshot{}, boughpublic.Live{}, boughpublic.Event{}, errors.New("exact private original retirement request reference required")
	}
	s, err := e.snapshot(ctx)
	if err != nil {
		return s, boughpublic.Live{}, boughpublic.Event{}, err
	}
	row, origin, fault := boughpublic.ReadRetainedOperation(ctx, e.roots, s, result.Bough, ref.SHA256)
	if fault != nil || row.Intent.Kind != "retire" || row.Formation.Name != result.Name || row.Intent.ProfileReference != e.profileRef() || row.Intent.ProfileSHA256 != e.cfg.Digest() {
		return s, row, origin, errors.Join(errors.New("exact retained retirement identity differs"), fault)
	}
	data, err := ref.Read(boughpublic.RecordLimit)
	canonical, encodeErr := state.Encode(row.Intent)
	if err != nil || encodeErr != nil || !bytes.Equal(data, canonical) {
		return s, row, origin, errors.Join(errors.New("original retirement request handle changed"), err, encodeErr)
	}
	return s, row, origin, nil
}

func (e *Engine) run(ctx context.Context, store *receipt.Store, held *receipt.GenerationLease, result *Result, ref state.Reference, capture *kukulocal.PublicBoughRetireAdmission) error {
	s, row, origin, err := e.original(ctx, result, ref)
	if err != nil {
		return err
	}
	result.Phase, result.Head = row.Event.Phase, row.Event.Head
	if origin.Phase == "retired" {
		_, _, err := e.observation.PublicBoughRetireEvidence(ctx, row, origin)
		return errors.Join(err, held.Recheck())
	}
	advance := func(phase, head string, custody, native []byte) error {
		u := boughpublic.PhaseUpdate{Base: row.Event.Base, Epoch: row.Event.Epoch, Head: head, Phase: phase, Proofs: []boughpublic.Attachment{{Kind: "custody", Bytes: custody}, {Kind: "native", Bytes: native}}}
		if err := boughpublic.Advance(e.roots, held, s, row.Key, ref.SHA256, u); err != nil {
			return err
		}
		result.Phase, result.Head = phase, head
		var err error
		s, row, origin, err = e.original(ctx, result, ref)
		return err
	}
	switch origin.Phase {
	case "reserved", "custody_proven":
		prepared, err := e.observation.PreparePublicBoughRetire(ctx, row, store, capture)
		if err != nil {
			return err
		}
		custody, before := prepared.Proofs()
		if origin.Phase == "reserved" {
			if err := advance("custody_proven", row.Intent.ExpectedBough, custody, before); err != nil {
				return err
			}
		}
		if err := advance("initiated", row.Intent.ExpectedBough, custody, before); err != nil {
			return err
		}
		if err := e.observation.DeletePreparedPublicBough(ctx, prepared, row, store); err != nil {
			return err
		}
	case "initiated", "applied":

	default:
		return errors.New("unsupported original retirement phase")
	}
	custody, native, err := e.observation.PublicBoughRetireEvidence(ctx, row, origin)
	if err != nil {
		return err
	}
	if origin.Phase == "initiated" {
		if err := advance("applied", "", custody, native); err != nil {
			return err
		}
		custody, native, err = e.observation.PublicBoughRetireEvidence(ctx, row, origin)
		if err != nil {
			return err
		}
	}
	return errors.Join(advance("retired", "", custody, native), held.Recheck())
}

// Recover resumes the exact request only; a durable initiation is never replayed.
func (e *Engine) Recover(ctx context.Context, name string, key boughpublic.Generation, ref state.Reference) (result Result, err error) {
	defer finish(&result, &err)
	if e == nil || e.observation == nil || ctx == nil {
		return result, ErrHeld
	}
	result = e.result(name)
	result.Bough, result.Record = key, ref.Path+"@"+ref.SHA256
	snapshot, row, origin, err := e.original(ctx, &result, ref)
	if err != nil {
		return result, err
	}
	result.Phase, result.Head = row.Event.Phase, row.Event.Head
	if origin.Phase == "retired" {

		_, _, err := e.observation.PublicBoughRetireEvidence(ctx, row, origin)
		return result, err
	}
	lock, err := boughpublic.AcquireOperation(e.roots, key)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	var capture *kukulocal.PublicBoughRetireAdmission
	if origin.Phase == "reserved" || origin.Phase == "custody_proven" {
		capture, err = e.observation.CaptureRetire(ctx, snapshot, row, row.Intent.ExpectedBough)
		if err != nil {
			return result, err
		}
	}
	err = e.withReceipt(ctx, func(store *receipt.Store, held *receipt.GenerationLease) error {
		if err := lock.Recheck(); err != nil {
			return err
		}
		return e.run(ctx, store, held, &result, ref, capture)
	})
	return result, err
}
