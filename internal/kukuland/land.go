// Package kukuland composes checked local public Bough advances. It grants no
// network adoption, signed authority, main movement or automatic recovery replay.
package kukuland

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukusetup"
	"github.com/prismyard/kukunochi/internal/receipt"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

var ErrLandHeld = errors.New("PUBLIC_BOUGH_LAND_HELD")
var ErrLandCurrentOnly = errors.New("CURRENT_ONLY_RECOVERY_HOLD: original land is no longer current")
var ErrHumanReviewRequired = errors.New("HUMAN_REVIEW_REQUIRED")

type Request struct{ Name, Candidate, Expected, Actor, ReviewApproval string }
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
	configuration settings.Configuration
	roots         boughpublic.Roots
	profile       state.Reference
	observation   *kukulocal.PublicBoughObservation
	duties        boughpublic.DutyVerifier
}

func New(cfg settings.Configuration, roots boughpublic.Roots, profile state.Reference, observation *kukulocal.PublicBoughObservation) (*Engine, error) {
	d := cfg.View()
	if observation == nil || observation.ConfigurationSHA256() != cfg.Digest() || !state.Hex(cfg.Digest(), 64) || profile.SHA256 != cfg.Digest() || d.Policy != "wild" || d.Mode() != settings.LandingLocal || d.StonesMode() != settings.StonesOff || d.RepositoryIdentity == nil || d.ConfigHomeIdentity == nil || roots.State != d.Roots.State || roots.Boughs != d.Roots.Boughs {
		return nil, errors.Join(ErrLandHeld, errors.New("exact immutable never-enrolled OFF public admission required"))
	}
	raw, err := state.Encode(*d.RepositoryIdentity)
	if err != nil || roots.RepositorySHA256 != state.Digest(raw) {
		return nil, errors.Join(ErrLandHeld, errors.New("land roots differ from the physical profile"), err)
	}
	retained, err := settings.Load(profile)
	if err != nil || !bytes.Equal(retained.Bytes(), cfg.Bytes()) {
		return nil, errors.Join(ErrLandHeld, errors.New("exact retained land profile required"), err)
	}
	return &Engine{cfg, roots, profile, observation, kukusetup.NewOFFDutyVerifier(cfg)}, nil
}

func (e *Engine) ready(ctx context.Context) error {
	if e == nil || ctx == nil || e.observation == nil || e.duties == nil || e.observation.ConfigurationSHA256() != e.configuration.Digest() {
		return ErrLandHeld
	}
	return ctx.Err()
}
func (e *Engine) result(name string) Result {
	return Result{Schema: "kukunochi.bough-land-result.v1", State: "HELD", Name: name, Profile: e.profile.Path + "@" + e.profile.SHA256}
}
func finish(result *Result, err error) {
	if err == nil && result.Phase == "complete" {
		result.State = "LOCAL_LANDED"
	} else {
		result.State = "HELD"
	}
}

// raced adds the one remedy to a refusal before the reservation that means
// only that the project changed during the checks: another Bough's land, a
// fold or any native operation. A lasting hold passes through unchanged, because
// running the land again would not cure it.
func raced(err error) error {
	if errors.Is(err, kukulocal.ErrLandRaced) {
		return fmt.Errorf("%w; nothing was reserved or landed, run the same land again", err)
	}
	return err
}

func nonce() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}
func (e *Engine) snapshot(ctx context.Context) (boughpublic.Snapshot, error) {
	snapshot, fault := boughpublic.ReadSnapshot(ctx, e.roots, e.duties)
	if fault != nil {
		return snapshot, fault
	}
	return snapshot, nil
}
func (e *Engine) custody(ctx context.Context, store *receipt.Store) error {
	held, err := store.HeldLease()
	if err != nil {
		return err
	}
	disposition, err := kukusetup.ObservePublicBoughDisposition(ctx, e.configuration, e.profile, held)
	if err != nil || !disposition.Valid() || disposition.Kind() != kukusetup.PublicBoughInitialized {
		return errors.Join(ErrLandHeld, errors.New("existing initialized public custody required"), err)
	}
	snapshot, err := store.Snapshot()
	if err != nil {
		return err
	}
	d := e.configuration.View()
	report := receipt.ValidateSnapshot(snapshot, receipt.ValidationPolicy{ReceiptRoot: d.Roots.Receipts, RepositoryRoot: d.Roots.Repository, PrimaryReference: d.Lines().Primary, HistoricalMain: d.HistoricalMain})
	if report.PairState != receipt.PairClear && report.PairState != receipt.PairNoLocalEvidence {
		return errors.Join(ErrLandHeld, errors.New("primary receipt history is in-flight or uncertain"), report.Err)
	}
	return store.Recheck()
}
func (e *Engine) checkCustody(ctx context.Context) (err error) {
	store, err := receipt.OpenExistingStore(e.configuration.View().Roots.Receipts)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	release, err := store.Acquire(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, release()) }()
	return e.custody(ctx, store)
}
func (e *Engine) checks(ctx context.Context, capture *kukulocal.PublicBoughLandCapture, streams guardruntime.Streams) (kukulocal.BoughCheckRun, []byte, error) {
	run, err := kukulocal.RunPublicBoughChecks(ctx, e.configuration, capture.Checks(), streams)
	if err != nil {
		return run, nil, err
	}
	raw, err := state.Encode(run)
	if err != nil || len(raw) > boughpublic.RecordLimit {
		return run, nil, errors.Join(ErrLandHeld, errors.New("complete canonical qualification exceeds attachment bound"), err)
	}
	return run, raw, nil
}

func (e *Engine) Land(ctx context.Context, request Request, streams guardruntime.Streams) (result Result, err error) {
	defer func() {
		if err != nil && !errors.Is(err, ErrLandHeld) {
			err = errors.Join(ErrLandHeld, err)
		}
	}()
	if err = e.ready(ctx); err != nil {
		return result, err
	}
	result = e.result(request.Name)
	actor := request.Actor
	if actor == "" {
		actor = "local"
	}
	if request.ReviewApproval != "" && !kukulocal.ValidReviewApproval(request.ReviewApproval) {
		return result, fmt.Errorf("%w: invalid --review-approval value\nfix: supply a bounded printable --review-approval <reviewer>:<ref> without control characters", ErrHumanReviewRequired)
	}
	reviewClasses := []string{request.Name, e.configuration.View().Lines().Primary}
	if rule, required := e.configuration.View().Review.Match(actor, reviewClasses); required && strings.TrimSpace(request.ReviewApproval) == "" {
		return result, fmt.Errorf("%w: human review is required by review.required_for rule %q\nfix: obtain human approval and pass --review-approval <reviewer>:<ref> (recorded, not verified; or remove %q from review.required_for)", ErrHumanReviewRequired, rule, rule)
	}
	if !state.Hex(request.Expected, 40) {
		return result, errors.New("land requires an exact expected Bough head")
	}
	if err = e.checkCustody(ctx); err != nil {
		return result, err
	}
	snapshot, err := e.snapshot(ctx)
	if err != nil {
		return result, err
	}
	var row boughpublic.Live
	found := false
	for _, generation := range snapshot.Generations() {
		if generation.Formation.Name == request.Name {
			row, found = generation, true
			break
		}
	}
	if !found {
		return result, fmt.Errorf("BOUGH_UNKNOWN: no current nonterminal Bough named %q; list current Boughs with kuku bough list", request.Name)
	}
	if row.Event.Phase != "complete" || row.Event.Head != request.Expected {
		return result, errors.New("exact current completed Bough generation/head required")
	}
	result.Bough, result.Head = row.Key, row.Event.Head
	operation, err := boughpublic.AcquireOperation(e.roots, row.Key)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, operation.Close()); finish(&result, err) }()
	candidate := request.Candidate
	if candidate == "" {
		candidate = "@-"
	}
	capture, err := e.observation.CaptureLand(ctx, snapshot, row, candidate, request.Expected)
	if err != nil {
		return result, err
	}
	if err := kukulocal.CheckCommittedReview(ctx, filepath.Join(e.configuration.View().Roots.Repository, ".git"), row.Event.Head, capture.Candidate(), actor, reviewClasses, request.ReviewApproval); err != nil {
		return result, fmt.Errorf("%w: %s", ErrHumanReviewRequired, err.Error())
	}
	if request.ReviewApproval != "" && streams.Stderr != nil {
		_, _ = fmt.Fprintf(streams.Stderr, "kuku: review_approval=%q (recorded, not verified)\n", request.ReviewApproval)
	}
	run, qualification, err := e.checks(ctx, capture, streams)
	if err != nil {
		return result, err
	}
	previous, err := state.Encode(row.Event)
	if err != nil {
		return result, err
	}
	id, err := nonce()
	if err != nil {
		return result, err
	}
	host, err := nonce()
	if err != nil {
		return result, err
	}
	intent := boughpublic.Intent{Bough: row.Key, Candidate: capture.Candidate().Commit(), CheckedTree: capture.Candidate().Tree(), Epoch: row.Event.Epoch, ExpectedBough: row.Event.Head, HostID: host, Kind: "land", Nonce: id, Observation: capture.Operation(), PreviousEvent: state.Digest(previous), ProfileReference: result.Profile, ProfileSHA256: e.configuration.Digest(), ProjectID: row.Formation.ProjectID, Schema: "kukunochi.bough-intent.v1"}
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
	if err = errors.Join(operation.Recheck(), e.custody(ctx, store)); err != nil {
		return result, err
	}
	if err = e.observation.RecheckLand(ctx, snapshot, row, capture); err != nil {
		return result, raced(err)
	}
	_, record, err := boughpublic.Begin(e.roots, held, snapshot, intent, nil, nil)
	if err != nil {
		if raw, encodeErr := state.Encode(intent); encodeErr == nil {
			ref := state.Reference{Path: filepath.Join(e.roots.Boughs, "public-v1", "requests", state.Digest(raw)+".json"), SHA256: state.Digest(raw)}
			if retained, readErr := ref.Read(boughpublic.RecordLimit); readErr == nil && bytes.Equal(retained, raw) {
				result.Record = ref.Path + "@" + ref.SHA256
			}
		}
		return result, err
	}
	result.Record, result.Phase = record, "reserved"
	return e.initiate(ctx, store, held, result, intent, run, qualification, capture)
}

func (e *Engine) original(ctx context.Context, name string, key boughpublic.Generation, record state.Reference) (boughpublic.Snapshot, boughpublic.Live, boughpublic.Event, error) {
	if !state.Hex(record.SHA256, 64) || record.Path != filepath.Join(e.roots.Boughs, "public-v1", "requests", record.SHA256+".json") {
		return boughpublic.Snapshot{}, boughpublic.Live{}, boughpublic.Event{}, errors.New("original private land request reference required")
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
	if err != nil || !bytes.Equal(raw, canonical) || intent.Kind != "land" || intent.Bough != key || intent.ProfileReference != e.profile.Path+"@"+e.profile.SHA256 || intent.ProfileSHA256 != e.configuration.Digest() {
		return boughpublic.Snapshot{}, boughpublic.Live{}, boughpublic.Event{}, errors.New("original canonical land/profile/key differs")
	}
	snapshot, err := e.snapshot(ctx)
	if err != nil {
		return snapshot, boughpublic.Live{}, boughpublic.Event{}, err
	}
	current := false
	for _, generation := range snapshot.Generations() {
		if generation.Key == key && generation.Intent == intent && generation.Event.IntentSHA256 == record.SHA256 {
			current = true
			break
		}
	}
	if !current {
		return snapshot, boughpublic.Live{}, boughpublic.Event{}, errors.Join(ErrLandHeld, ErrLandCurrentOnly)
	}
	row, origin, fault := boughpublic.ReadRetainedOperation(ctx, e.roots, snapshot, key, record.SHA256)
	if fault != nil || row.Intent != intent || row.Formation.Name != name {
		return snapshot, row, origin, errors.Join(errors.New("retained land generation differs"), fault)
	}
	return snapshot, row, origin, nil
}
func (e *Engine) advance(ctx context.Context, held boughpublic.Held, result Result, intent boughpublic.Intent, phase string, qualification, native []byte) (Result, boughpublic.Live, error) {
	ref, err := state.ParseReference(result.Record)
	if err != nil {
		return result, boughpublic.Live{}, err
	}
	snapshot, row, _, err := e.original(ctx, result.Name, intent.Bough, ref)
	if err != nil || row.Intent != intent {
		return result, row, errors.Join(ErrLandHeld, err)
	}
	u := boughpublic.PhaseUpdate{Base: row.Event.Base, Epoch: intent.Epoch, Head: intent.ExpectedBough, Phase: phase, Proofs: []boughpublic.Attachment{}}
	if phase == "applied" || phase == "complete" {
		u.Head = intent.Candidate
	}
	if native != nil {
		u.Proofs = append(u.Proofs, boughpublic.Attachment{Kind: "native", Bytes: bytes.Clone(native)})
	}
	if qualification != nil {
		u.Proofs = append(u.Proofs, boughpublic.Attachment{Kind: "qualification", Bytes: bytes.Clone(qualification)})
	}
	if err = boughpublic.Advance(e.roots, held, snapshot, row.Key, ref.SHA256, u); err != nil {
		return result, row, err
	}
	result.Phase, result.Head = phase, u.Head
	_, row, _, err = e.original(ctx, result.Name, row.Key, ref)
	return result, row, err
}
func (e *Engine) initiate(ctx context.Context, store *receipt.Store, held *receipt.GenerationLease, result Result, intent boughpublic.Intent, run kukulocal.BoughCheckRun, qualification []byte, capture *kukulocal.PublicBoughLandCapture) (Result, error) {
	ref, err := state.ParseReference(result.Record)
	if err != nil {
		return result, err
	}
	_, reserved, _, err := e.original(ctx, result.Name, intent.Bough, ref)
	if err != nil {
		return result, err
	}
	prepared, err := e.observation.PreparePublicBoughLand(ctx, reserved, store, run, qualification, capture)
	if err != nil {
		return result, err
	}
	result, row, err := e.advance(ctx, held, result, intent, "initiated", qualification, nil)
	if err != nil {
		return result, err
	}
	native, err := e.observation.MovePreparedPublicBough(ctx, prepared, row, store)
	if err != nil {
		return result, err
	}
	return e.complete(ctx, held, result, row, qualification, native, true)
}
func (e *Engine) complete(ctx context.Context, held boughpublic.Held, result Result, row boughpublic.Live, qualification, native []byte, needsApplied bool) (Result, error) {
	var err error
	if needsApplied {
		result, row, err = e.advance(ctx, held, result, row.Intent, "applied", qualification, native)
		if err != nil {
			return result, err
		}
	}
	if err = e.observation.VerifyPublicBoughLand(ctx, row, native); err != nil {
		return result, err
	}
	result, row, err = e.advance(ctx, held, result, row.Intent, "complete", qualification, native)
	if err != nil {
		return result, err
	}
	if err = e.observation.VerifyPublicBoughLand(ctx, row, native); err != nil {
		return result, err
	}
	return result, held.Recheck()
}

// Recover never creates another intent or replays an initiated native move.
func (e *Engine) Recover(ctx context.Context, name string, key boughpublic.Generation, record state.Reference, streams guardruntime.Streams) (result Result, err error) {
	defer func() {
		if err != nil && !errors.Is(err, ErrLandHeld) {
			err = errors.Join(ErrLandHeld, err)
		}
	}()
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
	defer func() { err = errors.Join(err, operation.Close()); finish(&result, err) }()
	var capture *kukulocal.PublicBoughLandCapture
	var run kukulocal.BoughCheckRun
	var qualification []byte
	if origin.Phase == "reserved" {
		capture, err = e.observation.CaptureLand(ctx, snapshot, row, row.Intent.Candidate, row.Intent.ExpectedBough)
		if err != nil {
			return result, err
		}
		if capture.Operation() != row.Intent.Observation || capture.Candidate().Tree() != row.Intent.CheckedTree {
			return result, errors.New("reserved land frame changed; no replacement request permitted")
		}
		run, qualification, err = e.checks(ctx, capture, streams)
		if err != nil {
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
	if err = errors.Join(operation.Recheck(), e.custody(ctx, store)); err != nil {
		return result, err
	}
	snapshot, current, substantive, err := e.original(ctx, name, key, record)
	if err != nil || !reflect.DeepEqual(row, current) || !reflect.DeepEqual(origin, substantive) {
		return result, errors.Join(errors.New("original land recovery phase changed"), err)
	}
	row, origin = current, substantive
	if origin.Phase == "reserved" {
		if err = e.observation.RecheckLand(ctx, snapshot, row, capture); err != nil {
			return result, err
		}
		return e.initiate(ctx, store, held, result, row.Intent, run, qualification, capture)
	}
	if origin.Phase != "initiated" && origin.Phase != "applied" && origin.Phase != "complete" {
		return result, errors.New("unsupported original land recovery phase")
	}
	qualification, err = e.observation.LandQualification(ctx, row)
	if err != nil {
		return result, err
	}
	native, err := e.observation.RecoverPublicBoughLand(ctx, row)
	if err != nil {
		return result, err
	}
	if origin.Phase != "initiated" {
		matched := false
		for _, proof := range origin.Proofs {
			if proof.Kind == "native" {
				matched = proof.Span.SHA256 == state.Digest(native)
			}
		}
		if !matched {
			return result, errors.New("retained native land evidence differs from actual original chronology")
		}
	}
	if origin.Phase == "complete" {
		result.Phase, result.Head = "complete", row.Intent.Candidate
		return result, held.Recheck()
	}
	return e.complete(ctx, held, result, row, qualification, native, origin.Phase == "initiated")
}
