package kukucreate

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"path/filepath"
	"slices"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukusetup"
	"github.com/prismyard/kukunochi/internal/plan"
	"github.com/prismyard/kukunochi/internal/receipt"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

var ErrCreateHeld = errors.New("PUBLIC_BOUGH_CREATE_HELD")

type Request struct {
	Name, ExpectedMain string
	Wall               []byte
}

// LOCAL_FORMATION_VALID means local integrity only, never signed authority.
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

// Engine has no caller-provided approval, native effect or duty callback.
type Engine struct {
	configuration settings.Configuration
	roots         boughpublic.Roots
	profile       state.Reference
	observation   *kukulocal.PublicBoughObservation
	duties        boughpublic.DutyVerifier
}

func New(cfg settings.Configuration, roots boughpublic.Roots, profile state.Reference, observation *kukulocal.PublicBoughObservation) (*Engine, error) {
	d := cfg.View()
	if observation == nil || observation.ConfigurationSHA256() != cfg.Digest() || !state.Hex(cfg.Digest(), 64) || d.Policy != "wild" || d.Mode() != settings.LandingLocal || d.StonesMode() != settings.StonesOff || d.RepositoryIdentity == nil || d.ConfigHomeIdentity == nil || profile.SHA256 != cfg.Digest() || roots.Boughs != d.Roots.Boughs || roots.State != d.Roots.State {
		return nil, errors.Join(ErrCreateHeld, errors.New("exact never-enrolled OFF public admission and immutable profile required"))
	}
	raw, err := state.Encode(*d.RepositoryIdentity)
	if err != nil || roots.RepositorySHA256 != state.Digest(raw) {
		return nil, errors.Join(ErrCreateHeld, errors.New("create repository identity differs"), err)
	}
	retained, err := settings.Load(profile)
	if err != nil || retained.Digest() != cfg.Digest() || !bytes.Equal(retained.Bytes(), cfg.Bytes()) {
		return nil, errors.Join(ErrCreateHeld, errors.New("original retained profile required"), err)
	}
	return &Engine{cfg, roots, profile, observation, kukusetup.NewOFFDutyVerifier(cfg)}, nil
}

func (e *Engine) ready(ctx context.Context) error {
	if e == nil || ctx == nil || e.observation == nil || e.observation.ConfigurationSHA256() != e.configuration.Digest() || e.duties == nil {
		return errors.Join(ErrCreateHeld, errors.New("create lifetime unavailable"))
	}
	return ctx.Err()
}

func (e *Engine) snapshot(ctx context.Context) (boughpublic.Snapshot, error) {
	s, fault := boughpublic.ReadSnapshot(ctx, e.roots, e.duties)
	if fault != nil {
		return boughpublic.Snapshot{}, fault
	}
	return s, nil
}

func (e *Engine) result(name string) Result {
	return Result{Schema: "kukunochi.bough-create-result.v1", State: "HELD", Name: name, Profile: e.profile.Path + "@" + e.profile.SHA256}
}

func randomID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func (e *Engine) check(ctx context.Context, capture *kukulocal.PublicBoughCreateCapture, wall boughpublic.Wall, streams guardruntime.Streams) error {
	tree := capture.Base()
	if tree == nil {
		return ErrCreateHeld
	}
	_, err := kukulocal.RunPublicBoughChecks(ctx, e.configuration, kukulocal.BoughCheckRequest{
		Bases: []*bundle.PortableTree{tree}, Candidate: tree,
		Expected: kukulocal.BoughCheckTree{Commit: tree.Commit(), Tree: tree.Tree(), ManifestSHA256: tree.Digest()},
		WallSets: [][]string{wall.Checks},
	}, streams)
	return err
}

// Create checks the existing committed main before reserving anything. The
// serialized repeat must still see those exact inputs before Begin can run.
func (e *Engine) Create(ctx context.Context, request Request, streams guardruntime.Streams) (result Result, err error) {
	if err = e.ready(ctx); err != nil {
		return result, err
	}
	result = e.result(request.Name)
	wallRaw := bytes.Clone(request.Wall)
	wall, err := boughpublic.DecodeWall(wallRaw)
	if err != nil || wall.Bough != request.Name {
		return result, errors.Join(ErrCreateHeld, errors.New("exact canonical named wall required"), err)
	}
	if err = e.checkCustody(ctx); err != nil {
		return result, err
	}
	snapshot, err := e.snapshot(ctx)
	if err != nil {
		return result, err
	}
	if err = boughpublic.CheckCreate(snapshot, request.Name, wall.Scope); err != nil {
		return result, err
	}
	capture, err := e.observation.CaptureCreate(ctx, snapshot, request.Name, request.ExpectedMain)
	if err != nil {
		return result, err
	}
	if err = e.check(ctx, capture, wall, streams); err != nil {
		return result, err
	}
	genesis, valid := snapshot.Origin()
	if !valid {
		return result, ErrCreateHeld
	}
	policy, err := plan.ProfileDigest(e.configuration.View().Qualification)
	if err != nil {
		return result, err
	}
	execution, err := kukulocal.PublicBoughExecutionDigest(e.configuration)
	if err != nil {
		return result, err
	}
	nonce, err := randomID()
	if err != nil {
		return result, err
	}
	formation, key, err := boughpublic.EncodeFormation(boughpublic.Formation{
		BaseCommit: capture.Main(), BaseTree: capture.Base().Tree(), Bookmark: genesis.BoughPrefix + request.Name,
		ExecutionSHA256: execution, Name: request.Name, Nonce: nonce, OriginOperation: capture.Operation(),
		Primary: genesis.Primary, ProjectID: genesis.ProjectID, QualificationPolicySHA256: policy,
		Schema: "kukunochi.bough-formation.v1", Scope: slices.Clone(wall.Scope), WallSHA256: state.Digest(wallRaw),
	})
	if err != nil {
		return result, err
	}
	intentNonce, err := randomID()
	if err != nil {
		return result, err
	}
	host, err := randomID()
	if err != nil {
		return result, err
	}
	intent := boughpublic.Intent{Bough: key, Candidate: capture.Main(), CheckedTree: capture.Base().Tree(), ExpectedMain: capture.Main(), HostID: host, Kind: "create", Nonce: intentNonce, Observation: capture.Operation(), ProfileReference: result.Profile, ProfileSHA256: e.configuration.Digest(), ProjectID: genesis.ProjectID, Schema: "kukunochi.bough-intent.v1"}
	snapshot, err = boughpublic.PrepareCreate(e.roots, snapshot, key)
	if err != nil {
		return result, err
	}
	store, err := receipt.OpenExistingStore(e.configuration.View().Roots.Receipts)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, store.Close()); finishResult(&result, err) }()
	release, err := store.Acquire(ctx)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, release()) }()
	held, err := store.HeldLease()
	if err != nil {
		return result, err
	}
	if err = e.clearPrimary(ctx, store); err != nil {
		return result, err
	}
	if err = e.observation.RecheckCreate(ctx, snapshot, capture); err != nil {
		return result, err
	}
	_, record, err := boughpublic.Begin(e.roots, held, snapshot, intent, formation, wallRaw)
	if err != nil {

		if raw, encodeErr := state.Encode(intent); encodeErr == nil {
			ref := state.Reference{Path: filepath.Join(e.roots.Boughs, "public-v1", "requests", state.Digest(raw)+".json"), SHA256: state.Digest(raw)}
			if retained, readErr := ref.Read(boughpublic.RecordLimit); readErr == nil && bytes.Equal(retained, raw) {
				result.Bough, result.Record = key, ref.Path+"@"+ref.SHA256
			}
		}
		return result, err
	}
	result.Bough, result.Record, result.Phase = key, record, "reserved"
	operation, err := boughpublic.AcquireOperation(e.roots, key)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, operation.Close()) }()
	return e.initiate(ctx, store, held, result, intent)
}

func finishResult(result *Result, err error) {
	if err != nil {
		result.State = "HELD"
	} else if result.Phase == "complete" {
		result.State = "LOCAL_FORMATION_VALID"
	}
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
	return e.clearPrimary(ctx, store)
}

func (e *Engine) clearPrimary(ctx context.Context, store *receipt.Store) error {
	held, err := store.HeldLease()
	if err != nil {
		return err
	}
	disposition, err := kukusetup.ObservePublicBoughDisposition(ctx, e.configuration, e.profile, held)
	if err != nil || !disposition.Valid() || disposition.Kind() != kukusetup.PublicBoughInitialized {
		return errors.Join(ErrCreateHeld, errors.New("existing initialized public setup and current baseline required"), err)
	}
	snapshot, err := store.Snapshot()
	if err != nil {
		return err
	}
	d := e.configuration.View()
	report := receipt.ValidateSnapshot(snapshot, receipt.ValidationPolicy{ReceiptRoot: d.Roots.Receipts, RepositoryRoot: d.Roots.Repository, PrimaryReference: d.Lines().Primary, HistoricalMain: d.HistoricalMain})
	if report.PairState != receipt.PairClear && report.PairState != receipt.PairNoLocalEvidence {
		return errors.Join(ErrCreateHeld, errors.New("primary receipt history is in-flight or uncertain"), report.Err)
	}
	return store.Recheck()
}

func (e *Engine) retained(ctx context.Context, key boughpublic.Generation, intentSHA string) (boughpublic.Snapshot, boughpublic.Live, boughpublic.Event, error) {
	s, err := e.snapshot(ctx)
	if err != nil {
		return s, boughpublic.Live{}, boughpublic.Event{}, err
	}
	row, origin, fault := boughpublic.ReadRetainedOperation(ctx, e.roots, s, key, intentSHA)
	if fault != nil {
		return s, row, origin, fault
	}
	if row.Intent.Kind != "create" || row.Intent.Bough != key || row.Intent.ProfileReference != e.profile.Path+"@"+e.profile.SHA256 || row.Intent.ProfileSHA256 != e.configuration.Digest() {
		return s, row, origin, errors.Join(ErrCreateHeld, errors.New("original create/profile binding differs"))
	}
	return s, row, origin, nil
}

func (e *Engine) advance(ctx context.Context, held boughpublic.Held, result Result, intent boughpublic.Intent, phase string, proof []byte) (Result, boughpublic.Live, error) {
	raw, err := state.Encode(intent)
	if err != nil {
		return result, boughpublic.Live{}, err
	}
	s, row, _, err := e.retained(ctx, intent.Bough, state.Digest(raw))
	if err != nil || row.Intent != intent {
		return result, row, errors.Join(ErrCreateHeld, errors.New("original create changed"), err)
	}
	u := boughpublic.PhaseUpdate{Base: intent.ExpectedMain, Epoch: intent.Epoch, Phase: phase}
	if phase == "applied" || phase == "complete" {
		u.Head = intent.Candidate
	}
	if proof != nil {
		u.Proofs = []boughpublic.Attachment{{Kind: "native", Bytes: bytes.Clone(proof)}}
	}
	if err = boughpublic.Advance(e.roots, held, s, intent.Bough, row.Event.IntentSHA256, u); err != nil {

		return result, row, err
	}
	result.Phase, result.Head = phase, u.Head
	_, row, _, err = e.retained(ctx, intent.Bough, row.Event.IntentSHA256)
	return result, row, err
}

// initiate admits the exact durable reserved request once, under the held
// acquisition, before it writes the initiation. A refusal before the write
// leaves the request reserved; if its recorded operation changed, that
// reservation stays held (the v0.1.0 W2 ceiling: recovery requires the
// original operation and no create cancellation is wired). After the write,
// every refusal, error or cancellation is a held initiation (the v0.1.0 W1
// ceiling): nothing here withdraws, retries or cancels it, and only retained
// native chronology may advance it.
func (e *Engine) initiate(ctx context.Context, store *receipt.Store, held *receipt.GenerationLease, result Result, intent boughpublic.Intent) (Result, error) {
	raw, err := state.Encode(intent)
	if err != nil {
		return result, err
	}
	_, reserved, origin, err := e.retained(ctx, intent.Bough, state.Digest(raw))
	if err != nil || reserved.Intent != intent || origin.Phase != "reserved" {
		return result, errors.Join(ErrCreateHeld, errors.New("exact durable reserved original create required before initiation"), err)
	}
	prepared, err := e.observation.PreparePublicBoughCreate(ctx, reserved, store)
	if err != nil {
		return result, err
	}
	var row boughpublic.Live
	result, row, err = e.advance(ctx, held, result, intent, "initiated", nil)
	if err != nil {
		return result, err
	}
	proof, err := e.observation.CreatePublicBough(ctx, prepared, row, store)
	if err != nil {
		return result, err
	}
	result, row, err = e.advance(ctx, held, result, intent, "applied", proof)
	if err != nil {
		return result, err
	}
	if err = e.observation.VerifyPublicBoughCreate(ctx, row, proof); err != nil {
		return result, err
	}
	result, row, err = e.advance(ctx, held, result, intent, "complete", proof)
	if err == nil {
		err = e.observation.VerifyPublicBoughCreate(ctx, row, proof)
	}
	if err == nil {
		err = held.Recheck()
	}
	return result, err
}
