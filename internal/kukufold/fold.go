package kukufold

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"time"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/receipt"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

var ErrFoldHeld = errors.New("BOUGH_OUTCOME_UNCERTAIN")

// Lease and Locks are owner joins to the existing lock order. The operation
// lease excludes a second driver for this exact generation across checks and
// recovery. Publication serialization is short and is never held over checks,
// a native execution, a human wait or a network wait.
type Lease interface {
	boughpublic.Held
	Close() error
}
type Locks interface {
	Operation(context.Context, boughpublic.Generation) (Lease, error)
	Publication(context.Context) (Lease, error)
}

type Observation struct{ Operation, Main, Bough string }

// Admission is source-owned integration, never a CLI-provided callback. Capture
// must observe without snapshotting and enforce BOTH caller-clean conditions,
// all-workspace immutable/conflict-free inputs, exact profile/policy admission,
// complete scope reservations and S disposition. Recheck repeats relevant
// generation/epoch, chronology (including ABA), tip, policy and duty checks.
// Its bool requires the whole v2 apply/RELEASE path even after OFF/PAUSED when
// previously enrolled obligations survive. A nil implementation refuses.
type Admission interface {
	Capture(context.Context, settings.Configuration, boughpublic.Snapshot, boughpublic.Live) (Observation, error)
	Recheck(context.Context, settings.Configuration, boughpublic.Snapshot, boughpublic.Live, boughpublic.Intent, string) (bool, error)
}

// PhaseBinding is process-local correlation, not a new persisted format. Native
// implementations must bind the entire original canonical Intent, not only the
// present candidate/head, and recheck under their normal mutation serialization.
type PhaseBinding struct {
	Intent       boughpublic.Intent
	IntentSHA256 string
	Phase        string
	Network      bool
}
type Preparation struct {
	Binding               PhaseBinding
	Native, Qualification []byte
}
type PhaseOutcome struct {
	Binding                PhaseBinding
	Proven                 bool
	Native, Apply, Release []byte
	Receipt                string
}

// Transitions must be implemented by the normal protected-line owner. Prepare
// durably fixes the native request/claim identity and materializes exact objects
// without a protected effect. Its existing native/qualification bytes are
// persisted as boughpublic attachments BEFORE Execute. Execute uses that exact
// preparation, with no ordinary-land topology relaxation or native ON bypass.
// Repeated preparation for one IntentSHA256/phase must rejoin that same native
// identity, including after preparation errors; it must never select a new claim.
// Integrated proves prior exact integration; content equality alone refuses.
// Recover may reconcile/finish only the retained original native transaction;
// missing/third/ABA chronology stays held, with no replacement preparation,
// claim, mutation retry, rollback or raw ref repair. Proven includes exact
// durable native apply and, when Network, accepted RELEASE. Bytes returned by
// these methods must already be validated by their native/D/T2 owner.
type Transitions interface {
	Prepare(context.Context, PhaseBinding, *Composition, *kukulocal.BoughCheckRun) (Preparation, error)
	Execute(context.Context, Preparation) (PhaseOutcome, error)
	Integrated(context.Context, PhaseBinding, kukulocal.BoughCheckRun) (Preparation, PhaseOutcome, error)
	Recover(context.Context, PhaseBinding, RetainedFold) (PhaseOutcome, error)
}

// CheckRunner is an explicitly source-composed testing/integration seam with
// Sol A's exact frozen interface. Nil uses the real fresh committed-check runner.
type CheckRunner func(context.Context, settings.Configuration, kukulocal.BoughCheckRequest, guardruntime.Streams) (kukulocal.BoughCheckRun, error)

type Engine struct {
	Configuration    settings.Configuration
	ProfileReference string
	Roots            boughpublic.Roots
	Duties           boughpublic.DutyVerifier
	Locks            Locks
	Admission        Admission
	Native           Transitions
	History          FoldHistory
	Checks           CheckRunner
	ScratchRoot      string
	scratchOwner     *foldScratch
	Streams          guardruntime.Streams
}
type FoldRequest struct{ Name, ExpectedBough, ExpectedMain string }
type FoldResult struct {
	State, Phase, Record string
	Receipt              string `json:",omitempty"`
	Bough                boughpublic.Generation
	Primary              string
	PrimaryProven        bool
	Epoch                uint64
}

func (e Engine) validate(ctx context.Context) error {
	if ctx == nil {
		return errors.New("fold requires a context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ref, err := state.ParseReference(e.ProfileReference)
	d := e.Configuration.View()
	if err != nil || !state.Hex(e.Configuration.Digest(), 64) || ref.SHA256 != e.Configuration.Digest() || d.Policy != "wild" || d.Mode() != settings.LandingLocal || e.Roots.Boughs != d.Roots.Boughs || e.Roots.State != d.Roots.State || e.Duties == nil || e.Locks == nil || e.Admission == nil || e.Native == nil {
		return errors.Join(errors.New("fold requires exact public configuration, custody and native owner joins"), err)
	}
	return nil
}

func (e Engine) snapshot(ctx context.Context) (boughpublic.Snapshot, error) {
	s, fault := boughpublic.ReadSnapshot(ctx, e.Roots, e.Duties)
	if fault != nil {
		return boughpublic.Snapshot{}, fault
	}
	return s, nil
}
func selected(s boughpublic.Snapshot, key boughpublic.Generation) (boughpublic.Live, error) {
	_, version := s.Version()
	if version == "" {
		return boughpublic.Live{}, errors.New("complete public custody snapshot required")
	}
	for _, row := range s.Generations() {
		if row.Key == key {
			return row, nil
		}
	}
	return boughpublic.Live{}, errors.New("exact formation generation is absent")
}

// intentReference uses the shared Go record and the existing canonical encoder;
// Begin must return these identical bytes/reference. No alternate record exists.
func (e Engine) intentReference(i boughpublic.Intent) (state.Reference, error) {
	raw, err := state.Encode(i)
	if err != nil {
		return state.Reference{}, err
	}
	sha := state.Digest(raw)
	return state.Reference{Path: filepath.Join(e.Roots.Boughs, "public-v1", "requests", sha+".json"), SHA256: sha}, nil
}
func referenceText(r state.Reference) string { return r.Path + "@" + r.SHA256 }

func randomToken() (string, error) {
	var raw [16]byte
	_, err := rand.Read(raw[:])
	return hex.EncodeToString(raw[:]), err
}

// Fold checks only private content before Begin. Every protected-effect owner
// call happens after the exact canonical intent is durably published.
func (e Engine) Fold(ctx context.Context, request FoldRequest) (result FoldResult, err error) {
	result.State = "REFUSED_BEFORE_EFFECT"
	if err = e.validate(ctx); err != nil {
		return result, err
	}
	s, err := e.snapshot(ctx)
	if err != nil {
		return result, err
	}
	var row boughpublic.Live
	for _, candidate := range s.Generations() {
		if candidate.Formation.Name == request.Name {
			row = candidate
		}
	}
	if row.Key.BoughID == "" || row.Event.Phase != "complete" {
		return result, errors.New("Bough is absent or has an unfinished operation; use its exact recovery record")
	}
	result.Bough = row.Key
	operation, err := e.Locks.Operation(ctx, row.Key)
	if err != nil || operation == nil {
		return result, errors.Join(errors.New("operation lease unavailable"), err)
	}
	defer func() { err = errors.Join(err, operation.Close()) }()
	s, err = e.snapshot(ctx)
	if err != nil {
		return result, err
	}
	row, err = selected(s, row.Key)
	if err != nil || row.Event.Phase != "complete" {
		return result, errors.Join(errors.New("selected generation changed before capture"), err)
	}
	observation, err := e.Admission.Capture(ctx, e.Configuration, s, row)
	if err != nil {
		return result, err
	}
	if !state.Hex(observation.Operation, 128) || !objectIDValid(observation.Main) || observation.Bough != row.Event.Head || request.ExpectedBough != "" && request.ExpectedBough != observation.Bough || request.ExpectedMain != "" && request.ExpectedMain != observation.Main {
		return result, errors.New("captured exact tips or explicit expectations differ")
	}
	if e.Streams.Stderr != nil {
		if _, err = fmt.Fprintf(e.Streams.Stderr, "Bough %s: %s\nMain: %s\n", request.Name, observation.Bough, observation.Main); err != nil {
			return result, err
		}
	}
	composed, checks, err := e.check(ctx, row, observation.Main, observation.Bough)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, composed.Close()) }()

	if composed.NoTreeChange() {
		if owner, ok := e.Native.(interface {
			IntegratedRecord(context.Context, boughpublic.Live, string, kukulocal.BoughCheckRun) (state.Reference, error)
		}); ok {
			prior, proofErr := owner.IntegratedRecord(ctx, row, observation.Main, checks)
			if proofErr != nil {
				return result, proofErr
			}
			return completed(RetainedFold{Live: row, Origin: row.Event}, prior, e.primaryReceipt(ctx, row, prior)), nil
		}
	}
	nonce, err := randomToken()
	if err != nil {
		return result, err
	}
	host, err := randomToken()
	if err != nil {
		return result, err
	}
	eventRaw, err := state.Encode(row.Event)
	if err != nil {
		return result, err
	}
	i := boughpublic.Intent{Bough: row.Key, Candidate: composed.Candidate(), CheckedTree: composed.Tree(), Epoch: row.Event.Epoch, ExpectedBough: observation.Bough, ExpectedMain: observation.Main, HostID: host, Kind: "fold", Nonce: nonce, Observation: observation.Operation, PreviousEvent: state.Digest(eventRaw), ProfileReference: e.ProfileReference, ProfileSHA256: e.Configuration.Digest(), ProjectID: row.Formation.ProjectID, Schema: "kukunochi.bough-intent.v1"}
	ref, err := e.intentReference(i)
	if err != nil {
		return result, err
	}

	result.Record, result.Primary = referenceText(ref), i.Candidate
	if err = e.begin(ctx, row, i, ref); err != nil {
		result.State = "HELD"
		return result, errors.Join(ErrFoldHeld, err)
	}
	current, err := e.loadCurrent(ctx, row.Key, ref)
	if err != nil {
		result.State = "HELD"
		return result, errors.Join(ErrFoldHeld, err)
	}
	return e.drive(ctx, current, ref, composed, &checks)
}

func (e Engine) begin(ctx context.Context, row boughpublic.Live, i boughpublic.Intent, ref state.Reference) (err error) {
	lease, err := e.Locks.Publication(ctx)
	if err != nil || lease == nil {
		return errors.Join(errors.New("publication serialization unavailable"), err)
	}
	defer func() { err = errors.Join(err, lease.Close()) }()
	fresh, err := e.snapshot(ctx)
	if err != nil {
		return err
	}
	current, err := selected(fresh, row.Key)
	if err != nil || current.Intent != row.Intent || !reflect.DeepEqual(current.Event, row.Event) || !reflect.DeepEqual(current.Formation, row.Formation) || !reflect.DeepEqual(current.Wall, row.Wall) {
		return errors.Join(errors.New("selected generation changed during qualification"), err)
	}

	if _, err = e.Admission.Recheck(ctx, e.Configuration, fresh, current, i, "begin"); err != nil {
		return err
	}
	_, actual, err := boughpublic.Begin(e.Roots, lease, fresh, i, nil, nil)
	if err == nil && actual != referenceText(ref) {
		return errors.New("canonical store returned a different original intent")
	}
	return err
}

func (e Engine) check(ctx context.Context, row boughpublic.Live, main, bough string) (composed *Composition, run kukulocal.BoughCheckRun, err error) {
	composed, err = Compose(ctx, ComposeRequest{Repository: e.Configuration.View().Roots.Repository, ScratchRoot: e.ScratchRoot, scratchOwner: e.scratchOwner, Base: row.Event.Base, Main: main, Bough: bough})
	if err != nil {
		return nil, run, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, composed.Close())
			composed = nil
		}
	}()
	bases := make([]*bundle.PortableTree, 0, 3)
	for _, id := range []string{row.Event.Base, main, bough} {
		base, buildErr := bundle.BuildPortable(ctx, filepath.Join(e.Configuration.View().Roots.Repository, ".git"), id, 0)
		if buildErr != nil {
			return composed, run, buildErr
		}
		bases = append(bases, base)
	}
	identity := kukulocal.BoughCheckTree{Commit: composed.Candidate(), Tree: composed.Tree(), ManifestSHA256: composed.Portable().Digest()}
	request := kukulocal.BoughCheckRequest{Bases: bases, Candidate: composed.Portable(), Expected: identity, WallSets: [][]string{append([]string(nil), row.Wall.Checks...), {e.Configuration.View().Qualification.FullCheckSet}}}
	runner := e.Checks
	if runner == nil {
		runner = kukulocal.RunBoughChecks
	}
	run, err = runner(ctx, e.Configuration, request, e.Streams)
	if err != nil {
		return composed, run, err
	}
	var expectedBases []kukulocal.BoughCheckTree
	seen := make(map[kukulocal.BoughCheckTree]bool)
	for _, base := range bases {
		id := kukulocal.BoughCheckTree{Commit: base.Commit(), Tree: base.Tree(), ManifestSHA256: base.Digest()}
		if !seen[id] {
			expectedBases = append(expectedBases, id)
			seen[id] = true
		}
	}
	if run.Candidate != identity || run.ProfileSHA256 != e.Configuration.Digest() || run.CheckProfileSHA256 != row.Formation.QualificationPolicySHA256 || !reflect.DeepEqual(run.Bases, expectedBases) {
		return composed, run, errors.New("fresh check evidence differs from the exact candidate, bases or frozen policy")
	}
	if err = receipt.ValidateLocalChecks(run.Specs, run.Results); err != nil {
		return composed, run, err
	}
	for _, result := range run.Results {
		if result.Reuse != nil {
			return composed, run, errors.New("fold requires fresh check execution")
		}
	}
	err = composed.Verify(ctx)
	return composed, run, err
}

func phaseAttachments(native, qualification []byte, outcome *PhaseOutcome) []boughpublic.Attachment {
	proofs := []boughpublic.Attachment{}
	for _, p := range []boughpublic.Attachment{{Kind: "native", Bytes: native}, {Kind: "qualification", Bytes: qualification}} {
		if len(p.Bytes) > 0 {
			proofs = append(proofs, p)
		}
	}
	if outcome != nil {
		for _, p := range []boughpublic.Attachment{{Kind: "apply", Bytes: outcome.Apply}, {Kind: "release", Bytes: outcome.Release}} {
			if len(p.Bytes) > 0 {
				proofs = append(proofs, p)
			}
		}
	}
	sort.Slice(proofs, func(i, j int) bool { return proofs[i].Kind < proofs[j].Kind })
	return proofs
}

func (e Engine) advance(ctx context.Context, current RetainedFold, ref state.Reference, phase string, proofs []boughpublic.Attachment) (next RetainedFold, err error) {
	lease, err := e.Locks.Publication(ctx)
	if err != nil || lease == nil {
		return next, errors.Join(errors.New("publication serialization unavailable"), err)
	}
	defer func() { err = errors.Join(err, lease.Close()) }()
	s, err := e.snapshot(ctx)
	if err != nil {
		return next, err
	}
	row, err := selected(s, current.Live.Key)
	if err != nil || row.Intent != current.Live.Intent || !reflect.DeepEqual(row.Event, current.Live.Event) {
		return next, errors.Join(errors.New("original operation or event changed before publication"), err)
	}
	if phase != "hold" {
		if _, err = e.Admission.Recheck(ctx, e.Configuration, s, row, row.Intent, phase); err != nil {
			return next, err
		}
	}
	u := boughpublic.PhaseUpdate{Phase: phase, Epoch: row.Event.Epoch, Base: row.Event.Base, Head: row.Event.Head, Proofs: proofs}
	if phase == "successor_proven" {
		if u.Epoch == ^uint64(0) {
			return next, errors.New("successor epoch overflow")
		}
		u.Epoch++
		u.Base, u.Head = row.Intent.Candidate, row.Intent.Candidate
	}
	if err = boughpublic.Advance(e.Roots, lease, s, row.Key, ref.SHA256, u); err != nil {
		return next, err
	}
	return e.loadCurrent(ctx, row.Key, ref)
}

func (e Engine) hold(ctx context.Context, current RetainedFold, ref state.Reference) {
	if current.Live.Event.Phase == "hold" || current.Live.Event.Phase == "complete" {
		return
	}

	bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_, _ = e.advance(bounded, current, ref, "hold", nil)
}
