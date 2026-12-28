package kukufold

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/prismyard/kukunochi/internal/kukutrain/journal"
	"os"
	"path/filepath"
	"reflect"
	"sync"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/generationlock"
	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukusetup"
	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

// publicationLeaseWait bounds how long a publication interval waits for the
// repository's generation lease while another cooperating writer holds it.
var publicationLeaseWait = generationlock.RepositoryWait

// RuntimeLocks retains the original ID handle across checks, and takes only
// the existing receipt generation lock for each short publication interval.
// Neither path initializes a directory, record or lock file.
type RuntimeLocks struct {
	mu         sync.Mutex
	roots      boughpublic.Roots
	receipts   string
	operations map[boughpublic.Generation]*runtimeOwnedLease
}

func NewRuntimeLocks(configuration settings.Configuration, roots boughpublic.Roots) (*RuntimeLocks, error) {
	d := configuration.View()
	if !state.Hex(configuration.Digest(), 64) || d.Policy != "wild" || d.Mode() != settings.LandingLocal || roots.State != d.Roots.State || roots.Boughs != d.Roots.Boughs || d.RepositoryIdentity == nil {
		return nil, errors.New("exact public configuration and roots required for fold locks")
	}
	raw, err := state.Encode(*d.RepositoryIdentity)
	if err != nil || roots.RepositorySHA256 != state.Digest(raw) {
		return nil, errors.New("fold lock repository identity differs")
	}
	return &RuntimeLocks{roots: roots, receipts: d.Roots.Receipts, operations: make(map[boughpublic.Generation]*runtimeOwnedLease)}, nil
}
func (l *RuntimeLocks) Publication(ctx context.Context) (Lease, error) {
	if l == nil || ctx == nil {
		return nil, errors.New("publication lock and context required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	lease, err := generationlock.AcquireExistingWithin(ctx, l.receipts, publicationLeaseWait, generationlock.RepositoryPoll, nil)
	if errors.Is(err, generationlock.ErrHeld) {
		return nil, fmt.Errorf("the repository generation lease stayed held; this interval published nothing, fold again when its holder has finished: %w", err)
	}
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(err, lease.Close())
	}
	if err = journal.CheckPublication(lease, l.receipts); err != nil {
		return nil, errors.Join(err, lease.Close())
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, operation := range l.operations {
		if err := operation.held.Recheck(); err != nil {
			return nil, errors.Join(err, lease.Close())
		}
	}
	return lease, nil
}
func (l *RuntimeLocks) Operation(ctx context.Context, key boughpublic.Generation) (Lease, error) {
	if l == nil || ctx == nil {
		return nil, errors.New("operation lock and context required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	lease, err := boughpublic.AcquireOperation(l.roots, key)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(err, lease.Close())
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, exists := l.operations[key]; exists {
		return nil, errors.Join(errors.New("generation already has an operation lease"), lease.Close())
	}
	owned := &runtimeOwnedLease{owner: l, key: key, held: lease}
	l.operations[key] = owned
	return owned, nil
}

type runtimeOwnedLease struct {
	owner *RuntimeLocks
	key   boughpublic.Generation
	held  *boughpublic.OperationLease
	once  sync.Once
	err   error
}

func (l *runtimeOwnedLease) Recheck() error {
	if l == nil || l.held == nil {
		return errors.New("fold operation lease absent")
	}
	return l.held.Recheck()
}
func (l *runtimeOwnedLease) Close() error {
	if l == nil {
		return nil
	}
	l.once.Do(func() {
		l.owner.mu.Lock()
		defer l.owner.mu.Unlock()
		delete(l.owner.operations, l.key)
		l.err = l.held.Close()
	})
	return l.err
}
func (l *RuntimeLocks) recheck(key boughpublic.Generation) error {
	if l == nil {
		return errors.New("fold operation lock owner absent")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	held := l.operations[key]
	if held == nil {
		return errors.New("exact generation operation lease is not held")
	}
	return held.held.Recheck()
}

// RuntimeAdmission adapts one source-owned observation lifetime to the frozen
// fold port. It never accepts a caller-provided approval or read callback.
type RuntimeAdmission struct {
	observation *kukulocal.PublicBoughObservation
}

func NewRuntimeAdmission(observation *kukulocal.PublicBoughObservation) (*RuntimeAdmission, error) {
	if observation == nil {
		return nil, errors.New("public observation owner required")
	}
	return &RuntimeAdmission{observation: observation}, nil
}
func (a *RuntimeAdmission) Capture(ctx context.Context, cfg settings.Configuration, s boughpublic.Snapshot, row boughpublic.Live) (Observation, error) {
	if a == nil || a.observation == nil || a.observation.ConfigurationSHA256() != cfg.Digest() {
		return Observation{}, errors.New("fold observation configuration differs")
	}
	o, err := a.observation.Capture(ctx, s, row)
	return Observation{Operation: o.Operation, Main: o.Main, Bough: o.Head}, err
}
func (a *RuntimeAdmission) Recheck(ctx context.Context, cfg settings.Configuration, s boughpublic.Snapshot, row boughpublic.Live, i boughpublic.Intent, phase string) (bool, error) {
	if a == nil || a.observation == nil || a.observation.ConfigurationSHA256() != cfg.Digest() {
		return false, errors.New("fold recheck configuration differs")
	}
	return a.observation.Recheck(ctx, s, row, i, phase)
}

var (
	ErrRuntimeNetwork     = errors.New("public fold requires the D/T2 ordered apply and RELEASE owner")
	ErrRuntimeSuccessor   = errors.New("public fold successor lifecycle owner unavailable")
	ErrRuntimeIntegration = errors.New("exact prior fold integration evidence unavailable")

	// These describe the primary move for diagnostics only. Neither proves
	// completion or permits the Bough to advance.
	ErrPrimaryMoveUncertain = errors.New("the primary bookmark may already have moved, but Kuku could not verify completion")
	ErrPrimaryReceiptHeld   = errors.New("history confirms the primary bookmark moved, but the fold lacks an APPLIED receipt")
)

type runtimePrepared struct {
	binding       PhaseBinding
	prepared      land.Prepared
	native        land.NonProjectingRequest
	qualification []byte
	backend       *land.PublicBoughBackend
	successor     []byte
}

// RuntimeTransitions composes the existing sealed fold preparation with the
// actual non-projecting native transaction. It does not invent a network,
// successor or already-integrated receipt vocabulary. Missing owner joins
// refuse before preparation/effect, retaining the original public request.
type RuntimeTransitions struct {
	mu            sync.Mutex
	configuration settings.Configuration
	roots         boughpublic.Roots
	duties        boughpublic.DutyVerifier
	observation   *kukulocal.PublicBoughObservation
	locks         *RuntimeLocks
	store         *receipt.Store
	attachments   *land.PublicBoughAttachments
	prepared      map[string]runtimePrepared
	attempted     map[string]bool
	process       *runtimeOffProcess
}

func NewRuntimeTransitions(cfg settings.Configuration, roots boughpublic.Roots, duties boughpublic.DutyVerifier, observation *kukulocal.PublicBoughObservation, locks *RuntimeLocks, store *receipt.Store) (*RuntimeTransitions, error) {
	if observation == nil || observation.ConfigurationSHA256() != cfg.Digest() || locks == nil || locks.roots != roots || store == nil || store.Root() != cfg.View().Roots.Receipts || duties == nil {
		return nil, errors.New("concrete observation, locks, receipt store and independent duties required")
	}
	attachments, err := land.NewPublicBoughAttachments(roots, duties)
	if err != nil {
		return nil, err
	}
	r := &RuntimeTransitions{configuration: cfg, roots: roots, duties: duties, observation: observation, locks: locks, store: store, attachments: attachments, prepared: make(map[string]runtimePrepared), attempted: make(map[string]bool)}
	if life := observation.NativeExecution(); life != nil {
		r.process = &runtimeOffProcess{life: life, observation: observation, store: store, repository: cfg.View().Roots.Repository, returned: map[string]runtimeOffResult{}}
	}
	return r, nil
}
func (r *RuntimeTransitions) binding(ctx context.Context, b PhaseBinding) error {
	if r == nil || ctx == nil {
		return errors.New("fold native runtime unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := state.Encode(b.Intent)
	if err != nil || state.Digest(raw) != b.IntentSHA256 || b.Intent.Kind != "fold" || b.Intent.ProfileSHA256 != r.configuration.Digest() {
		return errors.New("native phase differs from exact canonical original fold")
	}
	if err = r.locks.recheck(b.Intent.Bough); err != nil {
		return err
	}
	if b.Phase != "primary" && b.Phase != "successor" {
		return ErrRuntimeSuccessor
	}
	if b.Network || r.configuration.View().StonesMode() != settings.StonesOff {
		return ErrRuntimeNetwork
	}
	if r.process == nil {
		return qualification.ErrOffDescendantContainmentUnavailable
	}
	if err := r.originalProfile(b.Intent); err != nil {
		return err
	}
	_, err = r.observation.Context(ctx)
	return err
}
func (r *RuntimeTransitions) current(ctx context.Context, b PhaseBinding) (RetainedFold, error) {
	s, f := boughpublic.ReadSnapshot(ctx, r.roots, r.duties)
	if f != nil {
		return RetainedFold{}, f
	}
	row, origin, f := boughpublic.ReadRetainedOperation(ctx, r.roots, s, b.Intent.Bough, b.IntentSHA256)
	if f != nil {
		return RetainedFold{}, f
	}
	if row.Intent != b.Intent {
		return RetainedFold{}, errors.New("native original intent differs from retained custody")
	}
	return RetainedFold{Live: row, Origin: origin}, nil
}
func (r *RuntimeTransitions) backend(ctx context.Context, row boughpublic.Live) (*land.PublicBoughBackend, error) {
	o, err := r.observation.NativeObserver(ctx, row)
	if err != nil {
		return nil, err
	}
	if r.process == nil {
		return nil, qualification.ErrOffDescendantContainmentUnavailable
	}
	reader, ok := o.Reader.(jj.Reader)
	if !ok {
		return nil, errors.New("concrete native reader unavailable")
	}
	o.Reader, err = land.NewPublicBoughReadPort(reader, r.process)
	if err != nil {
		return nil, err
	}
	d := r.configuration.View()
	policy := receipt.ValidationPolicy{ReceiptRoot: d.Roots.Receipts, RepositoryRoot: d.Roots.Repository, PrimaryReference: d.Lines().Primary, HistoricalMain: d.HistoricalMain}
	return land.NewPublicBoughBackend(ctx, o, r.store, policy, r.attachments)
}
func (r *RuntimeTransitions) transaction(backend *land.PublicBoughBackend) land.Transaction {
	d := r.configuration.View()
	return land.Transaction{Backend: backend, Store: r.store, Policy: receipt.ValidationPolicy{ReceiptRoot: d.Roots.Receipts, RepositoryRoot: d.Roots.Repository, PrimaryReference: d.Lines().Primary, HistoricalMain: d.HistoricalMain}, Mode: land.PreserveWorkspacesMode, Node: "kuku-public-fold"}
}

func (r *RuntimeTransitions) Prepare(ctx context.Context, b PhaseBinding, composition *Composition, checks *kukulocal.BoughCheckRun) (Preparation, error) {
	if err := r.binding(ctx, b); err != nil {
		return Preparation{}, err
	}
	if b.Phase == "successor" {
		return r.prepareSuccessor(ctx, b)
	}
	var err error
	ctx, err = r.observation.Context(ctx)
	if err != nil {
		return Preparation{}, err
	}
	return r.preparePrimary(ctx, b, composition, checks)
}
func (r *RuntimeTransitions) preparePrimary(ctx context.Context, b PhaseBinding, composition *Composition, checks *kukulocal.BoughCheckRun) (Preparation, error) {
	r.mu.Lock()
	if previous, ok := r.prepared[b.IntentSHA256]; ok {
		r.mu.Unlock()
		if previous.binding != b {
			return Preparation{}, errors.New("prepared native phase binding changed")
		}
		return Preparation{Binding: b, Native: previous.native.Bytes(), Qualification: append([]byte(nil), previous.qualification...)}, nil
	}
	if r.attempted[b.IntentSHA256] {
		r.mu.Unlock()
		return Preparation{}, errors.New("original native preparation was uncertain; no replacement preparation is permitted")
	}
	r.attempted[b.IntentSHA256] = true
	r.mu.Unlock()
	if composition == nil || checks == nil || checks.ProfileSHA256 != r.configuration.Digest() || checks.Candidate.Commit != b.Intent.Candidate || checks.Candidate.Tree != b.Intent.CheckedTree || checks.Candidate.ManifestSHA256 != composition.Portable().Digest() {
		return Preparation{}, errors.New("exact fresh checked composition required")
	}
	if err := composition.Verify(ctx); err != nil {
		return Preparation{}, err
	}
	if err := receipt.ValidateLocalChecks(checks.Specs, checks.Results); err != nil {
		return Preparation{}, err
	}
	current, err := r.current(ctx, b)
	if err != nil {
		return Preparation{}, err
	}
	ref := state.Reference{Path: filepath.Join(r.roots.Boughs, "public-v1", "requests", b.IntentSHA256+".json"), SHA256: b.IntentSHA256}
	d := r.configuration.View()
	bases := make([]*bundle.PortableTree, 0, 3)
	for _, id := range []string{current.Live.Event.Base, b.Intent.ExpectedMain, b.Intent.ExpectedBough} {
		tree, err := bundle.BuildPortable(ctx, filepath.Join(d.Roots.Repository, ".git"), id, 0)
		if err != nil {
			return Preparation{}, err
		}
		bases = append(bases, tree)
	}
	request := kukulocal.BoughCheckRequest{Bases: bases, Candidate: composition.Portable(), Expected: checks.Candidate, WallSets: [][]string{append([]string(nil), current.Live.Wall.Checks...), {d.Qualification.FullCheckSet}}}
	if err := kukulocal.ValidatePublicBoughChecks(ctx, r.configuration, request, *checks); err != nil {
		return Preparation{}, err
	}
	input := land.FoldPreparation{Roots: r.roots, Duties: r.duties, Record: ref, Generation: b.Intent.Bough, Repository: d.Roots.Repository, ObjectSource: composition.GitDirectory(), Main: b.Intent.ExpectedMain, Bough: b.Intent.ExpectedBough, Candidate: composition.Portable(), CheckedCommit: checks.Candidate.Commit, CheckedTree: checks.Candidate.Tree, CheckedManifestSHA256: checks.Candidate.ManifestSHA256, ProfileSHA256: r.configuration.Digest(), CheckPolicySHA256: checks.CheckProfileSHA256, Specs: checks.Specs, Results: checks.Results, OmissionsStatus: checks.OmissionsStatus, ChecksOmitted: checks.ChecksOmitted}
	if current.Live.Event.Phase == "hold" {
		input.HeldOrigin = &current.Origin
	}
	fold, err := land.PrepareFold(ctx, input)
	if err != nil {
		return Preparation{}, err
	}
	backend, err := r.backend(ctx, current.Live)
	if err != nil {
		return Preparation{}, err
	}
	if d.JJGuards == nil || d.JJGuards.Git == nil {
		return Preparation{}, errors.New("pinned native Git is unavailable")
	}
	if err = backend.MaterializeFold(ctx, fold, land.PublicBoughGitTool{Path: d.JJGuards.Git.Path, SHA256: d.JJGuards.Git.SHA256}); err != nil {
		return Preparation{}, err
	}
	prepared, native, qualification, err := backend.PrepareFold(ctx, fold)
	if err != nil {
		return Preparation{}, err
	}
	p := runtimePrepared{binding: b, prepared: prepared, native: native, qualification: append([]byte(nil), qualification...), backend: backend}
	r.mu.Lock()
	defer r.mu.Unlock()
	if previous, ok := r.prepared[b.IntentSHA256]; ok {
		if previous.binding != b || !reflect.DeepEqual(previous.native.Bytes(), native.Bytes()) || !reflect.DeepEqual(previous.qualification, qualification) {
			return Preparation{}, errors.New("native preparation cannot replace its original identity")
		}
		p = previous
	} else {
		r.prepared[b.IntentSHA256] = p
	}
	return Preparation{Binding: b, Native: p.native.Bytes(), Qualification: append([]byte(nil), p.qualification...)}, nil
}
func (r *RuntimeTransitions) Execute(ctx context.Context, p Preparation) (PhaseOutcome, error) {
	if err := r.binding(ctx, p.Binding); err != nil {
		return PhaseOutcome{}, err
	}
	if p.Binding.Phase == "successor" {
		return r.executeSuccessor(ctx, p)
	}
	var contextErr error
	ctx, contextErr = r.observation.Context(ctx)
	if contextErr != nil {
		return PhaseOutcome{}, contextErr
	}
	r.mu.Lock()
	retained, ok := r.prepared[p.Binding.IntentSHA256]
	r.mu.Unlock()
	if !ok || retained.binding != p.Binding || !reflect.DeepEqual(retained.native.Bytes(), p.Native) || !reflect.DeepEqual(retained.qualification, p.Qualification) {
		return PhaseOutcome{}, errors.New("exact process-local native preparation unavailable; recover the retained original")
	}
	tx := r.transaction(retained.backend)
	tx.Native = &retained.native
	result, err := tx.Run(ctx, retained.prepared)
	if err = primaryExecutionError(result, err); err != nil {
		return PhaseOutcome{}, err
	}
	return r.recoverPrimary(ctx, p.Binding, retained.backend, p.Native)
}

func primaryExecutionError(result land.TransactionResult, err error) error {
	if result.State == receipt.NonProjectingApplied {
		return err
	}
	if err == nil {
		err = errors.New("native transaction did not establish exact APPLIED outcome")
	}

	if result.MutationTried {
		return errors.Join(ErrPrimaryMoveUncertain, err)
	}
	return err
}

func (r *RuntimeTransitions) Integrated(ctx context.Context, b PhaseBinding, checks kukulocal.BoughCheckRun) (Preparation, PhaseOutcome, error) {
	if err := r.binding(ctx, b); err != nil {
		return Preparation{}, PhaseOutcome{}, err
	}

	return Preparation{}, PhaseOutcome{}, errors.Join(ErrRuntimeIntegration, errors.New("this original no-tree intent has no retained exact primary integration; content equality cannot establish application"))
}

// IntegratedRecord recognizes only an already completed exact fold. It does
// not publish a second operation or manufacture primary proof from content.
func (r *RuntimeTransitions) IntegratedRecord(ctx context.Context, row boughpublic.Live, main string, checks kukulocal.BoughCheckRun) (state.Reference, error) {
	if r == nil || row.Intent.Kind != "fold" || row.Event.Phase != "complete" || row.Event.Head != main || row.Event.Base != main || row.Intent.Candidate != main || checks.ProfileSHA256 != r.configuration.Digest() || checks.Candidate.Commit != main || checks.Candidate.Tree != row.Intent.CheckedTree {
		return state.Reference{}, errors.Join(ErrRuntimeIntegration, errors.New("no retained completed exact fold for the captured main and Bough; refusing before reservation"))
	}
	if err := receipt.ValidateLocalChecks(checks.Specs, checks.Results); err != nil {
		return state.Reference{}, err
	}
	if err := r.VerifyRetainedFold(ctx, RetainedFold{Live: row, Origin: row.Event}); err != nil {
		return state.Reference{}, err
	}
	snapshot, fault := boughpublic.ReadSnapshot(ctx, r.roots, r.duties)
	if fault != nil {
		return state.Reference{}, fault
	}
	current, err := selected(snapshot, row.Key)
	if err != nil || !reflect.DeepEqual(current, row) {
		return state.Reference{}, errors.Join(errors.New("completed integration changed during checks"), err)
	}
	observed, err := r.observation.Capture(ctx, snapshot, row)
	if err != nil || observed.Main != main || observed.Head != main {
		return state.Reference{}, errors.Join(errors.New("completed integration is not the captured current main and Bough"), err)
	}
	raw, err := state.Encode(row.Intent)
	if err != nil {
		return state.Reference{}, err
	}
	return state.Reference{Path: filepath.Join(r.roots.Boughs, "public-v1", "requests", state.Digest(raw)+".json"), SHA256: state.Digest(raw)}, nil
}
func (r *RuntimeTransitions) Recover(ctx context.Context, b PhaseBinding, current RetainedFold) (PhaseOutcome, error) {
	if err := r.binding(ctx, b); err != nil {
		return PhaseOutcome{}, err
	}
	if b.Phase == "successor" {
		return r.recoverSuccessor(ctx, b, current)
	}
	var contextErr error
	ctx, contextErr = r.observation.Context(ctx)
	if contextErr != nil {
		return PhaseOutcome{}, contextErr
	}
	if current.Live.Intent != b.Intent {
		return PhaseOutcome{}, errors.New("retained native recovery selected another original intent")
	}
	native, err := r.attachments.NativeRequest(ctx, b.Intent.Bough, b.IntentSHA256, b.Phase)
	if err != nil {
		return PhaseOutcome{}, err
	}
	backend, err := r.backend(ctx, current.Live)
	if err != nil {
		return PhaseOutcome{}, err
	}
	return r.recoverPrimary(ctx, b, backend, native)
}
func (r *RuntimeTransitions) recoverPrimary(ctx context.Context, b PhaseBinding, backend *land.PublicBoughBackend, native []byte) (PhaseOutcome, error) {
	request, err := receipt.DecodeNativeRequest(native)
	if err != nil || request.PublicIntentSHA256 != b.IntentSHA256 || request.Phase != b.Phase {
		return PhaseOutcome{}, errors.New("retained native request correlation differs")
	}
	id := receipt.NativeTransactionID(b.IntentSHA256, b.Phase)
	release, err := r.store.Acquire(ctx)
	if err != nil {
		return PhaseOutcome{}, err
	}
	raw, err := r.store.ReadRecord(id + ".intent.json")
	err = errors.Join(err, release())
	if err != nil {
		return PhaseOutcome{}, err
	}
	ref := state.Reference{Path: filepath.Join(r.store.Root(), id+".intent.json"), SHA256: state.Digest(raw)}
	proof, err := r.transaction(backend).VerifyRetainedNonProjecting(ctx, native, ref)
	if err = primaryRecoveryError(proof, err); err != nil {
		return PhaseOutcome{}, err
	}
	var terminalRef string
	if proof.Terminal.Path != "" && state.Hex(proof.Terminal.SHA256, 64) {
		terminalRef = referenceText(proof.Terminal)
	}
	return PhaseOutcome{Binding: b, Proven: true, Native: append([]byte(nil), native...), Receipt: terminalRef}, nil
}

func primaryRecoveryError(proof land.NativeRecovery, err error) error {
	if err == nil && proof.State == "PROVEN_EFFECT_RETAINED_HOLD" {
		return fmt.Errorf("%w (terminal state %s, transaction %s)", ErrPrimaryReceiptHeld, proof.TerminalState, proof.TransactionID)
	}
	if err != nil || proof.State != receipt.NonProjectingApplied || proof.TerminalState != receipt.NonProjectingApplied {
		return errors.Join(errors.New("original native receipt and full effect chronology are not APPLIED"), err)
	}
	return nil
}

func (r *RuntimeTransitions) PrimaryReceipt(ctx context.Context, _ boughpublic.Live, ref state.Reference) string {
	if r == nil || r.store == nil || !state.Hex(ref.SHA256, 64) {
		return ""
	}
	id := receipt.NativeTransactionID(ref.SHA256, "primary")
	if id == "" {
		return ""
	}
	release, err := r.store.Acquire(ctx)
	if err != nil {
		return ""
	}
	raw, readErr := r.store.ReadRecord(id + ".terminal.json")
	closeErr := release()
	if readErr != nil || closeErr != nil || len(raw) == 0 {
		return ""
	}
	return referenceText(state.Reference{Path: filepath.Join(r.store.Root(), id+".terminal.json"), SHA256: state.Digest(raw)})
}

func (r *RuntimeTransitions) VerifyRetainedFold(ctx context.Context, current RetainedFold) error {
	if r == nil || ctx == nil {
		return errors.New("retained fold owner unavailable")
	}
	i := current.Live.Intent
	raw, err := state.Encode(i)
	if err != nil || i.Kind != "fold" || i.Bough != current.Live.Key || i.ProjectID != current.Live.Formation.ProjectID || i.ProfileSHA256 != r.configuration.Digest() || current.Live.Event.IntentSHA256 != state.Digest(raw) {
		return errors.New("retained fold exact original identity differs")
	}
	if err := r.locks.recheck(i.Bough); err != nil {
		return err
	}
	if r.configuration.View().StonesMode() != settings.StonesOff {
		return ErrRuntimeNetwork
	}
	if err := r.originalProfile(i); err != nil {
		return err
	}
	if r.process == nil {
		return qualification.ErrOffDescendantContainmentUnavailable
	}
	ctx, err = r.observation.Context(ctx)
	if err != nil {
		return err
	}
	if current.Origin.Phase == "reserved" {
		return nil
	}
	native, err := r.attachments.NativeRequest(ctx, i.Bough, state.Digest(raw), "primary")
	if err != nil {
		return err
	}
	backend, err := r.backend(ctx, current.Live)
	if err != nil {
		return err
	}
	if _, err = r.recoverPrimary(ctx, PhaseBinding{Intent: i, IntentSHA256: state.Digest(raw), Phase: "primary", Network: false}, backend, native); err != nil {
		return err
	}
	if current.Origin.Phase == "successor_initiated" || current.Origin.Phase == "successor_proven" || current.Origin.Phase == "complete" {
		_, err := r.recoverSuccessor(ctx, PhaseBinding{Intent: i, IntentSHA256: state.Digest(raw), Phase: "successor"}, current)
		return err
	}

	return nil
}

func (r *RuntimeTransitions) originalProfile(i boughpublic.Intent) error {
	ref, err := state.ParseReference(i.ProfileReference)
	if err != nil || ref.SHA256 != r.configuration.Digest() {
		return errors.Join(err, errors.New("original native profile binding differs"))
	}
	profile, err := settings.Load(ref)
	if err != nil || profile.Digest() != r.configuration.Digest() {
		return errors.Join(err, errors.New("original native profile custody is missing or changed"))
	}
	return nil
}

// OpenRuntime is the sole product composition. Its closer owns all acquired
// lifetimes and is idempotent; callers close it before reporting success.
func OpenRuntime(ctx context.Context, cfg settings.Configuration, roots boughpublic.Roots) (engine Engine, closeRuntime func() error, err error) {
	var observation *kukulocal.PublicBoughObservation
	var store *receipt.Store
	var scratch *foldScratch
	var once sync.Once
	var closeErr error
	closeRuntime = func() error {
		once.Do(func() {
			if scratch != nil {
				closeErr = errors.Join(closeErr, scratch.Close())
			}
			if observation != nil {
				closeErr = errors.Join(closeErr, observation.Close())
			}
			if store != nil {
				closeErr = errors.Join(closeErr, store.Close())
			}
		})
		return closeErr
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, closeRuntime())
		}
	}()
	if ctx == nil || cfg.View().StonesMode() != settings.StonesOff {
		return engine, closeRuntime, ErrRuntimeNetwork
	}
	locks, err := NewRuntimeLocks(cfg, roots)
	if err != nil {
		return engine, closeRuntime, err
	}
	duties := kukusetup.NewOFFDutyVerifier(cfg)
	if _, fault := boughpublic.ReadSnapshot(ctx, roots, duties); fault != nil {
		return engine, closeRuntime, fault
	}
	store, err = receipt.OpenExistingStore(cfg.View().Roots.Receipts)
	if err != nil {
		return engine, closeRuntime, err
	}
	observation, err = kukulocal.NewPublicBoughObservation(ctx, cfg, roots, duties)
	if err != nil {
		return engine, closeRuntime, err
	}
	admission, err := NewRuntimeAdmission(observation)
	if err != nil {
		return engine, closeRuntime, err
	}
	native, err := NewRuntimeTransitions(cfg, roots, duties, observation, locks, store)
	if err != nil {
		return engine, closeRuntime, err
	}
	scratch, err = openFoldScratch("/tmp")
	if err != nil {
		return engine, closeRuntime, err
	}
	engine = Engine{Configuration: cfg, Roots: roots, Duties: duties, Locks: locks, Admission: admission, Native: native, History: CanonicalFoldHistory{Verifier: native}, Checks: kukulocal.RunPublicBoughChecks, ScratchRoot: scratch.Path(), scratchOwner: scratch}
	return engine, closeRuntime, nil
}

type runtimeOffResult struct {
	spec  helpers.ProcessSpec
	proof qualification.OffNativeResult
}
type runtimeOffProcess struct {
	mu          sync.Mutex
	life        *qualification.OffNative
	observation *kukulocal.PublicBoughObservation
	store       *receipt.Store
	repository  string
	returned    map[string]runtimeOffResult
}

func runtimeProcessSpec(r land.PublicBoughProcessRequest) helpers.ProcessSpec {
	return helpers.ProcessSpec{Path: r.Executable, Args: append([]string(nil), r.Args...), Env: append([]string(nil), r.Env...), Dir: r.Dir, Stdin: append([]byte(nil), r.Stdin...), ExtraFiles: append([]*os.File(nil), r.ExtraFiles...), OutputLimit: r.OutputLimit}
}

// Verify consumes the exact OFF invocation seal, including descendant teardown.
func (p *runtimeOffProcess) OwnsContainedCheckOutputs() bool { return p.life != nil }
func (p *runtimeOffProcess) Run(ctx context.Context, request land.PublicBoughProcessRequest) (land.PublicBoughProcessResult, error) {
	var err error
	ctx, err = p.ProcessContext(ctx, request)
	if err != nil {
		return land.PublicBoughProcessResult{}, err
	}
	spec := runtimeProcessSpec(request)
	proof := p.life.Run(ctx, spec)
	p.mu.Lock()
	p.returned[request.InvocationSHA256] = runtimeOffResult{spec: spec, proof: proof}
	p.mu.Unlock()
	r := proof.Result
	return land.PublicBoughProcessResult{Stdout: r.Stdout, Stderr: r.Stderr, Exit: r.Exit}, r.Err
}
func (p *runtimeOffProcess) ProcessContext(ctx context.Context, request land.PublicBoughProcessRequest) (context.Context, error) {
	var err error
	if len(request.ExtraFiles) > 0 {
		ctx, err = p.observation.MutationContext(ctx, p.store)
	} else if request.Dir != p.repository {
		ctx, err = p.life.CheckContext(ctx, request.Dir)
	} else {
		ctx, err = p.life.Context(ctx)
	}
	if err != nil {
		return nil, err
	}
	return ctx, nil
}
func (p *runtimeOffProcess) Verify(request land.PublicBoughProcessRequest, result land.PublicBoughProcessResult) error {
	p.mu.Lock()
	retained, ok := p.returned[request.InvocationSHA256]
	delete(p.returned, request.InvocationSHA256)
	p.mu.Unlock()
	if !ok || !reflect.DeepEqual(retained.spec, runtimeProcessSpec(request)) || !bytes.Equal(result.Stdout, retained.proof.Result.Stdout) || !bytes.Equal(result.Stderr, retained.proof.Result.Stderr) || result.Exit != retained.proof.Result.Exit {
		return errors.New("native OFF invocation/result seal differs")
	}
	return p.life.Verify(retained.spec, retained.proof)
}

var _ Locks = (*RuntimeLocks)(nil)
var _ Admission = (*RuntimeAdmission)(nil)
var _ Transitions = (*RuntimeTransitions)(nil)
var _ RetainedFoldVerifier = (*RuntimeTransitions)(nil)
