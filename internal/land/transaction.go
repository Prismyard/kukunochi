package land

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/timing"
	"github.com/prismyard/kukunochi/internal/transition"
	"github.com/prismyard/kukunochi/internal/zshcompat"
)

// TransactionBackend is the closed effect boundary. Fresh must sample one
// operation-pinned view; Recheck checks the captured governed scope and retained
// configuration binding, accepting only unrelated operation-log movement.
type TransactionBackend interface {
	Fresh(context.Context, Prepared) (TransactionSnapshot, error)
	TerminalSnapshot(context.Context, Prepared) (TransactionSnapshot, error)
	Recheck(context.Context, string) error
	CompareDefault(context.Context, string) error
	Check(context.Context, string) (CheckResult, error)
	CallerClean(context.Context, Prepared) error
	VerifyCandidate(context.Context, Prepared) error
	MoveTrunk(context.Context, string, string) error
	ProjectDefault(context.Context, string, string) error
	CommitFacts(context.Context, string) (TransactionCommit, error)
	IntegratedCommits(context.Context, string, string) ([]IntegratedCommit, error)
}

// transactionProgress is an optional observer supplied by the job adapter.
// Pre-intent persistence may refuse before any intent/effect. Later failures
// never replace the transaction's own outcome or interrupt receipt custody.
type transactionProgress interface {
	Progress(context.Context, string, string) error
}

// transactionTerminalObserver has no outcome authority. It runs only after
// immutable terminal publication, under the original generation lease.
type transactionTerminalObserver interface {
	ObserveTerminal(context.Context, TransactionResult)
}

// HeadCarrierBinding reports the commit a backend bound for one requested head,
// plus an optional working-copy label observed for it. It is evidence for the
// pre-intent verification hook only and carries no landing authority.
type HeadCarrierBinding struct {
	Commit    string
	Workspace *string
}

// PreIntentHeadBinder is an optional backend capability. When a transaction
// names qualified heads, Run requires it and compares its ordered result with
// the requested heads before any intent, terminal record, or mutation. It is a
// pre-intent verification hook only: a successful binding grants no landing
// authority and never replaces any later check in the transaction.
type PreIntentHeadBinder interface {
	BindHeadsBeforeIntent(ctx context.Context, operation string, heads []string) ([]HeadCarrierBinding, error)
}

func reportTransactionProgress(ctx context.Context, backend TransactionBackend, phase, transaction string) error {
	if observer, ok := backend.(transactionProgress); ok {
		return observer.Progress(ctx, phase, transaction)
	}
	return nil
}

// TransactionStore is a held-descriptor, no-follow receipt store. Publication
// is durable and no-clobber. It is not protection from a same-account writer.
type TransactionStore interface {
	Root() string
	Acquire(context.Context) (func() error, error)
	Recheck() error
	Publish(string, []byte) error
	Snapshot() (receipt.RootSnapshot, error)
	// ReadRecord returns os.ErrNotExist only for initial record absence;
	// identity, stability and unsafe-entry failures remain distinct.
	ReadRecord(string) ([]byte, error)
}

type TransactionWorkspace struct {
	Target      string
	Parents     []string
	State       string
	Conflict    string
	Bookmarks   []string
	Workspaces  []string
	Descendants []string
}

type TransactionSnapshot struct {
	Operation              string
	Trunk                  string
	Git                    string
	Alias                  string
	AliasConfig            string
	Main                   string
	MainGit                string
	Default                TransactionWorkspace
	Caller                 TransactionWorkspace
	CandidateBookmarks     []string
	CandidateWorkspaces    []string
	CandidateParents       []string
	CandidateTree          string
	CandidateClean         bool
	CandidateOwnChanges    bool
	NetworkTrackingAbsent  bool
	HistoricalMainAccepted bool
	Workspaces             []receipt.GenerationWorkspace
}

type TransactionMode string

const (
	ProjectDefaultMode     TransactionMode = "PROJECT_DEFAULT"
	PreserveWorkspacesMode TransactionMode = receipt.PreserveWorkspaces
)

type NativeCorrelation struct{ PublicIntentSHA256, Phase string }

// NonProjectingRequest is process-local sealed preparation. Bytes returns the
// canonical request that the public owner must retain before Execute/Run.
type NonProjectingRequest struct {
	raw     string
	request receipt.NativeRequest
}

func (n NonProjectingRequest) Bytes() []byte  { return []byte(n.raw) }
func (n NonProjectingRequest) SHA256() string { return transactionHash([]byte(n.raw)) }
func (n NonProjectingRequest) TransactionID() string {
	return receipt.NativeTransactionID(n.request.PublicIntentSHA256, n.request.Phase)
}

// NonProjectingBackend is a distinct source-owned effect/history join. Admission
// must verify canonical public custody/phase and policy, including the durable
// exact request attachment, before every effect. History proves a complete
// bounded operation DAG and actual request-tagged effect, never equal tips.
// No concrete CLI or Stones/ON implementation is supplied by this package.
type NonProjectingBackend interface {
	AdmitNonProjecting(context.Context, Prepared, NonProjectingRequest) error
	MoveNonProjecting(context.Context, NonProjectingRequest) error
	NonProjectingHistory(context.Context, NonProjectingRequest, string, string) ([]receipt.GenerationStep, error)
}

func nativePreparedDigest(p Prepared) (string, error) {
	digest, err := computeNativePreparedDigest(p)
	if err != nil {
		return "", err
	}
	if p.Observation.public.preparedSHA256 == "" || p.Observation.public.preparedSHA256 != digest {
		return "", errors.New("public observed preparation was changed or is incomplete")
	}
	return digest, nil
}

func computeNativePreparedDigest(p Prepared) (string, error) {
	if p.Observation.public == nil {
		return "", errors.New("observer-produced public caller observation required")
	}
	p = clonePrepared(p)

	raw, err := state.Encode(struct {
		Prepared   Prepared
		Caller     []string
		Workspaces []receipt.GenerationWorkspace
		Primary    string
		Alias      string
		Fold       *foldCustody `json:",omitempty"`
	}{p, []string{p.Observation.public.caller.target, p.Observation.public.caller.parents, p.Observation.public.caller.state, p.Observation.public.caller.conflict, p.Observation.public.caller.bookmarks}, p.Observation.public.workspaces, p.Observation.public.primary, p.Observation.public.alias, p.Observation.public.fold})
	return transactionHash(raw), err
}

func (t Transaction) PrepareNonProjecting(p Prepared, c NativeCorrelation) (NonProjectingRequest, error) {
	if t.Mode != PreserveWorkspacesMode || p.Request.Preflight || p.Observation.public == nil {
		return NonProjectingRequest{}, errors.New("explicit non-projecting mode and completed public observation required")
	}
	primary, alias, err := t.Policy.PrimaryBinding()
	if err != nil {
		return NonProjectingRequest{}, err
	}
	if primary != p.Observation.public.primary || alias != p.Observation.public.alias {
		return NonProjectingRequest{}, errors.New("transaction protected reference differs from public observation")
	}
	digest, err := nativePreparedDigest(p)
	if err != nil {
		return NonProjectingRequest{}, err
	}
	if fold := p.Observation.public.fold; fold != nil && c.PublicIntentSHA256 != fold.Correlation {
		return NonProjectingRequest{}, errors.New("native correlation does not join the typed fold's original intent")
	}
	r := receipt.NativeRequest{Schema: "kuku.fold-native-request.v1", Mode: receipt.PreserveWorkspaces, PublicIntentSHA256: c.PublicIntentSHA256, Phase: c.Phase, PreparedSHA256: digest, Repository: p.Observation.Repository, Primary: primary, Expected: p.Request.ExpectedTrunk, Candidate: p.Request.Candidate, Tree: p.Observation.CandidateTree}
	raw, err := state.Encode(r)
	if err != nil {
		return NonProjectingRequest{}, err
	}
	return t.RestoreNonProjecting(p, raw)
}

// RestoreNonProjecting rejoins exact retained bytes, rather than minting a new
// native identity after interruption. Source admission still runs before effect.
func (t Transaction) RestoreNonProjecting(p Prepared, raw []byte) (NonProjectingRequest, error) {
	r, err := receipt.DecodeNativeRequest(raw)
	if err != nil {
		return NonProjectingRequest{}, err
	}
	primary, alias, err := t.Policy.PrimaryBinding()
	if err != nil {
		return NonProjectingRequest{}, err
	}
	digest, err := nativePreparedDigest(p)
	if err != nil || t.Mode != PreserveWorkspacesMode || t.Store == nil || t.Policy.ReceiptRoot != t.Store.Root() || t.Policy.RepositoryRoot != p.Observation.Repository || primary != p.Observation.public.primary || alias != p.Observation.public.alias || r.PreparedSHA256 != digest || r.Repository != p.Observation.Repository || r.Primary != primary || r.Expected != p.Request.ExpectedTrunk || r.Candidate != p.Request.Candidate || r.Tree != p.Observation.CandidateTree ||
		p.Observation.public.fold != nil && r.PublicIntentSHA256 != p.Observation.public.fold.Correlation {
		return NonProjectingRequest{}, errors.New("retained native request differs from exact observed preparation")
	}
	return NonProjectingRequest{raw: string(raw), request: r}, nil
}

type TransactionCommit struct {
	Parents []string
	Tree    string
	Clean   bool
}

type IntegratedCommit struct {
	CommitID    string `json:"commit_id"`
	Description string `json:"description"`
}

type CheckResult struct {
	Exit   int
	Output []byte
	// OutputReader transfers ownership, including when Check returns an error.
	// It must not be combined with a nonnil Output slice.
	OutputReader io.ReadCloser
}

type PhysicalLeg struct {
	Name         string `json:"name"`
	Milliseconds int64  `json:"milliseconds"`
}

type TransactionResult struct {
	State         string
	Stage         string
	TransactionID string
	IntentPath    string
	TerminalPath  string
	IntentSHA256  string
	// TerminalSHA256 binds the bytes linked by this run. State describes
	// the run, which can still fail after those bytes become immutable.
	TerminalSHA256        string
	IntentPublished       bool
	TerminalPublished     bool
	Before                TransactionSnapshot
	After                 TransactionSnapshot
	MutationTried         bool
	PhysicalLegs          []PhysicalLeg
	CheckOutput           []byte
	UnderLockMilliseconds int64
	TotalMilliseconds     int64
	// Largest amount a receipt timestamp was raised after a backward wall
	// clock step. Local diagnostic only, separate from elapsed time.
	MaxReceiptTimeAdjustment time.Duration `json:"-"`
}

type TransactionFailure struct {
	State       string
	Transaction string
	ReceiptPath string
	Cause       error
}

func (e *TransactionFailure) Error() string {
	message := "native transaction failed closed"
	if e.Cause != nil {
		message = e.Cause.Error()
		var refusal *Failure
		if errors.As(e.Cause, &refusal) && refusal.Message != "" {
			message = refusal.Message
		}
	}
	message = strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ").Replace(message))
	if e.State == "REFUSED_BEFORE_MUTATION" || e.Transaction == "" {
		return "REFUSED_BEFORE_MUTATION: " + message
	}
	return fmt.Sprintf("HOLD: transaction=%s state=%s blocks landing; receipt=%s: %s", e.Transaction, e.State, e.ReceiptPath, message)
}
func (e *TransactionFailure) Unwrap() error { return e.Cause }

// StopsJJ reports whether err carries a refusal after which the transaction
// runs no further Jujutsu call (bind.Failure for the retained-jj recheck: the
// selected executable's bytes were just declared untrusted). Abort and hold
// then take no terminal snapshot and publish no terminal: a qualified intent
// already published stays the record, an unresolved hard hold.
func StopsJJ(err error) bool {
	var stop interface{ StopsJJ() bool }
	return errors.As(err, &stop) && stop.StopsJJ()
}

// Transaction preserves the legacy intent/effect/terminal ordering. Heavy
// qualification belongs before Run; legacy --check commands remain under the
// cooperative lock until the separate durable-qualification route exists.
type Transaction struct {
	Backend TransactionBackend
	Store   TransactionStore
	Policy  receipt.ValidationPolicy
	Node    string
	Now     func() time.Time
	// CheckOutput is caller-owned aggregate storage for prefixes and raw check
	// output. Nil retains the byte-buffer compatibility path in the result.
	CheckOutput io.Writer
	// QualifiedTrainHeads, when nonnil, names the ordered heads that must be
	// bound by a PreIntentHeadBinder before intent publication. Nil keeps the
	// single-candidate behavior; a nonnil empty list refuses before the lock.
	QualifiedTrainHeads []string
	// Zero preserves legacy projection. Public observation requires the explicit
	// closed PreserveWorkspacesMode plus its exact pre-effect native request.
	Mode   TransactionMode
	Native *NonProjectingRequest
	// IntentSchema and TerminalSchema optionally override the non-projecting
	// intent/terminal schema pair written by this transaction. When unset,
	// 0.6.0 defaults to the existing v5 schemas. Mixed or unsupported pairs refuse.
	IntentSchema   string
	TerminalSchema string
}

type transactionRun struct {
	t           Transaction
	ctx         context.Context
	p           Prepared
	r           TransactionResult
	qualified   string
	recordTime  time.Time
	checks      []generationVerification
	merge       generationMerge
	commits     []IntegratedCommit
	bookmarks   []string
	pairMemo    receipt.PairMemo
	lockStarted time.Time
	binding     *receipt.NonProjectingBinding
	chronology  []receipt.GenerationStep
}

func (t Transaction) Run(ctx context.Context, prepared Prepared) (result TransactionResult, err error) {
	defer timing.Start(ctx, "land.transaction")()
	if t.QualifiedTrainHeads != nil && len(t.QualifiedTrainHeads) == 0 {
		return TransactionResult{State: "REFUSED_BEFORE_MUTATION", Stage: "PRE_LOCK"}, &TransactionFailure{State: "REFUSED_BEFORE_MUTATION", Cause: errors.New("qualified head list is present but empty")}
	}

	t.QualifiedTrainHeads = slices.Clone(t.QualifiedTrainHeads)
	primary, alias, bindingErr := t.Policy.PrimaryBinding()
	if bindingErr != nil {
		return result, &TransactionFailure{State: "REFUSED_BEFORE_MUTATION", Cause: bindingErr}
	}
	t.Policy.PrimaryReference, t.Policy.PrimaryAliasConfig = primary, alias
	if t.Mode == "" {
		t.Mode = ProjectDefaultMode
	}
	if t.Mode != ProjectDefaultMode && t.Mode != PreserveWorkspacesMode || t.Mode == ProjectDefaultMode && (prepared.Observation.public != nil || t.Native != nil) {
		return result, &TransactionFailure{State: "REFUSED_BEFORE_MUTATION", Cause: errors.New("absent, ambiguous or incompatible native transaction mode")}
	}
	if t.Mode == PreserveWorkspacesMode {
		if t.Native == nil {
			return result, &TransactionFailure{State: "REFUSED_BEFORE_MUTATION", Cause: errors.New("exact pre-effect native request required")}
		}
		if _, err := t.RestoreNonProjecting(prepared, t.Native.Bytes()); err != nil {
			return result, &TransactionFailure{State: "REFUSED_BEFORE_MUTATION", Cause: err}
		}
		retained := *t.Native
		t.Native = &retained
		if _, ok := t.Backend.(NonProjectingBackend); !ok {
			return result, &TransactionFailure{State: "REFUSED_BEFORE_MUTATION", Cause: errors.New("non-projecting native admission/effect/history owner required")}
		}
	}
	if _, _, err := t.nonProjectingSchemas(); err != nil {
		return result, &TransactionFailure{State: "REFUSED_BEFORE_MUTATION", Cause: err}
	}
	if t.Backend == nil || t.Store == nil || t.Store.Root() == "" {
		return result, &TransactionFailure{State: "REFUSED_BEFORE_MUTATION", Cause: errors.New("native land transaction boundary unavailable")}
	}
	if prepared.Request.Preflight || prepared.Request.Candidate == "" || prepared.Observation.CallerTarget == "" || len(prepared.Request.Checks) == 0 {
		return result, &TransactionFailure{State: "REFUSED_BEFORE_MUTATION", Cause: errors.New("native transaction requires a completed non-preflight qualification with checks")}
	}
	if t.Now == nil {
		t.Now = time.Now
	}
	x := transactionRun{t: t, ctx: ctx, p: clonePrepared(prepared), r: TransactionResult{State: "REFUSED_BEFORE_MUTATION", Stage: "PRE_LOCK"}}
	if err = ctx.Err(); err != nil {
		return x.r, x.failure(err)
	}
	acquireStarted := time.Now()
	x.lockStarted = acquireStarted
	if err := reportTransactionProgress(ctx, t.Backend, "lock_wait", ""); err != nil {
		return x.r, x.failure(err)
	}
	lockDone := timing.Start(ctx, "land.lock_interval")
	defer lockDone()
	release, err := t.Store.Acquire(ctx)
	if err != nil {
		return x.r, x.failure(err)
	}
	if release == nil {
		return x.r, x.failure(errors.New("receipt store did not retain the generation lock"))
	}

	defer func() {
		err = errors.Join(err, release())
		result.UnderLockMilliseconds = time.Since(acquireStarted).Milliseconds()
	}()
	if err := reportTransactionProgress(ctx, t.Backend, "locked", ""); err != nil {
		return x.r, x.failure(err)
	}
	if err = x.run(); err != nil {
		return x.r, err
	}
	return x.r, nil
}

func (x *transactionRun) run() error {
	if err := x.scan(""); err != nil {
		return x.failure(err)
	}
	before, err := x.t.Backend.Fresh(x.ctx, x.p)
	if err != nil {
		return x.failure(err)
	}
	x.r.Before, x.r.After = before, before
	if err := x.expected(before, false); err != nil {
		return x.failure(err)
	}

	prior := receipt.ProjectionTarget{LocalTrunk: before.Trunk, GitTrunk: before.Git,
		DefaultParent: x.p.Request.ExpectedDefault, DefaultTarget: before.Default.Target}
	if err := receipt.CheckGenerationSuccessor(x.t.Policy, prior, !x.nonProjecting(), x.t.QualifiedTrainHeads); err != nil {
		return x.failure(err)
	}
	if x.nonProjecting() {
		x.binding = &receipt.NonProjectingBinding{Mode: receipt.PreserveWorkspaces, NativeRequest: string(x.t.Native.Bytes()), NativeRequestSHA256: x.t.Native.SHA256(), Workspaces: cloneGenerationWorkspaces(before.Workspaces), Default: workspaceState(before.Default), Caller: workspaceState(before.Caller), CallerRoot: x.p.Observation.CallerRoot, Main: before.Main, MainGit: before.MainGit}
		if _, err := receipt.ValidateNonProjectingBinding(*x.binding); err != nil {
			return x.failure(err)
		}
		if err := x.t.Backend.(NonProjectingBackend).AdmitNonProjecting(x.ctx, x.p, *x.t.Native); err != nil {
			return x.failure(err)
		}
	}
	x.bookmarks = append([]string{}, before.CandidateBookmarks...)
	if err := x.bindHeadsBeforeIntent(before.Operation); err != nil {
		return x.failure(err)
	}
	if err := x.t.Backend.Recheck(x.ctx, "before legacy in-lock verification"); err != nil {
		return x.failure(err)
	}
	if err := x.t.Backend.VerifyCandidate(x.ctx, x.p); err != nil {
		return x.failure(err)
	}
	x.checks = []generationVerification{{Command: "builtin:candidate-file-sha256-vector-v1", Exit: 0, OutputSHA256: x.p.SHA256VectorDigest, CandidateFileHashes: json.RawMessage(append([]byte(nil), x.p.SHA256VectorJSON...))}}
	if x.p.Request.ReviewedDigests != "" {
		x.checks = append(x.checks, generationVerification{Command: "builtin:reviewed-digests-v1", Exit: 0, OutputSHA256: x.p.ReviewedDigestsSHA256})
	}
	for index, command := range x.p.Request.Checks {
		if err := x.ctx.Err(); err != nil {
			return x.failure(err)
		}
		checked, err := x.t.Backend.Check(x.ctx, command)
		digest, outputErr := x.consumeCheckOutput(index+1, command, checked)
		if err = errors.Join(err, outputErr); err != nil {
			return x.failure(fmt.Errorf("verification output custody failed: %w", err))
		}
		x.checks = append(x.checks, generationVerification{Command: command, Exit: checked.Exit, OutputSHA256: digest})
		if checked.Exit != 0 {
			return x.failure(fmt.Errorf("verification command failed with exit %d: %s", checked.Exit, command))
		}
	}
	if err := x.t.Backend.CallerClean(x.ctx, x.p); err != nil {
		return x.failure(err)
	}
	if err := x.physical("post_checks", x.p.Request.ExpectedDefault); err != nil {
		return x.failure(err)
	}
	if err := x.freshExpected(false); err != nil {
		return x.failure(err)
	}
	if err := x.t.Backend.Recheck(x.ctx, "after legacy in-lock verification"); err != nil {
		return x.failure(err)
	}
	if err := x.scan(""); err != nil {
		return x.failure(err)
	}
	if err := x.prepareRecords(); err != nil {
		return x.failure(err)
	}
	x.r.Stage = "QUALIFIED"
	intent, err := x.intent()
	if err != nil {
		return x.failure(err)
	}
	return (transition.Ladder{
		Publish:   func(ctx context.Context) error { x.ctx = ctx; return x.publishIntent(intent) },
		Reobserve: func(ctx context.Context) error { x.ctx = ctx; return x.beforeMutation() },
		Attempt:   func(ctx context.Context) error { x.ctx = ctx; return x.mutate(before) },
		Terminal:  func(ctx context.Context) error { x.ctx = ctx; return x.complete() },
		Refuse:    func(_ context.Context, err error) error { return x.failure(err) },
		Abort:     func(ctx context.Context, err error) error { x.ctx = ctx; return x.abort(err) },
		Unknown: func(ctx context.Context, err error) error {
			x.ctx = ctx
			state := "PARTIAL"
			if x.r.Stage == "MUTATION_ATTEMPTED" {
				state = "UNKNOWN_AFTER_MUTATION_ATTEMPT"
			}
			return x.hold(state, err)
		},
	}).Run(x.ctx)
}

// bindHeadsBeforeIntent runs the optional pre-intent verification hook. It is a
// no-op without qualified heads. With them, it fails closed unless the backend
// binds every requested head, in order, to the same commit. It runs before any
// intent, terminal record, or mutation and grants no landing authority.
func (x *transactionRun) bindHeadsBeforeIntent(operation string) error {
	expected := x.t.QualifiedTrainHeads
	if len(expected) == 0 {
		return nil
	}
	binder, ok := x.t.Backend.(PreIntentHeadBinder)
	if !ok {
		return errors.New("qualified heads require a pre-intent head binding capability")
	}
	bound, err := binder.BindHeadsBeforeIntent(x.ctx, operation, slices.Clone(expected))
	if err != nil {
		return fmt.Errorf("pre-intent head binding failed: %w", err)
	}
	if len(bound) != len(expected) {
		return fmt.Errorf("pre-intent head binding returned %d entries for %d heads", len(bound), len(expected))
	}
	for index := range expected {
		if expected[index] == "" || bound[index].Commit != expected[index] {
			return fmt.Errorf("pre-intent head binding mismatch at position %d", index)
		}
	}
	return nil
}

type transactionCheckBuffer struct{ output *[]byte }

func (w transactionCheckBuffer) Write(raw []byte) (int, error) {
	*w.output = append(*w.output, raw...)
	return len(raw), nil
}

type transactionCheckReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r transactionCheckReader) Read(raw []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(raw)
}

func (x *transactionRun) consumeCheckOutput(index int, command string, checked CheckResult) (digest string, err error) {
	defer func() {
		if checked.OutputReader != nil {
			err = errors.Join(err, checked.OutputReader.Close())
		}
		if contextErr := x.ctx.Err(); contextErr != nil && !errors.Is(err, contextErr) {
			err = errors.Join(err, contextErr)
		}
	}()
	output := x.t.CheckOutput
	if output == nil {
		output = transactionCheckBuffer{output: &x.r.CheckOutput}
	}
	var displayed bytes.Buffer
	if zshcompat.PrintArgument(&displayed, []byte(fmt.Sprintf("CHECK[%d]=%s", index, command))) {
		displayed.WriteByte('\n')
	}
	n, writeErr := output.Write(displayed.Bytes())
	if writeErr != nil {
		return "", writeErr
	}
	if n != displayed.Len() {
		return "", io.ErrShortWrite
	}
	if checked.OutputReader != nil && checked.Output != nil {
		return "", errors.New("verification output has both bytes and a reader")
	}
	reader := io.Reader(bytes.NewReader(checked.Output))
	if checked.OutputReader != nil {
		reader = checked.OutputReader
	}
	hash := sha256.New()

	if _, err = io.CopyBuffer(io.MultiWriter(output, hash), transactionCheckReader{ctx: x.ctx, reader: reader}, make([]byte, 32<<10)); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func (x *transactionRun) publishIntent(intent []byte) error {

	if !x.nonProjecting() {
		if err := x.t.Backend.Recheck(x.ctx, "immediately before qualified intent"); err != nil {
			return err
		}
	}
	if err := reportTransactionProgress(x.ctx, x.t.Backend, "intent", x.r.TransactionID); err != nil {
		return err
	}
	publishDone := timing.Start(x.ctx, "land.intent_publish")
	publishErr := x.t.Store.Publish(filepath.Base(x.r.IntentPath), intent)
	publishDone()
	if err := publishErr; err != nil {
		var publication *receipt.PublicationError
		if errors.As(err, &publication) && publication.Published {
			x.r.IntentPublished, x.r.IntentSHA256 = true, transactionHash(intent)
			x.r.State, x.r.Stage = "QUALIFIED", "INTENT_PUBLISHED"
		}
		return fmt.Errorf("qualified intent publication failed: %w", err)
	}
	x.r.IntentSHA256, x.r.IntentPublished, x.r.State, x.r.Stage = transactionHash(intent), true, "QUALIFIED", "INTENT_PUBLISHED"
	return nil
}

func (x *transactionRun) beforeMutation() error {
	if err := x.scan(x.r.TransactionID); err != nil {
		return err
	}
	if err := x.freshExpected(false); err != nil {
		return err
	}
	if err := x.physical("pre_mutation", x.p.Request.ExpectedDefault); err != nil {
		return err
	}
	if err := x.scan(x.r.TransactionID); err != nil {
		return err
	}

	if !x.nonProjecting() {
		if err := x.checkProjectionSource("land.pre_move_source"); err != nil {
			return err
		}
	}
	if err := x.t.Backend.Recheck(x.ctx, "immediately before local trunk mutation"); err != nil {
		return err
	}
	if err := x.t.Store.Recheck(); err != nil {
		return err
	}
	if err := x.ctx.Err(); err != nil {
		return err
	}
	if x.nonProjecting() {
		if _, err := x.t.RestoreNonProjecting(x.p, x.t.Native.Bytes()); err != nil {
			return err
		}
		if err := x.t.Backend.(NonProjectingBackend).AdmitNonProjecting(x.ctx, x.p, *x.t.Native); err != nil {
			return err
		}
		if err := x.history(false); err != nil {
			return err
		}
	}
	return nil
}

// These two additional checks sample the original physical default, even
// after the bookmark moves. Attribute them separately from the four legacy
// walk_ms phases. A clean sample never excludes a later external writer.
func (x *transactionRun) checkProjectionSource(label string) error {
	defer timing.Start(x.ctx, label)()
	return x.t.Backend.CompareDefault(x.ctx, x.p.Request.ExpectedDefault)
}

func (x *transactionRun) mutate(before TransactionSnapshot) error {
	x.r.MutationTried, x.r.Stage = true, "MUTATION_ATTEMPTED"
	_ = reportTransactionProgress(x.ctx, x.t.Backend, "mutation_attempted", x.r.TransactionID)
	move := func() error { return x.t.Backend.MoveTrunk(x.ctx, x.p.Request.ExpectedTrunk, x.p.Request.Candidate) }
	if x.nonProjecting() {
		move = func() error { return x.t.Backend.(NonProjectingBackend).MoveNonProjecting(x.ctx, *x.t.Native) }
	}
	if err := move(); err != nil {
		return err
	}
	x.r.Stage = "LOCAL_TRUNK_MOVED"
	_ = reportTransactionProgress(x.ctx, x.t.Backend, "trunk_moved", x.r.TransactionID)
	if err := x.freshExpected(true); err != nil {
		return err
	}
	x.r.Stage = "GIT_PROJECTED"
	_ = reportTransactionProgress(x.ctx, x.t.Backend, "git_projected", x.r.TransactionID)
	if x.nonProjecting() {
		x.r.Stage = "WORKSPACES_PRESERVED"
		if err := x.physical("workspaces_preserved", x.p.Request.ExpectedDefault); err != nil {
			return err
		}
		if err := x.freshLanded(); err != nil {
			return err
		}
		if err := x.physical("terminal", x.p.Request.ExpectedDefault); err != nil {
			return err
		}
		return x.freshLanded()
	}

	if err := x.checkProjectionSource("land.pre_projection_source"); err != nil {
		return err
	}
	if err := x.freshExpected(true); err != nil {
		return err
	}
	if err := x.t.Store.Recheck(); err != nil {
		return err
	}
	if err := x.t.Backend.ProjectDefault(x.ctx, before.Default.Target, x.p.Request.Candidate); err != nil {
		return err
	}
	x.r.Stage = "DEFAULT_PROJECTED"
	_ = reportTransactionProgress(x.ctx, x.t.Backend, "default_projected", x.r.TransactionID)
	if err := x.physical("post_projection", x.p.Request.Candidate); err != nil {
		return err
	}
	if err := x.freshLanded(); err != nil {
		return err
	}
	if err := x.physical("terminal", x.p.Request.Candidate); err != nil {
		return err
	}
	if err := x.freshLanded(); err != nil {
		return err
	}
	return nil
}

func (x *transactionRun) complete() error {
	if x.nonProjecting() {
		if err := x.history(true); err != nil {
			return x.hold("PARTIAL", err)
		}
		x.r.State, x.r.Stage = receipt.NonProjectingApplied, receipt.NonProjectingApplied
	} else {
		x.r.State, x.r.Stage = "LANDED", "LANDED"
	}
	if err := x.publishTerminal(); err != nil {
		x.r.State, x.r.Stage = "PARTIAL", "PARTIAL"
		return x.failure(fmt.Errorf("terminal receipt was not published or its publication is uncertain; the qualified intent remains a hard hold; no rollback or retry: %w", err))
	}
	if err := x.scan(""); err != nil {
		x.r.State = "PARTIAL"
		return x.failure(fmt.Errorf("published terminal did not revalidate: %w", err))
	}
	return nil
}

func (x *transactionRun) failure(err error) error {
	state, transaction, path := x.r.State, "", ""
	if x.r.IntentPublished || x.r.MutationTried {
		transaction = x.r.TransactionID
		path = x.r.IntentPath
	}
	if x.r.State == "ABORTED_BEFORE_MUTATION" && x.r.TerminalPublished && !x.r.MutationTried {
		state, path = "REFUSED_BEFORE_MUTATION", ""
	}
	return &TransactionFailure{State: state, Transaction: transaction, ReceiptPath: path, Cause: err}
}

func (x *transactionRun) expected(s TransactionSnapshot, moved bool) error {
	r, o := x.p.Request, x.p.Observation
	if o.public != nil && o.public.fold != nil && !x.nonProjecting() {
		return errors.New("typed fold custody requires the non-projecting transaction")
	}
	tip := r.ExpectedTrunk
	if moved {
		tip = r.Candidate
	}
	if s.Operation == "" || s.Trunk != tip || s.Git != tip || s.Alias != tip || s.AliasConfig != x.t.Policy.PrimaryAliasConfig || !s.NetworkTrackingAbsent || !s.HistoricalMainAccepted ||
		s.Main != o.Main || s.MainGit != o.MainGit {
		return errors.New("canonical pointer, tracking, configuration or historical-main state changed")
	}
	if x.nonProjecting() {
		if o.public == nil || !reflect.DeepEqual(s.Workspaces, o.public.workspaces) || s.Default.Target != o.DefaultTarget || !equalStrings(s.Default.Parents, []string{r.ExpectedDefault}) || s.Default.Conflict != "clean" ||
			s.Caller.Target != o.CallerTarget || strings.Join(s.Caller.Parents, ",") != o.public.caller.parents || s.Caller.State != o.public.caller.state || s.Caller.Conflict != o.public.caller.conflict || strings.Join(s.Caller.Bookmarks, ",") != o.public.caller.bookmarks {
			return errors.New("public caller/default or complete workspace inventory changed")
		}
		if x.binding != nil && (!reflect.DeepEqual(workspaceState(s.Default), x.binding.Default) || !reflect.DeepEqual(workspaceState(s.Caller), x.binding.Caller)) {
			return errors.New("non-projecting default or caller facts changed")
		}
	} else {
		if s.Default.Target != o.DefaultTarget || !equalStrings(s.Default.Parents, []string{r.ExpectedDefault}) || !cleanWorkspace(s.Default, "default") || len(s.Default.Descendants) != 0 {
			return errors.New("default projection changed before its admitted mutation")
		}
		if s.Caller.Target != o.CallerTarget || !equalStrings(s.Caller.Parents, []string{r.Candidate}) || s.Caller.State != "empty" || s.Caller.Conflict != "clean" || len(s.Caller.Bookmarks) != 0 {
			return errors.New("stepped-off caller changed")
		}
	}
	custody := hasNamespacedBookmark(s.CandidateBookmarks, x.t.Policy.PrimaryReference)
	if o.public != nil && o.public.fold != nil {

		want := []string{}
		if moved {
			want = []string{x.t.Policy.PrimaryReference}
		}
		custody = exactBookmarkSet(s.CandidateBookmarks, want)
	}
	if !s.CandidateClean || !equalStrings(s.CandidateParents, o.CandidateParents) || s.CandidateTree != o.CandidateTree || len(s.CandidateWorkspaces) != 0 || !custody {
		return errors.New("candidate identity, topology or custody changed")
	}
	if x.bookmarks != nil {
		bookmarks := append([]string{}, x.bookmarks...)
		if moved {
			bookmarks = append(bookmarks, x.t.Policy.PrimaryReference)
		}
		if !exactBookmarkSet(s.CandidateBookmarks, bookmarks) {
			return errors.New("candidate carrier bookmarks changed beyond the admitted trunk move")
		}
	}
	if o.MergeAdmissionMode == "EXACT_MERGE_CLOSURE_V1" && s.CandidateOwnChanges {
		return errors.New("exact merge closure acquired candidate-owned changes")
	}
	return nil
}

func (x *transactionRun) freshExpected(moved bool) error {
	s, err := x.t.Backend.Fresh(x.ctx, x.p)
	if err != nil {
		return err
	}
	x.r.After = s
	return x.expected(s, moved)
}

func (x *transactionRun) freshLanded() error {
	s, err := x.t.Backend.Fresh(x.ctx, x.p)
	if err != nil {
		return err
	}
	x.r.After = s
	if x.nonProjecting() {
		if err := x.expected(s, true); err != nil {
			return err
		}
		return x.t.Store.Recheck()
	}

	phase := s
	phase.Default = x.r.Before.Default
	if err := x.expected(phase, true); err != nil {
		return err
	}
	if s.Default.Target == "" || s.Default.Target == x.r.Before.Default.Target || !equalStrings(s.Default.Parents, []string{x.p.Request.Candidate}) || !cleanWorkspace(s.Default, "default") || len(s.Default.Descendants) != 0 {
		return errors.New("projected default is not a unique clean empty child of candidate")
	}
	return x.t.Store.Recheck()
}

func cleanWorkspace(s TransactionWorkspace, workspace string) bool {
	return s.State == "empty" && s.Conflict == "clean" && len(s.Bookmarks) == 0 && equalStrings(s.Workspaces, []string{workspace})
}

func hasNamespacedBookmark(names []string, primary string) bool {
	for _, name := range names {
		if name != primary && strings.Contains(name, "/") {
			return true
		}
	}
	return false
}

func exactBookmarkSet(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	left, right := append([]string{}, got...), append([]string{}, want...)
	sort.Strings(left)
	sort.Strings(right)
	for index := range left {
		if left[index] != right[index] || index > 0 && (left[index] == left[index-1] || right[index] == right[index-1]) {
			return false
		}
	}
	return true
}

func (x *transactionRun) physical(name, commit string) error {
	start := time.Now()
	err := x.t.Backend.CompareDefault(x.ctx, commit)
	x.r.PhysicalLegs = append(x.r.PhysicalLegs, PhysicalLeg{Name: name, Milliseconds: time.Since(start).Milliseconds()})
	return err
}

func (x *transactionRun) scan(exclude string) error {
	defer timing.Start(x.ctx, "land.receipt_scan")()
	if err := x.t.Store.Recheck(); err != nil {
		return err
	}
	snapshotDone := timing.Start(x.ctx, "land.receipt_snapshot")
	snapshot, err := x.t.Store.Snapshot()
	snapshotDone()
	if err != nil {
		return err
	}
	if x.r.TerminalPublished {
		// A clear inventory alone cannot prove that our pair survived, or
		// that another valid pair did not replace it before the final scan.
		var intent, terminal bool
		for _, record := range snapshot.Records {
			switch record.Name {
			case x.r.TransactionID + ".intent.json":
				intent = transactionHash(record.Raw) == x.r.IntentSHA256
			case x.r.TransactionID + ".terminal.json":
				terminal = transactionHash(record.Raw) == x.r.TerminalSHA256
			}
		}
		if !intent || !terminal {
			return errors.New("published transaction pair absent or changed")
		}
	}
	if exclude != "" {
		found := false
		kept := make([]receipt.RootRecord, 0, len(snapshot.Records))
		for _, record := range snapshot.Records {
			if record.Name == exclude+".terminal.json" {
				return errors.New("current transaction terminal appeared before publication")
			}
			if record.Name == exclude+".intent.json" {
				if found || transactionHash(record.Raw) != x.r.IntentSHA256 {
					return errors.New("qualified current intent changed")
				}
				found = true
				continue
			}
			kept = append(kept, record)
		}
		if !found {
			return errors.New("qualified current intent disappeared")
		}
		snapshot.Records = kept
		if len(kept) == 0 {
			snapshot.State = receipt.PairNoLocalEvidence
		}
	}
	validateDone := timing.Start(x.ctx, "land.receipt_validate")
	report := receipt.ValidateSnapshotMemo(snapshot, x.t.Policy, &x.pairMemo)
	validateDone()
	if report.PairState != receipt.PairClear && report.PairState != receipt.PairNoLocalEvidence {
		if report.Err != nil {
			return fmt.Errorf("receipt-root pending scan holds: %s: %w", report.PairState, report.Err)
		}
		return fmt.Errorf("receipt-root pending scan holds: %s: %v", report.PairState, report.Err)
	}
	return x.t.Store.Recheck()
}

func (x *transactionRun) abort(cause error) error {
	x.ctx = context.WithoutCancel(x.ctx)
	x.r.State, x.r.Stage = "QUALIFIED", "QUALIFIED"
	if StopsJJ(cause) {

		return x.failure(cause)
	}
	snapshot, err := x.t.Backend.TerminalSnapshot(x.ctx, x.p)
	if err != nil {
		return x.failure(errors.Join(cause, err))
	}
	x.r.After = snapshot
	if err := x.abortPointers(snapshot); err != nil {
		return x.failure(errors.Join(cause, err))
	}
	if err := x.publishTerminalState("ABORTED_BEFORE_MUTATION", "ABORTED_BEFORE_MUTATION"); err != nil {
		return x.failure(errors.Join(cause, err))
	}
	if err := x.validateOwnPair(nil); err != nil {
		return x.failure(errors.Join(cause, err))
	}
	x.r.State, x.r.Stage = "ABORTED_BEFORE_MUTATION", "ABORTED_BEFORE_MUTATION"
	return x.failure(cause)
}

func (x *transactionRun) hold(state string, cause error) error {
	x.ctx = context.WithoutCancel(x.ctx)
	x.r.State = state
	if StopsJJ(cause) {

		return x.failure(cause)
	}
	if fresh, err := x.t.Backend.TerminalSnapshot(x.ctx, x.p); err == nil {
		x.r.After = fresh
	} else {
		return x.failure(errors.Join(cause, err))
	}
	if err := x.publishTerminal(); err != nil {
		cause = errors.Join(cause, err)
	}
	return x.failure(cause)
}

func (x *transactionRun) abortPointers(s TransactionSnapshot) error {
	r, before := x.p.Request, x.r.Before
	if s.Operation == "" || s.Trunk != r.ExpectedTrunk || s.Git != r.ExpectedGit || s.Alias != r.ExpectedTrunk || s.AliasConfig != x.t.Policy.PrimaryAliasConfig ||
		s.Default.Target != before.Default.Target || !equalStrings(s.Default.Parents, []string{r.ExpectedDefault}) ||
		s.Default.State == "" || s.Default.Conflict == "" || s.Main != before.Main || s.MainGit != before.MainGit {
		return errors.New("unchanged abort pointer relation cannot be established; qualified intent remains unresolved")
	}
	if x.nonProjecting() {
		if !reflect.DeepEqual(s.Workspaces, before.Workspaces) || !reflect.DeepEqual(workspaceState(s.Default), workspaceState(before.Default)) || !reflect.DeepEqual(workspaceState(s.Caller), workspaceState(before.Caller)) {
			return errors.New("public abort workspace relation changed")
		}
		return x.history(false)
	}
	return nil
}

// Only the current pair is considered here: resolving this abort must not
// promote or dismiss a different pending transaction in the same root.
func (x *transactionRun) validateOwnPair(proposedTerminal []byte) error {
	defer timing.Start(x.ctx, "land.own_pair")()
	if err := x.t.Store.Recheck(); err != nil {
		return err
	}
	intentName, terminalName := x.r.TransactionID+".intent.json", x.r.TransactionID+".terminal.json"
	intent, err := x.t.Store.ReadRecord(intentName)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("qualified current intent disappeared")
	}
	if err != nil {
		return err
	}
	if transactionHash(intent) != x.r.IntentSHA256 {
		return errors.New("qualified current intent changed")
	}
	terminal, err := x.t.Store.ReadRecord(terminalName)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil && proposedTerminal != nil {
		return errors.New("current transaction terminal already exists")
	}
	if proposedTerminal != nil {
		terminal = proposedTerminal
	} else if err != nil {
		return errors.New("current transaction terminal disappeared")
	}
	current := receipt.RootSnapshot{Root: x.t.Store.Root(), State: receipt.PairHold, Records: []receipt.RootRecord{
		{Name: intentName, Raw: intent}, {Name: terminalName, Raw: terminal},
	}}
	validateDone := timing.Start(x.ctx, "land.receipt_validate")
	report := receipt.ValidateSnapshotMemo(current, x.t.Policy, &x.pairMemo)
	validateDone()
	if report.PairState != receipt.PairClear {
		if report.Err != nil {
			return fmt.Errorf("current transaction pair did not validate: %s: %w", report.PairState, report.Err)
		}
		return fmt.Errorf("current transaction pair did not validate: %s: %v", report.PairState, report.Err)
	}
	return x.t.Store.Recheck()
}

func transactionHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func clonePrepared(p Prepared) Prepared {
	p.Request = cloneRequest(p.Request)
	p.Request.Scopes = append([]string{}, p.Request.Scopes...)
	p.Request.Checks = append([]string{}, p.Request.Checks...)
	p.Request.Deletes = append([]string{}, p.Request.Deletes...)
	p.Request.Artifacts = append([]string{}, p.Request.Artifacts...)
	p.Request.Admits = append([]string{}, p.Request.Admits...)
	p.Request.AdmitMerges = append([]string{}, p.Request.AdmitMerges...)
	p.Request.Resolutions = append([]string{}, p.Request.Resolutions...)
	p.Observation.CandidateParents = append([]string{}, p.Observation.CandidateParents...)
	p.Observation.BuriedMerges = append([]string{}, p.Observation.BuriedMerges...)
	p.Observation.MergeClosure = append([]string{}, p.Observation.MergeClosure...)
	p.Changes = append([]ChangeRow{}, p.Changes...)
	p.ChangedPaths = append([]string{}, p.ChangedPaths...)
	p.HashablePaths = append([]string{}, p.HashablePaths...)
	p.ActualDeletes = append([]string{}, p.ActualDeletes...)
	p.UsedResolutions = append([]string{}, p.UsedResolutions...)
	p.SHA256Rows = append([]HashRow{}, p.SHA256Rows...)
	p.SHA256VectorJSON = append([]byte(nil), p.SHA256VectorJSON...)
	if p.Observation.public != nil {
		value := *p.Observation.public
		value.workspaces = cloneGenerationWorkspaces(value.workspaces)
		value.fold = value.fold.clone()
		p.Observation.public = &value
	}
	return p
}

func (x *transactionRun) nonProjecting() bool { return x.t.Mode == PreserveWorkspacesMode }

func (t Transaction) nonProjectingSchemas() (string, string, error) {
	if t.Mode != PreserveWorkspacesMode {
		if t.IntentSchema != "" || t.TerminalSchema != "" {
			return "", "", errors.New("non-projecting schema override requires preserve_workspaces mode")
		}
		return "bifrost.trunk-generation-intent.v4", "bifrost.trunk-generation-receipt.v4", nil
	}
	if t.IntentSchema == "" && t.TerminalSchema == "" {
		return receipt.NonProjectingIntentSchema, receipt.NonProjectingTerminalSchema, nil
	}
	if !receipt.NonProjectingSchemaPair(t.IntentSchema, t.TerminalSchema) {
		return "", "", errors.New("non-projecting intent and terminal schemas must form an exact supported pair")
	}
	return t.IntentSchema, t.TerminalSchema, nil
}
func workspaceState(s TransactionWorkspace) receipt.GenerationWorkspaceState {
	return receipt.GenerationWorkspaceState{Target: s.Target, Parents: generationArray(s.Parents), State: s.State, Conflict: s.Conflict, Bookmarks: generationArray(s.Bookmarks), Workspaces: generationArray(s.Workspaces), Descendants: generationArray(s.Descendants)}
}
func cloneGenerationWorkspaces(rows []receipt.GenerationWorkspace) []receipt.GenerationWorkspace {
	copy := append([]receipt.GenerationWorkspace{}, rows...)
	for i := range copy {
		copy[i].Parents = append([]string{}, copy[i].Parents...)
	}
	return copy
}
func (x *transactionRun) history(moved bool) error {
	if x.binding == nil || x.t.Native == nil {
		return errors.New("native request binding absent")
	}
	steps, err := x.t.Backend.(NonProjectingBackend).NonProjectingHistory(x.ctx, *x.t.Native, x.r.Before.Operation, x.r.After.Operation)
	if err != nil {
		return err
	}
	if err := receipt.ValidateNonProjectingChronology(*x.binding, x.r.Before.Operation, x.r.After.Operation, steps, moved); err != nil {
		return err
	}
	x.chronology = steps
	return nil
}

type NativeRecovery struct {
	State               string
	TransactionID       string
	NativeRequestSHA256 string
	Intent              state.Reference
	Terminal            state.Reference
	TerminalState       string
	QualifiedOperation  string
	FinalOperation      string
	Chronology          []receipt.GenerationStep
}

// VerifyRetainedNonProjecting is read-only reconciliation of one exact original
// request. It never checks/runs a new command, prepares another claim, moves a
// line, publishes/replaces a terminal or repairs a workspace. A proven effect
// with a missing/PARTIAL/UNKNOWN terminal is reported distinctly and remains a
// receipt-root HOLD. Completed history is checked at its retained final op, so
// later ordinary projected or non-projecting generations do not redirect it.
func (t Transaction) VerifyRetainedNonProjecting(ctx context.Context, nativeRaw []byte, ref state.Reference) (result NativeRecovery, err error) {
	if ctx == nil || t.Mode != PreserveWorkspacesMode || t.Store == nil || t.Backend == nil {
		return result, errors.New("explicit non-projecting retained verifier unavailable")
	}
	if t.Store.Root() == "" || t.Policy.ReceiptRoot != t.Store.Root() {
		return result, errors.New("configured native receipt root differs from retained store")
	}
	owner, ok := t.Backend.(NonProjectingBackend)
	if !ok {
		return result, errors.New("complete native chronology owner required")
	}
	r, err := receipt.DecodeNativeRequest(nativeRaw)
	if err != nil {
		return result, err
	}
	n := NonProjectingRequest{raw: string(nativeRaw), request: r}
	id := n.TransactionID()
	wantPath := filepath.Join(t.Store.Root(), id+".intent.json")
	if ref.Path != wantPath || !state.Hex(ref.SHA256, 64) {
		return result, errors.New("exact retained native intent reference required")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	release, err := t.Store.Acquire(ctx)
	if err != nil {
		return result, err
	}
	if release == nil {
		return result, errors.New("retained verification lease absent")
	}
	defer func() { err = errors.Join(err, release()) }()
	if err := t.Store.Recheck(); err != nil {
		return result, err
	}
	intent, err := t.Store.ReadRecord(id + ".intent.json")
	if err != nil {
		return result, err
	}
	if transactionHash(intent) != ref.SHA256 {
		return result, errors.New("retained native intent bytes changed")
	}
	policy := t.Policy
	b, retainedID, qualified, err := receipt.DecodeNonProjectingIntent(intent, policy)
	if err != nil || retainedID != id || b.NativeRequest != string(nativeRaw) || b.NativeRequestSHA256 != n.SHA256() {
		return result, errors.Join(errors.New("retained native correlation differs"), err)
	}
	var original generationIntent
	if err := state.Decode(intent, &original); err != nil {
		return result, err
	}
	expectedTerminalSchema := receipt.NonProjectingTerminalFor(original.Schema)
	if expectedTerminalSchema == "" {
		return result, errors.New("unrecognized retained native intent schema")
	}
	if t.IntentSchema != "" || t.TerminalSchema != "" {
		wantIntent, wantTerminal, err := t.nonProjectingSchemas()
		if err != nil {
			return result, err
		}
		if original.Schema != wantIntent || expectedTerminalSchema != wantTerminal {
			return result, errors.New("retained native intent schema differs")
		}
	}
	terminalName := id + ".terminal.json"
	terminal, readErr := t.Store.ReadRecord(terminalName)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return result, readErr
	}
	final, terminalState := "", "MISSING"
	var retained generationTerminal
	completed := false
	if readErr == nil {
		if err := state.Decode(terminal, &retained); err != nil {
			return result, err
		}
		if retained.Schema != expectedTerminalSchema || retained.TransactionID != id || retained.Intent.Path != ref.Path || retained.Intent.SHA256 != ref.SHA256 || retained.NonProjecting == nil || !reflect.DeepEqual(*retained.NonProjecting, b) {
			return result, errors.New("retained terminal native binding differs")
		}
		terminalState = retained.State
		completed = terminalState == receipt.NonProjectingApplied || terminalState == "ABORTED_BEFORE_MUTATION"
		if completed {
			snapshot := receipt.RootSnapshot{Root: t.Store.Root(), State: receipt.PairHold, Records: []receipt.RootRecord{{Name: id + ".intent.json", Raw: intent}, {Name: terminalName, Raw: terminal}}}
			if report := receipt.ValidateSnapshot(snapshot, policy); report.PairState != receipt.PairClear {
				return result, errors.Join(errors.New("retained v5 pair is invalid"), report.Err)
			}
			final = retained.FinalOperation
		} else if terminalState != "PARTIAL" && terminalState != "UNKNOWN_AFTER_MUTATION_ATTEMPT" {
			return result, errors.New("unrecognized retained native terminal")
		}
	}
	if !completed {
		p := Prepared{Request: Request{Candidate: r.Candidate, ExpectedTrunk: r.Expected, ExpectedGit: r.Expected, ExpectedDefault: original.Expected.DefaultParent}, Observation: Observation{Repository: r.Repository, CallerRoot: b.CallerRoot, CallerTarget: b.Caller.Target, DefaultTarget: b.Default.Target, Candidate: r.Candidate, CandidateTree: r.Tree, CandidateParents: original.CandidateParents}}
		snapshot, err := t.Backend.TerminalSnapshot(ctx, p)
		if err != nil {
			return result, err
		}
		_, alias, err := policy.PrimaryBinding()
		if err != nil {
			return result, err
		}
		if snapshot.Trunk != r.Candidate || snapshot.Git != r.Candidate || snapshot.Alias != r.Candidate || snapshot.AliasConfig != alias || snapshot.Main != b.Main || snapshot.MainGit != b.MainGit || !snapshot.NetworkTrackingAbsent || !snapshot.HistoricalMainAccepted || !snapshot.CandidateClean || snapshot.CandidateTree != r.Tree || !equalStrings(snapshot.CandidateParents, original.CandidateParents) || !reflect.DeepEqual(snapshot.Workspaces, b.Workspaces) || !reflect.DeepEqual(workspaceState(snapshot.Default), b.Default) || !reflect.DeepEqual(workspaceState(snapshot.Caller), b.Caller) {
			return result, errors.New("retained effect/current workspace relation is unproven")
		}
		final = snapshot.Operation
	}
	steps, err := owner.NonProjectingHistory(ctx, n, qualified, final)
	if err != nil {
		return result, err
	}
	moved := !completed || terminalState == receipt.NonProjectingApplied
	if err := receipt.ValidateNonProjectingChronology(b, qualified, final, steps, moved); err != nil {
		return result, err
	}
	if completed && !reflect.DeepEqual(steps, retained.Chronology) {
		return result, errors.New("retained chronology differs from actual complete history")
	}

	current, err := t.Store.ReadRecord(id + ".intent.json")
	if err != nil || !bytes.Equal(current, intent) {
		return result, errors.Join(errors.New("retained intent changed during verification"), err)
	}
	current, err = t.Store.ReadRecord(terminalName)
	if readErr == nil {
		if err != nil || !bytes.Equal(current, terminal) {
			return result, errors.Join(errors.New("retained terminal changed during verification"), err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return result, errors.New("retained terminal appeared during verification")
	}
	if err := t.Store.Recheck(); err != nil {
		return result, err
	}
	state := terminalState
	if !completed {
		state = "PROVEN_EFFECT_RETAINED_HOLD"
	}
	result = NativeRecovery{State: state, TransactionID: id, NativeRequestSHA256: n.SHA256(), Intent: ref, TerminalState: terminalState, QualifiedOperation: qualified, FinalOperation: final, Chronology: steps}
	if readErr == nil {
		result.Terminal = stateReference(filepath.Join(t.Store.Root(), terminalName), terminal)
	}
	return result, nil
}

func stateReference(path string, raw []byte) state.Reference {
	return state.Reference{Path: path, SHA256: transactionHash(raw)}
}
