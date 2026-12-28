package land

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/kukutrain/journal"
	"github.com/prismyard/kukunochi/internal/profile"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/transition"
)

type LocalWorkspace = receipt.LocalWorkspace
type LocalObservation = receipt.LocalObservation
type LocalCheckSpec = receipt.LocalCheckSpec
type LocalCheckResult = receipt.LocalCheckResult
type LocalCheckOmitted = receipt.LocalCheckOmitted

type localGenerationFileKey struct{}

// LocalGenerationFile is borrowed only for source-owned child inheritance.
// The transaction owns its close; a child cannot outlive the held flock merely
// because the parent died while waiting for its graph-writing command.
func LocalGenerationFile(ctx context.Context) (*os.File, error) {
	file, ok := ctx.Value(localGenerationFileKey{}).(*os.File)
	if !ok || file == nil {
		return nil, errors.New("local generation descriptor is unavailable")
	}
	return file, nil
}

type LocalRequest struct {
	PolicyBase            string
	CommittedPolicySHA256 string
	QualifyOnly           bool
	ExternalRollback      bool `json:"external_rollback,omitempty"`
	Candidate             string
	Expected              string
	Actor                 string
	RollbackOf            string
	Checks                []LocalCheckSpec
	OmissionsStatus       string
	ChecksOmitted         []LocalCheckOmitted
}

type LocalResult struct {
	State             string            `json:"state"`
	Projection        string            `json:"projection"`
	TransactionID     string            `json:"transaction_id"`
	IntentPath        string            `json:"intent_path"`
	TerminalPath      string            `json:"terminal_path"`
	TerminalSHA256    string            `json:"terminal_sha256,omitempty"`
	Candidate         string            `json:"candidate"`
	Before            LocalObservation  `json:"before"`
	After             *LocalObservation `json:"after"`
	MutationTried     bool              `json:"mutation_tried"`
	IntentPublished   bool              `json:"intent_published"`
	TerminalPublished bool              `json:"terminal_published"`
}

// TrainFence authenticates a retained width-one plan under an actual
// generation acquisition. Its caller still has to pass normal admission.
type TrainFence func(context.Context, *receipt.GenerationLease, LocalRequest, LocalObservation, string, receipt.RootSnapshot) error

// LocalTransaction is the non-projecting, profile-bound effect path. Callbacks
// are source-owned process boundaries, never caller-supplied evidence. Check
// must execute this invocation in committed private trees and verify them
// afterwards; its complete selected list is bound into the intent.
type LocalTransaction struct {
	Train            TrainFence
	TrainPlan        string
	Repository       string
	ReceiptRoot      string
	PrimaryReference string
	SettingsSHA256   string
	HistoricalMain   string
	Observe          func(context.Context, LocalRequest) (LocalObservation, error)
	Check            func(context.Context, LocalRequest, LocalObservation) ([]LocalCheckResult, error)
	Recheck          func(context.Context) error
	Move             func(context.Context, string, string) error
	VerifyHistory    func(context.Context, LocalRequest, LocalObservation, LocalObservation, bool) error
	Predecessor      func(context.Context, LocalRequest, LocalObservation, receipt.RootSnapshot) (string, error)
	// Prepare may construct a forward rollback commit only after the held
	// receipt scan is clear. It may populate Candidate, not alter the contract.
	Prepare func(context.Context, LocalRequest) (LocalRequest, error)
	// Discard may remove what Prepare constructed when the transaction then
	// refuses without publishing an intent, so no record names the candidate.
	// It runs inside the same lock. Its outcome never changes the refusal.
	Discard func(context.Context, LocalRequest)
	Now     func() time.Time
}

// publishLocalRecord is the single publication call for a local intent.
var publishLocalRecord = func(store *state.Store, name string, raw []byte) error {
	return store.Publish(name, raw)
}

const localFailureFix = "inspect the exact profile, selected checks and retained receipts before retrying"

func localFailure(message string) error {
	return localFailureWithFix(message, localFailureFix)
}

func localFailureWithFix(message, fix string) error {
	return &Failure{Message: message, Fix: Fix{Kind: "local", Command: fix}, Stderr: []byte("TRUNK_GATE_REFUSED: " + message + "\nfix: " + fix + "\n")}
}

func localAbsolute(p string) bool {
	return p != "/" && filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsAny(p, "\x00\r\n")
}

func localRequestValid(r LocalRequest, preparing bool) bool {
	if r.PolicyBase != "" && !state.Hex(r.PolicyBase, 40) {
		return false
	}
	if r.CommittedPolicySHA256 != "" && !state.Hex(r.CommittedPolicySHA256, 64) {
		return false
	}
	if r.ExternalRollback && (r.RollbackOf == "" || r.QualifyOnly || r.PolicyBase == "" || r.PolicyBase == r.Expected) || r.PolicyBase != "" && !r.QualifyOnly && r.PolicyBase != r.Expected && !r.ExternalRollback {
		return false
	}
	if !state.Hex(r.Expected, 40) || (!preparing || r.Candidate != "") && !state.Hex(r.Candidate, 40) || (r.Candidate == r.Expected) != r.QualifyOnly || r.QualifyOnly && r.RollbackOf != "" || r.Actor == "" || len(r.Actor) > 4096 || strings.ContainsAny(r.Actor, "\x00\r\n") || r.RollbackOf != "" && !state.Hex(r.RollbackOf, 40) || len(r.Checks) < 1 || len(r.Checks) > 64 {
		return false
	}
	seen := map[string]bool{}
	seenCommitted := map[string]bool{}
	for _, check := range r.Checks {
		if check.ID == "" || seen[check.ID] || len(check.Argv) < 1 || !state.Hex(check.SHA256, 64) {
			return false
		}
		if check.CommittedID != "" {
			if r.CommittedPolicySHA256 == "" || len(check.CommittedID) > 4096 || strings.ContainsAny(check.CommittedID, "\x00\r\n") || seenCommitted[check.CommittedID] {
				return false
			}
			seenCommitted[check.CommittedID] = true
		}
		seen[check.ID] = true
	}
	if err := receipt.ValidateLocalOmissions(r.OmissionsStatus, r.ChecksOmitted, nil, r.CommittedPolicySHA256); err != nil {
		return false
	}
	return true
}

// localExpected names the first exact-tip condition that fails, with the
// observed values, so a refusal says which of them to correct.
func localExpected(o LocalObservation, r LocalRequest) error {
	if err := receipt.ValidateLocalObservation(o); err != nil {
		return localFailure(err.Error())
	}
	const general = "local protected line, candidate ancestry, or observation differs from the exact expected tip"
	switch {
	case !state.Hex(o.Operation, 128) || !state.Hex(o.CandidateTree, 40) || len(o.WorkspaceTargets) == 0:
		return localFailure(general)
	case o.Primary != r.Expected || o.Git != r.Expected:
		return localTipFailure(o, r)
	case r.QualifyOnly:
		return nil
	case len(o.CandidateParents) != 1:
		return localFailureWithFix("candidate has "+strconv.Itoa(len(o.CandidateParents))+" parents; only a commit with exactly one parent can land", "prepare a single-parent candidate that descends from the expected tip "+r.Expected)
	case !o.ExpectedAncestor:
		return localFailureWithFix("candidate does not descend from the expected tip "+r.Expected+"; nothing was moved", "rebase the candidate onto the expected tip "+r.Expected+" and land the rebased commit")
	case len(o.RangeMerges) != 0:
		return localFailureWithFix("candidate range contains merge commit "+o.RangeMerges[0]+"; only a linear descendant of the expected tip can land", "linearize the commits between the expected tip and the candidate, then land the rewritten commit")
	case r.RollbackOf != "" && o.CandidateParents[0] != r.Expected:
		return localFailure("rollback candidate is not a direct child of the expected tip " + r.Expected)
	}
	return nil
}

// localTipFailure names how the protected line differs from the expected tip.
// It reads only the two observed references, so the early advisory read and
// the authoritative observation under the lock refuse in the same words.
func localTipFailure(o LocalObservation, r LocalRequest) error {
	switch {
	case o.Primary == r.Expected && o.Git == r.Expected:
		return nil
	case r.RollbackOf != "" && r.Candidate == "":
		return localFailureWithFix("rollback base differs from the exact expected protected tip: the protected line is at "+o.Primary+" and its colocated Git reference at "+o.Git+", not at "+r.Expected+"; no restoring commit was prepared", "pass the current tip as --expected once the protected bookmark and its Git reference agree")
	case o.Primary != r.Expected && o.Primary == r.Candidate && o.Git == r.Candidate:
		return localFailureWithFix("protected line is already at the candidate "+o.Primary+", not at the expected tip "+r.Expected+"; nothing was moved", "nothing is left to land for this candidate; to land further work, pass the current tip "+o.Primary+" as --expected")
	case o.Primary != r.Expected:
		return localFailureWithFix("protected line is at "+o.Primary+", not at the expected tip "+r.Expected+"; nothing was moved", "rebase the candidate onto the current tip "+o.Primary+" and pass that tip as --expected")
	}
	return localFailureWithFix("colocated Git reference is at "+o.Git+" while the protected line is at the expected tip "+r.Expected+"; nothing was moved", "bring the protected bookmark and its colocated Git reference back into agreement, then retry")
}

// LocalStaleTip is an advisory early answer to the commonest refusal, a tip
// that moved since the caller read it. It decides nothing a landing relies on:
// Run observes and compares again under the lock. A nil result means only that
// the two references matched the expected tip at the observed operation.
func LocalStaleTip(observed LocalObservation, request LocalRequest) error {
	if !state.Hex(observed.Primary, 40) || !state.Hex(observed.Git, 40) || !state.Hex(request.Expected, 40) {
		return localFailure("local protected line could not be compared with the expected tip")
	}
	return localTipFailure(observed, request)
}

func localUnchanged(a, b LocalObservation) bool {
	return a.CandidateTree == b.CandidateTree && a.ExpectedAncestor == b.ExpectedAncestor && reflect.DeepEqual(a.RangeMerges, b.RangeMerges) && reflect.DeepEqual(a.CandidateParents, b.CandidateParents) && reflect.DeepEqual(a.WorkspaceTargets, b.WorkspaceTargets)
}

func (t LocalTransaction) policy() receipt.ValidationPolicy {
	return receipt.ValidationPolicy{ReceiptRoot: t.ReceiptRoot, RepositoryRoot: t.Repository, PrimaryReference: t.PrimaryReference, HistoricalMain: t.HistoricalMain}
}

// Preflight observes retained evidence only. It creates no root or lock and
// cannot substitute for Run's fresh held scan.
func (t LocalTransaction) Preflight(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	snapshot, err := receipt.ReadRootSnapshot(t.ReceiptRoot, 16<<20)
	if err != nil {
		return err
	}
	report := receipt.ValidateSnapshot(snapshot, t.policy())
	if report.PairState != receipt.PairClear && report.PairState != receipt.PairNoLocalEvidence {
		return errors.Join(localFailure("local receipt history is held; never replay an unknown effect"), report.Err)
	}
	return nil
}

type localLandWaitKey struct{}

const MaxLocalLandWait = 5 * time.Minute

// WithLocalLandWait selects a lock budget for primary local land. The default
// is a single nonblocking attempt. The pinned request is never replayed.
func WithLocalLandWait(ctx context.Context, bound time.Duration) context.Context {
	return context.WithValue(ctx, localLandWaitKey{}, bound)
}

func acquireLocalGeneration(ctx context.Context, lock *receipt.Store, bound time.Duration) (func() error, error) {
	if bound == 0 {
		return lock.Acquire(ctx)
	}
	unlock, err := lock.AcquireWithin(ctx, bound)
	if errors.Is(err, receipt.ErrLockHeld) {
		return nil, errors.Join(err, localFailureWithFix("generation lock wait timed out after "+bound.String()+" before landing",
			"inspect the active landing and current tip with kuku status before choosing the next candidate"))
	}
	return unlock, err
}

// TrainTransaction binds exactly one receipt name to a durable plan. No
// matching tip, timestamp, actor or earlier request can stand in for it.
func TrainTransaction(plan string) string {
	if !state.Hex(plan, 64) {
		return ""
	}
	return string(receipt.FamilyLocalRef) + "-" + state.Digest([]byte("kuku.train-transaction.v1\x00" + plan))[:32]
}

func (t LocalTransaction) Run(ctx context.Context, request LocalRequest) (result LocalResult, err error) {
	result = LocalResult{State: "REFUSED_BEFORE_MUTATION", Projection: "none", Candidate: request.Candidate}
	if ctx == nil || t.Observe == nil || t.Check == nil || t.Recheck == nil || t.Move == nil || t.VerifyHistory == nil || !localAbsolute(t.Repository) || profile.IsReservedRepository(t.Repository) || !localAbsolute(t.ReceiptRoot) || !state.Hex(t.SettingsSHA256, 64) || !localRequestValid(request, t.Prepare != nil) {
		return result, localFailure("local transaction binding or request is incomplete")
	}
	if (t.Train == nil && t.TrainPlan != "") || (t.Train != nil && TrainTransaction(t.TrainPlan) == "") {
		return result, localFailure("missing or unexpected train plan")
	}
	if _, e := profile.ProtectedReference(t.PrimaryReference); e != nil {
		return result, localFailure(e.Error())
	}
	bound, wait := ctx.Value(localLandWaitKey{}).(time.Duration)
	if wait && (bound <= 0 || bound > MaxLocalLandWait || request.QualifyOnly || request.RollbackOf != "" || t.Prepare != nil) {
		return result, localFailure("a bounded generation lock wait requires an ordinary primary landing")
	}
	if t.Repository == t.ReceiptRoot || strings.HasPrefix(t.ReceiptRoot, t.Repository+"/") || strings.HasPrefix(t.Repository, t.ReceiptRoot+"/") {
		return result, localFailure("local receipt custody overlaps the source repository")
	}
	if t.Now == nil {
		t.Now = time.Now
	}
	if err = t.Recheck(ctx); err != nil {
		return result, err
	}
	lock, err := receipt.OpenStore(t.ReceiptRoot)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	unlock, err := acquireLocalGeneration(ctx, lock, bound)
	if err != nil {
		return result, err
	}
	defer func() {
		if unlock != nil {
			err = errors.Join(err, unlock())
		}
	}()
	unheld := ctx
	heldFile, err := lock.HeldFile()
	if err != nil {
		return result, err
	}
	ctx = context.WithValue(ctx, localGenerationFileKey{}, heldFile)
	ctx, err = withLocalGenerationLease(ctx, lock)
	if err != nil {
		return result, err
	}
	if wait {

		if err = errors.Join(t.Recheck(ctx), ctx.Err(), lock.Recheck()); err != nil {
			return result, err
		}
	}

	clear := func() error {
		if t.Train != nil {
			return nil
		}
		held, e := LocalGenerationLease(ctx)
		if e != nil {
			return e
		}
		return journal.CheckClear(held, t.ReceiptRoot)
	}
	if err = clear(); err != nil {
		return result, err
	}
	if err = state.ReconcilePending(t.ReceiptRoot); err != nil {
		return result, err
	}
	store, err := state.OpenExistingWriter(t.ReceiptRoot, []string{t.Repository})
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	var ownIntentRaw []byte
	var pairMemo receipt.PairMemo
	var retainedSnapshot receipt.RootSnapshot
	scan := func(except string) error {
		if err := clear(); err != nil {
			return err
		}
		if err := lock.Recheck(); err != nil {
			return err
		}
		if err := store.Recheck(); err != nil {
			return err
		}
		snapshot, err := receipt.ReadRootSnapshot(t.ReceiptRoot, 16<<20)
		if err != nil {
			return err
		}
		if except != "" {
			found := false
			filtered := make([]receipt.RootRecord, 0, len(snapshot.Records))
			for _, record := range snapshot.Records {
				if record.Name == except+".terminal.json" {
					return localFailure("current local transaction terminal appeared before publication")
				}
				if record.Name == except+".intent.json" {
					if found || len(ownIntentRaw) == 0 || !bytes.Equal(record.Raw, ownIntentRaw) {
						return localFailure("qualified current local intent changed")
					}
					found = true
					continue
				}
				filtered = append(filtered, record)
			}
			if !found {
				return localFailure("qualified current local intent disappeared")
			}
			snapshot.Records = filtered
			if len(filtered) == 0 {
				snapshot.State = receipt.PairNoLocalEvidence
			}
		}
		report := receipt.ValidateSnapshotMemo(snapshot, t.policy(), &pairMemo)
		if report.PairState != receipt.PairClear && report.PairState != receipt.PairNoLocalEvidence {
			return errors.Join(localFailure("local receipt history is held; never replay an unknown effect"), report.Err)
		}
		retainedSnapshot = snapshot
		return lock.Recheck()
	}
	if err = scan(""); err != nil {
		return result, err
	}
	var beforePrepare *LocalObservation
	if t.Prepare != nil {
		baseRequest := request
		baseRequest.Candidate = request.Expected
		observed, observeErr := t.Observe(ctx, baseRequest)
		if observeErr != nil {
			return result, observeErr
		}
		if observed.Primary != request.Expected || observed.Git != request.Expected || len(observed.WorkspaceTargets) == 0 {
			result.Before = observed
			if tipErr := localTipFailure(observed, request); tipErr != nil {
				return result, tipErr
			}
			return result, localFailure("rollback base reports no workspace targets; no restoring commit was prepared")
		}
		beforePrepare = &observed
		original := request
		request, err = t.Prepare(ctx, request)
		if err != nil {
			return result, err
		}
		if request.PolicyBase != original.PolicyBase || request.CommittedPolicySHA256 != original.CommittedPolicySHA256 || request.QualifyOnly != original.QualifyOnly || request.ExternalRollback != original.ExternalRollback || request.Expected != original.Expected || request.Actor != original.Actor || request.RollbackOf != original.RollbackOf || !reflect.DeepEqual(request.Checks, original.Checks) || request.OmissionsStatus != original.OmissionsStatus || !reflect.DeepEqual(request.ChecksOmitted, original.ChecksOmitted) || original.Candidate != "" && request.Candidate != original.Candidate || !localRequestValid(request, false) {
			return result, localFailure("local preparation changed the declared transaction contract")
		}
		if t.Discard != nil {
			prepared := request
			defer func() {
				if err != nil && result.State == "REFUSED_BEFORE_MUTATION" && !result.IntentPublished && !result.MutationTried {
					t.Discard(ctx, prepared)
				}
			}()
		}
	}
	result.Candidate = request.Candidate
	before, err := t.Observe(ctx, request)
	if err != nil {
		return result, err
	}

	result.Before = before
	if err = localExpected(before, request); err != nil {
		return result, err
	}
	if beforePrepare != nil {
		if !reflect.DeepEqual(beforePrepare.WorkspaceTargets, before.WorkspaceTargets) {
			return result, localFailure("rollback preparation changed workspace targets")
		}
		if err = t.VerifyHistory(ctx, request, *beforePrepare, before, false); err != nil {
			return result, err
		}
	}
	result.Before, result.After = before, &before
	var checks []LocalCheckResult
	if t.Train == nil {
		checks, err = t.Check(ctx, request, before)
	} else {

		if wait || t.Prepare != nil || request.RollbackOf != "" || request.QualifyOnly || t.Predecessor == nil || len(before.CandidateParents) != 1 || before.CandidateParents[0] != request.Expected {
			return result, localFailure("train requires an exact direct child of the current primary")
		}
		predecessor, e := t.Predecessor(ctx, request, before, retainedSnapshot)
		if e != nil {
			return result, e
		}
		held, e := LocalGenerationLease(ctx)
		if e != nil {
			return result, e
		}
		if e = t.Train(ctx, held, request, before, predecessor, retainedSnapshot); e != nil {
			return result, e
		}
		prior := retainedSnapshot
		e = unlock()
		unlock = nil
		if e != nil {
			return result, e
		}
		checks, err = t.Check(unheld, request, before)
		if err != nil {
			return result, err
		}
		unlock, err = lock.Acquire(unheld)
		if err != nil {
			return result, err
		}
		heldFile, err = lock.HeldFile()
		if err != nil {
			return result, err
		}
		ctx, err = withLocalGenerationLease(context.WithValue(unheld, localGenerationFileKey{}, heldFile), lock)
		if err != nil {
			return result, err
		}
		if err = scan(""); err != nil {
			return result, err
		}
		if !reflect.DeepEqual(prior, retainedSnapshot) {
			return result, localFailure("receipt history changed while train checks ran")
		}
	}
	if err != nil {
		return result, err
	}
	if err = receipt.ValidateLocalChecks(request.Checks, checks); err != nil {
		return result, localFailureWithFix(err.Error()+"; nothing was moved", "read the CHECK lines above for the check that was not green and its own remedy; correct the commit or the check, then land again with the same expected tip")
	}
	if err = t.Recheck(ctx); err != nil {
		return result, err
	}
	qualified, err := t.Observe(ctx, request)
	if err != nil {
		return result, err
	}
	if err = localExpected(qualified, request); err != nil {
		return result, err
	}
	if !localUnchanged(before, qualified) {
		return result, localFailure("workspace targets or committed check inputs changed during local qualification")
	}
	if err = t.VerifyHistory(ctx, request, before, qualified, false); err != nil {
		return result, err
	}
	result.Before, result.After = qualified, &qualified
	previous := ""
	if t.Predecessor != nil {
		previous, err = t.Predecessor(ctx, request, qualified, retainedSnapshot)
		if err != nil {
			return result, err
		}
	}
	if t.Train != nil {
		result.TransactionID = TrainTransaction(t.TrainPlan)
	} else {
		var nonce [16]byte
		if _, err = rand.Read(nonce[:]); err != nil {
			return result, err
		}
		result.TransactionID = string(receipt.FamilyLocalRef) + "-" + hex.EncodeToString(nonce[:])
	}
	result.IntentPath = filepath.Join(t.ReceiptRoot, result.TransactionID+".intent.json")
	result.TerminalPath = filepath.Join(t.ReceiptRoot, result.TransactionID+".terminal.json")
	omittedChecks, err := receipt.MergeLocalOmissions(request.OmissionsStatus, request.CommittedPolicySHA256, request.ChecksOmitted, checks)
	if err != nil {
		return result, localFailure(err.Error())
	}
	intent := receipt.LocalIntent{PreviousTransaction: previous, PolicyBase: request.PolicyBase, Schema: receipt.LocalIntentSchema, Projection: "none", Transaction: result.TransactionID, ReceiptRoot: t.ReceiptRoot, Repository: t.Repository, PrimaryRef: t.PrimaryReference, SettingsSHA256: t.SettingsSHA256, CommittedPolicySHA256: request.CommittedPolicySHA256, Expected: request.Expected, Candidate: request.Candidate, Actor: request.Actor, RollbackOf: request.RollbackOf, QualifyOnly: request.QualifyOnly, ExternalRollback: request.ExternalRollback, Qualified: qualified, Checks: checks, OmissionsStatus: request.OmissionsStatus, ChecksOmitted: omittedChecks, CreatedAt: t.Now().UTC().Format(time.RFC3339Nano)}
	if t.Predecessor != nil {
		if err := receipt.ValidateLocalPredecessor(intent, retainedSnapshot, t.policy()); err != nil {
			return result, err
		}
	}
	validatePredecessor := func(ctx context.Context) error {
		if t.Predecessor == nil {
			return nil
		}
		current, err := t.Predecessor(ctx, request, qualified, retainedSnapshot)
		if err != nil {
			return err
		}
		if current != previous {
			return localFailure("the completed receipt predecessor changed before the local effect")
		}
		if t.Train != nil {
			held, e := LocalGenerationLease(ctx)
			if e != nil {
				return e
			}
			if e = t.Train(ctx, held, request, qualified, previous, retainedSnapshot); e != nil {
				return e
			}
		}
		return receipt.ValidateLocalPredecessor(intent, retainedSnapshot, t.policy())
	}
	intentRaw, err := state.Encode(intent)
	if err != nil {
		return result, err
	}
	ownIntentRaw = intentRaw
	validateOwnPair := func(terminalRaw []byte, published bool) error {
		if err := lock.Recheck(); err != nil {
			return err
		}
		if err := store.Recheck(); err != nil {
			return err
		}
		intentName, terminalName := result.TransactionID+".intent.json", result.TransactionID+".terminal.json"

		read := func(name string) ([]byte, error) {
			raw, err := store.Read(name, 16<<20)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("%w: %s: %w", receipt.ErrReceiptRecordUnsafe, name, err)
			}
			return raw, err
		}
		intent, err := read(intentName)
		if errors.Is(err, os.ErrNotExist) {
			return localFailure("qualified current local intent disappeared")
		}
		if err != nil {
			return err
		}
		if !bytes.Equal(intent, intentRaw) {
			return localFailure("qualified current local intent changed")
		}
		terminal, err := read(terminalName)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err == nil && (!published || !bytes.Equal(terminal, terminalRaw)) {
			return localFailure("current local terminal appeared early or changed")
		}
		if !published {
			terminal = terminalRaw
		} else if err != nil {
			return localFailure("current local transaction terminal disappeared")
		}
		current := receipt.RootSnapshot{Root: t.ReceiptRoot, State: receipt.PairHold, Records: []receipt.RootRecord{
			{Name: intentName, Raw: intent}, {Name: terminalName, Raw: terminal},
		}}
		linked := current
		linked.Records = append(append([]receipt.RootRecord{}, retainedSnapshot.Records...), current.Records...)
		report := receipt.ValidateSnapshotMemo(linked, t.policy(), &pairMemo)
		if report.PairState != receipt.PairClear {
			return errors.Join(localFailure("current local transaction pair did not validate"), report.Err)
		}
		return lock.Recheck()
	}
	var last *LocalObservation = &qualified

	unresolved := func() string {
		if result.MutationTried {
			return "UNKNOWN_AFTER_MUTATION_ATTEMPT"
		}
		return "UNKNOWN_AFTER_INTENT_PUBLICATION"
	}
	terminal := func(ctx context.Context, status string, cause error) error {
		if StopsJJ(cause) {
			result.State = unresolved()
			result.After = nil
			return cause
		}
		bindingErr := t.Recheck(ctx)
		if bindingErr != nil && !StopsJJ(bindingErr) {

			bindingErr = t.Recheck(ctx)
		}
		if bindingErr != nil {
			result.State = unresolved()
			result.After = nil
			return errors.Join(cause, bindingErr)
		}
		observed, observeErr := t.Observe(ctx, request)
		if observeErr == nil {
			last = &observed
		} else {
			last = nil
			if status == "REFUSED_BEFORE_MUTATION" {
				status = "UNKNOWN_AFTER_INTENT_PUBLICATION"
				cause = errors.Join(cause, observeErr)
			}
		}
		result.State, result.After = status, last
		if (status == "LANDED" || status == "QUALIFIED") && (observeErr != nil || observed.Primary != request.Candidate || observed.Git != request.Candidate || !localUnchanged(qualified, observed)) {
			status = unresolved()
			if request.QualifyOnly && !result.MutationTried && observeErr == nil && observed.Primary == request.Candidate && observed.Git == request.Candidate {
				status = "REFUSED_BEFORE_MUTATION"
			}
			result.State = status
			cause = errors.Join(cause, observeErr, localFailure("local protected-ref effect or preserved workspace targets could not be established"))
		}
		if status == "LANDED" || status == "QUALIFIED" {
			if historyErr := t.VerifyHistory(ctx, request, qualified, observed, !request.QualifyOnly); historyErr != nil {
				status, result.State = unresolved(), unresolved()
				if request.QualifyOnly && !result.MutationTried && observed.Primary == request.Candidate && observed.Git == request.Candidate {
					status, result.State = "REFUSED_BEFORE_MUTATION", "REFUSED_BEFORE_MUTATION"
				}
				cause = errors.Join(cause, historyErr)
			}
		}
		if ownErr := scan(result.TransactionID); ownErr != nil {
			status = "UNKNOWN_AFTER_INTENT_PUBLICATION"
			if result.MutationTried {
				status = "UNKNOWN_AFTER_MUTATION_ATTEMPT"
			}
			result.State = status
			cause = errors.Join(cause, ownErr)
		}
		reason := ""
		if cause != nil {
			reason = cause.Error()
		}
		record := receipt.LocalTerminal{Schema: receipt.LocalTerminalSchema, Projection: "none", Transaction: result.TransactionID, IntentSHA256: state.Digest(intentRaw), State: status, MutationTried: result.MutationTried, Observed: last, Reason: reason, CreatedAt: t.Now().UTC().Format(time.RFC3339Nano)}
		raw, encodeErr := state.Encode(record)
		if encodeErr != nil {
			return errors.Join(cause, encodeErr)
		}
		completed := status == "LANDED" || status == "QUALIFIED" || status == "REFUSED_BEFORE_MUTATION"
		if completed {
			if err := validateOwnPair(raw, false); err != nil {
				status = "UNKNOWN_AFTER_INTENT_PUBLICATION"
				if result.MutationTried {
					status = "UNKNOWN_AFTER_MUTATION_ATTEMPT"
				}
				result.State = status
				cause = errors.Join(cause, err)
				record.State, record.Reason = status, cause.Error()
				raw, encodeErr = state.Encode(record)
				if encodeErr != nil {
					return errors.Join(cause, encodeErr)
				}
				completed = false
			}
		}
		if err := lock.Recheck(); err != nil {
			result.State = unresolved()
			return errors.Join(cause, err)
		}
		if err := store.Publish(result.TransactionID+".terminal.json", raw); err != nil {
			result.State = unresolved()
			return errors.Join(cause, err)
		}
		result.TerminalPublished = true
		result.TerminalSHA256 = state.Digest(raw)
		if completed {
			if err := store.ConfirmDurableRecords(map[string][]byte{result.TransactionID + ".intent.json": intentRaw, result.TransactionID + ".terminal.json": raw}); err != nil {
				result.State = "UNKNOWN_AFTER_INTENT_PUBLICATION"
				if result.MutationTried {
					result.State = "UNKNOWN_AFTER_MUTATION_ATTEMPT"
				}
				return errors.Join(cause, err)
			}
			if err := validateOwnPair(raw, true); err != nil {
				result.State = "UNKNOWN_AFTER_INTENT_PUBLICATION"
				if result.MutationTried {
					result.State = "UNKNOWN_AFTER_MUTATION_ATTEMPT"
				}
				return errors.Join(cause, err)
			}
		}
		return cause
	}
	err = (transition.Ladder{
		Publish: func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := t.Recheck(ctx); err != nil {
				return err
			}
			if err := scan(""); err != nil {
				return err
			}
			if err := validatePredecessor(ctx); err != nil {
				return err
			}
			if err := publishLocalRecord(store, result.TransactionID+".intent.json", intentRaw); err != nil {
				// A publication that linked nothing leaves no intent behind and
				// is an ordinary refusal. Only a linked or unprovable name holds.
				var publication *state.PublicationError
				_, named := os.Lstat(result.IntentPath)
				if errors.As(err, &publication) && publication.Published || !errors.Is(named, os.ErrNotExist) {
					result.State = "UNKNOWN_AFTER_INTENT_PUBLICATION"
				}
				return err
			}
			result.IntentPublished = true
			return nil
		},
		Reobserve: func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := scan(result.TransactionID); err != nil {
				return err
			}
			if err := validatePredecessor(ctx); err != nil {
				return err
			}
			if err := t.Recheck(ctx); err != nil {
				return err
			}
			current, err := t.Observe(ctx, request)
			if err != nil {
				return err
			}
			if err := localExpected(current, request); err != nil {
				return err
			}
			if !localUnchanged(qualified, current) {
				return localFailure("workspace targets or committed input changed before local effect")
			}
			if err := t.VerifyHistory(ctx, request, qualified, current, false); err != nil {
				return err
			}
			return scan(result.TransactionID)
		},
		Attempt: func(ctx context.Context) error {
			if request.QualifyOnly {
				return nil
			}
			result.MutationTried = true
			return t.Move(ctx, request.Expected, request.Candidate)
		},
		Terminal: func(ctx context.Context) error {
			status := "LANDED"
			if request.QualifyOnly {
				status = "QUALIFIED"
			}
			return terminal(ctx, status, nil)
		},
		Refuse: func(_ context.Context, cause error) error { return cause },
		Abort:  func(ctx context.Context, cause error) error { return terminal(ctx, "REFUSED_BEFORE_MUTATION", cause) },
		Unknown: func(ctx context.Context, cause error) error {
			return terminal(ctx, unresolved(), cause)
		},
	}).Run(ctx)
	if err != nil {
		return result, fmt.Errorf("local transaction %s state=%s: %w", result.TransactionID, result.State, err)
	}
	return result, nil
}
