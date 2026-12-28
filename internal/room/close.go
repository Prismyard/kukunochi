package room

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"
)

var gateOrder = []string{"ARGUMENT", "MUTEX", "STATE", "ALREADY_CLOSED", "PENDING", "HOLD_SCAN", "OBSERVATION", "BINDING", "UNSUPPORTED_HANDOFF", "CARD", "LIFECYCLE", "BLOCKERS", "LANDED_EVIDENCE", "ON_TRUNK", "CARRIER_BOOKMARK", "RELEASE", "TARGET", "SPARSE", "PHYSICAL", "REVALIDATION", "PROCESS_VISIBILITY", "PROCESS_LEASE", "FINAL_BOUNDARY", "MUTATION", "POSTCHECK"}

func (e Engine) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}
func randomID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
func conditions(failed string) []GateResult {
	rows := []GateResult{}
	reached := true
	for _, g := range gateOrder {
		result := "NOT_REACHED"
		if reached {
			result = "PASS"
		}
		if g == failed {
			result = "FAIL"
			reached = false
		}
		rows = append(rows, GateResult{g, result})
	}
	return rows
}
func canonicalPath(p string) bool {
	return len(p) > 1 && len(p) <= 4096 && filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsAny(p, "\x00\r\n")
}
func validWriter(w *Writer) bool {
	return w != nil && w.Impl == "go" && w.Version != "" && state.Hex(w.BinarySHA256, 64) && state.Hex(w.ProfileSHA256, 64) && (w.ShimSHA256 == nil || state.Hex(*w.ShimSHA256, 64)) && w.Confidence == "declared"
}
func (e Engine) newDecision(r Request) (CloseRecord, error) {
	id, err := randomID()
	if err != nil {
		return CloseRecord{}, err
	}
	attempt, err := randomID()
	if err != nil {
		return CloseRecord{}, err
	}
	now := e.now()
	no := false
	return CloseRecord{Schema: CloseSchema, ID: id, AttemptID: attempt, Key: state.Digest([]byte(r.TransactionID + "\x00" + r.Workspace)), TransactionID: r.TransactionID, Workspace: r.Workspace, Request: RequestBinding{Workspace: r.Workspace, Root: r.Root, Repository: r.Repository, GitDirectory: r.GitDirectory, TransactionID: r.TransactionID, Role: r.Role}, Role: r.Role, Accounting: r.Accounting, Writer: e.Writer, State: "HELD", Action: "NONE", Release: r.Release, MutationAttempted: &no, Preconditions: conditions("ARGUMENT"), StartedAt: now, DecidedAt: now}, nil
}
func validRequest(r Request) bool {
	release := r.Release == (state.Reference{}) || canonicalPath(r.Release.Path) && state.Hex(r.Release.SHA256, 64)
	return ValidName(r.Workspace) && canonicalPath(r.Root) && canonicalPath(r.Repository) && canonicalPath(r.GitDirectory) && strings.HasPrefix(r.TransactionID, "trunk-generation-") && len(r.TransactionID) <= 256 && !strings.ContainsAny(r.TransactionID, "/\\\x00\r\n") && r.Role == "LANDED_ROOM" && r.Accounting == nil && release
}
func (e Engine) Close(ctx context.Context, r Request) (CloseRecord, error) {
	record, err := e.newDecision(r)
	if err != nil {
		return record, err
	}
	if !validRequest(r) || e.Lock == nil || e.State == nil || e.Backend == nil || !validWriter(e.Writer) {
		return e.held(record, "ARGUMENT", errors.New("close request/profile incomplete"))
	}
	release, err := e.Lock.Acquire(ctx)
	if err != nil {
		return e.held(record, "MUTEX", err)
	}
	defer release()
	lease, err := e.Lock.HeldLease()
	if err != nil {
		return e.held(record, "MUTEX", err)
	}
	return e.closeHeld(ctx, r, record, lease)
}

// CloseWithHeldLock is for a later landing consumer. It verifies the original
// acquisition capability and never recursively calls Acquire.
func (e Engine) CloseWithHeldLock(ctx context.Context, r Request, lease *receipt.GenerationLease) (CloseRecord, error) {
	record, err := e.newDecision(r)
	if err != nil {
		return record, err
	}
	if !validRequest(r) || e.State == nil || e.Backend == nil || !validWriter(e.Writer) {
		return e.held(record, "ARGUMENT", errors.New("close request/profile incomplete"))
	}
	if !lease.BoundTo(e.Lock) {
		return e.held(record, "MUTEX", receipt.ErrLockMissing)
	}
	if err = lease.Recheck(); err != nil {
		return e.held(record, "MUTEX", err)
	}
	return e.closeHeld(ctx, r, record, lease)
}
func (e Engine) closeHeld(ctx context.Context, r Request, record CloseRecord, lease *receipt.GenerationLease) (CloseRecord, error) {
	defer e.Backend.EndInspection(context.WithoutCancel(ctx))
	if err := e.State.Recheck(); err != nil {
		return e.held(record, "STATE", err)
	}
	closed, unknown, err := e.history(r, record.Key)
	if err != nil {
		return e.held(record, "STATE", err)
	}
	if closed != nil {
		raw, _ := state.Encode(closed)
		ref := e.decisionRef(*closed, raw)
		record.RelatedDecision = &ref
		if err := e.ledger(*closed, raw, true); err != nil {
			return e.held(record, "STATE", fmt.Errorf("closed receipt retained; ledger repair failed: %w", err))
		}
		return e.held(record, "ALREADY_CLOSED", errors.New("room already closed for transaction; no mutation replay"))
	}
	if unknown != nil {
		record.State = "UNKNOWN_AFTER_MUTATION_ATTEMPT"
		record.MutationAttempted = nil
		record.RelatedDecision = unknown
		record.Preconditions = conditions("PENDING")
		g := "PENDING"
		record.FailedGate = &g
		return e.finish(record, errors.New("unresolved pending/mutation uncertainty; never replay"))
	}
	snapshot, err := e.snapshot(lease)
	if err != nil {
		return e.held(record, "HOLD_SCAN", err)
	}
	before, err := e.Backend.Observe(ctx, r.Workspace)
	if err != nil || before == nil {
		return e.held(record, "OBSERVATION", errors.Join(err, errors.New("before observation unavailable")))
	}
	record.Before = before
	release, releaseRaw, releases, releaseErr := readRequestRelease(r, e.now())
	if g, err := e.observationGate(r, before, release, snapshot, releaseErr); err != nil {
		return e.held(record, g, err)
	}

	pending := Pending{Schema: PendingSchema, AttemptID: record.AttemptID, DecisionID: record.ID, Key: record.Key, TransactionID: r.TransactionID, Workspace: r.Workspace, Root: r.Root, Repository: r.Repository, Release: r.Release, Before: before, At: e.now()}
	pendingRaw, err := state.Encode(pending)
	if err != nil {
		return e.held(record, "STATE", err)
	}
	pendingSHA := state.Digest(pendingRaw)
	err = e.State.Publish("room-pending-"+record.Key+"-"+record.AttemptID+".json", pendingRaw)
	publication := publicationStatus(err)
	record.PendingPublication = &publication
	if err != nil {
		var published *state.PublicationError
		if errors.As(err, &published) && published.Published {
			record.PendingSHA256 = &pendingSHA
		}
		return e.held(record, "STATE", err)
	}
	record.PendingSHA256 = &pendingSHA

	snapshot, err = e.snapshot(lease)
	if err != nil {
		return e.held(record, "HOLD_SCAN", err)
	}
	revalidated, err := e.Backend.Observe(ctx, r.Workspace)
	if err != nil || revalidated == nil {
		return e.held(record, "REVALIDATION", errors.Join(err, errors.New("revalidation unavailable")))
	}
	record.Revalidated = revalidated

	snapshot, err = e.snapshot(lease)
	if err != nil {
		return e.held(record, "HOLD_SCAN", err)
	}
	release, freshRelease, releases, releaseErr := readRequestRelease(r, e.now())
	if !slices.Equal(freshRelease, releaseRaw) {
		releaseErr = errors.Join(releaseErr, errors.New("release changed after pending"))
	}
	if g, err := e.observationGate(r, revalidated, release, snapshot, releaseErr); err != nil {
		return e.held(record, g, err)
	}
	if !sameStable(before, revalidated, true) {
		return e.held(record, "REVALIDATION", errors.New("complete observation binding changed after pending"))
	}
	if err = e.Backend.EndInspection(ctx); err != nil {
		return e.held(record, "PROCESS_VISIBILITY", err)
	}
	processes, err := e.Backend.FinalProcesses(ctx, r.Root)
	record.Processes = &processes
	if err != nil || !processes.Complete {
		return e.held(record, "PROCESS_VISIBILITY", errors.Join(err, errors.New("all-user visibility unknown")))
	}
	if len(processes.Leases) > 0 {
		return e.held(record, "PROCESS_LEASE", errors.New("positive process lease"))
	}

	if err = lease.Recheck(); err != nil {
		return e.held(record, "FINAL_BOUNDARY", err)
	}
	if err = e.State.Recheck(); err != nil {
		return e.held(record, "FINAL_BOUNDARY", err)
	}
	if err = ctx.Err(); err != nil {
		return e.held(record, "FINAL_BOUNDARY", err)
	}
	if err = releases.current(e.now()); err != nil {
		return e.held(record, "FINAL_BOUNDARY", err)
	}
	if len(*before.Patterns) > 0 {
		yes := true
		record.MutationAttempted = &yes
		record.State = "UNKNOWN_AFTER_MUTATION_ATTEMPT"
		if err = e.Backend.ClearSparse(ctx, r.Root); err != nil {
			g := "MUTATION"
			record.FailedGate = &g
			record.Preconditions = conditions(g)
			return e.finish(record, err)
		}
		record.Action = "SPARSE_CLEARED"
	} else {
		record.Action = "ALREADY_EMPTY"
	}
	after, err := e.Backend.Observe(ctx, r.Workspace)
	if err == nil && after != nil {
		record.After = after
		if after.Operation != nil && record.Revalidated != nil && record.Revalidated.Operation != nil {
			changed := *after.Operation != *record.Revalidated.Operation
			record.OpChanged = &changed
		}
	} else {
		return e.postFailure(record, errors.Join(err, errors.New("after observation unavailable")))
	}
	snapshot, err = e.snapshot(lease)
	if err != nil {
		return e.postFailure(record, err)
	}
	if _, err = e.observationGate(r, after, release, snapshot, nil); err != nil {
		return e.postFailure(record, err)
	}
	if !sameStable(before, after, false) || after.Patterns == nil || len(*after.Patterns) != 0 || after.Physical == nil || after.Physical.Kind != "ONLY_JJ" {
		return e.postFailure(record, errors.New("postcheck workspace/repository/parent/tree/card/physical binding changed"))
	}
	record.State = "CLOSED"
	record.Preconditions = conditions("")
	record.FailedGate = nil
	return e.finish(record, nil)
}
func (e Engine) postFailure(record CloseRecord, cause error) (CloseRecord, error) {
	if record.MutationAttempted != nil && *record.MutationAttempted {
		record.State = "UNKNOWN_AFTER_MUTATION_ATTEMPT"
	} else {
		record.State = "HELD"
		record.Action = "NONE"
		record.After = nil
		record.OpChanged = nil
	}
	g := "POSTCHECK"
	record.FailedGate = &g
	record.Preconditions = conditions(g)
	return e.finish(record, cause)
}
func (e Engine) held(record CloseRecord, gate string, cause error) (CloseRecord, error) {
	record.State = "HELD"
	record.After = nil
	record.OpChanged = nil
	record.Action = "NONE"
	record.FailedGate = &gate
	record.Preconditions = conditions(gate)
	return e.finish(record, cause)
}
func (e Engine) snapshot(lease *receipt.GenerationLease) (receipt.RootSnapshot, error) {
	if err := lease.Recheck(); err != nil {
		return receipt.RootSnapshot{}, err
	}
	snapshot, err := e.Lock.Snapshot()
	if err != nil {
		return snapshot, err
	}
	policy := e.Policy
	policy.ReceiptRoot = e.Lock.Root()
	report := receipt.ValidateSnapshot(snapshot, policy)
	if report.Err != nil {
		return snapshot, report.Err
	}
	if report.PairState != receipt.PairClear && report.PairState != receipt.PairNoLocalEvidence {
		return snapshot, errors.New("receipt hold scan did not clear")
	}
	return snapshot, nil
}
func identityKnown(i FileIdentity) bool { return i.Device != 0 && i.Inode != 0 && i.Links > 0 }
func ancestry(nodes []CommitNode, descendant, ancestor string) bool {
	if len(nodes) < 1 || len(nodes) > 1024 || nodes[0].Commit != descendant || nodes[len(nodes)-1].Commit != ancestor {
		return false
	}
	seen := map[string]bool{}
	for index, node := range nodes {
		if !state.Hex(node.Commit, 40) || seen[node.Commit] || node.Parents == nil || len(node.Parents) > 1024 {
			return false
		}
		seen[node.Commit] = true
		for _, parent := range node.Parents {
			if !state.Hex(parent, 40) {
				return false
			}
		}
		if index+1 < len(nodes) && !slices.Contains(node.Parents, nodes[index+1].Commit) {
			return false
		}
	}
	return true
}
func (e Engine) observationGate(r Request, o *Observation, release Release, snapshot receipt.RootSnapshot, releaseErr error) (string, error) {
	fail := func(g string) (string, error) { return g, fmt.Errorf("room gate %s", g) }
	if o.Workspace == nil || *o.Workspace != r.Workspace || o.Root == nil || *o.Root != r.Root || o.Binding == nil || o.Binding.Repository != r.Repository || o.Binding.LocatorPath != filepath.Join(r.Root, ".jj", "repo") || o.Binding.GitDirectory != r.GitDirectory || !state.Hex(o.Binding.LocatorSHA256, 64) {
		return fail("BINDING")
	}
	locator := o.Binding.LocatorValue
	if o.Binding.RepositoryStateSHA256 == nil || !state.Hex(*o.Binding.RepositoryStateSHA256, 64) {
		return fail("BINDING")
	}
	if len(locator) == 0 || len(locator) > 4096 || strings.ContainsAny(locator, "\x00\r\n") || state.Digest([]byte(locator)) != o.Binding.LocatorSHA256 {
		return fail("BINDING")
	}
	resolvedLocator := locator
	if !filepath.IsAbs(locator) {
		resolvedLocator = filepath.Join(filepath.Dir(o.Binding.LocatorPath), locator)
	}
	if filepath.Clean(resolvedLocator) != r.Repository {
		return fail("BINDING")
	}
	for _, identity := range []FileIdentity{o.Binding.Root, o.Binding.JJ, o.Binding.RepositoryIdentity, o.Binding.Locator, o.Binding.Git} {
		if !identityKnown(identity) {
			return fail("BINDING")
		}
	}
	for _, identity := range []FileIdentity{o.Binding.Root, o.Binding.JJ, o.Binding.RepositoryIdentity, o.Binding.Git} {
		if identity.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			return fail("BINDING")
		}
	}
	if o.Binding.Locator.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return fail("BINDING")
	}
	if o.Card == nil {
		return fail("CARD")
	}
	c, g := AdmitCard(o.Card.Raw, r.Workspace, r.Root)
	if g != "" {
		return fail(g)
	}
	if !canonicalPath(o.Card.Reference.Path) || state.Digest(o.Card.Raw) != o.Card.Reference.SHA256 || !identityKnown(o.Card.Identity) || o.Card.Identity.Mode&syscall.S_IFMT != syscall.S_IFREG || o.Card.Identity.Mode&0777 != 0444 || o.Card.Identity.UID != uint32(os.Geteuid()) || o.Card.Identity.Links != 1 {
		return fail("CARD")
	}
	if o.Target == nil || o.Provenance == nil || o.Provenance.Landed == nil {
		return fail("LANDED_EVIDENCE")
	}
	p := o.Provenance
	t := o.Target
	if p.Landed.Workspace != r.Workspace || p.Landed.CarrierBookmark != "candidate/"+r.Workspace || p.Landed.CallerTarget != t.Commit {
		return fail("LANDED_EVIDENCE")
	}
	if err := e.validateLanded(snapshot, p.Landed, r.TransactionID); err != nil {
		return "LANDED_EVIDENCE", err
	}
	if p.Trunk.Name != "trunk" || !state.Hex(p.Trunk.Commit, 40) || len(t.Parents) != 1 || !ancestry(p.ParentToTrunk, p.Trunk.Commit, t.Parents[0]) || !ancestry(p.SourceToTarget, t.Commit, c.Source) {
		return fail("ON_TRUNK")
	}
	if p.Carrier.Name != "candidate/"+r.Workspace || p.Carrier.Commit != t.Parents[0] || p.Landed.Candidate != t.Parents[0] {
		return fail("CARRIER_BOOKMARK")
	}
	if releaseErr != nil {
		return "RELEASE", releaseErr
	}
	if _, err := release.Admit(r.Workspace, t.Commit, o.Card.Reference.SHA256, c); err != nil {
		return "RELEASE", err
	}
	if t.WorkingCopyStateSHA256 == nil || !state.Hex(*t.WorkingCopyStateSHA256, 64) || !state.Hex(t.Commit, 40) || !state.Hex(t.Tree, 40) || t.RecordedTree != t.Tree || !state.Hex(t.WorkingCopyOperation, 128) || !state.Hex(t.Operation, 128) || p.Operation != t.Operation || !t.Empty || t.Conflict || o.From.IsZero() || o.To.Before(o.From) {
		return fail("TARGET")
	}
	if o.Patterns == nil || *o.Patterns == nil || !(len(*o.Patterns) == 0 || slices.Equal(*o.Patterns, []string{"."})) {
		return fail("SPARSE")
	}
	if o.Physical == nil || !state.Hex(o.Physical.Fingerprint, 64) || o.Physical.Entries < 0 || o.Physical.Bytes < 0 {
		return fail("PHYSICAL")
	}
	if len(*o.Patterns) == 0 {
		if o.Physical.Kind != "ONLY_JJ" || o.Physical.Entries != 0 || o.Physical.Bytes != 0 {
			return fail("PHYSICAL")
		}
	} else if o.Physical.Kind != "TREE_MATCH" {
		return fail("PHYSICAL")
	}
	return "", nil
}
func (e Engine) validateLanded(snapshot receipt.RootSnapshot, l *LandedEvidence, transaction string) error {
	if l.TransactionID != transaction || !state.Hex(l.Candidate, 40) || !state.Hex(l.QualifiedOperation, 128) || !state.Hex(l.FinalOperation, 128) {
		return errors.New("standalone LANDED provenance incomplete")
	}
	policy := e.Policy
	policy.ReceiptRoot = e.Lock.Root()
	report := receipt.ValidateSnapshot(snapshot, policy)
	if report.Err != nil || report.PairState != receipt.PairClear {
		return errors.New("legacy receipt hold/validation failure")
	}
	valid := false
	for _, pair := range report.Pairs {
		if pair.Transaction == transaction && pair.Family == receipt.FamilyTrunkGeneration && pair.TerminalState == "LANDED" && pair.SchemaVersion == l.SchemaVersion {
			valid = true
		}
	}
	if !valid {
		return errors.New("no exact validated standalone LANDED pair")
	}
	var intent, terminal []byte
	for _, row := range snapshot.Records {
		switch row.Name {
		case transaction + ".intent.json":
			intent = row.Raw
		case transaction + ".terminal.json":
			terminal = row.Raw
		}
	}
	if l.Intent.Path != filepath.Join(snapshot.Root, transaction+".intent.json") || l.Terminal.Path != filepath.Join(snapshot.Root, transaction+".terminal.json") || state.Digest(intent) != l.Intent.SHA256 || state.Digest(terminal) != l.Terminal.SHA256 {
		return errors.New("LANDED pair byte/path binding mismatch")
	}
	projection, err := receipt.ProjectTerminal(intent, terminal)
	if err != nil {
		return err
	}
	if projection.Candidate != l.Candidate || projection.QualifiedOperation != l.QualifiedOperation || projection.FinalOperation != l.FinalOperation || projection.Expected.CallerTarget != l.CallerTarget || !slices.Contains(projection.CandidateBookmarks, l.CarrierBookmark) || l.CarrierBookmark != "candidate/"+l.Workspace {
		return errors.New("LANDED pair candidate/operation mismatch")
	}
	return nil
}
func sameObject(a, b FileIdentity) bool {
	return a.Device == b.Device && a.Inode == b.Inode && a.Mode == b.Mode && a.UID == b.UID && a.GID == b.GID && a.Links == b.Links
}
func sameStable(a, b *Observation, full bool) bool {
	if a == nil || b == nil || a.Binding == nil || b.Binding == nil || a.Target == nil || b.Target == nil || a.Card == nil || b.Card == nil || a.Provenance == nil || b.Provenance == nil {
		return false
	}
	if !reflect.DeepEqual(a.Workspace, b.Workspace) || !reflect.DeepEqual(a.Root, b.Root) || a.Card.Reference != b.Card.Reference || a.Card.Identity != b.Card.Identity {
		return false
	}
	x, y := a.Binding, b.Binding
	if x.Repository != y.Repository || x.LocatorPath != y.LocatorPath || x.LocatorSHA256 != y.LocatorSHA256 || x.LocatorValue != y.LocatorValue || x.GitDirectory != y.GitDirectory || x.Locator != y.Locator || !reflect.DeepEqual(x.RepositoryStateSHA256, y.RepositoryStateSHA256) {
		return false
	}
	for _, pair := range [][2]FileIdentity{{x.Root, y.Root}, {x.JJ, y.JJ}, {x.RepositoryIdentity, y.RepositoryIdentity}, {x.Git, y.Git}} {
		if !sameObject(pair[0], pair[1]) {
			return false
		}
	}
	u, v := a.Target, b.Target
	if u.Commit != v.Commit || u.Tree != v.Tree || u.RecordedTree != v.RecordedTree || !slices.Equal(u.Parents, v.Parents) || u.Empty != v.Empty || u.Conflict != v.Conflict {
		return false
	}
	if !reflect.DeepEqual(a.Provenance.Carrier, b.Provenance.Carrier) || !reflect.DeepEqual(a.Provenance.Trunk, b.Provenance.Trunk) || !reflect.DeepEqual(a.Provenance.Landed, b.Provenance.Landed) || !reflect.DeepEqual(a.Provenance.ParentToTrunk, b.Provenance.ParentToTrunk) || !reflect.DeepEqual(a.Provenance.SourceToTarget, b.Provenance.SourceToTarget) {
		return false
	}
	if full {
		return reflect.DeepEqual(a.Patterns, b.Patterns) && reflect.DeepEqual(a.Physical, b.Physical) && reflect.DeepEqual(a.Binding, b.Binding) && u.WorkingCopyOperation == v.WorkingCopyOperation && reflect.DeepEqual(u.WorkingCopyStateSHA256, v.WorkingCopyStateSHA256)
	}
	return true
}
