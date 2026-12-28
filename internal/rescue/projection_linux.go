package rescue

import (
	"context"
	"path/filepath"
	"reflect"
	"slices"

	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/registrar"
	"github.com/prismyard/kukunochi/internal/rescue/capture"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

// ProjectLocalJJ supplies the local projection part of RepairBinding. It is
// only for the standalone, full, colocated profile with a pinned physical Git
// reader. Installed or sealed profiles must supply their own seal evidence.
// It never snapshots the dirty file or infers a default from the current cwd.
func ProjectLocalJJ(ctx context.Context, c Context, b *kukulocal.Binding, lease *receipt.GenerationLease) (RepairProjection, error) {
	return projectLocalJJ(ctx, c, b, lease, nil)
}

// A repair projection never has a leaf exception. The local reader can
// explain a stale default only by proving an exact rescue registration.
func projectLocalJJ(ctx context.Context, c Context, b *kukulocal.Binding, lease *receipt.GenerationLease, local *localLease) (RepairProjection, error) {
	var zero RepairProjection
	if ctx == nil || ctx.Err() != nil || !eligible(c) || b == nil || b.Recheck == nil || !lease.BoundToRoot(c.Receipts) || lease.Recheck() != nil {
		return zero, errRecovery
	}
	d, v := b.Configuration.View(), c.View
	roots := settings.Roots{Repository: v.Checkout, State: c.State, Receipts: c.Receipts, Boughs: c.Boughs, Plans: c.Plans, Install: c.Install, Workspaces: c.Workspaces}
	if d.Mode() != settings.LandingLocal || d.JJ.Provenance != settings.LocalBytePin || d.Roots != roots || d.RepositoryIdentity == nil ||
		b.Reader.Executable != d.JJ.Binary || b.Reader.Dir != v.Checkout || !state.Hex(v.Operation, 128) ||
		v.GitDir != filepath.Join(v.Checkout, ".git") || b.Recheck(ctx) != nil || settings.VerifyRepositoryIdentity(v.Checkout, *d.RepositoryIdentity) != nil {
		return zero, errRecovery
	}
	observer := kukulocal.ReadOnlyObserver(b.Configuration, b.Reader)
	if observer.PhysicalGit == nil {
		return zero, errRecovery
	}
	tipOK := func() bool {
		tip, err := observer.ObserveTip(ctx)
		return err == nil && tip.Primary == v.Base && tip.Git == v.Base && tip.Operation == v.Operation
	}
	if !tipOK() {
		return zero, errRecovery
	}
	cur, err := b.Reader.RoomCurrent(ctx, v.Checkout, v.Operation)
	if err != nil || !cur.Empty || cur.Conflict || len(cur.Bookmarks) != 0 || !slices.Equal(cur.Workspaces, []string{"default"}) ||
		!slices.Equal(cur.Parents, []string{v.Base}) {
		return zero, errRecovery
	}
	rows, err := b.Reader.RegisteredRooms(ctx, v.Checkout, v.Operation)
	if err != nil {
		return zero, errRecovery
	}
	found := false
	for _, row := range rows {
		if row.Name == "default" {
			if found || row.Target != cur.Commit || !emptyChild(row, v.Checkout, v.Base) {
				return zero, errRecovery
			}
			found = true
		} else if row.Root == nil || *row.Root == v.Checkout || row.Target == cur.Commit {
			return zero, errRecovery
		}
	}
	if !found {
		return zero, errRecovery
	}
	refs, err := b.Reader.BookmarkBindings(ctx, v.Checkout, v.Operation)
	if err != nil || jj.RequireSettledGitBookmarks(refs) != nil {
		return zero, errRecovery
	}
	wc, err := b.Reader.RoomWorkingCopy(ctx, v.Checkout, v.Operation)
	if err != nil || wc.Tree != v.ExpectedTree || !slices.Equal(wc.Patterns, []string{"."}) {
		return zero, errRecovery
	}

	if local != nil && local.opened != nil && wc.Operation != local.opened.input.View.Operation {
		return zero, errRecovery
	}
	if wc.Operation != v.Operation {
		if local == nil || local.b != b || !local.sameAcquisition(lease) || !local.provesLeaf(ctx, c, wc.Operation, rows, refs) {
			return zero, errRecovery
		}
		again, err := b.Reader.RoomWorkingCopy(ctx, v.Checkout, v.Operation)
		if err != nil || again.Operation != wc.Operation || again.Tree != wc.Tree || !slices.Equal(again.Patterns, wc.Patterns) {
			return zero, errRecovery
		}
	}
	if !tipOK() ||
		settings.VerifyRepositoryIdentity(v.Checkout, *d.RepositoryIdentity) != nil || b.Recheck(ctx) != nil || ctx.Err() != nil || lease.Recheck() != nil {
		return zero, errRecovery
	}
	wire, err := state.Encode(struct {
		Profile     string
		View        Context
		Workspaces  []jj.RegisteredRoom
		Refs        []jj.BookmarkBinding
		WorkingCopy jj.RoomCommitFacts
	}{b.Configuration.Digest(), c, rows, refs, cur})
	if err != nil {
		return zero, errRecovery
	}
	return RepairProjection{Backend: "jj", Operation: v.Operation, Primary: v.Base, Physical: v.Base, Default: cur.Commit, Tree: wc.Tree, CustodySHA256: state.Digest(wire)}, nil
}

// HeldLease returns a new snapshot on every call. Compare the complete
// acquisition, including the store and generation, and prove it is still
// held. A release and reacquisition cannot revive either snapshot.
func (l *localLease) sameAcquisition(other *receipt.GenerationLease) bool {
	return l != nil && l.held.BoundTo(l.s) && other.BoundTo(l.s) &&
		*l.held == *other && other.Recheck() == nil && l.held.Recheck() == nil
}

func (l *localLease) selectLeaf(pin string) { l.leafPin = pin }

func (l *localLease) registeredLeaf(p *leafProof) { l.opened = p }

// A later command must select the same pin and find a completed linked
// outcome. Never infer an authorization from a workspace name or a pending
// intent. The card and creation receipt are checked again below.
func (l *localLease) completedLeaf(c Context, before leafEstate, after leafEstate) (*leafProof, bool) {
	h, err := ReadHistory(c, l.leafPin, "open-leaf")
	if err != nil || h == nil || h.Outcome == nil {
		return nil, false
	}
	name := h.Intent.Leaf
	root := filepath.Join(c.Workspaces, name)
	stem := filepath.Join(c.Workspaces, ".cards", name)
	p := &leafProof{
		bound: l.b, reader: l.b.Reader, store: l.s, lease: l.held,
		pin: l.b.Configuration.Digest(), input: c, before: before,
		capture: capture.Binding{Base: c.View.Base}, request: leafRequest(name, c.View.Base),
		created: registrar.Result{Workspace: name, Root: root, SourceCommit: c.View.Base,
			WorkingCopyCommit: after.rooms[name].Target, CardPath: stem + ".json", CardSHA256: h.Outcome.CardSHA256,
			CreationReceiptPath: stem + ".creation-op", CreationReceiptSHA256: h.Outcome.CreationSHA256},
	}
	return p, true
}

// The default's checkout is deliberately untouched by workspace add. Prove
// exactly one new leaf plus optional allocator genesis. Every operation must have
// one exact parent. A no-op or merged detour is outside this proof.
func (l *localLease) provesLeaf(ctx context.Context, c Context, start string, rows []jj.RegisteredRoom, refs []jj.BookmarkBinding) bool {
	if !state.Hex(start, 128) || (l.opened == nil && !validPin(l.leafPin)) {
		return false
	}
	d := l.b.Configuration.View()
	repo, end := c.View.Checkout, c.View.Operation
	after := leafEstate{rooms: make(map[string]jj.RegisteredRoom, len(rows)), refs: refs}
	for _, row := range rows {
		after.rooms[row.Name] = row
	}
	c.View.Operation = start
	reader := leafProof{reader: l.b.Reader, input: c}
	before, err := reader.estate(ctx, start)
	if err != nil {
		return false
	}
	p := l.opened
	if p == nil {
		var ok bool
		p, ok = l.completedLeaf(c, before, after)
		if !ok {
			return false
		}
	} else if p.owner != l || !l.sameAcquisition(p.lease) || p.store != l.s || p.bound != l.b || p.input != c || p.operation != end || !reflect.DeepEqual(p.before, before) {
		return false
	}
	if !before.ready(p.created.Workspace, repo, d.AllocatorRoot(), d.Lines().Primary, c.View.Base) ||
		!before.unchangedExcept(after, p.created, d.AllocatorRoot()) {
		return false
	}
	bound, registered, final, err := p.registrationEdge()
	if err != nil || final != end || registered != final {
		return false
	}
	preLeaf := before
	if bound != start {
		middle, err := reader.estate(ctx, bound)
		if err != nil || !middle.ready(p.created.Workspace, repo, d.AllocatorRoot(), d.Lines().Primary, c.View.Base) ||
			!middle.unchangedExcept(after, p.created, d.AllocatorRoot()) || len(middle.rooms) != len(before.rooms)+1 ||
			!reader.addedWorkspace(ctx, start, bound, d.AllocatorRoot(), before) {
			return false
		}
		preLeaf = middle
	}
	if !reader.addedWorkspace(ctx, bound, final, p.created.Root, preLeaf) {
		return false
	}

	db, err := gitobject.Open(c.View.GitDir)
	if err != nil {
		return false
	}
	base, err := db.Commit(ctx, c.View.Base)
	return db.Close() == nil && err == nil && base.Tree == c.View.ExpectedTree && ctx.Err() == nil
}

// The admitted JJ writes two operations for workspace add. Match the same
// contract as the registrar, including the intermediate view. Descriptions
// alone are never evidence of an unchanged default.
func (p *leafProof) addedWorkspace(ctx context.Context, start, end, root string, before leafEstate) bool {
	repo := p.input.View.Checkout
	name := filepath.Base(root)
	commit, e := p.reader.ResolveArchivedOperation(ctx, repo, end)
	if e != nil || !initialStep(commit, name) {
		return false
	}
	add, e := p.reader.ResolveArchivedOperation(ctx, repo, commit.Parents[0])
	if e != nil || !registrationPair(add, commit, start, end, name) {
		return false
	}
	rooms, e := p.reader.RegisteredRooms(ctx, repo, add.ID)
	if e != nil {
		return false
	}
	refs, e := p.reader.BookmarkBindings(ctx, repo, add.ID)
	if e != nil || !reflect.DeepEqual(refs, before.refs) {
		return false
	}
	return before.adding(rooms, root)
}

func initialStep(commit jj.ArchivedOperation, name string) bool {
	return len(commit.Parents) == 1 && state.Hex(commit.Parents[0], 128) && commit.Description == "create initial working-copy commit in workspace "+name
}

func registrationPair(add, commit jj.ArchivedOperation, start, end, name string) bool {
	return start != end && add.ID != end && add.ID != start && commit.ID == end && initialStep(commit, name) &&
		add.ID == commit.Parents[0] && add.Description == "add workspace '"+name+"'" && slices.Equal(add.Parents, []string{start})
}

func (s leafEstate) adding(rows []jj.RegisteredRoom, root string) bool {

	name := filepath.Base(root)
	extra := 0
	for _, row := range rows {
		if row.Name == name {
			if row.Root != nil && *row.Root != root {
				return false
			}
			extra++
		} else if !reflect.DeepEqual(s.rooms[row.Name], row) {
			return false
		}
	}

	return extra <= 1 && len(rows) == len(s.rooms)+extra
}
