package rescue

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/registrar"
	"github.com/prismyard/kukunochi/internal/rescue/capture"
	"github.com/prismyard/kukunochi/internal/rescue/decision"
	"github.com/prismyard/kukunochi/internal/room"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

// LeafLease borrows the exact admitted JJ binding and receipt store from the
// enclosing command. The registrar inherits its generation file. There is no
// unlock during checkout and no maintenance, return, reuse or fallback.
type LeafLease interface {
	Lease
	LeafBinding() (*kukulocal.Binding, *receipt.Store)
}

var (
	errLeafRefused = errors.New("rescue leaf admission refused")
	// ErrLeafUncertain covers all errors once the registrar might have acted.
	// Preserve its artifacts and the release intent for reconciliation.
	ErrLeafUncertain = errors.New("rescue leaf registration requires reconciliation")
	leafPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

func validateLeafPayload(ctx context.Context, rec capture.Receipt, data []byte) error {
	if ctx == nil || ctx.Err() != nil || rec.Schema != capture.Schema || !validPin(rec.Nonce) ||
		rec.Size != int64(len(data)) || rec.Size > 64<<20 || rec.Mode&^0777 != 0 ||
		state.Digest(data) != rec.SHA256 || !bundle.RescueContentAllowed(ctx, rec.Binding.Path, rec.Mode&0111 != 0, data) {
		return errLeafRefused
	}
	return nil
}

type RegisteredLeaf struct {
	Root, CardSHA256, CreationSHA256, Working, Operation string
	proof                                                *leafProof
}

type leafProof struct {
	owner     LeafLease
	bound     *kukulocal.Binding
	reader    jj.Reader
	store     *receipt.Store
	lease     *receipt.GenerationLease
	pin       string
	input     Context
	capture   capture.Binding
	request   registrar.Request
	before    leafEstate
	created   registrar.Result
	operation string
	identity  leafIdentity
}

// guard requires the same acquisition, profile, root identity, queue and
// comparison. The only changed Context field is the registrar's final JJ op.
func (p *leafProof) guard(ctx context.Context, op string) bool {
	if ctx == nil || ctx.Err() != nil || !state.Hex(op, 128) ||
		!p.lease.BoundTo(p.store) || !p.lease.BoundToRoot(p.input.Receipts) || p.lease.Recheck() != nil {
		return false
	}
	b, s := p.owner.LeafBinding()
	if b != p.bound || s != p.store || b.Configuration.Digest() != p.pin ||
		!reflect.DeepEqual(b.Reader, p.reader) || b.Recheck(ctx) != nil {
		return false
	}
	want := p.input
	want.View.Operation = op
	c, err := p.owner.Read(ctx)
	if err != nil || c != want {
		return false
	}
	gate, err := p.owner.Admission(ctx, p.capture)
	if err != nil || !gate.CanCapture() {
		return false
	}

	if probe := kukulocal.ReadOnlyObserver(b.Configuration, p.reader).PhysicalGit; probe != nil {
		tip, err := probe(ctx)
		if err != nil || tip != p.capture.Base {
			return false
		}
	}
	head, err := p.reader.CaptureOperation(ctx, c.View.Checkout)
	return err == nil && head == op && ctx.Err() == nil && p.lease.Recheck() == nil
}

type leafEstate struct {
	rooms map[string]jj.RegisteredRoom
	refs  []jj.BookmarkBinding
}

func (p *leafProof) estate(ctx context.Context, op string) (leafEstate, error) {
	reader, repo := p.reader, p.input.View.Checkout
	rows, err := reader.RegisteredRooms(ctx, repo, op)
	if err != nil {
		return leafEstate{}, errLeafRefused
	}
	refs, err := reader.BookmarkBindings(ctx, repo, op)
	if err != nil || jj.RequireSettledGitBookmarks(refs) != nil {
		return leafEstate{}, errLeafRefused
	}
	estate := leafEstate{rooms: make(map[string]jj.RegisteredRoom, len(rows)), refs: refs}
	for _, row := range rows {
		if row.Root == nil {
			return leafEstate{}, errLeafRefused
		}
		estate.rooms[row.Name] = row
	}
	return estate, nil
}

func emptyChild(row jj.RegisteredRoom, root, parent string) bool {
	return row.Root != nil && *row.Root == root && row.Empty && !row.Conflict &&
		state.Hex(row.Target, 40) && row.Target != parent && slices.Equal(row.Parents, []string{parent})
}

func (s leafEstate) ready(name, repo, allocator, line, base string) bool {
	if !emptyChild(s.rooms["default"], repo, base) {
		return false
	}
	if _, exists := s.rooms[name]; exists {
		return false
	}

	if a, exists := s.rooms[filepath.Base(allocator)]; exists {
		if !emptyChild(a, allocator, strings.Repeat("0", 40)) {
			return false
		}
	} else if len(s.rooms) != 1 {
		return false
	}
	primary := false
	for _, r := range s.refs {
		if r.Name == "candidate/"+name {
			return false
		}
		if r.Name == line && r.Remote == nil {
			primary = r.Present && !r.Conflict && r.Normal != nil && *r.Normal == base
		}
	}
	return primary
}

func (s leafEstate) unchangedExcept(after leafEstate, leaf registrar.Result, allocator string) bool {
	if !reflect.DeepEqual(s.refs, after.refs) {
		return false
	}
	for name, before := range s.rooms {
		if !reflect.DeepEqual(before, after.rooms[name]) {
			return false
		}
	}
	want := len(s.rooms) + 1
	if _, exists := s.rooms[filepath.Base(allocator)]; !exists {
		want++
		if !emptyChild(after.rooms[filepath.Base(allocator)], allocator, strings.Repeat("0", 40)) {
			return false
		}
	}
	created := after.rooms[leaf.Workspace]
	return len(after.rooms) == want && created.Target == leaf.WorkingCopyCommit && emptyChild(created, leaf.Root, leaf.SourceCommit)
}

func leafRequest(name, base string) registrar.Request {
	return registrar.Request{Name: name, Revision: "commit_id(" + base + ")", CreatedBy: "local",
		Lifecycle: "EPHEMERAL_CARRIER", LifecycleBasis: "explicit purpose-bound leaf", Purpose: "private single-file rescue",
		CardSchema: room.PublicCardSchema, CreationOpSchema: room.PublicCreationOpSchema, HoldSchema: room.PublicHoldSchema,
		Owner: room.ProjectValue, ReleaseAuthority: room.ProjectValue}
}

func registerLeaf(ctx context.Context, held LeafLease, c Context, name string, rec capture.Receipt, data []byte, begin func() error) (RegisteredLeaf, error) {
	if held == nil || !eligible(c) || !leafPattern.MatchString(name) || name == "default" ||
		overlaps(c.Workspaces, c.View.Checkout) || overlaps(c.Workspaces, c.View.GitDir) ||
		validateLeafPayload(ctx, rec, data) != nil {
		return RegisteredLeaf{}, errLeafRefused
	}
	b, store := held.LeafBinding()
	if b == nil || b.Recheck == nil || store == nil || !validPin(b.Configuration.Digest()) {
		return RegisteredLeaf{}, errLeafRefused
	}
	d := b.Configuration.View()
	roots := settings.Roots{Repository: c.View.Checkout, State: c.State, Receipts: c.Receipts, Plans: c.Plans, Install: c.Install, Boughs: c.Boughs, Workspaces: c.Workspaces}
	if d.Roots != roots || d.RoomMaintenance != nil && d.RoomMaintenance.Enabled || filepath.Base(d.AllocatorRoot()) == name ||
		b.Reader.Executable != d.JJ.Binary || b.Reader.Dir != roots.Repository {
		return RegisteredLeaf{}, errLeafRefused
	}
	lease, err := store.HeldLease()
	if err != nil {
		return RegisteredLeaf{}, errLeafRefused
	}
	p := &leafProof{owner: held, bound: b, reader: b.Reader, store: store, lease: lease, pin: b.Configuration.Digest(), input: c, capture: rec.Binding}
	p.reader.Env = slices.Clone(b.Reader.Env)
	if !p.guard(ctx, c.View.Operation) || b.CheckDefaultNow != nil && b.CheckDefaultNow(ctx) != nil {
		return RegisteredLeaf{}, errLeafRefused
	}

	match, err := decision.Resolve(ctx, c.View, rec.Binding.Path)
	match.Operation = rec.Binding.Operation
	if err != nil || match != rec.Binding || !state.Hex(match.Operation, 128) {
		return RegisteredLeaf{}, errLeafRefused
	}
	p.before, err = p.estate(ctx, c.View.Operation)
	if err != nil || !p.before.ready(name, roots.Repository, d.AllocatorRoot(), d.Lines().Primary, match.Base) {
		return RegisteredLeaf{}, errLeafRefused
	}
	if _, err := os.Lstat(filepath.Join(roots.Workspaces, name)); !errors.Is(err, os.ErrNotExist) {
		return RegisteredLeaf{}, errLeafRefused
	}
	file, err := store.HeldFile()
	if err != nil || file == nil || !p.guard(ctx, c.View.Operation) {
		return RegisteredLeaf{}, errLeafRefused
	}
	cfg := registrar.Config{
		Repository: roots.Repository, WorkspaceRoot: roots.Workspaces, AllocatorRoot: d.AllocatorRoot(),
		LockRoot: filepath.Join(roots.State, "registrar"), JJBinary: p.reader.Executable, JJSHA256: d.JJ.BinarySHA256,
		JJEnv: slices.Clone(p.reader.Env), Cap: 256, DefaultLifecycle: "EPHEMERAL_CARRIER",
		ProtectedBookmark: d.Lines().Primary, GenerationLease: file,
	}
	if d.Registrar != nil {
		cfg.Cap, cfg.Capacity = d.Registrar.RoomCap, d.Registrar.Capacity
	}
	p.request = leafRequest(name, match.Base)
	if begin == nil || begin() != nil || !p.guard(ctx, c.View.Operation) {
		return RegisteredLeaf{}, errLeafRefused
	}
	p.created, err = registrar.Create(ctx, cfg, p.request)
	if err != nil {
		return RegisteredLeaf{}, ErrLeafUncertain
	}
	p.operation, err = p.registration()
	if err != nil {
		return RegisteredLeaf{}, ErrLeafUncertain
	}
	if l, ok := held.(interface{ registeredLeaf(*leafProof) }); ok {
		l.registeredLeaf(p)
	}
	p.identity, err = inspectLeafIdentity(p.created.Root, roots.Repository)
	if err != nil || !p.guard(ctx, p.operation) || !p.cleanCheckout(ctx) {
		return RegisteredLeaf{}, ErrLeafUncertain
	}
	leaf := p.result()
	if err := leaf.Recheck(ctx); err != nil {
		return RegisteredLeaf{}, err
	}
	return leaf, nil
}

func (p *leafProof) result() RegisteredLeaf {
	return RegisteredLeaf{Root: p.created.Root, CardSHA256: p.created.CardSHA256, CreationSHA256: p.created.CreationReceiptSHA256, Working: p.created.WorkingCopyCommit, Operation: p.operation, proof: p}
}

// Both files must still be the immutable publications returned by the same
// registrar call. In particular a complete-looking card alone is insufficient.
func (p *leafProof) registration() (string, error) {
	_, _, final, err := p.registrationEdge()
	return final, err
}

func (p *leafProof) registrationEdge() (string, string, string, error) {
	r, q := p.created, p.request
	cards := filepath.Join(p.input.Workspaces, ".cards")
	if r.Workspace != q.Name || r.Root != filepath.Join(p.input.Workspaces, q.Name) ||
		r.CardPath != filepath.Join(cards, q.Name+".json") || r.CreationReceiptPath != filepath.Join(cards, q.Name+".creation-op") ||
		r.SourceCommit != p.capture.Base || !state.Hex(r.WorkingCopyCommit, 40) || r.WorkingCopyCommit == r.SourceCommit ||
		r.Mode != "" || r.LeaseID != "" || r.Label != "" || len(r.PoolHolds) != 0 {
		return "", "", "", ErrLeafUncertain
	}
	cardBytes, err := state.Read(cards, q.Name+".json", 1<<20)
	if err != nil || state.Digest(cardBytes) != r.CardSHA256 {
		return "", "", "", ErrLeafUncertain
	}
	card, gate := room.AdmitCard(cardBytes, q.Name, r.Root)
	if gate != "" || card.Schema != q.CardSchema || card.Owner != q.Owner || card.ReleaseAuthority != q.ReleaseAuthority ||
		card.Source != r.SourceCommit || card.SourceExpression != q.Revision ||
		card.Creator != q.CreatedBy || card.Lifecycle != q.Lifecycle || card.LifecycleBasis != q.LifecycleBasis || card.Purpose != q.Purpose {
		return "", "", "", ErrLeafUncertain
	}
	raw, err := state.Read(cards, q.Name+".creation-op", 4<<20)
	var record map[string]any
	if err != nil || state.Digest(raw) != r.CreationReceiptSHA256 || state.Decode(raw, &record) != nil ||
		record["schema"] != q.CreationOpSchema || record["record_kind"] != "creation_operation" || record["authority"] != false || record["node"] != card.Node ||
		record["workspace_name"] != q.Name || record["workspace_root"] != r.Root || record["card_sha256"] != r.CardSHA256 ||
		record["source_commit"] != r.SourceCommit || record["working_copy_commit"] != r.WorkingCopyCommit {
		return "", "", "", ErrLeafUncertain
	}
	bound, _ := record["bound_operation"].(string)
	registered, _ := record["registered_operation"].(string)
	final, _ := record["final_operation"].(string)
	if !state.Hex(bound, 128) || !state.Hex(registered, 128) || !state.Hex(final, 128) ||
		bound == registered || final == bound || final == p.input.View.Operation {
		return "", "", "", ErrLeafUncertain
	}

	_, hadAllocator := p.before.rooms[filepath.Base(p.bound.Configuration.View().AllocatorRoot())]
	if hadAllocator != (bound == p.input.View.Operation) {
		return "", "", "", ErrLeafUncertain
	}
	for _, suffix := range []string{".hold", ".retired", ".retiring", ".lease"} {
		if _, err := os.Lstat(filepath.Join(cards, q.Name+suffix)); !errors.Is(err, os.ErrNotExist) {
			return "", "", "", ErrLeafUncertain
		}
	}
	return bound, registered, final, nil
}

type leafIdentity struct {
	root, control, locator, shared os.FileInfo
	pointer                        string
}

func (a leafIdentity) same(b leafIdentity) bool {
	return os.SameFile(a.root, b.root) && os.SameFile(a.control, b.control) &&
		os.SameFile(a.locator, b.locator) && os.SameFile(a.shared, b.shared) && a.pointer == b.pointer
}

func privateLeafDir(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && info.Mode() == os.ModeDir|0700
}

func inspectLeafIdentity(root, repo string) (leafIdentity, error) {
	r, ri, err := state.OpenReadRoot(root)
	if err != nil {
		return leafIdentity{}, ErrLeafUncertain
	}
	defer r.Close()
	control, ci, err := state.OpenReadRoot(filepath.Join(root, ".jj"))
	if err != nil {
		return leafIdentity{}, ErrLeafUncertain
	}
	defer control.Close()
	if !privateLeafDir(ri) || !privateLeafDir(ci) {
		return leafIdentity{}, ErrLeafUncertain
	}
	fi, err := control.Lstat("repo")
	if err != nil || !fi.Mode().IsRegular() || fi.Size() < 1 || fi.Size() > 4096 {
		return leafIdentity{}, ErrLeafUncertain
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) {
		return leafIdentity{}, ErrLeafUncertain
	}
	f, err := control.OpenFile("repo", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return leafIdentity{}, ErrLeafUncertain
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(fi, opened) {
		return leafIdentity{}, ErrLeafUncertain
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || int64(len(raw)) != fi.Size() || strings.ContainsAny(string(raw), "\x00\r\n") {
		return leafIdentity{}, ErrLeafUncertain
	}
	named := string(raw)
	if !filepath.IsAbs(named) {
		named = filepath.Join(root, ".jj", named)
	}
	if named != filepath.Join(repo, ".jj", "repo") {
		return leafIdentity{}, ErrLeafUncertain
	}
	shared, si, err := state.OpenReadRoot(named)
	if err != nil {
		return leafIdentity{}, ErrLeafUncertain
	}
	defer shared.Close()
	return leafIdentity{ri, ci, fi, si, string(raw)}, nil
}

// RootInfo is the directory identity the placement helper must match after
// opening the leaf and before touching the selected path.
func (leaf RegisteredLeaf) RootInfo() os.FileInfo {
	if leaf.proof == nil || leaf != leaf.proof.result() {
		return nil
	}
	return leaf.proof.identity.root
}

// Before placing any payload the checkout must match the exact source tree
// including the executable bits. No ignored or otherwise extra entries qualify.
func (p *leafProof) cleanCheckout(ctx context.Context) bool {
	objects, err := gitobject.Open(p.input.View.GitDir)
	if err != nil {
		return false
	}
	commit, err := objects.Commit(ctx, p.created.WorkingCopyCommit)
	if err != nil || commit.Tree != p.capture.ExpectedTree || !slices.Equal(commit.Parents, []string{p.capture.Base}) {
		objects.Close()
		return false
	}
	entries, err := objects.Entries(ctx, commit.Tree)
	if objects.Close() != nil || err != nil {
		return false
	}
	tracked := make(map[string]room.Tracked, len(entries))
	for _, entry := range entries {
		tracked[entry.Path] = room.Tracked{Mode: entry.Mode, Blob: entry.ID}
	}
	_, err = room.InspectPhysical(p.created.Root, tracked, false)
	return err == nil && ctx.Err() == nil
}

// Recheck observes the registered operation without a working-copy snapshot.
// It remains valid across the intended physical edit. The placement helper
// independently verifies the edited bytes and that no file was displaced.
func (leaf RegisteredLeaf) Recheck(ctx context.Context) error {
	p := leaf.proof
	if p == nil || leaf != p.result() || !p.guard(ctx, leaf.Operation) {
		return ErrLeafUncertain
	}
	op, err := p.registration()
	if err != nil || op != leaf.Operation {
		return ErrLeafUncertain
	}
	id, err := inspectLeafIdentity(leaf.Root, p.input.View.Checkout)
	if err != nil || !p.identity.same(id) {
		return ErrLeafUncertain
	}
	after, err := p.estate(ctx, op)
	if err != nil || !p.before.unchangedExcept(after, p.created, p.bound.Configuration.View().AllocatorRoot()) {
		return ErrLeafUncertain
	}
	current, err := p.reader.RoomCurrent(ctx, leaf.Root, op)
	if err != nil || current.Commit != leaf.Working || current.Conflict || !current.Empty || len(current.Bookmarks) != 0 ||
		!slices.Equal(current.Workspaces, []string{p.request.Name}) || !slices.Equal(current.Parents, []string{p.capture.Base}) {
		return ErrLeafUncertain
	}
	wc, err := p.reader.RoomWorkingCopy(ctx, leaf.Root, op)
	if err != nil || wc.Tree != p.capture.ExpectedTree || wc.Operation != op || !slices.Equal(wc.Patterns, []string{"."}) {
		return ErrLeafUncertain
	}
	id, err = inspectLeafIdentity(leaf.Root, p.input.View.Checkout)
	if err != nil || !p.identity.same(id) || !p.guard(ctx, op) {
		return ErrLeafUncertain
	}
	return nil
}
