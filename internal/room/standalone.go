package room

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

type StandaloneProfile struct {
	Pool, CardRoot, RepositoryRoot, Repository, GitDirectory string
	Reader                                                   jj.Reader
	JJSHA256, GitExecutable, GitSHA256                       string
	Receipts                                                 *receipt.Store
	Policy                                                   receipt.ValidationPolicy
	TransactionID                                            string
	Processes                                                ProcessProfile
}
type inspectedRoot struct {
	path string
	root *os.Root
	info os.FileInfo
}
type Standalone struct {
	mu            sync.Mutex
	profile       StandaloneProfile
	roots         []inspectedRoot
	worktreeRoot  *os.Root
	lastRoot      string
	ended         bool
	processPermit bool
	afterPhysical func()
	leaves        []inspectedLeaf
}

func NewStandalone(p StandaloneProfile) (*Standalone, error) {
	for _, path := range []string{p.Pool, p.CardRoot, p.RepositoryRoot, p.Repository, p.GitDirectory, p.Reader.Executable} {
		if !canonicalPath(path) {
			return nil, errors.New("standalone profile path unavailable")
		}
	}
	if p.CardRoot != filepath.Join(p.Pool, ".cards") || p.Reader.Dir != p.RepositoryRoot || within(p.RepositoryRoot, p.Pool) || within(p.Pool, p.RepositoryRoot) || within(p.Repository, p.Pool) || within(p.GitDirectory, p.Pool) || p.Receipts == nil || !strings.HasPrefix(p.TransactionID, "trunk-generation-") || strings.ContainsAny(p.TransactionID, "/\\\x00\r\n") {
		return nil, errors.New("standalone profile alias/binding invalid")
	}
	if err := checkTool(p.Reader.Executable, p.JJSHA256); err != nil {
		return nil, err
	}
	p.Reader.Env = append([]string{}, p.Reader.Env...)
	p.Processes.Environment = append([]string{}, p.Processes.Environment...)
	return &Standalone{profile: p, ended: true}, nil
}
func checkTool(path, digest string) error {
	if !canonicalPath(path) || !state.Hex(digest, 64) {
		return errors.New("tool pin unavailable")
	}
	root, _, err := state.OpenReadRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer root.Close()
	raw, info, err := readBoundRegular(root, filepath.Base(path), 128<<20)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0111 == 0 || info.Mode().Perm()&0022 != 0 || state.Digest(raw) != digest {
		return errors.New("tool identity/digest refused")
	}
	return nil
}
func readBoundRegular(root *os.Root, name string, max int64) ([]byte, os.FileInfo, error) {
	before, err := root.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() || before.Size() < 0 || before.Size() > max {
		return nil, nil, errors.New("bounded regular file required")
	}
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !sameMetadata(before, opened) {
		return nil, nil, errors.New("regular file changed on open")
	}
	raw, err := io.ReadAll(io.LimitReader(file, max+1))
	if err != nil {
		return nil, nil, err
	}
	after, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	named, err := root.Lstat(name)
	if err != nil || !sameMetadata(opened, after) || !sameMetadata(after, named) || int64(len(raw)) != after.Size() {
		return nil, nil, errors.New("regular file changed during read")
	}
	return raw, after, nil
}
func fileIdentity(info os.FileInfo) (FileIdentity, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return FileIdentity{}, errors.New("physical identity unavailable")
	}
	return FileIdentity{Device: uint64(st.Dev), Inode: st.Ino, Mode: uint32(st.Mode), UID: st.Uid, GID: st.Gid, Links: uint64(st.Nlink), Size: st.Size, MTimeNS: sysport.Mtim(st).Sec*1e9 + sysport.Mtim(st).Nsec, CTimeNS: sysport.Ctim(st).Sec*1e9 + sysport.Ctim(st).Nsec}, nil
}
func (b *Standalone) retain(path string) (*os.Root, FileIdentity, error) {
	root, info, err := state.OpenReadRoot(path)
	if err != nil {
		return nil, FileIdentity{}, err
	}
	id, err := fileIdentity(info)
	if err != nil {
		root.Close()
		return nil, id, err
	}
	for _, old := range b.roots {
		if old.path != path && os.SameFile(old.info, info) {
			root.Close()
			return nil, id, errors.New("declared roots alias")
		}
	}
	b.roots = append(b.roots, inspectedRoot{path, root, info})
	return root, id, nil
}
func (b *Standalone) end() error {
	b.processPermit = false
	var err error
	for _, r := range b.roots {
		err = errors.Join(err, r.root.Close())
	}
	b.roots = nil
	b.worktreeRoot = nil
	b.leaves = nil
	b.ended = err == nil
	return err
}
func (b *Standalone) EndInspection(context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.end()
}
func (b *Standalone) recheckRoots() error {
	for _, r := range b.roots {
		current, info, err := state.OpenReadRoot(r.path)
		if err != nil {
			return err
		}
		current.Close()
		held, err := r.root.Stat(".")
		if err != nil || !sameMetadata(r.info, held) || !sameMetadata(held, info) {
			return errors.New("inspection ancestry/metadata changed")
		}
	}
	if b.worktreeRoot != nil {
		return requireNoWorktreePolicy(b.worktreeRoot)
	}
	return nil
}
func (b *Standalone) operation(ctx context.Context) (string, error) {
	p := b.profile
	raw, diagnostics, err := p.Reader.QueryWithDiagnostics(ctx, p.RepositoryRoot, "@", "op", "log", "--no-graph", "-n", "1", "-T", `id ++ "\n"`)
	if err != nil {
		return "", err
	}
	op := strings.TrimSuffix(string(raw), "\n")
	if len(diagnostics) > 0 || !state.Hex(op, 128) {
		return "", errors.New("operation unavailable/ambiguous")
	}
	return op, nil
}
func (b *Standalone) Observe(ctx context.Context, name string) (out *Observation, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.processPermit = false
	b.lastRoot = ""
	if err = b.end(); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, b.end())
		}
	}()
	p := b.profile
	from := time.Now().UTC()
	if !ValidName(name) || name == "default" {
		return nil, errors.New("standalone requires non-default registered room")
	}
	if err = checkTool(p.Reader.Executable, p.JJSHA256); err != nil {
		return nil, err
	}
	if _, _, err = b.retain(p.Pool); err != nil {
		return nil, err
	}
	if _, _, err = b.retain(p.RepositoryRoot); err != nil {
		return nil, err
	}
	cards, _, err := b.retain(p.CardRoot)
	if err != nil {
		return nil, err
	}
	if err = reconciliationClear(cards, name); err != nil {
		return nil, err
	}
	if err = b.bindAnchor(ctx); err != nil {
		return nil, err
	}
	op, err := b.operation(ctx)
	if err != nil {
		return nil, err
	}
	rooms, err := p.Reader.RegisteredRooms(ctx, p.RepositoryRoot, op)
	if err != nil {
		return nil, err
	}
	var room *jj.RegisteredRoom
	for i := range rooms {
		if rooms[i].Name == name {
			room = &rooms[i]
		}
	}
	rootPath := filepath.Join(p.Pool, name)
	if room == nil || room.Root == nil || *room.Root != rootPath {
		return nil, errors.New("room registry/pool reconciliation hold")
	}
	root, rootID, err := b.retain(rootPath)
	if err != nil {
		return nil, err
	}
	_ = root
	control, jjID, err := b.retain(filepath.Join(rootPath, ".jj"))
	if err != nil {
		return nil, err
	}
	locator, locatorInfo, err := b.retainLeaf(control, "repo", 4096)
	if err != nil {
		return nil, err
	}
	literal := string(locator)
	if literal == "" || strings.ContainsAny(literal, "\x00\r\n") {
		return nil, errors.New("invalid literal repository locator")
	}
	repository := literal
	if !filepath.IsAbs(repository) {
		repository = filepath.Join(rootPath, ".jj", repository)
	}
	if filepath.Clean(repository) != p.Repository {
		return nil, errors.New("shared repository locator mismatch")
	}
	_, repoID, err := b.retain(p.Repository)
	if err != nil {
		return nil, err
	}
	_, gitID, err := b.retain(p.GitDirectory)
	if err != nil {
		return nil, err
	}
	locatorID, err := fileIdentity(locatorInfo)
	if err != nil {
		return nil, err
	}
	for _, read := range []struct {
		args []string
		want string
	}{{[]string{"root"}, rootPath}, {[]string{"git", "root"}, p.GitDirectory}} {
		raw, diag, readErr := p.Reader.QueryWithDiagnostics(ctx, rootPath, op, read.args...)
		if readErr != nil {
			return nil, readErr
		}
		if len(diag) > 0 || string(raw) != read.want+"\n" {
			return nil, errors.New("physical jj root/Git binding mismatch")
		}
	}
	raw, cardInfo, err := b.retainLeaf(cards, name+".json", 1<<20)
	if err != nil {
		return nil, err
	}
	cardID, err := fileIdentity(cardInfo)
	if err != nil {
		return nil, err
	}
	if cardInfo.Mode().Perm() != 0444 || cardID.UID != uint32(os.Geteuid()) || cardID.Links != 1 {
		return nil, errors.New("creation card is not immutable direct owned evidence")
	}
	card, gate := AdmitCard(raw, name, rootPath)
	if gate != "" {
		return nil, fmt.Errorf("creation card gate %s", gate)
	}
	commit, err := p.Reader.RoomCommit(ctx, p.RepositoryRoot, op, room.Target)
	if err != nil {
		return nil, err
	}
	if !commit.Empty || commit.Conflict || len(commit.Parents) != 1 || len(commit.Bookmarks) != 0 || !slices.Equal(commit.Workspaces, []string{name}) || !slices.Equal(commit.Parents, room.Parents) || room.Empty != commit.Empty || room.Conflict != commit.Conflict {
		return nil, errors.New("registered target is not a sole clean empty child")
	}
	physicalTarget, err := p.Reader.RoomCurrent(ctx, rootPath, op)
	if err != nil {
		return nil, err
	}
	if physicalTarget.Commit != room.Target || !slices.Equal(physicalTarget.Workspaces, []string{name}) {
		return nil, errors.New("physical working-copy workspace/target identity mismatch")
	}
	wcRoot, _, err := b.retain(filepath.Join(rootPath, ".jj", "working_copy"))
	if err != nil {
		return nil, err
	}
	wcStart := len(b.leaves)
	for _, leaf := range []string{"checkout", "tree_state", "type"} {
		_, _, err := b.retainLeaf(wcRoot, leaf, 64<<20)
		if err != nil {
			return nil, err
		}
	}
	wcDigest, err := leafStateSHA(b.leaves[wcStart:])
	if err != nil {
		return nil, err
	}
	working, err := p.Reader.RoomWorkingCopy(ctx, rootPath, op)
	if err != nil {
		return nil, err
	}
	oldRooms, err := p.Reader.RegisteredRooms(ctx, p.RepositoryRoot, working.Operation)
	if err != nil {
		return nil, err
	}
	oldMatches := false
	for _, old := range oldRooms {
		if old.Name == name && old.Target == room.Target && old.Root != nil && *old.Root == rootPath {
			oldMatches = true
		}
	}
	if !oldMatches {
		return nil, errors.New("stale working copy target/operation")
	}
	tree, tracked, err := b.rawTree(ctx, commit.Commit, commit.Parents)
	if err != nil {
		return nil, err
	}
	if tree != working.Tree {
		return nil, errors.New("recorded tree mismatch")
	}
	if !(len(working.Patterns) == 0 || slices.Equal(working.Patterns, []string{"."})) {
		return nil, errors.New("custom sparse hold")
	}
	physical, err := InspectPhysical(rootPath, tracked, len(working.Patterns) == 0)
	if err != nil {
		return nil, err
	}
	if b.afterPhysical != nil {
		b.afterPhysical()
	}
	carrier, err := p.Reader.RoomBookmark(ctx, p.RepositoryRoot, op, "candidate/"+name)
	if err != nil {
		return nil, err
	}
	trunk, err := p.Reader.RoomBookmark(ctx, p.RepositoryRoot, op, "trunk")
	if err != nil {
		return nil, err
	}
	if carrier != commit.Parents[0] {
		return nil, errors.New("carrier/parent mismatch")
	}
	protection, err := b.ancestry(ctx, op, trunk, commit.Parents[0])
	if err != nil {
		return nil, err
	}
	source, err := b.ancestry(ctx, op, commit.Commit, card.Source)
	if err != nil {
		return nil, err
	}
	landed, err := b.landed(name, commit.Commit, carrier)
	if err != nil {
		return nil, err
	}
	if err = b.recheckRoots(); err != nil {
		return nil, err
	}
	afterOp, err := b.operation(ctx)
	if err != nil || afterOp != op {
		return nil, errors.Join(err, errors.New("operation changed within observation window"))
	}
	if err = checkTool(p.Reader.Executable, p.JJSHA256); err != nil {
		return nil, err
	}
	if err = b.recheckLeaves(); err != nil {
		return nil, err
	}
	if err = b.bindAnchor(ctx); err != nil {
		return nil, err
	}
	freshWorking, err := p.Reader.RoomWorkingCopy(ctx, rootPath, op)
	if err != nil {
		return nil, err
	}
	freshPhysicalTarget, err := p.Reader.RoomCurrent(ctx, rootPath, op)
	if err != nil {
		return nil, err
	}
	if freshPhysicalTarget.Commit != room.Target || !slices.Equal(freshPhysicalTarget.Workspaces, []string{name}) || freshWorking.Tree != working.Tree || freshWorking.Operation != working.Operation || !slices.Equal(freshWorking.Patterns, working.Patterns) || !slices.Equal(freshWorking.Raw, working.Raw) {
		return nil, errors.New("final working-copy/sparse facts changed")
	}
	if err = b.recheckLeaves(); err != nil {
		return nil, err
	}
	lastOp, err := b.operation(ctx)
	if err != nil || lastOp != op {
		return nil, errors.Join(err, errors.New("operation changed at final leaf boundary"))
	}
	if err = b.recheckLeaves(); err != nil {
		return nil, err
	}
	if err = reconciliationClear(cards, name); err != nil {
		return nil, err
	}
	if err = b.recheckRoots(); err != nil {
		return nil, err
	}
	b.lastRoot = rootPath
	b.ended = false
	repositoryDigest, err := b.repositoryStateSHA()
	if err != nil {
		return nil, err
	}
	return &Observation{Operation: &op, Workspace: &name, Root: &rootPath, From: from, To: time.Now().UTC(), Binding: &RepositoryBinding{Repository: p.Repository, LocatorPath: filepath.Join(rootPath, ".jj", "repo"), LocatorValue: literal, LocatorSHA256: state.Digest(locator), GitDirectory: p.GitDirectory, RepositoryStateSHA256: &repositoryDigest, Root: rootID, JJ: jjID, RepositoryIdentity: repoID, Locator: locatorID, Git: gitID}, Target: &TargetEvidence{Operation: op, Commit: commit.Commit, Tree: tree, RecordedTree: working.Tree, WorkingCopyOperation: working.Operation, WorkingCopyStateSHA256: &wcDigest, Parents: commit.Parents, Empty: commit.Empty, Conflict: commit.Conflict}, Card: &CardEvidence{Reference: state.Reference{Path: filepath.Join(p.CardRoot, name+".json"), SHA256: state.Digest(raw)}, Identity: cardID, Raw: raw}, Provenance: &Provenance{Operation: op, Carrier: BookmarkEvidence{"candidate/" + name, carrier}, Trunk: BookmarkEvidence{"trunk", trunk}, ParentToTrunk: protection, SourceToTarget: source, Landed: landed}, Patterns: &working.Patterns, Physical: &physical}, nil
}
func (b *Standalone) ancestry(ctx context.Context, op, descendant, ancestor string) ([]CommitNode, error) {
	facts, err := b.profile.Reader.RoomAncestry(ctx, b.profile.RepositoryRoot, op, descendant, ancestor, 1024)
	if err != nil {
		return nil, err
	}
	nodes := make([]CommitNode, 0, len(facts))
	for _, fact := range facts {
		nodes = append(nodes, CommitNode{fact.Commit, fact.Parents})
	}
	return nodes, nil
}
func (b *Standalone) landed(name, target, candidate string) (*LandedEvidence, error) {
	p := b.profile
	snapshot, err := p.Receipts.Snapshot()
	if err != nil {
		return nil, err
	}
	policy := p.Policy
	policy.ReceiptRoot = p.Receipts.Root()
	report := receipt.ValidateSnapshot(snapshot, policy)
	if report.Err != nil || report.PairState != receipt.PairClear {
		return nil, errors.New("legacy reconciliation/hold scan not clear")
	}
	var intent, terminal []byte
	for _, row := range snapshot.Records {
		if row.Name == p.TransactionID+".intent.json" {
			intent = row.Raw
		}
		if row.Name == p.TransactionID+".terminal.json" {
			terminal = row.Raw
		}
	}
	projection, err := receipt.ProjectTerminal(intent, terminal)
	if err != nil {
		return nil, err
	}
	result := &LandedEvidence{Workspace: name, CarrierBookmark: "candidate/" + name, CallerTarget: target, TransactionID: p.TransactionID, Candidate: candidate, Intent: state.Reference{Path: filepath.Join(snapshot.Root, p.TransactionID+".intent.json"), SHA256: state.Digest(intent)}, Terminal: state.Reference{Path: filepath.Join(snapshot.Root, p.TransactionID+".terminal.json"), SHA256: state.Digest(terminal)}, SchemaVersion: projection.SchemaVersion, QualifiedOperation: projection.QualifiedOperation, FinalOperation: projection.FinalOperation}
	if err = (Engine{Lock: p.Receipts, Policy: p.Policy}).validateLanded(snapshot, result, p.TransactionID); err != nil {
		return nil, err
	}
	return result, nil
}
func (b *Standalone) FinalProcesses(ctx context.Context, root string) (ProcessObservation, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.processPermit = false
	if !b.ended || root != b.lastRoot || len(b.roots) != 0 {
		return ProcessObservation{}, errors.New("target inspection descriptors/binding unavailable")
	}
	observed, err := b.profile.Processes.ObserveForClose(ctx, root)

	b.processPermit = err == nil && observed.Complete && len(observed.Leases) == 0
	return observed, err
}
func (b *Standalone) ClearSparse(ctx context.Context, root string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.processPermit || !b.ended || len(b.roots) != 0 || root != b.lastRoot {
		return errors.New("complete lease-free all-user observation is required before sparse mutation")
	}
	b.processPermit = false
	_, err := (jj.Mutator{Executable: b.profile.Reader.Executable, Dir: b.profile.RepositoryRoot, Env: b.profile.Reader.Env}).ClearSparse(ctx, root)
	return err
}
