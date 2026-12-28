// Package registrar creates ordinary Jujutsu rooms under a configured pool.
// Its lock coordinates only participants using the same lock; it is not an
// authorization boundary and cannot serialize raw jj or legacy creators.
package registrar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/room"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

type Config struct {
	ReceiptRoot       string `json:"receipt_root,omitempty"`
	Repository        string
	WorkspaceRoot     string
	AllocatorRoot     string
	LockRoot          string
	JJBinary          string
	JJSHA256          string
	JJEnv             []string
	Cap               int
	DefaultLifecycle  string
	ProtectedBookmark string
	// Borrowed generation lease, inherited by children that need the lock.
	GenerationLease *os.File `json:"-"`
	// Its owner's release function opts into unlocking before materialization.
	ReleaseGeneration   func() error                                          `json:"-"`
	ReacquireGeneration func(context.Context) (*os.File, func() error, error) `json:"-"`
	// RecheckGeneration is asked while GenerationLease is held and has not
	// been let go. It takes and releases nothing. It answers whether that
	// lease is still the one its owner holds, at its own path and root, and
	// whether the owner's Guard binding still stands at the operation that is
	// current now. A pooled borrow asks it once after its jj new, before it
	// reads the graph again or publishes anything.
	RecheckGeneration func(context.Context) error `json:"-"`
	Pool              *settings.RoomPool
	Capacity          *settings.RoomCapacity
	childLocks        []*os.File
	// generationUnverified: a borrow started its jj new under the lease and
	// RecheckGeneration has not passed since.
	generationUnverified bool
}
type Request struct {
	Name             string
	Revision         string
	CreatedBy        string
	Lifecycle        string
	LifecycleBasis   string
	Purpose          string
	ExpectedAuthor   *Author
	CardSchema       string
	CreationOpSchema string
	HoldSchema       string
	Owner            string
	ReleaseAuthority string
}

func (r Request) resolveSchemas() (string, string, string, error) {
	return room.ResolveLeafSchemas(r.CardSchema, r.CreationOpSchema, r.HoldSchema)
}

func (r Request) resolveOwnership() (string, string, error) {
	if r.Owner == "" && r.ReleaseAuthority == "" {
		return room.HouseValue, room.HouseValue, nil
	}
	if r.Owner == room.HouseValue && r.ReleaseAuthority == room.HouseValue {
		return room.HouseValue, room.HouseValue, nil
	}
	if r.Owner == room.ProjectValue && r.ReleaseAuthority == room.ProjectValue {
		return room.ProjectValue, room.ProjectValue, nil
	}
	return "", "", errors.New("owner and release authority must both be \"house\" or both be \"project\"")
}

// Author is an expected commit identity, independent of room attribution.
type Author struct{ Name, Email string }

type Result struct {
	Workspace             string   `json:"workspace"`
	Root                  string   `json:"root"`
	SourceCommit          string   `json:"source_commit"`
	WorkingCopyCommit     string   `json:"working_copy_commit"`
	CardPath              string   `json:"card_path"`
	CardSHA256            string   `json:"card_sha256"`
	CreationReceiptPath   string   `json:"creation_receipt_path"`
	CreationReceiptSHA256 string   `json:"creation_receipt_sha256"`
	LeaseID               string   `json:"lease_id,omitempty"`
	Mode                  string   `json:"mode,omitempty"`
	Label                 string   `json:"label,omitempty"`
	PoolHolds             []string `json:"pool_holds,omitempty"`
}
type Failure struct{ Kind, Code, Detail string }

func (f *Failure) Error() string       { return f.Code + ": " + f.Detail }
func refuse(code, detail string) error { return &Failure{Kind: "REFUSED", Code: code, Detail: detail} }
func fail(code string, err error) error {
	return &Failure{Kind: "FAILED", Code: code, Detail: err.Error()}
}

var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
var validBookmark = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)
var errRevisionSelection = errors.New("revision must resolve to exactly one commit")
var hex40 = regexp.MustCompile(`^[0-9a-f]{40}$`)
var hex128 = regexp.MustCompile(`^[0-9a-f]{128}$`)
var objectTree = regexp.MustCompile(`"([0-9a-f]{40,128})"`)
var workingTree = regexp.MustCompile(`TreeId\("([0-9a-f]{40,128})"\)`)

const wsTemplate = `name ++ "\x1f" ++ root ++ "\x1f" ++ target.commit_id() ++ "\x1f" ++ if(target.empty(), "empty", "nonempty") ++ "\x1f" ++ if(target.conflict(), "conflict", "clean") ++ "\x1f" ++ target.parents().map(|p| p.commit_id()).join(",") ++ "\n"`

type row struct{ name, root, commit, empty, conflict, parents string }

func validText(s string, n int) bool {
	return len(s) > 0 && len(s) <= n && strings.TrimSpace(s) != "" && !strings.ContainsAny(s, "\x00\r\n\t")
}
func abs(s string) bool {
	return filepath.IsAbs(s) && filepath.Clean(s) == s && s != "/" && !strings.ContainsAny(s, "\x00\r\n")
}
func disjoint(a, b string) bool {
	return a != b && !strings.HasPrefix(a, b+"/") && !strings.HasPrefix(b, a+"/")
}
func lifecycle(s string) bool       { return s == "EPHEMERAL_CARRIER" || s == "STANDING_LANE" }
func allocatorName(c Config) string { return filepath.Base(c.AllocatorRoot) }
func validate(c Config, r *Request) error {
	if c.ReleaseGeneration != nil && c.GenerationLease == nil {
		return fail("INVALID_PROFILE", errors.New("generation release requires a generation lease"))
	}
	name := allocatorName(c)
	if !abs(c.Repository) || !abs(c.WorkspaceRoot) || !abs(c.AllocatorRoot) || !abs(c.LockRoot) || !abs(c.JJBinary) || !state.Hex(c.JJSHA256, 64) || !validName.MatchString(name) || name == "default" || c.AllocatorRoot != filepath.Join(c.WorkspaceRoot, name) || !disjoint(c.Repository, c.WorkspaceRoot) || !disjoint(c.LockRoot, c.Repository) || !disjoint(c.LockRoot, c.WorkspaceRoot) || c.Cap < 0 || (c.Cap == 0 && c.Capacity == nil) || c.Cap > 9999999 || (c.Capacity != nil && (c.Cap > 100000 || c.Capacity.ReservePercent > 100)) || !lifecycle(c.DefaultLifecycle) || !validBookmark.MatchString(c.ProtectedBookmark) || strings.Contains(c.ProtectedBookmark, "//") || strings.Contains(c.ProtectedBookmark, "..") || strings.HasSuffix(c.ProtectedBookmark, "/") {
		return fail("INVALID_PROFILE", errors.New("registrar configuration is incomplete or unsafe"))
	}
	if r.Lifecycle == "" {
		r.Lifecycle = c.DefaultLifecycle
	}
	if !validName.MatchString(r.Name) || r.Name == "default" || !validText(r.Revision, 512) || !validText(r.CreatedBy, 128) || !validText(r.Purpose, 512) || !validText(r.LifecycleBasis, 512) || !lifecycle(r.Lifecycle) {
		return refuse("INVALID_ARGUMENT", "invalid room name, revision, attribution, lifecycle or purpose")
	}
	if _, _, _, err := r.resolveSchemas(); err != nil {
		return refuse("INVALID_ARGUMENT", err.Error())
	}
	if _, _, err := r.resolveOwnership(); err != nil {
		return refuse("INVALID_ARGUMENT", err.Error())
	}
	if len(c.JJEnv) == 0 {
		return fail("INVALID_PROFILE", errors.New("an explicit Jujutsu environment is required"))
	}
	for _, item := range c.JJEnv {
		if !strings.Contains(item, "=") || strings.ContainsAny(item, "\x00\r\n") {
			return fail("INVALID_PROFILE", errors.New("invalid Jujutsu environment"))
		}
	}
	return nil
}
func runResult(ctx context.Context, c Config, root string, args ...string) helpers.ProcessResult {
	argv := append([]string{"-R", root}, args...)
	return helpers.RunProcess(ctx, helpers.ProcessSpec{Path: c.JJBinary, Args: argv, Dir: c.Repository, Env: c.JJEnv, OutputLimit: 8 << 20, ExtraFiles: c.childLocks})
}
func run(ctx context.Context, c Config, root string, args ...string) ([]byte, error) {
	result := runResult(ctx, c, root, args...)
	if result.Err != nil || result.Exit != 0 {
		return nil, fmt.Errorf("jj failed (exit %d): %w", result.Exit, errors.Join(result.Err, errors.New(strings.TrimSpace(string(result.Stderr)))))
	}
	return result.Stdout, nil
}
func read(ctx context.Context, c Config, root, op string, args ...string) ([]byte, error) {
	return run(ctx, c, root, append([]string{"--at-operation", op, "--ignore-working-copy"}, args...)...)
}

// operationProcessErrorKind keeps process-boundary diagnostics useful without
// publishing an error string, an executable path, argv, environment or host
// path. The order is part of the closed diagnostic contract: when a joined
// error contains more than one condition, the first matching class wins.
func operationProcessErrorKind(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "CONTEXT_CANCELED"
	case errors.Is(err, context.DeadlineExceeded):
		return "DEADLINE"
	case errors.Is(err, exec.ErrWaitDelay):
		return "WAIT_DELAY"
	case errors.Is(err, syscall.EMFILE):
		return "EMFILE"
	case errors.Is(err, syscall.ENFILE):
		return "ENFILE"
	case errors.Is(err, syscall.EAGAIN):
		return "EAGAIN"
	case errors.Is(err, syscall.ENOMEM):
		return "ENOMEM"
	case errors.Is(err, syscall.ETXTBSY):
		return "ETXTBSY"
	case errors.Is(err, syscall.ENOENT):
		return "ENOENT"
	case errors.Is(err, syscall.EACCES):
		return "EACCES"
	case errors.Is(err, syscall.EIO):
		return "EIO"
	default:
		return "OTHER"
	}
}

func operation(ctx context.Context, c Config) (string, error) {
	result := runResult(ctx, c, c.Repository, "--at-operation", "@", "--ignore-working-copy", "op", "log", "--no-graph", "-n", "1", "-T", `id ++ "\n"`)
	s := strings.TrimSuffix(string(result.Stdout), "\n")
	class := ""
	processKind := ""
	switch {
	case result.Err != nil:
		class = "PROCESS_ERROR"
		processKind = " process_error_kind=" + operationProcessErrorKind(result.Err)
	case result.Exit != 0:
		class = "NONZERO_EXIT"
	case !hex128.MatchString(s):
		class = "OUTPUT_SHAPE"
	}
	if class != "" {
		return "", fmt.Errorf("operation head unavailable or divergent: class=%s%s exit=%d stdout_bytes=%d stdout_sha256=%s stderr_bytes=%d stderr_sha256=%s", class, processKind, result.Exit, len(result.Stdout), state.Digest(result.Stdout), len(result.Stderr), state.Digest(result.Stderr))
	}
	return s, nil
}
func workspaceRows(ctx context.Context, c Config, op string) (map[string]row, error) {
	raw, e := read(ctx, c, c.Repository, op, "workspace", "list", "-T", wsTemplate)
	if e != nil {
		return nil, e
	}
	rows := map[string]row{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		p := strings.Split(line, "\x1f")
		if len(p) != 6 || p[0] == "" || !abs(p[1]) || !hex40.MatchString(p[2]) || (p[3] != "empty" && p[3] != "nonempty") || (p[4] != "clean" && p[4] != "conflict") {
			return nil, errors.New("invalid workspace census")
		}
		if _, ok := rows[p[0]]; ok {
			return nil, errors.New("duplicate workspace census")
		}
		rows[p[0]] = row{p[0], p[1], p[2], p[3], p[4], p[5]}
	}
	return rows, nil
}
func commit(ctx context.Context, c Config, op, expr string) (string, error) {
	raw, e := read(ctx, c, c.Repository, op, "log", "--no-graph", "-r", expr, "-T", `commit_id ++ "\n"`)
	s := strings.TrimSuffix(string(raw), "\n")
	if e != nil {
		return "", e
	}
	if !hex40.MatchString(s) {
		return "", errRevisionSelection
	}
	return s, nil
}

func verifyRoomAuthor(ctx context.Context, c Config, op, id string, expected *Author) error {
	if expected == nil {
		return nil
	}
	const template = `"[" ++ json(commit_id) ++ "," ++ json(author.name()) ++ "," ++ json(author.email()) ++ "]\n"`
	unavailable := errors.New("room commit author could not be verified")
	if !hex128.MatchString(op) || !hex40.MatchString(id) {
		return unavailable
	}
	raw, err := read(ctx, c, c.Repository, op, "log", "--no-graph", "-r", "commit_id("+id+")", "-T", template)
	var fields []string
	if err != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != 3 || fields[0] != id {
		return unavailable
	}
	if fields[1] != expected.Name || fields[2] != expected.Email {
		return errors.New("room commit author differs from the explicit Jujutsu author")
	}
	return nil
}

func treeIDs(raw []byte, isWorking bool) (string, error) {
	s := string(raw)
	var matches [][]string
	if isWorking {
		for _, line := range strings.Split(s, "\n") {
			if strings.HasPrefix(line, "Current tree:") {
				matches = workingTree.FindAllStringSubmatch(line, -1)
				break
			}
		}
	} else {
		start := strings.Index(s, "    root_tree:")
		if start >= 0 {
			s = s[start+len("    root_tree:"):]
			if end := strings.Index(s, "\n    conflict_labels:"); end >= 0 {
				s = s[:end]
			}
			matches = objectTree.FindAllStringSubmatch(s, -1)
		}
	}
	if len(matches) == 0 {
		return "", errors.New("tree identity unavailable")
	}
	parts := make([]string, len(matches))
	for i, v := range matches {
		parts[i] = v[1]
	}
	return strings.Join(parts, "+"), nil
}
func commitTree(ctx context.Context, c Config, op, id string) (string, error) {
	raw, e := read(ctx, c, c.Repository, op, "debug", "object", "commit", id)
	if e != nil {
		return "", e
	}
	return treeIDs(raw, false)
}
func checkoutTree(ctx context.Context, c Config, op, root string) (string, error) {
	raw, e := read(ctx, c, root, op, "debug", "working-copy")
	if e != nil {
		return "", e
	}
	return treeIDs(raw, true)
}
func privateDir(path string) (os.FileInfo, error) {
	root, info, e := state.OpenReadRoot(path)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("directory not private and owned")
	}
	return info, nil
}

// The retained room pool may be readable by other users, as in the existing
// workspace helper, but must be owned and never writable by group or others.
// Each newly-created room and its .jj remain strictly private.
func safePool(path string) (os.FileInfo, error) {
	root, info, e := state.OpenReadRoot(path)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return nil, errors.New("workspace pool must be owned and not writable by others")
	}
	return info, nil
}
func samePool(path string, original os.FileInfo) error {
	now, e := safePool(path)
	if e != nil || !os.SameFile(original, now) {
		return errors.New("directory identity changed")
	}
	return nil
}
func exists(path string) (bool, error) {
	_, e := os.Lstat(path)
	if e == nil {
		return true, nil
	}
	if errors.Is(e, os.ErrNotExist) {
		return false, nil
	}
	return false, e
}

// Acquire takes the cooperative creation lock at <lockRoot>/.room-create.lock.
// All participating room creators must use the same root and lock order; it
// does not constrain raw jj or a legacy creator that does not take this lock.
// Create acquires it internally, so callers must not hold it while calling Create.
func Acquire(ctx context.Context, lockRoot, repository, workspaceRoot string) (func(), error) {
	release, _, err := AcquireWithFile(ctx, lockRoot, repository, workspaceRoot)
	return release, err
}

// AcquireWithFile exposes a borrowed descriptor for a child whose mutation
// must continue to hold the lease if its parent dies. Do not close the file.
func AcquireWithFile(ctx context.Context, lockRoot, repository, workspaceRoot string) (func(), *os.File, error) {
	release, held, err := AcquireHeld(ctx, lockRoot, repository, workspaceRoot)
	if err != nil {
		return nil, nil, err
	}
	return release, held.File(), nil
}

// CheckCapacityHeld is for cooperating non-registrar creators. The caller
// must hold the same Acquire lease through its entire creation mutation.
// Like Acquire, this cannot constrain raw jj or other nonparticipants.
func CheckCapacityHeld(ctx context.Context, c Config) error {
	r := Request{Name: "capacity-check", Revision: "root()", CreatedBy: "guard", LifecycleBasis: "capacity check", Purpose: "capacity check"}
	if err := validate(c, &r); err != nil {
		return err
	}
	sha, err := qualification.ExecutableDigest(c.JJBinary)
	if err != nil || sha != c.JJSHA256 {
		return fail("JJ_PIN", errors.New("Jujutsu executable pin unavailable or changed"))
	}
	op, err := operation(ctx, c)
	if err != nil {
		return fail("OPERATION", err)
	}
	rows, err := workspaceRows(ctx, c, op)
	if err != nil {
		return fail("CENSUS", err)
	}
	if c.Capacity != nil {
		return checkAutomaticCapacity(c, rows, filepath.Join(c.WorkspaceRoot, ".cards"))
	}
	return checkCapacity(rows, c.Cap, allocatorName(c))
}

func checkCapacity(rows map[string]row, cap int, allocator string) error {
	count := 0
	for name := range rows {
		if name != "default" && name != allocator {
			count++
		}
	}
	if count >= cap {
		return refuse("ROOM_CAP_REACHED", fmt.Sprintf("registered room count %d reaches cap %d", count, cap))
	}
	return nil
}

type creationLease struct {
	file     *os.File
	store    *state.Store
	identity os.FileInfo
}

func (l *creationLease) Close() { _ = l.file.Close(); _ = l.store.Close() }

func lock(ctx context.Context, c Config) (*creationLease, error) {
	s, e := state.OpenWriter(c.LockRoot, []string{c.Repository, c.WorkspaceRoot})
	if e != nil {
		return nil, e
	}
	p := filepath.Join(c.LockRoot, ".room-create.lock")
	f, e := os.OpenFile(p, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if e != nil {
		s.Close()
		return nil, e
	}
	before, e := f.Stat()
	if e != nil {
		f.Close()
		s.Close()
		return nil, e
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || before.Mode().Perm() != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		f.Close()
		s.Close()
		return nil, errors.New("unsafe registrar lock")
	}
	for {
		e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if e == nil {
			break
		}
		if e != syscall.EWOULDBLOCK && e != syscall.EAGAIN {
			f.Close()
			s.Close()
			return nil, e
		}
		select {
		case <-ctx.Done():
			f.Close()
			s.Close()
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	named, e := os.Lstat(p)
	if e != nil || !os.SameFile(before, named) || s.Recheck() != nil {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
		s.Close()
		return nil, errors.New("registrar lock replaced")
	}
	return &creationLease{file: f, store: s, identity: before}, nil
}
func oneLine(b []byte) string { return strings.TrimSuffix(string(b), "\n") }
func trunk(ctx context.Context, c Config, op string) (string, error) {
	local, e := read(ctx, c, c.Repository, op, "log", "--no-graph", "-r", `bookmarks(exact:"`+c.ProtectedBookmark+`")`, "-T", `commit_id ++ "\n"`)
	if e != nil || !hex40.MatchString(oneLine(local)) {
		return "", errors.New("local trunk is unavailable")
	}
	remote, e := read(ctx, c, c.Repository, op, "log", "--no-graph", "-r", `remote_bookmarks(exact:"`+c.ProtectedBookmark+`", exact:"git")`, "-T", `commit_id ++ "\n"`)
	if e != nil || len(remote) > 0 && !hex40.MatchString(oneLine(remote)) {
		return "", errors.New("git trunk is unavailable")
	}
	return oneLine(local) + "/" + oneLine(remote), nil
}
func allocator(ctx context.Context, c Config, op string, rows map[string]row) (row, error) {
	name := allocatorName(c)
	a, ok := rows[name]
	if !ok || a.root != c.AllocatorRoot || a.empty != "empty" || a.conflict != "clean" || a.parents != strings.Repeat("0", 40) {
		return row{}, errors.New("allocator registration or root-parent binding differs")
	}
	if _, e := privateDir(c.AllocatorRoot); e != nil {
		return row{}, e
	}
	if _, e := privateDir(filepath.Join(c.AllocatorRoot, ".jj")); e != nil {
		return row{}, e
	}
	entries, e := os.ReadDir(c.AllocatorRoot)
	if e != nil || len(entries) < 1 || len(entries) > 2 {
		return row{}, errors.New("allocator must contain .jj and at most a valid Git marker")
	}
	foundJJ, foundGit := false, false
	for _, entry := range entries {
		switch entry.Name() {
		case ".jj":
			foundJJ = true
		case ".git":
			foundGit = true
		default:
			return row{}, errors.New("allocator contains an unexpected entry")
		}
	}
	if !foundJJ {
		return row{}, errors.New("allocator .jj is missing")
	}
	if foundGit {
		if e := validateAllocatorGit(c); e != nil {
			return row{}, e
		}
	}
	raw, e := read(ctx, c, c.AllocatorRoot, op, "sparse", "list")
	if e != nil || len(raw) != 0 {
		return row{}, errors.New("allocator sparse patterns differ")
	}
	var card struct {
		Schema      string `json:"schema"`
		RecordKind  string `json:"record_kind"`
		Attribution string `json:"attribution_status"`
		Name        string `json:"workspace_name"`
		Root        string `json:"workspace_root"`
		Source      string `json:"source_commit"`
		Lifecycle   string `json:"lifecycle_intent"`
		Authority   bool   `json:"authority"`
	}
	raw, e = state.Read(filepath.Join(c.WorkspaceRoot, ".cards"), name+".json", 64<<10)
	if e != nil || json.Unmarshal(raw, &card) != nil || !room.IsCardSchema(card.Schema) || card.RecordKind != "creation" || card.Attribution != "self_declared" || card.Name != name || card.Root != c.AllocatorRoot || card.Source != strings.Repeat("0", 40) || card.Lifecycle != "STANDING_LANE" || card.Authority {
		return row{}, errors.New("allocator card differs")
	}
	expected, e := commitTree(ctx, c, op, a.commit)
	if e != nil {
		return row{}, e
	}
	actual, e := checkoutTree(ctx, c, op, c.AllocatorRoot)
	if e != nil || actual != expected {
		return row{}, errors.New("allocator working-copy tree differs")
	}
	return a, nil
}

// Create registers a room under the creation lock. With a generation release
// function (or no generation lease), it registers sparse-empty and releases
// the locks before materializing. The durable hold covers the entire creation.
func Create(ctx context.Context, cfg Config, request Request) (Result, error) {
	return create(ctx, cfg, request, nil)
}

func create(ctx context.Context, cfg Config, request Request, birth *poolBirth) (Result, error) {
	var out Result
	if e := validate(cfg, &request); e != nil {
		return out, e
	}
	if birth != nil && !poolName.MatchString(request.Name) {
		return out, refuse("INVALID_ARGUMENT", "pool identity must be registrar generated")
	}
	if request.Name == allocatorName(cfg) {
		return out, refuse("INVALID_ARGUMENT", "room name is reserved for the configured allocator")
	}
	if e := ctx.Err(); e != nil {
		return out, fail("CANCELLED", e)
	}
	sha, e := qualification.ExecutableDigest(cfg.JJBinary)
	if e != nil || sha != cfg.JJSHA256 {
		return out, fail("JJ_PIN", errors.New("Jujutsu executable pin unavailable or changed"))
	}
	lease, e := lock(ctx, cfg)
	if e != nil {
		return out, fail("LOCK", e)
	}
	defer func() {
		if lease != nil {
			lease.Close()
		}
	}()
	cfg.childLocks = []*os.File{lease.file}
	if cfg.GenerationLease != nil {
		cfg.childLocks = append(cfg.childLocks, cfg.GenerationLease)
	}
	if found, err := exists(cfg.WorkspaceRoot); err != nil {
		return out, fail("WORKSPACE_ROOT", err)
	} else if !found {
		if err := settings.EnsurePrivateRoot(cfg.WorkspaceRoot, []string{cfg.Repository, cfg.LockRoot}); err != nil {
			return out, fail("WORKSPACE_ROOT", err)
		}
	}
	pool, e := safePool(cfg.WorkspaceRoot)
	if e != nil {
		return out, fail("WORKSPACE_ROOT", e)
	}
	repo, repoInfo, e := state.OpenReadRoot(cfg.Repository)
	if e != nil {
		return out, fail("REPOSITORY", e)
	}
	defer repo.Close()
	cards, e := state.OpenCardsWriter(filepath.Join(cfg.WorkspaceRoot, ".cards"), []string{cfg.Repository})
	if e != nil {
		return out, fail("CARD_ROOT", e)
	}
	defer cards.Close()
	root := filepath.Join(cfg.WorkspaceRoot, request.Name)
	for _, marker := range []struct{ suffix, code string }{
		{".retired", "ROOM_NAME_RETIRED"},
		{".retiring", "ROOM_NAME_RETIRED"},
		{".hold", "ROOM_NAME_HELD"},
		{".json", "ROOM_NAME_TAKEN"},
		{".creation-op", "ROOM_NAME_TAKEN"},
	} {
		found, err := exists(filepath.Join(cards.Path(), request.Name+marker.suffix))
		if err != nil {
			return out, fail("NAME_CHECK", err)
		}
		if found {
			return out, refuse(marker.code, "room name has existing retained disposition")
		}
	}
	found, e := exists(root)
	if e != nil {
		return out, fail("NAME_CHECK", e)
	}
	if found {
		return out, refuse("ROOM_NAME_TAKEN", "room destination already exists")
	}
	bound, e := operation(ctx, cfg)
	if e != nil {
		return out, fail("OPERATION", e)
	}
	rows, e := workspaceRows(ctx, cfg, bound)
	if e != nil {
		return out, fail("CENSUS", e)
	}

	if cfg.Capacity != nil {
		if e := checkAutomaticCapacity(cfg, rows, cards.Path()); e != nil {
			return out, e
		}
	}
	createdAllocator := false
	if _, present := rows[allocatorName(cfg)]; !present {
		bound, rows, e = genesisAllocator(ctx, cfg, bound, rows, cards, pool)
		if e != nil {
			return out, e
		}
		createdAllocator = true
	}
	if _, ok := rows[request.Name]; ok {
		return out, refuse("ROOM_NAME_TAKEN", "workspace is already registered")
	}
	if cfg.Capacity == nil {
		if e := checkCapacity(rows, cfg.Cap, allocatorName(cfg)); e != nil {
			return out, e
		}
	} else if createdAllocator {
		if e := checkAutomaticCapacity(cfg, rows, cards.Path()); e != nil {
			return out, e
		}
	}
	d, ok := rows["default"]
	if !ok || d.root != cfg.Repository {
		return out, fail("DEFAULT", errors.New("default workspace is not the configured repository"))
	}
	for _, suffix := range []string{".hold", ".retired", ".retiring"} {
		present, err := exists(filepath.Join(cards.Path(), allocatorName(cfg)+suffix))
		if err != nil || present {
			return out, fail("ALLOCATOR_RECONCILIATION_HOLD", errors.New("allocator has a hold, retirement, or unreadable marker"))
		}
	}
	a, e := allocator(ctx, cfg, bound, rows)
	if e != nil {
		return out, fail("ALLOCATOR", e)
	}
	oldTrunk, e := trunk(ctx, cfg, bound)
	if e != nil {
		return out, fail("TRUNK", e)
	}
	resolved, e := commit(ctx, cfg, bound, request.Revision)
	if e != nil {
		if errors.Is(e, errRevisionSelection) {
			return out, refuse("REVISION", e.Error())
		}
		return out, fail("REVISION_QUERY", e)
	}
	raw, e := read(ctx, cfg, cfg.Repository, bound, "log", "--no-graph", "-r", "commit_id("+resolved+")", "-T", `if(conflict, "conflict", "clean") ++ "\n"`)
	expectedConflict := oneLine(raw)
	if e != nil || (expectedConflict != "conflict" && expectedConflict != "clean") {
		return out, fail("REVISION", errors.New("revision conflict state unavailable"))
	}
	expectedTree, e := commitTree(ctx, cfg, bound, resolved)
	if e != nil {
		return out, fail("REVISION_TREE", e)
	}
	if e = cards.Recheck(); e != nil {
		return out, fail("CARD_ROOT", e)
	}
	if e = samePool(cfg.WorkspaceRoot, pool); e != nil {
		return out, fail("WORKSPACE_ROOT", e)
	}
	opened, nowRepo, e := state.OpenReadRoot(cfg.Repository)
	if e != nil {
		return out, fail("REPOSITORY", e)
	}
	opened.Close()
	if !os.SameFile(repoInfo, nowRepo) {
		return out, fail("REPOSITORY", errors.New("repository identity changed"))
	}
	node, e := os.Hostname()
	if e != nil || !validText(node, 255) {
		return out, fail("NODE", errors.New("node identity unavailable"))
	}
	now := time.Now().UTC().Format(time.RFC3339)
	cardLifecycle, cardBasis := request.Lifecycle, request.LifecycleBasis
	if birth != nil {
		cardLifecycle, cardBasis = "POOLED_ROOM", "house room pool, class H"
	}
	cardSchema, creationOpSchema, _, schemaErr := request.resolveSchemas()
	if schemaErr != nil {
		return out, refuse("INVALID_ARGUMENT", schemaErr.Error())
	}
	cardOwner, cardReleaseAuthority, ownerErr := request.resolveOwnership()
	if ownerErr != nil {
		return out, refuse("INVALID_ARGUMENT", ownerErr.Error())
	}
	card := struct {
		Schema      string `json:"schema"`
		RecordKind  string `json:"record_kind"`
		Attribution string `json:"attribution_status"`
		Name        string `json:"workspace_name"`
		Root        string `json:"workspace_root"`
		Created     string `json:"created_at_utc"`
		Node        string `json:"node"`
		Creator     string `json:"created_by"`
		Owner       string `json:"lane_owner"`
		Lifecycle   string `json:"lifecycle_intent"`
		Basis       string `json:"lifecycle_intent_basis"`
		Purpose     string `json:"purpose"`
		Expression  string `json:"source_revision_expression"`
		Source      string `json:"source_commit"`
		Release     string `json:"release_authority"`
		Authority   bool   `json:"authority"`
	}{cardSchema, "creation", "self_declared", request.Name, root, now, node, request.CreatedBy, cardOwner, cardLifecycle, cardBasis, request.Purpose, request.Revision, resolved, cardReleaseAuthority, false}
	cardBytes, e := json.Marshal(card)
	if e != nil {
		return out, fail("CARD", e)
	}
	cardBytes = append(cardBytes, '\n')
	out = Result{Workspace: request.Name, Root: root, SourceCommit: resolved, CardPath: filepath.Join(cards.Path(), request.Name+".json"), CardSHA256: state.Digest(cardBytes), CreationReceiptPath: filepath.Join(cards.Path(), request.Name+".creation-op")}

	holdBytes, e := holdRecord(request, root, bound, node)
	if e != nil {
		return out, fail("HOLD_RESERVATION", e)
	}
	if e = cards.Publish(request.Name+".hold", holdBytes); e != nil {
		var publication *state.PublicationError
		if errors.As(e, &publication) && publication.Published {
			return out, fail("RECONCILIATION_HOLD", e)
		}
		return out, fail("HOLD_RESERVATION", e)
	}
	hold := func(cause error, _ string) (Result, error) {
		return out, fail("RECONCILIATION_HOLD", cause)
	}
	e = cards.Publish(request.Name+".json", cardBytes)
	if e != nil {
		return hold(fmt.Errorf("card reservation: %w", e), "")
	}
	if e = ctx.Err(); e != nil {
		return hold(e, "")
	}
	sha, e = qualification.ExecutableDigest(cfg.JJBinary)
	if e != nil || sha != cfg.JJSHA256 {
		return hold(errors.New("Jujutsu executable changed"), "")
	}

	if e = os.Mkdir(root, 0700); e != nil {
		return hold(fmt.Errorf("reserve private room directory: %w", e), "")
	}
	unlockBeforeCheckout := cfg.GenerationLease == nil || cfg.ReleaseGeneration != nil
	sparseMode, registeredPatterns := "full", ".\n"
	if unlockBeforeCheckout {
		sparseMode, registeredPatterns = "empty", ""
	}
	_, e = run(ctx, cfg, cfg.AllocatorRoot, "--config", "snapshot.auto-update-stale=false", "workspace", "add", "--name", request.Name, "--revision", "commit_id("+resolved+")", "--sparse-patterns", sparseMode, "--message", "WIP: isolated workspace "+request.Name, root)
	if e != nil {
		return hold(fmt.Errorf("workspace add: %w", e), "")
	}

	control, e := os.OpenFile(filepath.Join(root, ".jj"), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return hold(fmt.Errorf("room control directory: %w", e), "")
	}
	info, e := control.Stat()
	if e != nil {
		control.Close()
		return hold(fmt.Errorf("room control stat: %w", e), "")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || st.Uid != uint32(os.Geteuid()) {
		control.Close()
		return hold(errors.New("room control directory identity differs"), "")
	}
	e = errors.Join(control.Chmod(0700), control.Close())
	if e != nil {
		return hold(fmt.Errorf("room control permissions: %w", e), "")
	}
	registered, e := operation(ctx, cfg)
	if e != nil {
		return hold(e, "")
	}
	after, e := workspaceRows(ctx, cfg, registered)
	if e != nil {
		return hold(e, registered)
	}
	created, ok := after[request.Name]
	if !ok || created.root != root || created.empty != "empty" || created.parents != resolved || created.conflict != expectedConflict {
		return hold(errors.New("room registration, parent, empty or conflict state differs"), registered)
	}
	if _, e = privateDir(root); e != nil {
		return hold(e, registered)
	}
	if _, e = privateDir(filepath.Join(root, ".jj")); e != nil {
		return hold(e, registered)
	}
	sparse, e := read(ctx, cfg, root, registered, "sparse", "list")
	if e != nil || string(sparse) != registeredPatterns {
		return hold(errors.New("room sparse patterns differ at registration"), registered)
	}
	gotTree, e := checkoutTree(ctx, cfg, registered, root)
	if e != nil || gotTree != expectedTree {
		return hold(errors.New("room working-copy tree differs"), registered)
	}
	checkShared := func(op string, rows map[string]row) error {
		if rows["default"] != d {
			return errors.New("default workspace moved during creation")
		}
		if a2, err := allocator(ctx, cfg, op, rows); err != nil || a2 != a {
			return errors.New("allocator changed during creation")
		}
		if newTrunk, err := trunk(ctx, cfg, op); err != nil || newTrunk != oldTrunk {
			return errors.New("trunk changed during creation")
		}
		return nil
	}
	records := map[string][]byte{request.Name + ".json": cardBytes, request.Name + ".hold": holdBytes}
	if unlockBeforeCheckout {
		if e = checkShared(registered, after); e != nil {
			return hold(e, registered)
		}
		if e = cards.ConfirmDurableRecords(records); e != nil {
			return hold(fmt.Errorf("room reservation changed: %w", e), registered)
		}
		if e = samePool(cfg.WorkspaceRoot, pool); e != nil {
			return hold(e, registered)
		}

		lease.Close()
		lease = nil
		cfg.childLocks = nil
		if cfg.ReleaseGeneration != nil {
			if e = cfg.ReleaseGeneration(); e != nil {
				return hold(fmt.Errorf("release generation lease: %w", e), registered)
			}
		}
		if e = materialize(ctx, cfg, root, created.commit); e != nil {
			return hold(e, registered)
		}
	} else if _, e = run(ctx, cfg, root, "--config", "snapshot.auto-update-stale=false", "status"); e != nil {
		return hold(fmt.Errorf("room snapshot: %w", e), registered)
	}
	final, e := operation(ctx, cfg)
	if e != nil {
		return hold(e, registered)
	}
	finalRows, e := workspaceRows(ctx, cfg, final)
	if e != nil {
		return hold(e, final)
	}
	if finalRows[request.Name] != created {
		return hold(errors.New("room changed after materialization"), final)
	}
	if e = verifyRoomAuthor(ctx, cfg, final, created.commit, request.ExpectedAuthor); e != nil {
		return hold(e, final)
	}
	if unlockBeforeCheckout {

		sparse, e = read(ctx, cfg, root, final, "sparse", "list")
		if e != nil || string(sparse) != ".\n" {
			return hold(errors.New("room is not fully materialized"), final)
		}
		gotTree, e = checkoutTree(ctx, cfg, final, root)
		if e != nil || gotTree != expectedTree {
			return hold(errors.New("room working-copy tree differs"), final)
		}
	} else if e = checkShared(final, finalRows); e != nil {
		return hold(e, final)
	}
	if e = cards.Recheck(); e != nil {
		return hold(e, final)
	}
	if e = samePool(cfg.WorkspaceRoot, pool); e != nil {
		return hold(e, final)
	}
	for _, suffix := range []string{".retired", ".retiring", ".creation-op"} {
		found, err := exists(filepath.Join(cards.Path(), request.Name+suffix))
		if err != nil || found {
			return hold(errors.New("room disposition changed during creation"), final)
		}
	}
	receipt := struct {
		Schema     string `json:"schema"`
		Kind       string `json:"record_kind"`
		Authority  bool   `json:"authority"`
		Name       string `json:"workspace_name"`
		Root       string `json:"workspace_root"`
		CardSHA    string `json:"card_sha256"`
		Source     string `json:"source_commit"`
		Working    string `json:"working_copy_commit"`
		Bound      string `json:"bound_operation"`
		Registered string `json:"registered_operation"`
		Final      string `json:"final_operation"`
		Node       string `json:"node"`
		Written    string `json:"written_at_utc"`
	}{creationOpSchema, "creation_operation", false, request.Name, root, out.CardSHA256, resolved, created.commit, bound, registered, final, node, time.Now().UTC().Format(time.RFC3339)}
	receiptBytes, e := json.Marshal(receipt)
	if e != nil {
		return hold(e, final)
	}
	receiptBytes = append(receiptBytes, '\n')
	if e = cards.Publish(request.Name+".creation-op", receiptBytes); e != nil {
		return hold(fmt.Errorf("creation receipt: %w", e), final)
	}

	records[request.Name+".creation-op"] = receiptBytes
	if birth != nil {
		leaseBytes, err := freshPoolLease(*birth, request, out, created.commit, expectedTree, bound, final)
		if err != nil {
			return hold(err, final)
		}
		if err = cards.Publish(request.Name+".lease", leaseBytes); err != nil {
			return hold(err, final)
		}
		records[request.Name+".lease"] = leaseBytes
		out.LeaseID, out.Mode, out.Label = birth.LeaseID, "FRESH", birth.Label
	}
	if e = cards.ConfirmDurableRecords(records); e != nil {
		return hold(fmt.Errorf("creation evidence changed: %w", e), final)
	}
	if e = clearOwnHold(cards, request.Name+".hold", holdBytes); e != nil {
		return hold(fmt.Errorf("completed receipt retained but hold could not be cleared: %w", e), final)
	}
	out.WorkingCopyCommit = created.commit
	out.CreationReceiptSHA256 = state.Digest(receiptBytes)
	return out, nil
}
func materialize(ctx context.Context, cfg Config, root, expectedCommit string) error {

	_, err := run(ctx, cfg, root, "--at-operation", "@", "--config", "snapshot.auto-update-stale=false", "sparse", "set", "--clear", "--add", ".")
	if err != nil {
		return fmt.Errorf("room materialization: %w", err)
	}

	snapshot, err := run(ctx, cfg, root, "--at-operation", "@", "--no-integrate-operation", "--config", "snapshot.auto-update-stale=false", "log", "--no-graph", "-r", "@", "-T", `commit_id ++ "\n"`)
	if err != nil {
		return fmt.Errorf("room snapshot: %w", err)
	}
	if oneLine(snapshot) != expectedCommit {
		return errors.New("room changed after materialization")
	}
	return nil
}

func holdRecord(r Request, root, bound, node string) ([]byte, error) {
	_, _, holdSchema, err := r.resolveSchemas()
	if err != nil {
		return nil, err
	}
	hold := struct {
		Schema    string   `json:"schema"`
		Kind      string   `json:"record_kind"`
		Status    string   `json:"status"`
		Name      string   `json:"workspace_name"`
		Root      string   `json:"workspace_root"`
		Subject   string   `json:"subject"`
		Exit      int      `json:"exit_status"`
		Failures  []string `json:"failures"`
		Card      string   `json:"identity_card"`
		Bound     string   `json:"bound_operation"`
		Final     string   `json:"final_operation"`
		Created   string   `json:"created_at_utc"`
		Node      string   `json:"node"`
		Rollback  bool     `json:"rollback_attempted"`
		Authority bool     `json:"authority"`
		Label     string   `json:"label"`
		Steps     []string `json:"reconciliation_steps"`
	}{holdSchema, "reconciliation_hold", "HOLD", r.Name, root, "allocation of " + r.Name, 3, []string{"creation in progress or interrupted"}, filepath.Join(filepath.Dir(root), ".cards", r.Name+".json"), bound, "", time.Now().UTC().Format(time.RFC3339), node, false, false, "cooperative guide-rail; same-UID race; not an authorization boundary", []string{"Inspect the exact room, card and operation history before any recovery; do not undo or remove retained evidence."}}
	raw, e := json.Marshal(hold)
	return append(raw, '\n'), e
}

func clearOwnHold(cards *state.Store, name string, expected []byte) error {
	if err := cards.Recheck(); err != nil {
		return err
	}
	root, _, err := state.OpenReadRoot(cards.Path())
	if err != nil {
		return err
	}
	defer root.Close()
	before, err := root.Lstat(name)
	if err != nil || before.Mode() != 0444 || before.Size() != int64(len(expected)) {
		return errors.New("hold is not the reserved file")
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return errors.New("hold ownership or links changed")
	}
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	same := func(info os.FileInfo) bool {
		if info == nil || !os.SameFile(before, info) || info.Mode() != before.Mode() || info.Size() != before.Size() {
			return false
		}
		s, ok := info.Sys().(*syscall.Stat_t)
		return ok && s.Uid == st.Uid && s.Gid == st.Gid && s.Nlink == st.Nlink && sysport.Ctim(s) == sysport.Ctim(st) && sysport.Mtim(s) == sysport.Mtim(st)
	}
	opened, err := file.Stat()
	if err != nil || !same(opened) {
		return errors.New("hold open identity changed")
	}
	raw, err := io.ReadAll(io.LimitReader(file, int64(len(expected))+1))
	if err != nil || !bytes.Equal(raw, expected) {
		return errors.New("hold identity or bytes changed")
	}
	after, err := file.Stat()
	if err != nil || !same(after) {
		return errors.New("hold read identity changed")
	}
	named, err := root.Lstat(name)
	if err != nil || !same(named) {
		return errors.New("hold pathname changed")
	}
	if err := cards.Recheck(); err != nil {
		return err
	}
	if err := root.Remove(name); err != nil {
		return err
	}
	unlinked, err := file.Stat()
	if err != nil || !os.SameFile(before, unlinked) {
		return errors.New("hold unlink identity changed")
	}
	links, ok := unlinked.Sys().(*syscall.Stat_t)
	if !ok || links.Nlink != 0 {
		return errors.New("hold inode remains linked")
	}
	if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		return errors.New("hold pathname remains")
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
