package qualification

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/kukupolicy"
	"github.com/prismyard/kukunochi/internal/nativehelperport"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/settings"
)

const offNativeBootstrapMarker = "kuku-internal-off-native-v1"
const offNativeMaxInput = 256 << 20
const offNativeMaxOutput = 32 << 20

type offNativeRole struct {
	life        *OffNative
	kind, extra string
	store       *receipt.Store
	lease       *os.File
}
type offNativeRoleKey struct{}
type offPrivateWorldKey struct{}

type offMount struct {
	Path     string
	Writable bool
	info     os.FileInfo
}
type offNativePlan struct {
	mounts  []offMount
	dirs    []string
	sources []nativehelperport.NativeSources
	stdin   []byte
	lease   *os.File
	store   *receipt.Store
	tool    *offSealedTool
}
type offPrivateWorld struct {
	world string
	paths []offMount
}

// OffNative is a source-owned lifetime, not a mode selector or imported proof.
// Contexts are mandatory: a closed or unavailable lifetime never falls back to
// an ordinary subprocess. Each invocation still proves its own teardown.
type OffNative struct {
	mu       sync.Mutex
	active   sync.WaitGroup
	closed   bool
	cfg      settings.Configuration
	tools    map[string]string
	sealed   map[string]*offSealedTool
	returned map[[32]byte][32]byte
}

type OffNativeResult struct {
	Result helpers.ProcessResult `json:"-"`
	owner  *OffNative
	nonce  [32]byte
	seal   [32]byte
}

func OpenOffNative(ctx context.Context, cfg settings.Configuration) (*OffNative, error) {
	if ctx == nil {
		return nil, errors.Join(ErrOffDescendantContainmentUnavailable, errors.New("live native context required"))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d := cfg.View()
	if cfg.Digest() == "" || d.Policy != "wild" || d.Mode() != settings.LandingLocal || d.StonesMode() != settings.StonesOff || d.JJ.Provenance != settings.LocalBytePin || d.RepositoryIdentity == nil || d.JJGuards == nil || d.JJGuards.Git == nil {
		return nil, errors.Join(ErrOffDescendantContainmentUnavailable, errors.New("exact OFF local-byte-pin profile required"))
	}
	if err := settings.VerifyRepositoryIdentity(d.Roots.Repository, *d.RepositoryIdentity); err != nil {
		return nil, err
	}
	if err := settings.VerifyConfigHome(d); err != nil {
		return nil, err
	}
	if err := settings.VerifyLocalToolchain(cfg); err != nil {
		return nil, err
	}
	launch, err := newOffLaunch()
	if err != nil {
		return nil, err
	}
	launch.close()
	tools := map[string]string{d.JJ.Binary: d.JJ.BinarySHA256, d.JJGuards.Git.Path: d.JJGuards.Git.SHA256}
	for _, set := range d.Qualification.CheckSets {
		for _, check := range set.Checks {
			command, _, err := kukupolicy.CheckCommand(check.Argv, []string{})
			if err != nil || len(command) == 0 {
				return nil, errors.Join(errors.New("native check argv is not a committed command"), err)
			}
			originalPin, err := ExecutableDigest(command[0])
			if err != nil || originalPin != check.SHA256 {
				return nil, errors.Join(errors.New("native check executable changed"), err)
			}
			tools[command[0]] = originalPin
			argv, _, code := AdviceCommand(command)
			if code != "" || len(argv) == 0 {
				return nil, errors.New("native check tool is not a measured executable")
			}
			pin, err := ExecutableDigest(argv[0])
			if err != nil {
				return nil, err
			}
			tools[argv[0]] = pin
		}
	}
	sealed := map[string]*offSealedTool{}
	for toolPath, pin := range tools {
		witness, err := offSealedExecutable(toolPath, pin)
		if err != nil {
			for _, existing := range sealed {
				existing.close()
			}
			return nil, errors.Join(ErrOffDescendantContainmentUnavailable, err)
		}
		if witness != nil {
			sealed[toolPath] = witness
		}
	}
	return &OffNative{cfg: cfg, tools: tools, sealed: sealed, returned: map[[32]byte][32]byte{}}, nil
}

func (l *OffNative) bind(ctx context.Context, role offNativeRole) (context.Context, error) {
	if l == nil || ctx == nil {
		return nil, ErrOffDescendantContainmentUnavailable
	}
	l.mu.Lock()
	closed := l.closed
	l.mu.Unlock()
	if closed || ctx.Err() != nil {
		return nil, errors.Join(ErrOffDescendantContainmentUnavailable, ctx.Err())
	}
	role.life = l
	bound, err := helpers.WithProcessBoundary(ctx, l)
	if err != nil {
		return nil, err
	}
	return context.WithValue(bound, offNativeRoleKey{}, role), nil
}

func (l *OffNative) Context(ctx context.Context) (context.Context, error) {
	return l.bind(ctx, offNativeRole{kind: "read"})
}

func (l *OffNative) MutationContext(ctx context.Context, store *receipt.Store) (context.Context, error) {
	if l == nil || store == nil || store.Root() != l.cfg.View().Roots.Receipts {
		return nil, ErrOffDescendantContainmentUnavailable
	}
	lease, err := store.HeldFile()
	if err != nil {
		return nil, err
	}
	if err = offLeaseFile(lease); err != nil {
		return nil, err
	}
	return l.bind(ctx, offNativeRole{kind: "mutation", store: store, lease: lease})
}

func (l *OffNative) VerifyInheritedFile(ctx context.Context, file *os.File) error {
	if l == nil || ctx == nil {
		return ErrOffDescendantContainmentUnavailable
	}
	l.mu.Lock()
	closed := l.closed
	l.mu.Unlock()
	role, ok := ctx.Value(offNativeRoleKey{}).(offNativeRole)
	if closed || !ok || role.life != l || role.kind != "mutation" || role.lease != file || role.store == nil || role.store.Root() != l.cfg.View().Roots.Receipts {
		return errors.New("exact OFF native mutation acquisition required")
	}
	current, err := role.store.HeldFile()
	if err != nil || current != file {
		return errors.Join(errors.New("OFF native mutation acquisition changed"), err)
	}
	return offLeaseFile(file)
}

func (l *OffNative) ImportContext(ctx context.Context, compositionGitDir string) (context.Context, error) {
	if _, err := offPhysical(compositionGitDir, true); err != nil {
		return nil, err
	}
	if l == nil || offOverlap(compositionGitDir, l.cfg.View().Roots.Repository) {
		return nil, ErrOffDescendantContainmentUnavailable
	}
	d := l.cfg.View()
	for _, forbidden := range []string{d.Roots.State, d.Roots.Boughs, d.Roots.Receipts, d.ConfigHome, d.Roots.Install, d.Roots.Workspaces} {
		if offOverlap(compositionGitDir, forbidden) {
			return nil, errors.New("object import source overlaps a custody owner")
		}
	}
	return l.bind(ctx, offNativeRole{kind: "import", extra: compositionGitDir})
}

func (l *OffNative) CheckContext(ctx context.Context, tree string) (context.Context, error) {
	ctx, err := WithOffPrivateCheckWorld(ctx, filepath.Dir(tree))
	if err != nil || filepath.Base(tree) != "tree" {
		return nil, errors.Join(ErrOffDescendantContainmentUnavailable, err)
	}
	return l.bind(ctx, offNativeRole{kind: "check", extra: tree})
}

func (l *OffNative) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	l.active.Wait()
	l.mu.Lock()
	sealed := l.sealed
	l.sealed = nil
	l.mu.Unlock()
	for _, tool := range sealed {
		tool.close()
	}
	return nil
}

func offNativeSeal(spec helpers.ProcessSpec, result helpers.ProcessResult, nonce [32]byte) [32]byte {
	files := make([]string, len(spec.ExtraFiles))
	for i, f := range spec.ExtraFiles {
		if f != nil {
			info, err := f.Stat()
			if err == nil {
				files[i] = fmt.Sprintf("%d:%v", f.Fd(), info.Sys())
			}
		}
	}
	message := ""
	if result.Err != nil {
		message = result.Err.Error()
	}
	raw, _ := json.Marshal(struct {
		Path, Dir             string
		Args, Env             []string
		Stdin, Stdout, Stderr []byte
		OutputLimit, Exit     int
		Files                 []string
		Error                 string
		Nonce                 [32]byte
	}{spec.Path, spec.Dir, spec.Args, spec.Env, spec.Stdin, result.Stdout, result.Stderr, spec.OutputLimit, result.Exit, files, message, nonce})
	return sha256.Sum256(raw)
}

func (l *OffNative) Verify(spec helpers.ProcessSpec, result OffNativeResult) error {
	if l == nil || result.owner != l || result.nonce == [32]byte{} || result.seal != offNativeSeal(spec, result.Result, result.nonce) {
		return errors.New("OFF native invocation/result binding differs")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	seal, ok := l.returned[result.nonce]
	delete(l.returned, result.nonce)
	if l.closed || !ok || seal != result.seal {
		return errors.New("OFF native completion is absent, stale or already consumed")
	}
	return nil
}

// RunProcess is the mandatory helpers boundary. No unverified result escapes
// through the ordinary reader/mutator interface.
func (l *OffNative) RunProcess(ctx context.Context, spec helpers.ProcessSpec) helpers.ProcessResult {
	result := l.Run(ctx, spec)
	if err := l.Verify(spec, result); err != nil {
		result.Result.Err = errors.Join(result.Result.Err, err)
	}
	return result.Result
}

func (l *OffNative) Run(ctx context.Context, spec helpers.ProcessSpec) (result OffNativeResult) {
	spec.Args = append([]string(nil), spec.Args...)
	if spec.Env != nil {
		spec.Env = append([]string{}, spec.Env...)
	}
	spec.Stdin = append([]byte(nil), spec.Stdin...)
	spec.ExtraFiles = append([]*os.File(nil), spec.ExtraFiles...)
	result.Result.Exit = 255
	refuse := func(err error) OffNativeResult {
		result.Result.Err = errors.Join(ErrOffDescendantContainmentUnavailable, err)
		return result
	}
	if l == nil || ctx == nil {
		return refuse(errors.New("OFF native lifetime is absent"))
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return refuse(errors.New("OFF native lifetime is closed"))
	}
	sealedTool := l.sealed[spec.Path]
	l.active.Add(1)
	l.mu.Unlock()
	defer l.active.Done()
	role, ok := ctx.Value(offNativeRoleKey{}).(offNativeRole)
	if !ok || role.life != l || len(spec.Stdin) > offNativeMaxInput || len(spec.Args) > 256 {
		return refuse(errors.New("exact native role and bounded input required"))
	}
	pin, ok := l.tools[spec.Path]
	if !ok || pin == "" {
		return refuse(errors.New("native executable is not a profile-pinned tool"))
	}
	limit := spec.OutputLimit
	if limit == 0 {
		limit = helpers.DefaultOutputLimit
	}
	if limit < 1 || limit > offNativeMaxOutput {
		return refuse(errors.New("native output bound is invalid"))
	}
	plan, err := l.plan(ctx, role, spec)
	if err != nil {
		return refuse(err)
	}
	plan.tool = sealedTool
	launch, err := newOffLaunch()
	if err != nil {
		return refuse(err)
	}
	defer launch.close()
	launch.native = plan
	check := AdviceCheck{ID: "public-native", Argv: append([]string{spec.Path}, spec.Args...), Env: offEnvironment(spec.Env), Dir: spec.Dir, SHA256: pin}
	timeout := time.Minute
	if role.kind == "check" {
		timeout = 24 * time.Hour
	}
	checked := runAdviceCheckUsing(ctx, check, AdviceLimits{OutputBytes: int64(limit), Timeout: timeout}, launch)
	result.Result = helpers.ProcessResult{Stdout: append([]byte(nil), launch.stdout...), Stderr: append([]byte(nil), launch.stderr...), Exit: checked.RC, Err: launch.failure()}
	if checked.Code != "GREEN" && checked.Code != "CHECK_FAILED" {
		result.Result.Err = errors.Join(result.Result.Err, errors.New("OFF native process: "+checked.Code), ctx.Err())
	}
	if !launch.complete() || result.Result.Err != nil || plan.recheck() != nil {
		result.Result.Err = errors.Join(result.Result.Err, plan.recheck())
		return result
	}
	if _, err = rand.Read(result.nonce[:]); err != nil {
		return refuse(err)
	}
	result.owner = l
	result.seal = offNativeSeal(spec, result.Result, result.nonce)
	l.mu.Lock()
	if !l.closed {
		l.returned[result.nonce] = result.seal
	}
	l.mu.Unlock()
	return result
}

func offEnvironment(rows []string) []string {
	values := map[string]string{}
	for _, row := range rows {
		key, value, ok := strings.Cut(row, "=")
		if !ok {
			return nil
		}
		values[key] = value
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		out = append(out, key+"="+values[key])
	}
	return out
}

func offOverlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func offPhysical(path string, directory bool) (os.FileInfo, error) {
	if !advicePath(path) || path == "/" {
		return nil, errors.New("native mount path is not canonical")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return nil, errors.Join(errors.New("native mount path is aliased"), err)
	}
	info, err := os.Lstat(path)
	if err != nil || info.IsDir() != directory || info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid) != 0 || !directory && !info.Mode().IsRegular() {
		return nil, errors.Join(errors.New("native mount kind is unsafe"), err)
	}
	return info, nil
}

func (p *offNativePlan) add(path string, writable bool, directory bool) error {
	for _, mount := range p.mounts {
		if mount.Path == path {
			if mount.Writable != writable {
				return errors.New("native mount has conflicting roles")
			}
			return nil
		}
	}
	info, err := offPhysical(path, directory)
	if err != nil {
		return err
	}
	p.mounts = append(p.mounts, offMount{path, writable, info})
	return nil
}

func (p *offNativePlan) recheck() error {
	for _, m := range p.mounts {
		current, err := os.Lstat(m.Path)
		if err != nil || !os.SameFile(current, m.info) || current.Mode() != m.info.Mode() {
			return errors.Join(errors.New("native mount identity changed"), err)
		}
	}
	for _, sources := range p.sources {
		if err := sources.Recheck(); err != nil {
			return err
		}
	}
	if p.store != nil {
		file, err := p.store.HeldFile()
		if err != nil || file != p.lease {
			return errors.Join(errors.New("native receipt acquisition changed"), err)
		}
	}
	return nil
}

func offLeaseFile(file *os.File) error {
	if file == nil {
		return errors.New("native generation lease is absent")
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return errors.Join(errors.New("native generation lease is unsafe"), err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
		return errors.New("native generation lease owner or links differ")
	}
	return nil
}

func WithOffPrivateCheckWorld(ctx context.Context, world string) (context.Context, error) {
	if ctx == nil {
		return nil, ErrOffDescendantContainmentUnavailable
	}
	info, err := offPhysical(world, true)
	if err != nil || info.Mode().Perm() != 0700 {
		return nil, errors.Join(errors.New("private check world must be physical mode0700"), err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("private check world has another owner")
	}
	entries, err := os.ReadDir(world)
	if err != nil || len(entries) != 3 {
		return nil, errors.Join(errors.New("private check world must contain only tree, home and tmp"), err)
	}
	w := offPrivateWorld{world: world}
	for _, entry := range entries {
		if entry.Name() != "tree" && entry.Name() != "home" && entry.Name() != "tmp" {
			return nil, errors.New("unexpected private check world member")
		}
		path := filepath.Join(world, entry.Name())
		info, err := offPhysical(path, true)
		if err != nil || info.Mode().Perm() != 0700 {
			return nil, errors.Join(errors.New("private check member must be physical mode0700"), err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != uint32(os.Geteuid()) {
			return nil, errors.New("private check member has another owner")
		}
		w.paths = append(w.paths, offMount{path, true, info})
	}
	return context.WithValue(ctx, offPrivateWorldKey{}, w), nil
}

func offPrivatePlan(ctx context.Context, check AdviceCheck) (*offNativePlan, error) {
	w, ok := ctx.Value(offPrivateWorldKey{}).(offPrivateWorld)
	if !ok {
		return nil, nil
	}
	if check.Dir != filepath.Join(w.world, "tree") {
		return nil, errors.New("private check working directory differs")
	}
	for key, want := range map[string]string{"HOME": filepath.Join(w.world, "home"), "TMPDIR": filepath.Join(w.world, "tmp")} {
		value, _ := helpers.EnvValue(check.Env, key)
		if value != want {
			return nil, errors.New("private check environment escaped its world")
		}
	}
	return &offNativePlan{mounts: append([]offMount(nil), w.paths...)}, nil
}

func (l *OffNative) plan(ctx context.Context, role offNativeRole, spec helpers.ProcessSpec) (*offNativePlan, error) {
	d := l.cfg.View()
	p := &offNativePlan{stdin: append([]byte(nil), spec.Stdin...)}
	if role.kind == "check" {
		check := AdviceCheck{Dir: spec.Dir, Env: offEnvironment(spec.Env)}
		p, err := offPrivatePlan(ctx, check)
		if err != nil || p == nil || spec.Dir != role.extra || len(spec.ExtraFiles) != 0 {
			return nil, errors.Join(errors.New("exact private check world required"), err)
		}
		p.stdin = append([]byte(nil), spec.Stdin...)
		return p, p.recheck()
	}
	if spec.Path != d.JJ.Binary && spec.Path != d.JJGuards.Git.Path {
		return nil, errors.New("native repository role requires pinned JJ or Git")
	}
	if role.kind != "read" && role.kind != "mutation" && role.kind != "import" {
		return nil, errors.New("unknown native role")
	}
	root := d.Roots.Repository
	if len(spec.Args) >= 2 && (spec.Args[0] == "-R" || spec.Args[0] == "-C") {
		root = spec.Args[1]
	}
	if root != d.Roots.Repository && !strings.HasPrefix(root, d.Roots.Workspaces+"/") {
		return nil, errors.New("native target is outside the configured repository/workspace pool")
	}
	if spec.Dir != "/" && spec.Dir != root && spec.Dir != d.Roots.Repository {
		return nil, errors.New("native working directory is outside its exact target")
	}
	if err := p.add(d.Roots.Repository, false, true); err != nil {
		return nil, err
	}
	if root != d.Roots.Repository {
		if err := p.add(root, false, true); err != nil {
			return nil, err
		}
	}
	if len(spec.ExtraFiles) != 0 && (role.kind != "mutation" || len(spec.ExtraFiles) != 1 || spec.ExtraFiles[0] != role.lease) {
		return nil, errors.New("ambient or foreign native descriptors refused")
	}
	if role.kind == "mutation" {
		if root != d.Roots.Repository || role.store == nil || role.lease == nil {
			return nil, errors.New("exact native mutation acquisition required")
		}
		p.store, p.lease = role.store, role.lease
		for _, path := range []string{filepath.Join(root, ".jj"), filepath.Join(root, ".git")} {
			if err := p.add(path, true, true); err != nil {
				return nil, err
			}
		}
	} else if role.kind == "import" {
		if len(spec.ExtraFiles) != 0 || offOverlap(role.extra, root) {
			return nil, errors.New("object import source differs")
		}
		if err := p.add(role.extra, false, true); err != nil {
			return nil, err
		}
		if err := p.add(filepath.Join(root, ".git", "objects"), true, true); err != nil {
			return nil, err
		}
	}
	path, err := l.cfg.ExecutionPath()
	if err != nil {
		return nil, err
	}
	profile, err := nativehelperport.ProtectedProfile(d.Lines().Primary, d.Lines().BoughPrefix)
	if err != nil {
		return nil, err
	}
	source := nativehelperport.ConfigSource{Environment: []string{"PATH=" + path, "HOME=" + d.ConfigHome, "LC_ALL=C", "TZ=UTC"}}
	view, err := source.NativeSources(root, profile)
	if err != nil {
		return nil, err
	}
	p.sources = append(p.sources, view)
	p.dirs = append(p.dirs, d.ConfigHome)
	for _, file := range view.Files() {
		if err := p.add(file, false, false); err != nil {
			return nil, err
		}
	}
	for _, m := range p.mounts {
		for _, forbidden := range []string{d.Roots.State, d.Roots.Boughs, d.Roots.Receipts} {
			if offOverlap(m.Path, forbidden) {
				return nil, errors.New("native mount reaches a forbidden custody owner")
			}
		}
	}
	if !offNativeEnvironment(spec.Env, d.ConfigHome, path, spec.Path == d.JJ.Binary) {
		return nil, errors.New("native environment is not the closed source environment")
	}
	return p, p.recheck()
}

func offNativeEnvironment(environment []string, home, path string, jj bool) bool {
	allowed := map[string]string{"LC_ALL": "C", "TZ": "UTC", "NO_COLOR": "1", "PATH": path}
	if jj {
		allowed["HOME"] = home
	} else {
		allowed["HOME"] = "/nonexistent"
		allowed["GIT_CONFIG_NOSYSTEM"] = "1"
		allowed["GIT_CONFIG_GLOBAL"] = "/dev/null"
		allowed["GIT_OPTIONAL_LOCKS"] = "0"
		allowed["GIT_TERMINAL_PROMPT"] = "0"
		allowed["GIT_NO_REPLACE_OBJECTS"] = "1"
		allowed["GIT_NO_LAZY_FETCH"] = "1"
	}
	for _, row := range offEnvironment(environment) {
		key, value, _ := strings.Cut(row, "=")
		if want, ok := allowed[key]; !ok || value != want {
			return false
		}
	}
	required := []string{"HOME", "LC_ALL", "TZ"}
	if jj {
		required = append(required, "PATH")
	} else {
		required = append(required, "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_OPTIONAL_LOCKS", "GIT_TERMINAL_PROMPT")
	}
	for _, key := range required {
		value, ok := helpers.EnvValue(environment, key)
		if !ok || value != allowed[key] {
			return false
		}
	}
	return true
}

func offNativeArguments(plan *offNativePlan, check AdviceCheck, argv []string) ([]string, error) {
	if plan == nil || len(plan.mounts) == 0 || len(plan.mounts) > 512 || len(plan.dirs) > 8 {
		return nil, errors.New("native mount plan is absent or oversized")
	}
	if err := plan.recheck(); err != nil {
		return nil, err
	}
	args := append([]string{offNativeBootstrapMarker}, offBaseArguments()...)
	args = append(args, "--tmpfs", "/proc/1")
	for _, dir := range plan.dirs {
		args = append(args, "--dir", dir)
	}
	for _, m := range plan.mounts {
		flag := "--ro-bind"
		if m.Writable {
			flag = "--bind"
		}
		args = append(args, flag, m.Path, m.Path)
	}
	if plan.tool != nil {
		if plan.tool.path != check.Argv[0] || plan.tool.path != argv[0] || plan.tool.sha256 != check.SHA256 || plan.tool.verifySealed() != nil {
			return nil, errors.New("native sealed executable witness differs")
		}
	} else {
		seen := map[string]bool{}
		for _, tool := range []string{check.Argv[0], argv[0]} {
			if !seen[tool] && !strings.HasPrefix(tool, "/usr/") {
				args = append(args, "--ro-bind", tool, tool)
			}
			seen[tool] = true
		}
	}
	args = append(args, "--chdir", check.Dir, "--clearenv")
	for _, row := range check.Env {
		key, value, _ := strings.Cut(row, "=")
		args = append(args, "--setenv", key, value)
	}
	args = append(args, "--seccomp", "3", "--json-status-fd", "4", "--block-fd", "5", "--sync-fd", "6")
	if plan.lease != nil {
		args = append(args, "--sync-fd", "8")
	}
	if plan.tool != nil {
		toolFD := strconv.Itoa(int(offSealedToolFD(plan.lease != nil)))
		args = append(args, "--argv0", argv[0], "--", "/proc/self/fd/"+toolFD)
		return append(args, argv[1:]...), nil
	}
	args = append(args, "--")
	return append(args, argv...), nil
}

func offNativeBootstrapArguments(args []string) error {
	prefix := offBaseArguments()
	if len(args) < len(prefix) || !equalStrings(args[:len(prefix)], prefix) {
		return errors.New("native OFF namespace prefix differs")
	}
	rest, count := args[len(prefix):], 0
	if len(rest) < 2 || rest[0] != "--tmpfs" || rest[1] != "/proc/1" {
		return errors.New("native OFF namespace init mask differs")
	}
	rest = rest[2:]
	for len(rest) >= 2 && rest[0] == "--dir" {
		if count >= 8 || !advicePath(rest[1]) || rest[1] == "/" {
			return errors.New("native OFF synthetic directory differs")
		}
		count++
		rest = rest[2:]
	}
	count = 0
	for len(rest) >= 3 && (rest[0] == "--bind" || rest[0] == "--ro-bind") {
		if count >= 514 || rest[1] != rest[2] || !advicePath(rest[1]) || rest[1] == "/" {
			return errors.New("native OFF mount differs")
		}
		if rest[0] == "--bind" && offPrivateDirectory(rest[1]) != nil {
			return errors.New("native OFF writable system mount refused")
		}
		count++
		rest = rest[3:]
	}
	if count == 0 || len(rest) < 3 || rest[0] != "--chdir" || !filepath.IsAbs(rest[1]) || rest[2] != "--clearenv" {
		return errors.New("native OFF working directory differs")
	}
	rest = rest[3:]
	var env []string
	for len(rest) >= 3 && rest[0] == "--setenv" {
		env = append(env, rest[1]+"="+rest[2])
		rest = rest[3:]
	}
	if !adviceEnvironment(env) {
		return errors.New("native OFF environment differs")
	}
	suffix := []string{"--seccomp", "3", "--json-status-fd", "4", "--block-fd", "5", "--sync-fd", "6"}
	if len(rest) <= len(suffix) || !equalStrings(rest[:len(suffix)], suffix) {
		return errors.New("native OFF control descriptors differ")
	}
	rest = rest[len(suffix):]
	lease := false
	if len(rest) >= 2 && rest[0] == "--sync-fd" && rest[1] == "8" {
		lease = true
		rest = rest[2:]
	}
	if len(rest) >= 4 && rest[0] == "--argv0" {
		if !advicePath(rest[1]) || rest[2] != "--" || rest[3] != "/proc/self/fd/"+strconv.Itoa(int(offSealedToolFD(lease))) || len(rest) > 259 {
			return errors.New("native OFF sealed command differs")
		}
		for _, arg := range rest[4:] {
			if !utf8.ValidString(arg) || strings.ContainsRune(arg, 0) || len(arg) > 1<<20 {
				return errors.New("invalid native OFF command argument")
			}
		}
		return nil
	}
	if len(rest) < 2 || rest[0] != "--" || !advicePath(rest[1]) || strings.HasPrefix(rest[1], "/proc/") || len(rest) > 257 {
		return errors.New("native OFF command differs")
	}
	return nil
}

func equalStrings(a, b []string) bool {
	return bytes.Equal([]byte(strings.Join(a, "\x00")), []byte(strings.Join(b, "\x00")))
}

func offSealedToolFD(lease bool) uintptr {
	if lease {
		return 9
	}
	return 8
}

func offHasLeaseArgument(args []string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "--" {
			break
		}
		if args[i] == "--sync-fd" && args[i+1] == "8" {
			return true
		}
	}
	return false
}
