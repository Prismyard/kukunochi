package kukuhost

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

// RepositoryOutcome describes what can be asserted about a requested move.
type RepositoryOutcome uint8

const (
	// The zero value is deliberately uncertain. A backend that returns without
	// setting an outcome must never be interpreted as proof that no effect ran.
	RepositoryUncertain RepositoryOutcome = iota
	RepositoryRefused
	RepositoryMoved
)

// ErrStoreNotBare refuses a host store that a working tree can also hold. A
// direct reference move on a checked-out branch leaves that working tree and
// its index behind the line, so Stones A keeps 1:1 custody of bare stores only.
var ErrStoreNotBare = errors.New("Stones host stores must be bare Git repositories")

// Repository is the host's narrow, exact-object repository boundary.
type Repository interface {
	Head(context.Context) (string, error)
	CompareAndSwap(context.Context, string, string) (RepositoryOutcome, error)
}

// GitRepository addresses a local Git directory and a single direct branch
// using Git's files reference backend.
// Environment is a deliberately closed environment for the Git executable;
// callers must supply an isolated HOME and PATH, not the ambient environment.
type GitRepository struct {
	Executable  string
	GitDir      string
	Reference   string
	Environment []string
	Timeout     time.Duration
}

func (r GitRepository) valid() error {
	if !filepath.IsAbs(r.Executable) || !filepath.IsAbs(r.GitDir) || !strings.HasPrefix(r.Reference, "refs/heads/") || r.Environment == nil || r.Timeout <= 0 {
		return errors.New("invalid Git repository configuration")
	}
	seen := make(map[string]bool)
	for _, entry := range r.Environment {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || seen[key] || (key != "HOME" && key != "PATH" && key != "LC_ALL") || value == "" || strings.ContainsRune(value, '\x00') {
			return errors.New("unsafe Git environment")
		}
		seen[key] = true
		if key == "HOME" && !filepath.IsAbs(value) {
			return errors.New("HOME must be absolute")
		}
	}
	if !seen["HOME"] || !seen["PATH"] {
		return errors.New("isolated HOME and PATH required")
	}
	return nil
}

func (r GitRepository) command(ctx context.Context, args ...string) ([]byte, error) {
	if len(args) == 0 {
		return nil, errors.New("Git command is absent")
	}
	result := gitProcess(ctx, r, args, nil, 64<<10)
	if err := gitProcessError(args[0], result); err != nil {
		return nil, err
	}
	return result.Stdout, nil
}

// exactOID admits full 40-hex lowercase SHA-1 object IDs only for 0.1.0.
func exactOID(s string) bool {
	return state.Hex(s, 40)
}

func (r GitRepository) verifyObjectFormat(ctx context.Context) error {
	format, err := r.command(ctx, "rev-parse", "--show-object-format")
	if err != nil || strings.TrimSpace(string(format)) != "sha1" {
		return errors.Join(errors.New("Git SHA-1 40-hex object format required"), err)
	}
	return nil
}

type physicalGitConfig struct {
	objectFormat string
	bare         bool
	worktree     string
}

func readPhysicalFileInDir(dir, name string, limit int64) (raw []byte, found bool, resultErr error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, false, err
	}
	defer func() { resultErr = errors.Join(resultErr, root.Close()) }()
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer func() { resultErr = errors.Join(resultErr, f.Close()) }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, true, errors.Join(fmt.Errorf("%s must be a bounded regular physical file", name), err)
	}
	raw, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, true, errors.Join(fmt.Errorf("read physical %s failed", name), err)
	}
	return raw, true, nil
}

func readPhysicalGitConfig(configDir, gitDir string) (physicalGitConfig, error) {
	raw, found, err := readPhysicalFileInDir(configDir, "config", MaxConfigSize)
	if err != nil {
		return physicalGitConfig{}, err
	}
	if !found {
		return physicalGitConfig{}, errors.New("Git config absent")
	}
	var cfg physicalGitConfig
	var section string
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = strings.ToLower(strings.TrimSpace(trimmed[1 : len(trimmed)-1]))
			continue
		}
		key, val, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(strings.SplitN(val, "#", 2)[0])
		val = strings.TrimSpace(strings.SplitN(val, ";", 2)[0])
		switch section {
		case "extensions":
			if key == "objectformat" {
				cfg.objectFormat = strings.ToLower(val)
			}
		case "core":
			switch key {
			case "bare":
				cfg.bare = strings.EqualFold(val, "true") || val == "1"
			case "worktree":
				if val != "" {
					if !filepath.IsAbs(val) {
						val = filepath.Join(gitDir, val)
					}
					if resolved, err := filepath.EvalSymlinks(filepath.Clean(val)); err == nil {
						val = resolved
					}
					cfg.worktree = filepath.Clean(val)
				}
			}
		}
	}
	if cfg.objectFormat != "" && cfg.objectFormat != "sha1" {
		return physicalGitConfig{}, fmt.Errorf("unsupported Git object format %q (40-hex SHA-1 required)", cfg.objectFormat)
	}
	return cfg, nil
}

func verifyPhysicalConfigSHA1(gitDir string) error {
	resolved, err := filepath.EvalSymlinks(gitDir)
	if err != nil {
		return err
	}
	commonDir, err := resolveGitCommonDir(resolved)
	if err != nil {
		return err
	}
	_, err = readPhysicalGitConfig(commonDir, resolved)
	return err
}

func resolveGitCommonDir(resolvedGitDir string) (string, error) {
	raw, found, err := readPhysicalFileInDir(resolvedGitDir, "commondir", 4096)
	if err != nil {
		return "", err
	}
	if !found {
		return resolvedGitDir, nil
	}
	target := strings.TrimSpace(string(raw))
	if target == "" {
		return "", errors.New("empty Git commondir")
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(resolvedGitDir, target)
	}
	return filepath.EvalSymlinks(filepath.Clean(target))
}

func readWorktreeGitdirRoot(resolvedGitDir string) (string, bool) {
	raw, found, err := readPhysicalFileInDir(resolvedGitDir, "gitdir", 4096)
	if err != nil || !found {
		return "", false
	}
	target := strings.TrimSpace(string(raw))
	if target == "" {
		return "", false
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(resolvedGitDir, target)
	}
	cleaned := filepath.Clean(target)
	if resolved, err := filepath.EvalSymlinks(filepath.Dir(cleaned)); err == nil {
		return resolved, true
	}
	return filepath.Dir(cleaned), true
}

func resolveJJRepoDir(jjDir string) (string, error) {
	repoPath := filepath.Join(jjDir, "repo")
	info, err := os.Lstat(repoPath)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("symlinked JJ repo control entry")
	}
	if info.IsDir() {
		return filepath.EvalSymlinks(repoPath)
	}
	if info.Mode().IsRegular() {
		raw, found, err := readPhysicalFileInDir(jjDir, "repo", 4096)
		if err != nil || !found {
			return "", errors.Join(errors.New("unreadable JJ workspace repo pointer"), err)
		}
		target := strings.TrimSpace(string(raw))
		if target == "" {
			return "", errors.New("empty JJ workspace repo pointer")
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(jjDir, target)
		}
		return filepath.EvalSymlinks(filepath.Clean(target))
	}
	return "", errors.New("invalid JJ repo entry")
}

func isDirPhysical(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func isJJStoreBackingDir(storeDir, resolvedGitDir, commonDir string) bool {
	kindRaw, hasKind, err := readPhysicalFileInDir(storeDir, "type", 64)
	if err != nil || !hasKind || strings.TrimSpace(string(kindRaw)) != "git" {
		return false
	}
	repoDir := filepath.Dir(storeDir)
	if !isDirPhysical(filepath.Join(repoDir, "op_heads")) || !isDirPhysical(filepath.Join(repoDir, "op_store")) {
		return false
	}
	targetRaw, hasTarget, err := readPhysicalFileInDir(storeDir, "git_target", 4096)
	if err != nil || !hasTarget {
		return false
	}
	target := strings.TrimSpace(string(targetRaw))
	if target == "" {
		return false
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(storeDir, target)
	}
	resolvedTarget, err := filepath.EvalSymlinks(filepath.Clean(target))
	if err != nil {
		return false
	}
	return resolvedTarget == resolvedGitDir || resolvedTarget == commonDir
}

func hasVerifiedJJControl(jjDir string) bool {
	if !isDirPhysical(jjDir) {
		return false
	}
	repoDir, err := resolveJJRepoDir(jjDir)
	if err != nil {
		return false
	}
	return isDirPhysical(filepath.Join(repoDir, "op_heads")) &&
		isDirPhysical(filepath.Join(repoDir, "op_store")) &&
		isDirPhysical(filepath.Join(repoDir, "store"))
}

func hasJJControlTargeting(containerDir, resolvedGitDir, commonDir string) bool {
	jjDir := filepath.Join(containerDir, ".jj")
	if !isDirPhysical(jjDir) {
		return false
	}
	repoDir, err := resolveJJRepoDir(jjDir)
	if err != nil {
		return false
	}
	return isJJStoreBackingDir(filepath.Join(repoDir, "store"), resolvedGitDir, commonDir)
}

func hasGuardProjectConfig(containerDir string) bool {
	raw, found, err := readPhysicalFileInDir(containerDir, "kuku.toml", MaxConfigSize)
	if err != nil || !found {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		key, val, ok := strings.Cut(trimmed, "=")
		if ok && strings.TrimSpace(key) == "schema" {
			unquoted := strings.Trim(strings.TrimSpace(val), `"`)
			return unquoted == "kuku.project.v1"
		}
	}
	return false
}

func uniqueCleanPaths(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if p == "" {
			continue
		}
		c := filepath.Clean(p)
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// verifyPhysicalStandaloneStore fails closed when gitDir is backing, colocated
// with, or attached to a Jujutsu or Guard-managed repository using structural
// metadata checks rather than path-name heuristics, and when it is not a bare
// store that no working tree holds.
func verifyPhysicalStandaloneStore(gitDir string) error {
	info, err := os.Lstat(gitDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.Join(errors.New("physical Git directory required"), err)
	}
	resolvedGitDir, err := filepath.EvalSymlinks(gitDir)
	if err != nil {
		return err
	}
	commonDir, err := resolveGitCommonDir(resolvedGitDir)
	if err != nil {
		return err
	}
	if isJJStoreBackingDir(filepath.Dir(resolvedGitDir), resolvedGitDir, commonDir) {
		return errors.New("configured Git repository is a Jujutsu internal backing store")
	}
	cfg, err := readPhysicalGitConfig(commonDir, resolvedGitDir)
	if err != nil {
		return err
	}
	if hasJJControlTargeting(resolvedGitDir, resolvedGitDir, commonDir) || hasVerifiedJJControl(filepath.Join(resolvedGitDir, ".jj")) || hasGuardProjectConfig(resolvedGitDir) {
		return errors.New("configured Git repository contains Jujutsu or Guard control metadata")
	}
	var attachedRoots []string
	if targetRoot, ok := readWorktreeGitdirRoot(resolvedGitDir); ok {
		attachedRoots = append(attachedRoots, targetRoot)
	}
	if cfg.worktree != "" {
		attachedRoots = append(attachedRoots, cfg.worktree)
	}
	candidates := uniqueCleanPaths(append(append([]string(nil), attachedRoots...), filepath.Dir(resolvedGitDir), filepath.Dir(commonDir)))
	for _, root := range candidates {
		if hasJJControlTargeting(root, resolvedGitDir, commonDir) {
			return fmt.Errorf("configured Git repository is managed by Jujutsu at %s", root)
		}
		attached := !cfg.bare || slices.Contains(attachedRoots, root)
		if attached {
			if hasVerifiedJJControl(filepath.Join(root, ".jj")) {
				return fmt.Errorf("configured Git repository shares a working tree with Jujutsu at %s", root)
			}
			if hasGuardProjectConfig(root) {
				return fmt.Errorf("configured Git repository shares a working tree with Guard configuration at %s", root)
			}
		}
	}
	return refuseAttachedStore(resolvedGitDir, cfg)
}

// refuseAttachedStore requires the store to be bare with no working tree
// attached to it: none named by core.worktree, none linked through worktrees/,
// and no .git file beside it pointing at it. The configured directory must also
// be the store itself, not a linked worktree's administrative directory or a
// working tree. Anything it cannot look at refuses.
func refuseAttachedStore(resolvedGitDir string, cfg physicalGitConfig) error {
	for _, marker := range []string{"commondir", "gitdir", ".git"} {
		_, err := os.Lstat(filepath.Join(resolvedGitDir, marker))
		switch {
		case err == nil && marker == ".git":
			return fmt.Errorf("%w: the configured directory holds a .git entry, so it is a working tree", ErrStoreNotBare)
		case err == nil:
			return fmt.Errorf("%w: the configured directory is a linked worktree's administrative directory (it holds %s)", ErrStoreNotBare, marker)
		case !errors.Is(err, os.ErrNotExist):
			return fmt.Errorf("%w: look for %s: %w", ErrStoreNotBare, marker, err)
		}
	}
	if !cfg.bare {
		return fmt.Errorf("%w: core.bare is not true", ErrStoreNotBare)
	}
	if cfg.worktree != "" {
		return fmt.Errorf("%w: core.worktree attaches the working tree at %s", ErrStoreNotBare, cfg.worktree)
	}
	linked := filepath.Join(resolvedGitDir, "worktrees")
	if info, err := os.Lstat(linked); err == nil {
		if !info.IsDir() {
			return fmt.Errorf("%w: worktrees is not a physical directory", ErrStoreNotBare)
		}
		entries, err := os.ReadDir(linked)
		if err != nil {
			return fmt.Errorf("%w: read worktrees: %w", ErrStoreNotBare, err)
		}
		if len(entries) != 0 {
			return fmt.Errorf("%w: linked worktrees are registered in worktrees/ (remove them with git worktree remove)", ErrStoreNotBare)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: look for worktrees: %w", ErrStoreNotBare, err)
	}
	parent := filepath.Dir(resolvedGitDir)
	info, err := os.Lstat(filepath.Join(parent, ".git"))
	if errors.Is(err, os.ErrNotExist) || err == nil && !info.Mode().IsRegular() {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: look for a .git file beside the store: %w", ErrStoreNotBare, err)
	}
	raw, _, err := readPhysicalFileInDir(parent, ".git", 4096)
	if err != nil {
		return fmt.Errorf("%w: read the .git file beside the store: %w", ErrStoreNotBare, err)
	}
	target, isGitFile := strings.CutPrefix(strings.TrimSpace(string(raw)), "gitdir:")
	if !isGitFile {
		return nil
	}
	if target = strings.TrimSpace(target); !filepath.IsAbs(target) {
		target = filepath.Join(parent, target)
	}
	if resolved, err := filepath.EvalSymlinks(filepath.Clean(target)); err == nil && resolved == resolvedGitDir {
		return fmt.Errorf("%w: the working tree at %s holds it through a .git file", ErrStoreNotBare, parent)
	}
	return nil
}

// verifyStandaloneStore checks the store physically and then asks the pinned
// Git, in this package's closed environment, whether the store is bare and
// names no working tree. Git also honours configuration the physical reader
// does not parse, such as includes, so both views must agree. A configuration
// Git cannot read refuses.
func (r GitRepository) verifyStandaloneStore(ctx context.Context) error {
	if err := r.valid(); err != nil {
		return err
	}
	if err := verifyPhysicalStandaloneStore(r.GitDir); err != nil {
		return err
	}
	bare, err := r.command(ctx, "rev-parse", "--is-bare-repository")
	if err != nil {
		return fmt.Errorf("%w: Git could not read the store's configuration: %w", ErrStoreNotBare, err)
	}
	if strings.TrimSpace(string(bare)) != "true" {
		return fmt.Errorf("%w: Git does not treat the store as bare", ErrStoreNotBare)
	}
	worktree := gitProcess(ctx, r, []string{"config", "--get", "core.worktree"}, nil, 64<<10)
	switch {
	case worktree.Err == nil && worktree.Exit == 1 && len(worktree.Stdout) == 0:
		return nil
	case worktree.Err == nil && worktree.Exit == 0:
		return fmt.Errorf("%w: Git reads core.worktree as set", ErrStoreNotBare)
	default:
		return fmt.Errorf("%w: Git could not read core.worktree: %w", ErrStoreNotBare, gitProcessError("config", worktree))
	}
}

// Head rejects missing and symbolic refs and returns a full object ID.
func (r GitRepository) Head(ctx context.Context) (string, error) {
	if err := r.verifyStandaloneStore(ctx); err != nil {
		return "", err
	}
	if _, err := r.command(ctx, "check-ref-format", r.Reference); err != nil {
		return "", err
	}
	out, err := r.command(ctx, "for-each-ref", "--format=%(refname) %(objectname) %(symref)", "--", r.Reference)
	if err != nil {
		return "", err
	}
	line := strings.TrimSpace(string(out))
	fields := strings.Fields(line)
	if len(fields) != 2 || fields[0] != r.Reference || !exactOID(fields[1]) {
		return "", errors.New("reference missing, symbolic, or ambiguous")
	}
	return fields[1], nil
}

type moverFenceKey struct{}

// withMoverFence returns a context that carries the open, locked file a ref
// mover must hold for its whole life. A nil lock returns ctx unchanged.
func withMoverFence(ctx context.Context, lock *os.File) context.Context {
	if lock == nil {
		return ctx
	}
	return context.WithValue(ctx, moverFenceKey{}, lock)
}

// moverFence returns the file withMoverFence placed in ctx, or nil when the
// context carries none.
func moverFence(ctx context.Context) *os.File {
	lock, _ := ctx.Value(moverFenceKey{}).(*os.File)
	return lock
}

// errMoverUnconfirmed reports that CompareAndSwap returned before the mover's
// descendant cleanup was confirmed.
var errMoverUnconfirmed = errors.New("ref mover cleanup unconfirmed")

// CompareAndSwap permits only a descendant commit. A failed update command or
// post-update observation cannot prove whether a move occurred and is unknown.
func (r GitRepository) CompareAndSwap(ctx context.Context, expected, candidate string) (RepositoryOutcome, error) {
	if !exactOID(expected) || !exactOID(candidate) || len(expected) != len(candidate) || expected == candidate {
		return RepositoryRefused, errors.New("invalid object IDs")
	}
	head, err := r.Head(ctx)
	if err != nil {
		return RepositoryRefused, err
	}
	if head != expected {
		return RepositoryRefused, errors.New("stale expected head")
	}
	if err := r.verifyObjectFormat(ctx); err != nil {
		return RepositoryRefused, err
	}
	format, err := r.command(ctx, "rev-parse", "--show-ref-format")
	if err != nil || strings.TrimSpace(string(format)) != "files" {
		return RepositoryRefused, errors.Join(errors.New("Git files reference backend required"), err)
	}
	if err := r.verifyLinearDescendant(ctx, expected, candidate); err != nil {
		return RepositoryRefused, err
	}

	if present, err := r.referenceLockPresent(); err != nil || present {
		return RepositoryUncertain, errors.Join(errors.New("reference lock present or unobservable immediately before the move"), err)
	}

	result := gitMover(ctx, r, []string{"-c", "core.fsync=reference", "-c", "core.fsyncMethod=fsync", "update-ref", "--no-deref", r.Reference, candidate, expected}, moverFence(ctx))
	if errors.Is(result.Err, helpers.ErrDescendantCustody) {
		return RepositoryUncertain, fmt.Errorf("%w: %w", errMoverUnconfirmed, gitProcessError("-c", result))
	}
	if err = gitProcessError("-c", result); err != nil {
		return RepositoryUncertain, err
	}
	if err = r.syncReferenceParents(); err != nil {
		return RepositoryUncertain, err
	}
	head, err = r.Head(ctx)
	if err != nil || head != candidate {
		return RepositoryUncertain, errors.Join(errors.New("post-update head not observed"), err)
	}
	return RepositoryMoved, nil
}

// Admission checks topology before reconstructing a tree or running project
// code. CAS repeats this independent defense immediately before the effect.
func (r GitRepository) verifyLinearDescendant(ctx context.Context, expected, candidate string) error {
	if !exactOID(expected) || !exactOID(candidate) || len(expected) != len(candidate) || expected == candidate {
		return errors.New("invalid candidate object IDs")
	}
	typ, err := r.command(ctx, "cat-file", "-t", candidate)
	if err != nil || strings.TrimSpace(string(typ)) != "commit" {
		return errors.Join(errors.New("candidate is not a commit"), err)
	}
	if _, err := r.command(ctx, "merge-base", "--is-ancestor", expected, candidate); err != nil {
		return fmt.Errorf("candidate is not a proven descendant: %w", err)
	}
	merges, err := r.command(ctx, "rev-list", "--min-parents=2", "--max-count=1", candidate, "^"+expected)
	if err != nil || len(strings.TrimSpace(string(merges))) != 0 {
		return errors.Join(errors.New("candidate history is not proven linear"), err)
	}
	return nil
}

// Git hardens the reference's lock-file data before its rename. Persist the
// renamed directory entry and any newly created ancestor linkage before a
// successful move can authorize a durable LANDED record.
func (r GitRepository) syncReferenceParents() (resultErr error) {
	namedRoot, err := os.Lstat(r.GitDir)
	if err != nil || !namedRoot.IsDir() {
		return errors.Join(errors.New("physical Git directory required for durability"), err)
	}
	root, err := os.OpenRoot(r.GitDir)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, root.Close()) }()
	openedRoot, err := root.Stat(".")
	if err != nil || !os.SameFile(namedRoot, openedRoot) {
		return errors.Join(errors.New("Git directory changed while opening for durability"), err)
	}
	for name := path.Dir(r.Reference); ; name = path.Dir(name) {
		before, err := root.Lstat(name)
		if err != nil || !before.IsDir() {
			return errors.Join(errors.New("physical reference directory required for durability"), err)
		}
		directory, err := root.OpenFile(name, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		opened, err := directory.Stat()
		if err != nil || !os.SameFile(before, opened) {
			return errors.Join(errors.New("reference directory changed while opening for durability"), err, directory.Close())
		}
		syncErr := directory.Sync()
		after, statErr := root.Lstat(name)
		if err := errors.Join(syncErr, statErr, directory.Close()); err != nil {
			return err
		}
		if !after.IsDir() || !os.SameFile(opened, after) {
			return errors.New("reference directory changed while syncing for durability")
		}
		if name == "." {
			break
		}
	}
	afterRoot, err := os.Lstat(r.GitDir)
	if err != nil || !afterRoot.IsDir() || !os.SameFile(openedRoot, afterRoot) {
		return errors.Join(errors.New("Git directory changed while syncing for durability"), err)
	}
	return nil
}

// referenceLockPresent looks, without following a link, for Git's own lock
// file of the reference through an opened root of the Git directory. It never
// removes or renames that file. An error means the look itself failed, and
// then nothing is known.
func (r GitRepository) referenceLockPresent() (present bool, resultErr error) {
	if err := r.valid(); err != nil {
		return false, err
	}
	namedRoot, err := os.Lstat(r.GitDir)
	if err != nil || !namedRoot.IsDir() {
		return false, errors.Join(errors.New("physical Git directory required to look for a reference lock"), err)
	}
	root, err := os.OpenRoot(r.GitDir)
	if err != nil {
		return false, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, root.Close())
		if resultErr != nil {
			present = false
		}
	}()
	openedRoot, err := root.Stat(".")
	if err != nil || !os.SameFile(namedRoot, openedRoot) {
		return false, errors.Join(errors.New("Git directory changed while opening to look for a reference lock"), err)
	}
	_, err = root.Lstat(r.Reference + ".lock")
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("look for reference lock: %w", err)
	}
	return false, nil
}

// requireNoReferenceLock passes only on a confirmed absence. A present lock
// and a failed look are both errors.
func (r GitRepository) requireNoReferenceLock() error {
	present, err := r.referenceLockPresent()
	if err != nil {
		return err
	}
	if present {
		return fmt.Errorf("reference lock is present: %s.lock", r.Reference)
	}
	return nil
}

// GitRepository is the recovery boundary declared in types.go.
var _ repositoryRecovery = GitRepository{}

// physicalIdentity names the directory GitDir opens now by its filesystem ID
// and inode. A store reached through a renamed path keeps its identity. A
// different directory at the same path, a copy and a rebound configuration
// do not. A store deleted and created again can receive the same inode, and
// this identity cannot tell those two apart. It runs no Git process.
func (r GitRepository) physicalIdentity() (identity string, resultErr error) {
	if err := r.valid(); err != nil {
		return "", err
	}
	named, err := os.Lstat(r.GitDir)
	if err != nil || !named.IsDir() {
		return "", errors.Join(errors.New("physical Git directory required for identity"), err)
	}
	root, err := os.OpenRoot(r.GitDir)
	if err != nil {
		return "", err
	}
	defer func() {
		resultErr = errors.Join(resultErr, root.Close())
		if resultErr != nil {
			identity = ""
		}
	}()
	rooted, err := root.Stat(".")
	if err != nil || !os.SameFile(named, rooted) {
		return "", errors.Join(errors.New("Git directory changed while opening for identity"), err)
	}
	directory, err := root.OpenFile(".", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	defer func() { resultErr = errors.Join(resultErr, directory.Close()) }()
	opened, err := directory.Stat()
	if err != nil || !os.SameFile(named, opened) {
		return "", errors.Join(errors.New("Git directory changed while opening for identity"), err)
	}
	stat, ok := opened.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("Git directory inode unavailable")
	}
	var filesystem syscall.Statfs_t
	if err := syscall.Fstatfs(int(directory.Fd()), &filesystem); err != nil {
		return "", fmt.Errorf("Git directory filesystem identity unavailable: %w", err)
	}
	after, err := os.Lstat(r.GitDir)
	if err != nil || !after.IsDir() || !os.SameFile(named, after) {
		return "", errors.Join(errors.New("Git directory changed while reading identity"), err)
	}
	return fmt.Sprintf("git-dir-v1:%08x%08x:%d", uint32(sysport.FsidVal(&filesystem)[0]), uint32(sysport.FsidVal(&filesystem)[1]), stat.Ino), nil
}

// observeDurable reports the designated reference's tip only after it read
// that tip from a loose reference file, made the file and its directories
// durable, found the same file with the same bytes again, saw Git report the
// same tip, and saw the store's physical identity unchanged throughout. An
// error proves nothing about the reference.
func (r GitRepository) observeDurable(ctx context.Context) (repositoryObservation, error) {
	if err := r.verifyStandaloneStore(ctx); err != nil {
		return repositoryObservation{}, err
	}
	identity, err := r.physicalIdentity()
	if err != nil {
		return repositoryObservation{}, err
	}
	format, err := r.command(ctx, "rev-parse", "--show-ref-format")
	if err != nil || strings.TrimSpace(string(format)) != "files" {
		return repositoryObservation{}, errors.Join(errors.New("Git files reference backend required"), err)
	}
	if err := r.requireNoReferenceLock(); err != nil {
		return repositoryObservation{}, err
	}
	tip, err := r.readDurableLooseReference()
	if err != nil {
		return repositoryObservation{}, err
	}
	head, err := r.Head(ctx)
	if err != nil || head != tip {
		return repositoryObservation{}, errors.Join(errors.New("Git does not report the durable loose tip"), err)
	}
	after, err := r.physicalIdentity()
	if err != nil || after != identity {
		return repositoryObservation{}, errors.Join(errors.New("Git directory identity changed during observation"), err)
	}
	return repositoryObservation{Tip: tip, Identity: identity}, nil
}

// readDurableLooseReference reads the reference's loose file through an opened
// root without following a link, syncs the file and its directories, and
// accepts the tip only if the same file still holds the same bytes afterwards.
// os.Root follows a final in-root link even under O_NOFOLLOW, so the name is
// checked with Lstat first and bound to the opened file with SameFile.
func (r GitRepository) readDurableLooseReference() (oid string, resultErr error) {
	namedRoot, err := os.Lstat(r.GitDir)
	if err != nil || !namedRoot.IsDir() {
		return "", errors.Join(errors.New("physical Git directory required to read the reference"), err)
	}
	root, err := os.OpenRoot(r.GitDir)
	if err != nil {
		return "", err
	}
	defer func() {
		resultErr = errors.Join(resultErr, root.Close())
		if resultErr != nil {
			oid = ""
		}
	}()
	openedRoot, err := root.Stat(".")
	if err != nil || !os.SameFile(namedRoot, openedRoot) {
		return "", errors.Join(errors.New("Git directory changed while opening to read the reference"), err)
	}
	named, err := root.Lstat(r.Reference)
	if errors.Is(err, os.ErrNotExist) {
		return "", errors.New("no loose reference file: the reference is packed-only or absent")
	}
	if err != nil {
		return "", fmt.Errorf("look for loose reference file: %w", err)
	}
	if !named.Mode().IsRegular() {
		return "", fmt.Errorf("loose reference is not a regular file: %v", named.Mode().Type())
	}
	file, err := root.OpenFile(r.Reference, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", fmt.Errorf("open loose reference file: %w", err)
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(named, opened) {
		return "", errors.Join(errors.New("loose reference file changed while opening"), err)
	}
	if opened.Size() != 41 {
		return "", fmt.Errorf("loose reference file holds %d bytes, not exactly 41: symbolic or other content", opened.Size())
	}
	raw, err := io.ReadAll(io.LimitReader(file, 42))
	if err != nil {
		return "", fmt.Errorf("read loose reference file: %w", err)
	}
	if len(raw) != 41 || raw[40] != '\n' || !exactOID(string(raw[:40])) {
		return "", errors.New("loose reference content is not one full object ID and a newline")
	}
	if err := file.Sync(); err != nil {
		return "", fmt.Errorf("sync loose reference file: %w", err)
	}
	if err := r.syncReferenceParents(); err != nil {
		return "", err
	}
	after, err := root.Lstat(r.Reference)
	if err != nil || !os.SameFile(opened, after) {
		return "", errors.Join(errors.New("loose reference file replaced while syncing"), err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("reread loose reference file: %w", err)
	}
	again, err := io.ReadAll(io.LimitReader(file, 42))
	if err != nil || string(again) != string(raw) {
		return "", errors.Join(errors.New("loose reference content changed while syncing"), err)
	}
	return string(raw[:40]), nil
}
