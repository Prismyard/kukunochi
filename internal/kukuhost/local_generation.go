package kukuhost

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/profile"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
)

const localGitSchema = "kuku.git-generation.v1"
const localGitProfile = "generation.json"

// LocalGitSetup is operator input only. Home is a dedicated private store
// outside both repositories. A reviewed initial commit is always explicit.
type LocalGitSetup struct {
	Home      string            `json:"home"`
	Git       string            `json:"git"`
	Authority string            `json:"authority"`
	Line      string            `json:"line"`
	Initial   string            `json:"initial"`
	Checks    []HostCheckConfig `json:"checks"`
}

type gitGeneration struct {
	Schema       string        `json:"schema"`
	Mode         string        `json:"vcs_mode"`
	Setup        LocalGitSetup `json:"setup"`
	Checkout     string        `json:"checkout"`
	GitSHA256    string        `json:"git_sha256"`
	PolicySHA256 string        `json:"policy_sha256"`
	Directories  []string      `json:"directories"`
	Configs      []string      `json:"configs"`
}

// LocalGit has no public constructor from repository contents. The caller
// supplies an already trusted private reference, never a tracked setting.
type LocalGit struct {
	g   gitGeneration
	ref state.Reference
	cwd string
}

// Stop at the nearest marker, including malformed markers. A jj error
// must never cause Git mode to be selected instead.
func localCheckout(cwd string) (string, error) {
	if !physicalAbsolutePath(cwd) {
		return "", errors.New("physical absolute caller required")
	}
	root, _, err := state.OpenReadRoot(cwd)
	if err != nil {
		return "", err
	}
	if err := root.Close(); err != nil {
		return "", err
	}
	for dir := cwd; dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		if profile.IsReservedRepository(dir) {
			return "", errors.New("reserved repository")
		}
		if _, err := os.Lstat(filepath.Join(dir, ".jj")); !errors.Is(err, os.ErrNotExist) {
			return "", errors.New("Git mode refuses a jj workspace or unreadable marker")
		}
		info, err := os.Lstat(filepath.Join(dir, ".git"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.IsDir() || cwd == filepath.Join(dir, ".git") || strings.HasPrefix(cwd, filepath.Join(dir, ".git")+string(filepath.Separator)) {
			return "", errors.New("ordinary physical Git checkout required")
		}
		return dir, nil
	}
	return "", errors.New("invoke inside the selected Git checkout")
}

func (s LocalGitSetup) repository(dir string) GitRepository {
	return GitRepository{Executable: s.Git, GitDir: dir, Reference: "refs/heads/" + s.Line,
		Environment: []string{"HOME=" + s.Home, "PATH=" + hostCheckPath, "LC_ALL=C"}, Timeout: 30 * time.Second}
}
func (s LocalGitSetup) admission() GitAdmission {
	a := GitAdmission{Repository: s.repository(s.Authority), RepositoryName: "local", Line: s.Line, StageRoot: filepath.Join(s.Home, "stage"), MaxTreeBytes: bundle.DefaultPortableMaxBytes}
	for _, c := range s.Checks {
		a.Checks = append(a.Checks, HostCheck{ID: c.ID, Argv: c.Argv, Timeout: time.Duration(c.TimeoutSeconds) * time.Second, OutputLimit: c.OutputLimit})
	}
	return a
}

// Limit this adapter to self-contained physical SHA-1/files stores. Check
// the raw config before asking Git anything. Do not follow config includes
// or invoke remote/promisor commands on behalf of an untrusted checkout.
func localConfig(dir string, bare bool) (string, error) {
	for _, name := range []string{"shallow", "commondir", "gitdir", "config.worktree", "info/grafts", "objects/info/alternates", "objects/info/http-alternates", "refs/replace", "reftable", "worktrees", ".jj"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("unsupported Git metadata %s", name)
		}
	}
	for _, name := range []string{"objects", "refs"} {
		if err := checkHostDirectory(filepath.Join(dir, name), false); err != nil {
			return "", err
		}
	}
	for _, name := range []string{"HEAD", "config"} {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() || !ownedInfo(info, false) || info.Mode().Perm()&0022 != 0 {
			return "", errors.New("physical, owner-controlled Git metadata required")
		}
	}
	cfg, err := readPhysicalGitConfig(dir, dir)
	if err != nil || cfg.bare != bare || cfg.worktree != "" || cfg.objectFormat != "" && cfg.objectFormat != "sha1" {
		return "", errors.Join(errors.New("Git layout or object format refused"), err)
	}
	raw, found, err := readPhysicalFileInDir(dir, "config", MaxConfigSize)
	if err != nil || !found {
		return "", errors.Join(errors.New("missing physical Git config"), err)
	}
	section := ""
	for _, text := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(strings.ToLower(text))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasSuffix(line, "\\") || strings.ContainsRune(line, 0) {
			return "", errors.New("unsupported Git config line")
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			switch {
			case section == "core", section == "user", section == "extensions":
			case !bare && (strings.HasPrefix(section, "remote \"") || strings.HasPrefix(section, "branch \"")) && strings.HasSuffix(section, "\""):
			default:
				return "", errors.New("unsupported Git configuration section")
			}
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if section == "" || !ok {
			return "", errors.New("unsupported Git configuration")
		}
		key = strings.TrimSpace(key)
		switch section {
		case "core":
			switch key {
			case "bare", "repositoryformatversion", "filemode", "logallrefupdates", "ignorecase", "precomposeunicode", "symlinks":
			default:
				return "", errors.New("unsupported Git core setting")
			}
		case "extensions":
			if !(key == "objectformat" && strings.TrimSpace(val) == "sha1" || key == "refstorage" && strings.TrimSpace(val) == "files") {
				return "", errors.New("unsupported Git extension")
			}
		case "user":
			if key != "name" && key != "email" {
				return "", errors.New("unsupported Git user setting")
			}
		default:
			if key != "url" && key != "fetch" && key != "remote" && key != "merge" {
				return "", errors.New("unsupported Git remote or branch setting")
			}
		}
	}
	return state.Digest(raw), nil
}

func checkGitLayout(ctx context.Context, r GitRepository, bare bool) error {
	for _, check := range [][2]string{{"--is-bare-repository", fmt.Sprint(bare)}, {"--show-object-format", "sha1"}, {"--show-ref-format", "files"}} {
		got, err := r.command(ctx, "rev-parse", check[0])
		if err != nil || string(got) != check[1]+"\n" {
			return errors.Join(errors.New("Git layout changed"), err)
		}
	}
	return nil
}

func setupPreflight(s LocalGitSetup, checkout string) error {

	if _, err := profile.ProtectedReference(s.Line); err != nil {
		return err
	}
	if !physicalAbsolutePath(s.Home) || !physicalAbsolutePath(s.Authority) || !physicalAbsolutePath(s.Git) || !validLine(s.Line) || !exactOID(s.Initial) ||
		pathsOverlap(s.Authority, checkout) || pathsOverlap(s.Home, checkout) || pathsOverlap(s.Authority, s.Home) || profile.IsReservedRepository(s.Authority) {
		return errors.New("distinct checkout, bare authority, private home, line and baseline required")
	}
	for _, dir := range []string{checkout, filepath.Join(checkout, ".git"), s.Authority} {
		if err := checkHostDirectory(dir, false); err != nil {
			return err
		}
	}
	tools := []string{s.Git}
	for _, c := range s.Checks {
		if c.TimeoutSeconds < 1 || c.TimeoutSeconds > 86400 || len(c.Argv) == 0 {
			return errors.New("invalid local Git check")
		}
		tools = append(tools, c.Argv[0])
	}
	for _, tool := range tools {
		if !physicalAbsolutePath(tool) || pathsOverlap(tool, checkout) || pathsOverlap(tool, s.Authority) || pathsOverlap(tool, s.Home) {
			return errors.New("external tool path required")
		}
		if err := checkHostExecutable(tool); err != nil {
			return err
		}
	}
	return nil
}

// ReadLocalGitSetup accepts only a separately reviewed private file outside
// both repositories. Never discover or trust a candidate's setup.
func ReadLocalGitSetup(cwd string, ref state.Reference) (LocalGitSetup, error) {
	checkout, err := localCheckout(cwd)
	if err != nil || pathsOverlap(checkout, ref.Path) {
		return LocalGitSetup{}, errors.Join(errors.New("external Git setup required"), err)
	}
	raw, err := state.ReadPrivate(filepath.Dir(ref.Path), filepath.Base(ref.Path), MaxConfigSize)
	if err != nil || state.Digest(raw) != ref.SHA256 {
		return LocalGitSetup{}, errors.Join(errors.New("private Git setup digest mismatch"), err)
	}
	var setup LocalGitSetup
	if err := state.Decode(raw, &setup); err != nil {
		return LocalGitSetup{}, err
	}
	if pathsOverlap(setup.Authority, ref.Path) || pathsOverlap(setup.Home, ref.Path) {
		return LocalGitSetup{}, errors.New("keep setup separate from authority and generation")
	}
	return setup, nil
}

// ReviewLocalGit reads operator-selected inputs without invoking any
// candidate binary. The caller must surface the exact settings and obtain
// approval before presenting these measurements to InitLocalGit.
func ReviewLocalGit(ctx context.Context, cwd string, s LocalGitSetup) (git, generation string, err error) {
	g, err := captureGitGeneration(ctx, cwd, s)
	if err != nil {
		return "", "", err
	}
	raw, err := state.Encode(g)
	if err != nil || len(raw) > MaxConfigSize {
		return "", "", errors.New("invalid local Git generation")
	}
	return g.GitSHA256, state.Digest(raw), nil
}

func captureGitGeneration(ctx context.Context, cwd string, s LocalGitSetup) (gitGeneration, error) {
	g := gitGeneration{Schema: localGitSchema, Mode: land.BackendGit, Setup: s}
	root, err := localCheckout(cwd)
	if err != nil {
		return g, err
	}
	g.Checkout = root
	if err := setupPreflight(s, root); err != nil {
		return g, err
	}
	if err := ctx.Err(); err != nil {
		return g, err
	}
	g.GitSHA256, err = hashHostExecutable(s.Git)
	if err != nil {
		return g, err
	}
	for i, dir := range []string{root, filepath.Join(root, ".git"), s.Authority, s.Home, filepath.Join(s.Home, "stage"), filepath.Join(s.Home, "journal"), filepath.Join(s.Home, "receipts")} {
		if i >= 3 {
			if err := checkHostDirectory(dir, true); err != nil {
				return g, err
			}
		}
		key, err := s.repository(dir).physicalIdentity()
		if err != nil {
			return g, err
		}
		for _, other := range g.Directories {
			if other == key {
				return g, errors.New("aliased Git generation directories")
			}
		}
		g.Directories = append(g.Directories, key)
	}
	for i, dir := range []string{filepath.Join(root, ".git"), s.Authority} {
		cfg, err := localConfig(dir, i == 1)
		if err != nil {
			return g, err
		}
		g.Configs = append(g.Configs, cfg)
	}
	g.PolicySHA256, _, err = s.admission().PolicyIdentity()
	return g, err
}

func gitMarker(s LocalGitSetup) string { return filepath.Join(s.Authority, "kuku-local") }

// InitLocalGit is the explicit operator path. A fresh private home, exact
// tool digests, reviewed policy and initial authority tip are mandatory.
// Partial initialization remains visible. Reopening never repairs it.
func InitLocalGit(ctx context.Context, cwd string, s LocalGitSetup, wantGit, wantGeneration string) (ref state.Reference, resultErr error) {
	root, err := localCheckout(cwd)
	if err != nil {
		return ref, err
	}
	if err := setupPreflight(s, root); err != nil {
		return ref, err
	}
	if !state.Hex(wantGit, 64) || !state.Hex(wantGeneration, 64) {
		return ref, errors.New("reviewed tool and generation digests required")
	}
	if _, err := os.Lstat(filepath.Join(s.Home, localGitProfile)); !errors.Is(err, os.ErrNotExist) {
		return ref, errors.New("private generation already exists or is unreadable")
	}
	if _, err := os.Lstat(gitMarker(s)); !errors.Is(err, os.ErrNotExist) {
		return ref, errors.New("existing or unreadable authority generation")
	}
	home, err := state.OpenExistingWriter(s.Home, []string{root, s.Authority})
	if err != nil {
		return ref, err
	}
	defer func() { resultErr = errors.Join(resultErr, home.Close()) }()
	for _, part := range []string{"journal", "receipts", "stage"} {
		path := filepath.Join(s.Home, part)
		entries, err := os.ReadDir(path)
		if err != nil || len(entries) != 0 {
			return ref, errors.New("expected fresh journal, receipts and stage")
		}
	}
	g, err := captureGitGeneration(ctx, cwd, s)
	if err != nil {
		return ref, err
	}
	raw, err := state.Encode(g)
	if err != nil || len(raw) > MaxConfigSize || g.GitSHA256 != wantGit || state.Digest(raw) != wantGeneration {
		return ref, errors.New("reviewed Git generation changed")
	}
	if err := checkGitLayout(ctx, s.repository(filepath.Join(root, ".git")), false); err != nil {
		return ref, err
	}
	authority := s.repository(s.Authority)
	if err := checkGitLayout(ctx, authority, true); err != nil {
		return ref, err
	}
	head, err := authority.Head(ctx)
	if err != nil || head != s.Initial {
		return ref, errors.Join(errors.New("Git authority differs from approved baseline"), err)
	}
	for _, dir := range []string{s.Authority, filepath.Join(root, ".git")} {
		if _, err := bundle.BuildPortable(ctx, dir, s.Initial, bundle.DefaultPortableMaxBytes); err != nil {
			return ref, err
		}
	}
	lock, err := receipt.OpenStore(filepath.Join(s.Home, "receipts"))
	if err != nil {
		return ref, err
	}
	release, err := lock.Acquire(ctx)
	if err != nil {
		return ref, errors.Join(err, lock.Close())
	}
	if err := errors.Join(release(), lock.Close()); err != nil {
		return ref, err
	}
	if err := verifyGitGeneration(ctx, cwd, g); err != nil {
		return ref, err
	}
	ref = state.Reference{Path: filepath.Join(s.Home, localGitProfile), SHA256: state.Digest(raw)}

	marker, err := state.OpenWriter(gitMarker(s), []string{root, s.Home})
	if err != nil {
		return state.Reference{}, err
	}
	defer func() { resultErr = errors.Join(resultErr, marker.Close()) }()
	if err := marker.Publish(localGitProfile, []byte(ref.SHA256)); err != nil {
		return state.Reference{}, err
	}
	if err := verifyGitGeneration(ctx, cwd, g); err != nil {
		return state.Reference{}, err
	}
	latest, err := authority.Head(ctx)
	if err != nil || latest != s.Initial {
		return state.Reference{}, errors.Join(errors.New("authority changed at enrollment"), err)
	}
	if err := home.Publish(localGitProfile, raw); err != nil {
		return state.Reference{}, err
	}
	return ref, nil
}

func verifyGitGeneration(ctx context.Context, cwd string, g gitGeneration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	now, err := captureGitGeneration(ctx, cwd, g.Setup)
	if err != nil || !reflect.DeepEqual(g, now) {
		return errors.Join(errors.New("Git generation changed"), err)
	}
	return ctx.Err()
}

func OpenLocalGit(ctx context.Context, cwd string, ref state.Reference) (*LocalGit, error) {
	raw, err := ref.Read(MaxConfigSize)
	if err != nil {
		return nil, err
	}
	p := &LocalGit{cwd: cwd, ref: ref}
	if err := state.Decode(raw, &p.g); err != nil {
		return nil, err
	}
	if ref.Path != filepath.Join(p.g.Setup.Home, localGitProfile) || p.g.Schema != localGitSchema || p.g.Mode != land.BackendGit {
		return nil, errors.New("explicit Git generation required")
	}
	if err := p.recheck(ctx); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *LocalGit) recheck(ctx context.Context) error {
	raw, err := p.ref.Read(MaxConfigSize)
	if err != nil {
		return err
	}
	got, err := state.Encode(p.g)
	if err != nil || !bytes.Equal(raw, got) {
		return errors.New("Git generation bytes changed")
	}
	marker, err := state.Read(gitMarker(p.g.Setup), localGitProfile, 64)
	if err != nil || string(marker) != p.ref.SHA256 {
		return errors.Join(errors.New("Git authority is bound to another generation"), err)
	}
	return verifyGitGeneration(ctx, p.cwd, p.g)
}

func localCommit(ctx context.Context, dir, id string) (out gitobject.Commit, err error) {
	store, err := gitobject.Open(dir)
	if err != nil {
		return out, err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	return store.Commit(ctx, id)
}

func (p *LocalGit) backend() (land.Backend, error) {
	s := p.g.Setup
	id := land.BackendIdentity{Mode: land.BackendGit, Generation: p.ref.SHA256, Repository: s.Authority, Line: s.Line, ReceiptRoot: filepath.Join(s.Home, "receipts")}
	return land.NewGitObserverBackend(id, func(ctx context.Context, expected, candidate string) (string, string, error) {
		head, err := s.repository(s.Authority).Head(ctx)
		if err != nil || head != expected {
			return "", "", errors.Join(errors.New("Git authority tip changed"), err)
		}
		c, err := localCommit(ctx, filepath.Join(p.g.Checkout, ".git"), candidate)
		if err != nil || len(c.Parents) != 1 {
			return "", "", errors.Join(errors.New("one Git candidate parent required"), err)
		}
		return c.Tree, c.Parents[0], nil
	}, p.recheck)
}
