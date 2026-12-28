// Package kukusetup prepares explicit local policy and retained tool bytes.
// It never activates a shim, changes a protected line or touches checkout bytes.
package kukusetup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/kukupolicy"
	"github.com/prismyard/kukunochi/internal/kukustate"
	"github.com/prismyard/kukunochi/internal/linepolicy"
	"github.com/prismyard/kukunochi/internal/plan"
	"github.com/prismyard/kukunochi/internal/profile"
	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

type Request struct {
	Repository  string
	Home        string
	PrimaryLine string
	JJ          string
	CheckTool   string
	CheckArgs   []string
	// CheckWorkspace locates an explicitly consented static project runner.
	// Its bytes are retained privately, never selected from a later candidate.
	CheckWorkspace string
	ProjectCheck   bool
	RetainedCheck  bool
	// CheckName is presentation-only: the name before path resolution.
	CheckName      string
	GreenReuse     bool
	JJGuards       bool
	JJGuardProfile *settings.JJGuards
	DirectMode     string
	Isolation      *kukupolicy.CheckIsolationPolicy
	CheckUser      *kukupolicy.CheckUserPolicy
	Git            string
	prepared       *preparedTools
	publicBough    *publicBoughServices
	// Admit is the admission a landing under the prepared profile will run.
	// Setup calls it once on the complete configuration before it freezes a
	// profile, so nothing is frozen that every landing would then refuse. It
	// is required: this package cannot import the admission it must equal.
	Admit func(context.Context, settings.Configuration) error
	// AdmitHome is the part of that admission which reads only the Jujutsu
	// configuration outside the repository, given the environment a landing
	// will use. Setup calls it before it creates anything, so the commonest
	// refusal, an everyday home directory, leaves nothing behind. It is
	// required together with Admit.
	AdmitHome func(environment []string) error
}

// ToolSelection describes only inspected files, not trusted provenance. No
// selected executable is run while preparing the consent preview.
type ToolSelection = kukustate.SourceTools

type preparedTools struct {
	selection  ToolSelection
	args       []string
	jjBytes    []byte
	gitBytes   []byte
	checkBytes []byte
}

func (p *preparedTools) preview() ToolSelection {
	selection := p.selection
	if selection.CheckInterpreter != nil {
		interpreter := *selection.CheckInterpreter
		selection.CheckInterpreter = &interpreter
	}
	return selection
}

// VerifyTools checks a prepared consent selection without running tools or
// resolving PATH again. It refuses requests that were never prepared.
func VerifyTools(request Request) error {
	if request.prepared == nil {
		return errors.New("tool selection was not prepared before consent")
	}
	return request.prepared.verify(request)
}

// PrepareTools resolves and measures the exact tools before consent. Run must
// consume the same selection or refuse before creating custody directories.
func PrepareTools(request *Request) (ToolSelection, error) {
	if request == nil {
		return ToolSelection{}, errors.New("tool preparation requires a request")
	}
	if request.prepared != nil {
		if err := request.prepared.verify(*request); err != nil {
			return ToolSelection{}, err
		}
		return request.prepared.preview(), nil
	}
	resolve := func(name string) (string, error) {
		path, err := exec.LookPath(name)
		if err != nil {
			return "", err
		}
		path, err = filepath.Abs(path)
		if err != nil {
			return "", err
		}
		return filepath.EvalSymlinks(path)
	}
	copy := *request
	var err error
	if copy.JJ, err = resolve(copy.JJ); err != nil {
		return ToolSelection{}, err
	}
	if copy.CheckTool, err = resolve(copy.CheckTool); err != nil {
		return ToolSelection{}, err
	}
	if copy.Git == "" {
		copy.Git = "git"
	}
	if copy.Git, err = resolve(copy.Git); err != nil {
		return ToolSelection{}, fmt.Errorf("GIT_TOOL_REQUIRED: %w", err)
	}
	if copy.CheckArgs, err = committedCheckArgs(copy); err != nil {
		return ToolSelection{}, err
	}
	checkPath, err := checkExecutable(copy.CheckTool, copy.CheckArgs)
	if err != nil {
		return ToolSelection{}, err
	}
	p := &preparedTools{args: append([]string{}, copy.CheckArgs...)}
	measure := func(path string) (settings.Tool, []byte, error) {
		raw, err := sourceExecutable(path)
		return settings.Tool{Path: path, SHA256: state.Digest(raw)}, raw, err
	}
	if p.selection.JJ, p.jjBytes, err = measure(copy.JJ); err != nil {
		return ToolSelection{}, err
	}
	if p.selection.Git, p.gitBytes, err = measure(copy.Git); err != nil {
		return ToolSelection{}, err
	}
	if p.selection.CheckTool, _, err = measure(copy.CheckTool); err != nil {
		return ToolSelection{}, err
	}
	if p.selection.CheckExecutable, p.checkBytes, err = measure(checkPath); err != nil {
		return ToolSelection{}, err
	}
	_, interpreter, code := qualification.AdviceCommand([]string{checkPath})
	if code != "" {
		return ToolSelection{}, errors.New("check executable changed during preparation")
	}
	if interpreter != "" {
		tool, _, err := measure(interpreter)
		if err != nil {
			return ToolSelection{}, err
		}
		p.selection.CheckInterpreter = &tool
		if ProjectRunner(copy, p.selection) {
			for _, workspace := range []string{copy.Repository, copy.CheckWorkspace} {
				if workspace == "" {
					continue
				}
				relative, err := filepath.Rel(workspace, interpreter)
				if err == nil && relative != ".." && !strings.HasPrefix(relative, "../") {
					return ToolSelection{}, refuse("select a stable absolute interpreter outside project workspaces, or select an external interpreter as --check-tool with the committed relative script as --check-arg", "project runner selects workspace-local interpreter %q; retaining the runner cannot preserve that interpreter after its room is retired", interpreter)
				}
			}
		}
	}
	if err := p.verify(copy); err != nil {
		return ToolSelection{}, err
	}
	copy.prepared = p
	*request = copy
	return p.preview(), nil
}

// Only standalone argv paths are normalized. Shell programs and environment
// assignment values are trusted command text, not a language parsed by setup.
func committedCheckArgs(request Request) ([]string, error) {
	args := append([]string{}, request.CheckArgs...)
	executed, _, err := kukupolicy.CheckCommand(append([]string{request.CheckTool}, args...), []string{})
	if err != nil {
		_, err = checkExecutable(request.CheckTool, args)
		return nil, err
	}

	start := len(args) - len(executed) + 1
	program := kukupolicy.ShellProgramArgument(executed)
	for i := start; i < len(args); i++ {
		if program >= 0 && i == start+program-1 {
			continue
		}
		arg := args[i]
		if !filepath.IsAbs(arg) {
			continue
		}
		if filepath.Clean(arg) != arg {
			return nil, refuse("select a canonical committed repository path, or give its ./repository-relative spelling", "CHECK_ARGUMENT_OUTSIDE_COMMITTED_TREE: non-canonical absolute argument %q", arg)
		}
		matched := false
		for _, root := range []string{request.CheckWorkspace, request.Repository} {
			if root == "" {
				continue
			}
			relative, err := filepath.Rel(root, arg)
			if err == nil && relative != ".." && !strings.HasPrefix(relative, "../") {
				args[i], matched = "./"+relative, true
				break
			}
		}
		if !matched {
			return nil, refuse("place the script or input in the committed repository and select its ./repository-relative path; only the measured executable may use an external absolute source path", "CHECK_ARGUMENT_OUTSIDE_COMMITTED_TREE: absolute argument %q is outside the repository and invoking workspace", arg)
		}
	}
	if err := kukupolicy.ValidateCommittedCheckArgv(append([]string{request.CheckTool}, args...)); err != nil {
		var policy *kukupolicy.Error
		if errors.As(err, &policy) {
			return nil, &Refusal{Cause: err, remedy: policy.Fix}
		}
		return nil, err
	}
	return args, nil
}

func (p *preparedTools) verify(request Request) error {
	s := p.selection
	if request.JJ != s.JJ.Path || request.Git != s.Git.Path || request.CheckTool != s.CheckTool.Path || !slices.Equal(request.CheckArgs, p.args) {
		return errors.New("prepared tool selection changed after preview")
	}
	check, err := checkExecutable(request.CheckTool, request.CheckArgs)
	if err != nil || check != s.CheckExecutable.Path {
		return errors.New("prepared check selection changed after preview")
	}
	_, interpreter, code := qualification.AdviceCommand([]string{check})
	if code != "" || s.CheckInterpreter == nil && interpreter != "" || s.CheckInterpreter != nil && interpreter != s.CheckInterpreter.Path {
		return errors.New("prepared check interpreter changed after preview")
	}
	tools := []settings.Tool{s.JJ, s.Git, s.CheckTool, s.CheckExecutable}
	if s.CheckInterpreter != nil {
		tools = append(tools, *s.CheckInterpreter)
	}
	for _, tool := range tools {
		raw, err := sourceExecutable(tool.Path)
		if err != nil || state.Digest(raw) != tool.SHA256 {
			return fmt.Errorf("prepared tool changed after preview: %s", tool.Path)
		}
	}
	return nil
}

// afterWrites marks a refusal that arrived when setup had already written its
// tool copies and the repository alias, and says so in the remedy.
type afterWrites struct{ error }

func (e *afterWrites) Unwrap() error { return e.error }
func (e *afterWrites) Remedy() string {
	remedy := "resolve the named condition and run init again"
	var known interface{ Remedy() string }
	if errors.As(e.error, &known) && known.Remedy() != "" {
		remedy = known.Remedy()
	}
	return remedy + ". This refusal came after init had written the retained tool copies and custody directories under --home and the repository's trunk() alias; they stay in place, change nothing by themselves and are reused by the next init"
}

// Refusal is a setup refusal whose way out is known.
type Refusal struct {
	Cause  error
	remedy string
}

func (e *Refusal) Error() string  { return e.Cause.Error() }
func (e *Refusal) Unwrap() error  { return e.Cause }
func (e *Refusal) Remedy() string { return e.remedy }

func refuse(remedy, format string, args ...any) error {
	return &Refusal{Cause: fmt.Errorf(format, args...), remedy: remedy}
}

// checkExecutable resolves the file a landing will measure for this check: the
// executable that actually runs, which is not --check-tool itself when that is
// an env wrapper. It also refuses, with the route around it, a script whose
// interpreter line the check runner would refuse on every landing.
func checkExecutable(tool string, args []string) (string, error) {
	executed, _, err := kukupolicy.CheckCommand(append([]string{tool}, args...), []string{})
	if err != nil {
		return "", &Refusal{Cause: err, remedy: "after --check-tool /usr/bin/env give only NAME=value assignments and then the absolute, resolved path of the check executable, each as its own --check-arg; HOME, PATH, TMPDIR and loader variables cannot be assigned"}
	}
	if _, _, code := qualification.AdviceCommand(executed); code != "" {
		script := strconv.Quote(executed[0])
		switch code {
		case "INTERPRETER_UNPINNED":
			return "", refuse("pass the resolved interpreter as --check-tool and the committed script's ./repository-relative path as the first --check-arg. For an installed launcher, commit scripts/land-check.sh with #!/bin/sh on line one and your command (e.g. exec npm test) on line two. Use --check-tool /bin/sh --check-arg ./scripts/land-check.sh. Kuku pins the shell. You supply the nested tools and dependencies in the clean check environment", "INTERPRETER_UNPINNED: check script %s selects its interpreter through env, so the interpreter would be whatever PATH finds; every landing refuses that", script)
		case "INTERPRETER_INVALID", "INTERPRETER_UNAVAILABLE":
			return "", refuse("give the script one stable absolute interpreter path with at most one argument, naming an existing binary that is not itself a script; or pass that interpreter as --check-tool and the committed script's ./repository-relative path as the first --check-arg", "%s: the interpreter line of check script %s is not one a landing can measure and run", code, script)
		}
		return "", refuse("select an existing, readable executable by its absolute resolved path", "%s: check executable %s cannot be opened as a landing will open it", code, script)
	}
	return executed[0], nil
}

type Result struct {
	Schema           string          `json:"schema"`
	Authority        bool            `json:"authority"`
	Activated        bool            `json:"activated"`
	Profile          state.Reference `json:"profile"`
	ProfileReference string          `json:"profile_reference"`
	JJ               settings.Tool   `json:"jj"`
	CheckTool        settings.Tool   `json:"check_tool"`
	Main             string          `json:"-"`
	JJVersion        string          `json:"-"`
}

func canonical(path string) bool {
	return path != "/" && utf8.ValidString(path) && filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.ContainsAny(path, "\x00\r\n")
}

// PrivateEnvironment returns the execution path and private settings environment
// used by setup. An empty check path selects only the system tool directories.
func PrivateEnvironment(home, checkPath string) (string, []string) {
	path := filepath.Dir(checkPath) + ":/usr/bin:/bin"

	if checkPath == "" || filepath.Dir(checkPath) == "/usr/bin" || filepath.Dir(checkPath) == "/bin" {
		path = "/usr/bin:/bin"
	}
	return path, []string{"PATH=" + path, "HOME=" + home, "LC_ALL=C", "TZ=UTC"}
}

// ProjectRunner identifies a static runner selected inside the invoking room.
func ProjectRunner(request Request, selected ToolSelection) bool {
	if request.ProjectCheck {
		return true
	}
	for _, workspace := range []string{request.CheckWorkspace, request.Repository} {
		if workspace == "" {
			continue
		}
		relative, err := filepath.Rel(workspace, selected.CheckExecutable.Path)
		if err == nil && relative != ".." && !strings.HasPrefix(relative, "../") {
			return true
		}
	}
	return false
}

// CheckExecutionPath never searches a retired room for a retained runner's
// child tools. It keeps the existing system fallback and no ambient PATH.
func CheckExecutionPath(request Request, selected ToolSelection) string {
	checkPath := selected.CheckExecutable.Path
	if request.RetainedCheck || ProjectRunner(request, selected) {
		checkPath = ""
	}
	path, _ := PrivateEnvironment(request.Home, checkPath)
	return path
}

func sourceExecutable(path string) ([]byte, error) {
	if !canonical(path) {
		return nil, errors.New("select canonical absolute tool paths")
	}
	root, _, err := state.OpenReadRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	name := filepath.Base(path)
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0111 == 0 || before.Size() < 1 || before.Size() > 256<<20 {
		return nil, errors.New("selected tool must be one regular executable up to 256 MiB; resolve symlinks explicitly")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, errors.New("selected tool was replaced before retention")
	}
	raw, err := io.ReadAll(io.LimitReader(f, (256<<20)+1))
	after, afterErr := f.Stat()
	named, namedErr := root.Lstat(name)
	if err != nil || afterErr != nil || namedErr != nil || len(raw) != int(before.Size()) || !os.SameFile(before, after) || !os.SameFile(before, named) || before.Size() != after.Size() || before.Mode() != after.Mode() || !before.ModTime().Equal(after.ModTime()) {
		return nil, errors.New("selected tool bytes changed during retention")
	}
	return raw, nil
}

func repositoryRoots(repository, home, key string) settings.Roots {
	base := filepath.Join(home, ".local/state/kukunochi", key)
	return settings.Roots{Repository: repository, Receipts: filepath.Join(base, "receipts"), State: filepath.Join(base, "state"), Plans: filepath.Join(base, "state/plans"), Workspaces: filepath.Join(home, ".local/share/kukunochi", key, "workspaces"), Install: filepath.Join(home, ".local/lib/kukunochi", key), Boughs: filepath.Join(base, "boughs")}
}

func retainedSetupHistory(roots settings.Roots) (bool, error) {
	for _, path := range []string{roots.Receipts, filepath.Join(roots.State, "profiles"), roots.Boughs} {
		root, _, err := state.OpenReadRoot(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		directory, err := root.Open(".")
		if err != nil {
			return false, errors.Join(err, root.Close())
		}
		names, readErr := directory.Readdirnames(-1)
		if err := errors.Join(readErr, directory.Close(), root.Close()); err != nil {
			return false, err
		}
		for _, name := range names {
			if path != roots.Receipts || name != ".generation.lock" {
				return true, nil
			}
		}
	}
	return false, nil
}

// setupRoots retains a valid path-era history in place, but never adopts its
// baseline or receipts when a different physical repository reuses that path.
func setupRoots(repository, home string, identity settings.RepositoryIdentity) (settings.Roots, error) {
	raw, err := state.Encode(identity)
	if err != nil {
		return settings.Roots{}, err
	}
	roots := repositoryRoots(repository, home, state.Digest([]byte(repository+"\x00"+state.Digest(raw))))
	if _, err := os.Lstat(filepath.Join(roots.State, "current-profile")); err == nil {
		if _, err := kukustate.ReadCurrentProfile(roots.State); err != nil {
			return settings.Roots{}, fmt.Errorf("existing init baseline is unreadable; restore its retained immutable profile before retrying init: %w", err)
		}
		return roots, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return settings.Roots{}, err
	}
	if retained, err := retainedSetupHistory(roots); err != nil || retained {
		return settings.Roots{}, errors.Join(errors.New("retained setup history has no readable current-profile baseline; restore that private note and its immutable profile before retrying init; no history was reset"), err)
	}
	legacy := repositoryRoots(repository, home, state.Digest([]byte(repository))[:16])
	previous, err := kukustate.ReadCurrentProfile(legacy.State)
	if errors.Is(err, os.ErrNotExist) {

		if _, noteErr := os.Lstat(filepath.Join(legacy.State, "current-profile")); errors.Is(noteErr, os.ErrNotExist) {
			if retained, err := retainedSetupHistory(legacy); err != nil || retained {
				return settings.Roots{}, errors.Join(errors.New("legacy retained history has no readable current-profile baseline; restore that private note and its immutable profile before retrying init; no history was reset"), err)
			}
			return roots, nil
		}
	}
	if err != nil {
		return settings.Roots{}, fmt.Errorf("legacy setup history is unreadable; restore its private profile before retrying init: %w", err)
	}
	ref, err := state.ParseReference(previous.ProfileReference)
	if err != nil {
		return settings.Roots{}, err
	}
	configuration, err := settings.Load(ref)
	if err != nil {
		return settings.Roots{}, err
	}
	d := configuration.View()
	if d.RepositoryIdentity == nil {
		return settings.Roots{}, errors.New("legacy setup history has no physical repository binding; retain it and use its explicit --profile recovery flow before initializing again")
	}
	if d.Roots.Repository == repository && d.ConfigHome == home && *d.RepositoryIdentity == identity {
		if d.Roots != legacy {
			return settings.Roots{}, errors.New("legacy setup roots differ from their retained profile; preserve history and inspect the explicit --profile")
		}
		return legacy, nil
	}
	return roots, nil
}

// ExistingProfile finds retained setup without creating directories. Anchored
// home recovery uses it so a missing binding cannot reset a lost history.
func ExistingProfile(repository, home string) (kukustate.CurrentProfile, error) {
	identity, err := settings.CaptureRepositoryIdentity(repository)
	if err != nil {
		return kukustate.CurrentProfile{}, err
	}
	roots, err := setupRoots(repository, home, identity)
	if err != nil {
		return kukustate.CurrentProfile{}, err
	}
	current, err := kukustate.ReadCurrentProfile(roots.State)
	if err != nil {
		return current, err
	}
	ref, err := state.ParseReference(current.ProfileReference)
	if err != nil {
		return current, err
	}
	configuration, err := settings.Load(ref)
	if err != nil {
		return current, err
	}
	d := configuration.View()
	if d.ConfigHome != home || d.RepositoryIdentity == nil || *d.RepositoryIdentity != identity {
		return current, errors.New("retained setup belongs to another physical repository or execution home")
	}
	return current, settings.VerifyConfigHome(d)
}

func primaryLine(request Request) string {
	if request.PrimaryLine == "" {
		return "main"
	}
	return request.PrimaryLine
}

// Run derives one complete immutable protected-line profile from explicitly
// selected tools. The only repository configuration write is its literal
// trunk() alias.
func Run(ctx context.Context, request Request) (result Result, err error) {
	result.Schema = "kuku.init-result.v1"
	primary := primaryLine(request)
	if err := (linepolicy.Lines{Primary: primary, BoughPrefix: "bough/"}).Validate(); err != nil {
		return result, fmt.Errorf("invalid primary line %q: %w", primary, err)
	}
	if request.Admit == nil || request.AdmitHome == nil {
		return result, errors.New("init requires the landing admission it must satisfy")
	}
	if ctx == nil || !canonical(request.Repository) || !canonical(request.Home) || profile.IsReservedRepository(request.Repository) || len(request.CheckArgs) > 255 {
		return result, errors.New("init requires canonical non-reserved repository/home paths and at most 255 check arguments")
	}
	for _, argument := range request.CheckArgs {
		if !utf8.ValidString(argument) || strings.ContainsRune(argument, 0) || len(argument) > 1<<20 {
			return result, errors.New("check arguments must be bounded UTF-8 without NUL")
		}
	}
	if _, err := PrepareTools(&request); err != nil {
		return result, err
	}
	identity, err := settings.CaptureRepositoryIdentity(request.Repository)
	if err != nil {
		return result, err
	}
	homeIdentity, err := settings.CaptureConfigHomeIdentity(request.Home)
	if err != nil {
		return result, err
	}
	jjBytes := request.prepared.jjBytes
	checkPath := request.prepared.selection.CheckExecutable.Path
	d, err := settings.WildDefaults(request.Repository, request.Home)
	if err != nil {
		return result, err
	}
	d.Schema = settings.PortableSchema
	d.RequireLocalHistory = true
	d.ProtectedLines = &settings.ProtectedLines{Primary: primary, BoughPrefix: "bough/"}
	d.ConfigHome, d.ConfigHomeIdentity = request.Home, &homeIdentity
	if runtime.GOOS == "linux" {
		d.LeafObserver = settings.SameUIDProcObserver
	}

	d.Roots, err = setupRoots(request.Repository, request.Home, identity)
	if err != nil {

		identityRaw, encodeErr := state.Encode(identity)
		if encodeErr == nil {
			d.Roots = repositoryRoots(request.Repository, request.Home, state.Digest([]byte(request.Repository+"\x00"+state.Digest(identityRaw))))
			d.RepositoryIdentity, d.Stones = &identity, settings.StonesOff
			if retained, holdErr := publicSetupPreflight(d, identity); holdErr != nil {
				return retained, holdErr
			}
		}
		return result, err
	}
	d.RepositoryIdentity = &identity
	d.Stones = settings.StonesOff
	if retained, heldErr := publicSetupPreflight(d, identity); heldErr != nil {
		return retained, heldErr
	}
	path := CheckExecutionPath(request, request.prepared.selection)
	environment := []string{"PATH=" + path, "HOME=" + request.Home, "LC_ALL=C", "TZ=UTC"}

	if err := request.AdmitHome(environment); err != nil {
		return result, err
	}
	for _, directory := range []string{d.Roots.Receipts, d.Roots.State, d.Roots.Plans, d.Roots.Workspaces, d.Roots.Install, d.Roots.Boughs} {
		if err := settings.EnsurePrivateRoot(directory, []string{request.Repository}); err != nil {
			return result, err
		}
	}
	guard, err := receipt.OpenStore(d.Roots.Receipts)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, guard.Close()) }()
	unlock, err := guard.Acquire(ctx)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, unlock()) }()
	scan := func() error {
		snapshot, err := guard.Snapshot()
		if err != nil {
			return err
		}
		report := receipt.ValidateSnapshot(snapshot, receipt.ValidationPolicy{ReceiptRoot: d.Roots.Receipts, RepositoryRoot: request.Repository, PrimaryReference: primary})
		if report.PairState != receipt.PairClear && report.PairState != receipt.PairNoLocalEvidence {
			return errors.New("retained receipt history is held; init cannot reconfigure an unknown protected-line effect")
		}
		return guard.Recheck()
	}
	if err := scan(); err != nil {
		return result, err
	}
	toolsRoot := filepath.Join(d.Roots.Install, "tools")
	if err := settings.EnsurePrivateRoot(toolsRoot, []string{request.Repository, d.Roots.Receipts}); err != nil {
		return result, err
	}
	tools, err := state.OpenExistingWriter(toolsRoot, []string{request.Repository, d.Roots.Receipts})
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, tools.Close()) }()
	jjSHA := state.Digest(jjBytes)
	jjName := "jj-" + jjSHA
	if err := tools.PublishExecutableContent(jjName, jjBytes); err != nil {
		return result, err
	}
	retained := filepath.Join(toolsRoot, jjName)
	probe := func() (helpers.ProcessResult, string, bool) {
		version := helpers.RunProcess(ctx, helpers.ProcessSpec{Path: retained, Args: []string{"--version"}, Dir: request.Repository, Env: environment, OutputLimit: 4096})
		text := strings.TrimSpace(string(version.Stdout))
		return version, text, version.Err == nil && version.Exit == 0 && strings.HasPrefix(text, "jj ") && !strings.ContainsAny(text, "\x00\r\n") && len(text) <= 128
	}
	version, text, reported := probe()
	if reported && len(version.Stderr) != 0 {

		version, text, reported = probe()
	}
	if !reported || len(version.Stderr) != 0 {
		said := string(jj.BoundedDiagnostic(version.Stderr))
		if said == "" {
			said = "nothing on stderr"
		}
		return result, refuse("select with --jj the resolved path of a working Jujutsu executable; this release was qualified with jj 0.45.1 only. If Jujutsu reports a problem with its configuration, pass as --home a directory of its own holding only .config/jj/config.toml with user.name and user.email", "retained JJ did not report one supported version line; it exited %d and wrote: %s", version.Exit, said)
	}
	node, err := os.Hostname()
	if err != nil {
		return result, err
	}
	record := settings.LocalJJReceipt{Schema: settings.LocalJJReceiptSchema, Kind: "jj", Node: node, SourcePath: request.JJ, Binary: settings.Tool{Path: retained, SHA256: jjSHA}, Version: text, UpstreamVerification: "not-performed"}
	raw, err := state.Encode(record)
	if err != nil {
		return result, err
	}
	receiptSHA := state.Digest(raw)
	if err := tools.PublishContent(receiptSHA+".json", raw); err != nil {
		return result, err
	}
	receipt := state.Reference{Path: filepath.Join(toolsRoot, receiptSHA+".json"), SHA256: receiptSHA}
	d.JJ = settings.RetainedJJ{Binary: retained, BinarySHA256: jjSHA, Version: text, Provenance: settings.LocalBytePin, LocalReceipt: &receipt}
	checkSHA := request.prepared.selection.CheckExecutable.SHA256
	argv := append([]string{request.CheckTool}, request.CheckArgs...)
	if ProjectRunner(request, request.prepared.selection) {

		checkName := "check-" + checkSHA
		if err := tools.PublishExecutableContent(checkName, request.prepared.checkBytes); err != nil {
			return result, err
		}
		retainedCheck := filepath.Join(toolsRoot, checkName)
		if argv[0] == "/usr/bin/env" || argv[0] == "/bin/env" {
			for i := 1; i < len(argv); i++ {
				if !strings.Contains(argv[i], "=") {
					argv[i] = retainedCheck
					break
				}
			}
		} else {
			argv[0] = retainedCheck
		}
	}
	d.Qualification = plan.Profile{FullCheckSet: "full", CheckSets: []plan.CheckSet{{Name: "full", Execution: "local-static", Checks: []plan.Check{{ID: "local-check", SHA256: checkSHA, Argv: argv}}}}, Classes: []plan.PathClass{}, Qualification: &plan.QualificationPolicy{Local: true, OutputCapBytes: 262144}, MaxStackDepth: 8, QualificationConcurrency: 1, TrainAllocatorRoot: d.AllocatorRoot(), ExecutionPath: &path}
	if interpreter := request.prepared.selection.CheckInterpreter; interpreter != nil {
		d.CheckInterpreters = map[string]settings.Tool{"local-check": *interpreter}
	}
	if request.GreenReuse {
		d.Qualification.Qualification.GreenReuse = plan.GreenReuseExactContentV1
	}
	if request.Isolation != nil {
		if err := request.Isolation.Validate(false); err != nil {
			return result, err
		}
		d.Qualification.Qualification.Isolation = request.Isolation.Clone()
	}
	if request.CheckUser != nil {
		if err := request.CheckUser.Validate(false); err != nil {
			return result, err
		}
		d.Qualification.Qualification.CheckUser = request.CheckUser.Clone()
	}
	if request.JJGuardProfile != nil {
		if request.JJGuardProfile.Git != nil {
			return result, errors.New("portable jj_guards profile must not carry a Git executable pin")
		}
		if err := request.JJGuardProfile.Validate(); err != nil {
			return result, err
		}
		d.JJGuards = request.JJGuardProfile.Clone()
	} else if request.JJGuards {
		d.JJGuards = settings.AllJJGuards()
	}
	if request.DirectMode != "" {
		if d.JJGuards == nil {
			d.JJGuards = &settings.JJGuards{}
		}
		d.JJGuards.DirectMode = request.DirectMode
	}
	if request.Git != "" {
		if d.JJGuards == nil {
			d.JJGuards = &settings.JJGuards{}
		}
		if source, openErr := os.Open(request.Git); openErr == nil {
			sealed := sysport.OnSealedSystemVolume(source)
			_ = source.Close()
			if sealed {
				return result, errors.New("the Git executable is a system launcher that this system will not run as a private copy; pass the real Git instead (on macOS: the path printed by `xcrun -f git`)")
			}
		}
		raw := request.prepared.gitBytes
		sha := state.Digest(raw)
		gitRoot := filepath.Join(toolsRoot, "git-"+sha)
		if err := settings.EnsurePrivateRoot(gitRoot, []string{request.Repository, d.Roots.Receipts}); err != nil {
			return result, err
		}
		gitStore, err := state.OpenExistingWriter(gitRoot, []string{request.Repository, d.Roots.Receipts})
		if err != nil {
			return result, err
		}

		publishErr := gitStore.PublishExecutableContent("git", raw)
		if err := errors.Join(publishErr, gitStore.Close()); err != nil {
			return result, err
		}
		d.JJGuards.Git = &settings.Tool{Path: filepath.Join(gitRoot, "git"), SHA256: sha}
	}
	configuration, err := settings.New(d)
	if err != nil {
		return result, err
	}
	if err := settings.VerifyLocalToolchain(configuration); err != nil {
		return result, err
	}
	reader := jj.Reader{Executable: retained, Dir: request.Repository, Env: environment}
	op, err := reader.CaptureOperation(ctx, request.Repository)
	if err != nil {
		return result, err
	}
	inspectPrimary := fmt.Sprintf("at the colocated root run 'jj --ignore-working-copy bookmark list --all-remotes %s' and 'git rev-parse --verify refs/heads/%s'. ", primary, primary)
	resolve := func(expression, name string) (string, error) {
		raw, diagnostics, err := reader.QueryWithDiagnostics(ctx, request.Repository, op, "log", "--no-graph", "-r", expression, "-T", `commit_id ++ "\n"`)
		value := strings.TrimSuffix(string(raw), "\n")
		if err != nil || len(diagnostics) != 0 || (len(raw) != 0 && !state.Hex(value, 40)) {
			return "", refuse(inspectPrimary+"Resolve any JJ diagnostics or bookmark conflicts before retrying init", "init could not verify a single commit for %s", name)
		}
		return value, nil
	}
	primaryExpr := fmt.Sprintf(`bookmarks(exact:%q)`, primary)
	gitExpr := fmt.Sprintf(`remote_bookmarks(exact:%q, exact:"git")`, primary)
	main, err := resolve(primaryExpr, "local "+primary)
	if err != nil {
		return result, err
	}
	if main == "" {
		return result, refuse(inspectPrimary+fmt.Sprintf("Only if %s is absent in both, choose a finished commit and run 'jj bookmark create %s -r <commit-id>'. Confirm both tips agree before retrying init", primary, primary), "init requires an existing local %s bookmark", primary)
	}
	git, err := resolve(gitExpr, primary+"@git")
	if err != nil {
		return result, err
	}
	if git == "" {
		return result, refuse(inspectPrimary+fmt.Sprintf("Check the Git branch and JJ projection before retrying init. Preserve the existing local %s", primary), "local %s exists but %s@git is missing", primary, primary)
	}
	if main != git {
		comparePrimary := fmt.Sprintf("To see commits unique to either tip, run jj --ignore-working-copy log -r '(%s@git..%s) | (%s..%s@git)'. ", primary, primary, primary, primary)
		advancePrimary := fmt.Sprintf("Preserve both tips. Choose a commit that contains both histories. If %s is behind it, run 'jj bookmark set %s -r <commit-id>' from the clean colocated root. ", primary, primary)
		return result, refuse(inspectPrimary+comparePrimary+advancePrimary+fmt.Sprintf("Retry kuku init once %s, %s@git and the Git branch agree", primary, primary), "%s and %s@git differ (%s %s, %s@git %s)", primary, primary, primary, main, primary, git)
	}
	if err := settings.VerifyRepositoryIdentity(request.Repository, identity); err != nil {
		return result, err
	}
	if err := scan(); err != nil {
		return result, err
	}
	if err := settings.VerifyConfigHome(d); err != nil {
		return result, err
	}
	lockFile, err := guard.HeldFile()
	if err != nil {
		return result, err
	}
	configured := helpers.RunProcess(ctx, helpers.ProcessSpec{Path: retained, Args: []string{"-R", request.Repository, "--ignore-working-copy", "config", "set", "--repo", `revset-aliases."trunk()"`, trunkAliasValue(primary)}, Dir: request.Repository, Env: environment, ExtraFiles: []*os.File{lockFile}, OutputLimit: 4096})
	if configured.Err != nil || configured.Exit != 0 {
		return result, aliasOutcomeUnknown(request.Repository, primary)
	}
	if err := settings.VerifyRepositoryIdentity(request.Repository, identity); err != nil {
		return result, err
	}
	if err := settings.VerifyLocalToolchain(configuration); err != nil {
		return result, err
	}
	if err := confirmPrimaryAlias(ctx, retained, request.Repository, primary, environment, lockFile); err != nil {
		return result, err
	}
	checkAfter, err := sourceExecutable(checkPath)
	if err != nil || state.Digest(checkAfter) != checkSHA {
		return result, errors.New("selected check executable changed before the settings generation was frozen")
	}

	if err := request.Admit(ctx, configuration); err != nil {
		return result, &afterWrites{err}
	}
	if err := VerifyTools(request); err != nil {
		return result, err
	}
	profileRef, err := settings.Freeze(configuration, filepath.Join(d.Roots.State, "profiles"))
	if err != nil {
		return result, err
	}
	result.Profile, result.ProfileReference = profileRef, profileRef.Path+"@"+profileRef.SHA256
	initMain, initOperation := main, op
	hadCurrentProfile := false
	var currentBaseline kukustate.CurrentProfile
	if previous, readErr := kukustate.ReadCurrentProfile(d.Roots.State); readErr == nil {
		hadCurrentProfile = true
		currentBaseline = previous
		ref, parseErr := state.ParseReference(previous.ProfileReference)
		if parseErr != nil {
			return result, parseErr
		}
		prior, loadErr := settings.Load(ref)
		if loadErr != nil || prior.View().RepositoryIdentity == nil || *prior.View().RepositoryIdentity != identity || prior.View().ConfigHome != request.Home || settings.VerifyConfigHome(prior.View()) != nil {
			return result, errors.New("existing init baseline does not bind this physical repository and execution home; preserve its private history instead of resetting it")
		}
		initMain, initOperation = previous.InitMain, previous.InitOperation
	} else {
		_, noteErr := os.Lstat(filepath.Join(d.Roots.State, "current-profile"))
		if !errors.Is(readErr, os.ErrNotExist) || !errors.Is(noteErr, os.ErrNotExist) {
			return result, fmt.Errorf("existing init baseline is unreadable; restore its retained immutable profile: %w", readErr)
		}
		if publicMetadataPresent(d.Roots) {
			if retained, holdErr := publicSetupPreflight(d, identity); holdErr != nil {
				return retained, holdErr
			}
			return result, publicHold(filepath.Join(d.Roots.State, "current-profile"), "CURRENT_PROFILE_CHANGED", false, nil)
		}
	}
	result.JJ, result.CheckTool = record.Binary, settings.Tool{Path: checkPath, SHA256: checkSHA}
	result.Main, result.JJVersion = main, text
	publicServices := standardPublicBoughServices()
	if request.publicBough != nil {
		publicServices = *request.publicBough
	}
	publicSetup, publicErr := preparePublicSetup(ctx, d, identity, result, initMain, initOperation, hadCurrentProfile, publicServices)
	// This second observation is under the existing setup guard. It closes
	// removal during Admit/prepare without reconstructing a retained baseline.
	var baselineErr error
	if hadCurrentProfile {
		latest, readErr := kukustate.ReadCurrentProfile(d.Roots.State)
		if readErr != nil || latest.ProfileReference != currentBaseline.ProfileReference || latest.InitMain != currentBaseline.InitMain || latest.InitOperation != currentBaseline.InitOperation {
			baselineErr = errors.Join(errors.New("current-profile changed before publication"), readErr)
		}
	} else if publicSetup != nil && !publicSetup.created {
		baselineErr = errors.New("retained attempt has no current-profile")
	}
	if baselineErr != nil {
		if publicSetup != nil {
			baselineErr = errors.Join(baselineErr, publicSetup.journal.close())
		}
		if retained, holdErr := publicSetupPreflight(d, identity); holdErr != nil {
			return retained, errors.Join(holdErr, baselineErr)
		}
		return result, publicHold(filepath.Join(d.Roots.State, "current-profile"), "CURRENT_PROFILE_CHANGED", false, baselineErr)
	}
	selection := request.prepared.preview()
	if err := kukustate.WriteCurrentProfileTools(d.Roots.State, result.ProfileReference, initMain, initOperation, &selection); err != nil {
		if publicSetup != nil {
			_ = publicSetup.journal.close()
		}
		return result, fmt.Errorf("profile was frozen at %s but current-profile could not be saved: %w", result.ProfileReference, err)
	}
	if publicErr != nil {
		return result, publicErr
	}
	if err := publicSetup.finish(ctx, d, guard); err != nil {
		return result, err
	}
	return result, nil
}

func aliasOutcomeUnknown(repository, primary string) error {
	return fmt.Errorf("%s alias write outcome may be unknown; inspect revset-aliases.\"trunk()\" in %s before rerunning init; no reset or replay was attempted", primary, repository)
}

func trunkAliasValue(primary string) string {
	if primary == "trunk" {
		return "trunk"
	}
	return fmt.Sprintf(`bookmarks(exact:%q)`, primary)
}

func confirmMainAlias(ctx context.Context, binary, repository string, environment []string, generation *os.File) error {
	return confirmPrimaryAlias(ctx, binary, repository, "main", environment, generation)
}

func confirmPrimaryAlias(ctx context.Context, binary, repository, primary string, environment []string, generation *os.File) error {
	want := trunkAliasValue(primary) + "\n"
	readback := helpers.RunProcess(ctx, helpers.ProcessSpec{Path: binary, Args: []string{"-R", repository, "--ignore-working-copy", "config", "get", `revset-aliases."trunk()"`}, Dir: repository, Env: environment, ExtraFiles: []*os.File{generation}, OutputLimit: 4096})
	if readback.Err != nil || readback.Exit != 0 || len(readback.Stderr) != 0 || string(readback.Stdout) != want {
		return aliasOutcomeUnknown(repository, primary)
	}
	return nil
}
