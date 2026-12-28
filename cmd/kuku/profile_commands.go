package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/kukucheck"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukupolicy"
	"github.com/prismyard/kukunochi/internal/kukuproject"
	"github.com/prismyard/kukunochi/internal/land"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

type landAdapter func(context.Context, string, string, string, string, []string, bool, guardruntime.Streams) int
type rollbackAdapter func(context.Context, string, string, string, string, []string, bool, guardruntime.Streams) int
type boughAdapter func(context.Context, string, []string, io.Writer, io.Writer) int

// Installation adapters are linked by source, never selected by environment.
var installedLandAdapter landAdapter
var installedRollbackAdapter rollbackAdapter
var installedBoughAdapter boughAdapter

// --wait alone does not consume the following commit or revision name.
func localLandWait(arg string) (time.Duration, bool) {
	if arg == "--wait" {
		return 30 * time.Second, true
	}
	raw, ok := strings.CutPrefix(arg, "--wait=")
	if !ok || len(raw) > 32 {
		return 0, false
	}
	bound, err := time.ParseDuration(raw)
	return bound, err == nil && bound > 0 && bound <= land.MaxLocalLandWait
}

func runProfileCommand(ctx context.Context, args []string, out, diag io.Writer) int {
	isRollback := args[0] == "rollback"
	isQualify := args[0] == "qualify"
	args = args[1:]
	var reference, candidate, expected, actor, restore string
	var checks []string
	json := false
	seen := map[string]bool{}
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if arg == "--wait" || strings.HasPrefix(arg, "--wait=") {
			bound, ok := localLandWait(arg)
			if !ok || isRollback || isQualify || seen["--wait"] {
				return usageRefusal(diag, "invalid or repeated --wait", "use --wait (30s) or --wait=DURATION once with local land, for a positive duration up to 5m")
			}
			seen["--wait"] = true
			ctx = land.WithLocalLandWait(ctx, bound)
			continue
		}
		if arg == "--json" {
			if json {
				return usageRefusal(diag, "duplicate --json", "supply each singleton option once")
			}
			json = true
			continue
		}
		switch arg {
		case "--profile", "--expected", "--actor", "--review-approval", "--check", "--to", "--compare-check":
			if len(args) == 0 || (arg == "--to" && !isRollback) || (arg == "--review-approval" && isQualify) {
				return usageRefusal(diag, "invalid or incomplete profile command option: "+arg, "run kuku --help")
			}
			value := args[0]
			args = args[1:]
			if arg != "--check" && seen[arg] {
				return usageRefusal(diag, "duplicate option: "+arg, "supply each singleton option once")
			}
			seen[arg] = true
			switch arg {
			case "--profile":
				reference = value
			case "--expected":
				expected = value
			case "--actor":
				actor = value
			case "--review-approval":
				if !kukulocal.ValidReviewApproval(value) {
					return usageRefusal(diag, "invalid --review-approval value", "supply a bounded printable --review-approval <reviewer>:<ref> without control characters")
				}
				ctx = kukulocal.WithReviewApproval(ctx, value)
			case "--check":
				checks = append(checks, value)
			case "--compare-check":
				if isQualify || isRollback || !kukucheck.ValidIdentity(value) {
					return usageRefusal(diag, "invalid --compare-check", "use an exact CHECK_IDENTITY value TREE@SHA256 with local land")
				}
				ctx = kukulocal.WithCheckComparison(ctx, value)
			case "--to":
				restore = value
			}
		default:
			if isRollback || isQualify || candidate != "" || arg == "" || arg[0] == '-' {
				return usageRefusal(diag, "unexpected argument: "+arg, "supply one candidate or content identifier")
			}
			candidate = arg
		}
	}
	if candidate == "" && !isRollback {
		candidate = "@-"
	}
	if isQualify {
		candidate = ""
	}
	if isRollback && restore == "" {
		return usageRefusal(diag, "rollback needs --to GOOD", "name the tree to restore")
	}
	if reference == "" {
		var err error
		reference, err = projectReference(ctx, os.Stdin, initTerminal(os.Stdin), diag)
		if err != nil {
			var pErr *kukupolicy.Error
			if errors.As(err, &pErr) {
				return kukulocal.WriteResult(land.LocalResult{State: "REFUSED_BEFORE_MUTATION", Projection: "none", Candidate: candidate}, err, json, guardruntime.Streams{Stdout: out, Stderr: diag})
			}
			return writeRefusal(diag, "PROJECT_CONFIG_REFUSED", err, "run kuku init here or pass --profile FILE@SHA256")
		}
	}
	if _, err := state.ParseReference(reference); err != nil {
		return usageRefusal(diag, "invalid --profile: "+err.Error(), "use an immutable settings FILE@SHA256 reference")
	}
	if seen["--compare-check"] || seen["--wait"] {
		ref, _ := state.ParseReference(reference)
		configuration, err := settings.Load(ref)
		if err != nil || configuration.View().JJ.Provenance != settings.LocalBytePin {
			if seen["--wait"] {
				return usageRefusal(diag, "--wait requires a native local profile", "select the local profile or omit --wait")
			}
			return usageRefusal(diag, "--compare-check requires a native local profile", "select the local profile or omit the comparison")
		}
	}
	streams := guardruntime.Streams{Stdin: nil, Stdout: out, Stderr: diag}
	if !state.Hex(expected, 40) || !isRollback && !isQualify && !state.Hex(candidate, 40) || isRollback && !state.Hex(restore, 40) {
		ref, _ := state.ParseReference(reference)
		configuration, err := settings.Load(ref)
		if err != nil {
			fmt.Fprintf(diag, "kuku: PROFILE_REFUSED: %q\nfix: select a readable immutable --profile FILE@SHA256 or rerun kuku init\n", err.Error())
			return usageRefusal(diag, "immutable profile could not be read", "select the current project profile")
		}
		d := configuration.View()
		if expected == "" {
			expected = d.Lines().Primary
		}

		if d.JJ.Provenance == settings.LocalBytePin {
			names := []string{expected}
			if !isRollback && !isQualify {
				names = append(names, candidate)
			}
			if isRollback {
				names = append(names, restore)
			}
			values, err := resolveProfileNames(ctx, reference, d.Roots.Repository, names, diag)
			if err != nil {
				if kukulocal.ToolRemedy(err) != "" {
					return kukulocal.WriteResult(land.LocalResult{}, err, json, streams)
				}
				return writeRefusal(diag, "REVISION_REFUSED", errors.New(diagnosticError(err)), "check the candidate and primary line names with jj log or pass full 40-hex commit IDs")
			}
			expected = values[0]
			if !isRollback && !isQualify {
				candidate = values[1]
			}
			if isRollback {
				restore = values[1]
			}
		}
	}
	if isQualify {
		candidate = expected
	}
	var pinErr error
	if isRollback {
		_, pinErr = fmt.Fprintf(diag, "kuku: pinned restore=%s expected=%s\n", restore, expected)
	} else {
		_, pinErr = fmt.Fprintf(diag, "kuku: pinned candidate=%s expected=%s\n", candidate, expected)
	}
	if pinErr != nil {
		return reportWriteFailure(diag, pinErr)
	}
	if isQualify {
		return kukulocal.Qualify(ctx, reference, expected, actor, checks, json, streams)
	}
	if !state.Hex(expected, 40) || (!isRollback && !state.Hex(candidate, 40)) || (isRollback && !state.Hex(restore, 40)) {
		return usageRefusal(diag, "land and rollback need full lowercase commit IDs for --expected and candidate or --to", "inspect the selected protected line and pass exact 40-character commit IDs")
	}
	if isRollback && installedRollbackAdapter != nil || !isRollback && installedLandAdapter != nil {
		ref, _ := state.ParseReference(reference)
		cfg, err := settings.Load(ref)
		if err == nil && cfg.View().JJ.Provenance != settings.LocalBytePin {
			d := cfg.View()

			if d.Mode() != settings.LandingLocal || d.StonesMode() != settings.StonesOff {
				legacy, err := kukulocal.LegacyPrimary(cfg)
				if err != nil || !legacy || d.Policy != "house" {
					fmt.Fprintln(diag, "kuku: BOUGH_SCOPE_UNVERIFIED: installed mover requires serialized public scope admission\nfix: use a verified local profile or the serialized House route for this repository")
					return 1
				}
			}
			if isRollback {
				return installedRollbackAdapter(ctx, reference, expected, restore, actor, checks, json, streams)
			}
			return installedLandAdapter(ctx, reference, candidate, expected, actor, checks, json, streams)
		}
	}
	if isRollback {
		return kukulocal.Rollback(ctx, reference, expected, restore, actor, checks, json, streams)
	}
	return kukulocal.Land(ctx, reference, candidate, expected, actor, checks, json, streams)
}

var errNoCheckProject = errors.New("no configured project for check defaults")

// resolveProfileNames observes every symbolic input in one operation, using the
// same admitted project, caller workspace and post-read check for land, check and worksets.
func resolveProfileNames(ctx context.Context, reference, repository string, names []string, diag io.Writer) (result []string, resultErr error) {
	binding, err := kukulocal.Open(ctx, reference)
	if err != nil {
		return nil, err
	}
	defer func() { resultErr = errors.Join(resultErr, binding.Close()) }()
	cwd, err := os.Getwd()
	var workspace string
	if err == nil {
		_, workspace, err = kukulocal.CallerDirectory(cwd, repository)
	}
	if err != nil {
		return nil, err
	}
	if workspace == "" {
		workspace = repository
	}
	reader := binding.Reader
	reader.Dir = workspace
	operation, err := reader.CaptureOperation(ctx, workspace)
	if err != nil {
		return nil, err
	}
	resolved := make(map[string]string)
	for _, name := range names {
		if state.Hex(name, 40) {
			result = append(result, name)
			continue
		}
		value, ok := resolved[name]
		if !ok {
			raw, diagnostic, e := reader.QueryWithDiagnostics(ctx, workspace, operation, "log", "--no-graph", "-r", name, "-T", `commit_id ++ "\n"`)
			value = strings.TrimSuffix(string(raw), "\n")
			if e != nil || len(diagnostic) != 0 || !state.Hex(value, 40) {
				return nil, fmt.Errorf("revision %q must resolve to exactly one commit", name)
			}
			resolved[name] = value
			if _, e = fmt.Fprintf(diag, "kuku: resolved %q = %s\n", name, value); e != nil {
				return nil, e
			}
		}
		result = append(result, value)
	}
	if err := binding.Recheck(ctx); err != nil {
		return nil, err
	}
	return result, nil
}

// Fully explicit Git inputs never read project settings unless --profile
// is selected. A profile contributes machine bindings, never a new policy.
func inferCheckInputs(ctx context.Context, req *kukucheck.Request, reference string, diag io.Writer) error {
	explicit := reference != ""
	if !explicit {
		workspace, err := projectDirectory()
		if err != nil {
			return errors.Join(errNoCheckProject, err)
		}
		if _, err = os.Lstat(filepath.Join(workspace, kukuproject.Name)); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return errNoCheckProject
			}
			return err
		}
		reference, err = projectReference(ctx, os.Stdin, initTerminal(os.Stdin), diag)
		if err != nil {
			var pErr *kukupolicy.Error
			if errors.As(err, &pErr) {
				req.Refusal = pErr
				return nil
			}
			return err
		}
	}
	ref, err := state.ParseReference(reference)
	if err != nil {
		return err
	}
	configuration, err := settings.Load(ref)
	if err != nil {
		return err
	}
	d := configuration.View()
	if d.JJ.Provenance != settings.LocalBytePin || d.RepositoryIdentity == nil {
		return errors.New("project inference requires a repository-bound native local-byte-pin profile")
	}
	if err := settings.VerifyRepositoryIdentity(d.Roots.Repository, *d.RepositoryIdentity); err != nil {
		return err
	}
	req.ProfileGitDir = filepath.Join(d.Roots.Repository, ".git")
	if req.GitDir == "" {
		req.GitDir = req.ProfileGitDir
	}
	req.PATH, err = configuration.ExecutionPath()
	if err != nil {
		return err
	}

	if explicit || req.Policy == "" {
		req.Pins = map[string]kukucheck.ToolPin{}
		for _, set := range d.Qualification.CheckSets {
			for _, check := range set.Checks {
				argv, _, err := kukulocal.CheckCommand(check.Argv, nil)
				if err != nil {
					return err
				}
				interpreter := d.CheckInterpreters[check.ID]
				pin := kukucheck.ToolPin{SHA256: check.SHA256, InterpreterPath: interpreter.Path, InterpreterSHA256: interpreter.SHA256}
				if previous, ok := req.Pins[argv[0]]; ok && previous != pin {
					return errors.New("the profile selects conflicting check tool pins")
				}
				req.Pins[argv[0]] = pin
			}
		}
	}

	if req.Policy == "" {
		pp, err := buildProfilePolicy(d, reference, ref.SHA256)
		if err != nil {
			return err
		}
		req.ProfilePolicy = pp
	}
	var names []string
	if req.Base == "" {
		names = append(names, d.Lines().Primary)
	}
	if req.Commit == "" {
		names = append(names, "@-")
	}
	if len(names) > 0 || !explicit {
		values, e := resolveProfileNames(ctx, reference, d.Roots.Repository, names, diag)
		if e != nil {
			return e
		}
		i := 0
		if req.Base == "" {
			req.Base = values[i]
			i++
		}
		if req.Commit == "" {
			req.Commit = values[i]
		}
	}
	return nil
}

func buildProfilePolicy(d settings.DTO, profileRef, profileSHA256 string) (*kukucheck.ProfilePolicy, error) {
	selectedName := d.Qualification.FullCheckSet
	var checks []kukucheck.ProfileCheck
	for _, set := range d.Qualification.CheckSets {
		if set.Name != selectedName {
			continue
		}
		for _, check := range set.Checks {
			argv, envRows, err := kukulocal.CheckCommand(check.Argv, nil)
			if err != nil {
				return nil, err
			}
			env := kukupolicy.LocalLandEnvDefaults()
			for _, row := range envRows {
				key, value, ok := strings.Cut(row, "=")
				if !ok {
					return nil, errors.New("configured check environment entry is malformed")
				}
				env[key] = value
			}
			checks = append(checks, kukucheck.ProfileCheck{
				ID:      check.ID,
				Argv:    argv,
				Env:     env,
				ToolSHA: check.SHA256,
			})
		}
		break
	}
	if len(checks) == 0 {
		return nil, errors.New("the profile has no selected check set")
	}
	pp := &kukucheck.ProfilePolicy{
		Line:             d.Lines().Primary,
		ProfileSHA256:    profileSHA256,
		ProfileReference: profileRef,
		Checks:           checks,
		TimeoutSeconds:   kukupolicy.LocalLandTimeoutSeconds,
	}
	if q := d.Qualification.Qualification; q != nil {
		if q.OutputCapBytes > 0 {
			pp.OutputBytes = int64(q.OutputCapBytes)
		}
		pp.Isolation = q.Isolation.Clone()
		pp.CheckUser = q.CheckUser.Clone()
	}
	return pp, nil
}
