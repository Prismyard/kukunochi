package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/prismyard/kukunochi/internal/kukucheck"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukuproject"
	"github.com/prismyard/kukunochi/internal/kukusetup"
	"github.com/prismyard/kukunochi/internal/kukustate"
	"github.com/prismyard/kukunochi/internal/plan"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/switchgate"
)

func initProjectLocation(requested string) (workspace, repository string, err error) {
	if requested == "" {
		workspace, err = projectDirectory()
	} else {
		workspace, err = initPath(requested, false)
	}
	if err != nil {
		return "", "", err
	}
	repository, err = kukulocal.ProjectRepository(workspace)
	return workspace, repository, err
}

func inheritProjectSettings(request *kukusetup.Request, config kukuproject.Config, local kukusetup.Request, seen map[string]bool) {
	if !seen["--home"] {
		request.Home = local.Home
	}
	if !seen["--line"] && config.Line != "" {
		request.PrimaryLine = config.Line
	}
	if !seen["--jj"] {
		request.JJ = local.JJ
	}
	if !seen["--git"] {
		request.Git = local.Git
	}
	if !seen["--check"] && !seen["--check-tool"] {
		request.CheckTool, request.CheckArgs, request.CheckName = local.CheckTool, local.CheckArgs, config.CheckTool
		request.RetainedCheck = local.RetainedCheck
	}
	if !seen["--green-reuse"] {
		request.GreenReuse = config.GreenReuse
	}
	if !seen["--jj-guards"] {
		request.JJGuards = config.JJGuards
		request.JJGuardProfile = config.JJGuardProfile.Clone()
	} else {
		request.JJGuardProfile = nil
	}
	if !seen["--direct-mode"] {
		request.DirectMode = config.DirectMode
	}
	if !seen["--isolation"] {
		request.Isolation = config.Isolation.Clone()
	}
	if !seen["--check-user"] {
		request.CheckUser = config.CheckUser.Clone()
	}
}

func sameProjectSettings(a, b kukuproject.Config) bool {
	a.CheckArgs = append([]string{}, a.CheckArgs...)
	b.CheckArgs = append([]string{}, b.CheckArgs...)
	return reflect.DeepEqual(a, b)
}

func projectToolChanges(reference string, previous *kukustate.SourceTools, selected kukusetup.ToolSelection) ([]string, error) {
	ref, err := state.ParseReference(reference)
	if err != nil {
		return nil, err
	}
	configuration, err := settings.Load(ref)
	if err != nil {
		return nil, err
	}
	d := configuration.View()
	var changes []string
	compare := func(name, old, next string) {
		if old != next {
			changes = append(changes, fmt.Sprintf("%s SHA256: %s -> %s", name, old, next))
		}
	}
	compare("Jujutsu", d.JJ.BinarySHA256, selected.JJ.SHA256)
	if d.JJGuards != nil && d.JJGuards.Git != nil {
		compare("Git", d.JJGuards.Git.SHA256, selected.Git.SHA256)
	}
	if len(d.Qualification.CheckSets) == 1 && len(d.Qualification.CheckSets[0].Checks) == 1 {
		compare("Check executable", d.Qualification.CheckSets[0].Checks[0].SHA256, selected.CheckExecutable.SHA256)
	}
	if previous == nil {
		changes = append(changes, "The previous setup did not retain its complete source tool preview; review all tool pins once.")
	} else {
		compare("Check tool", previous.CheckTool.SHA256, selected.CheckTool.SHA256)
		oldInterpreter, nextInterpreter := "none", "none"
		if previous.CheckInterpreter != nil {
			oldInterpreter = previous.CheckInterpreter.Path + "@" + previous.CheckInterpreter.SHA256
		}
		if selected.CheckInterpreter != nil {
			nextInterpreter = selected.CheckInterpreter.Path + "@" + selected.CheckInterpreter.SHA256
		}
		compare("Check interpreter", oldInterpreter, nextInterpreter)
	}
	return changes, nil
}

func projectRunnerSelected(request kukusetup.Request, selected kukusetup.ToolSelection) bool {
	return kukusetup.ProjectRunner(request, selected)
}

const concreteToolInitRemedy = "pass an existing concrete installed binary with --check-tool (for Cargo, run `rustup which cargo` and keep the matching concrete compiler in that toolchain directory or a committed #!/bin/sh wrapper)"

func checkProjectTools(selected kukusetup.ToolSelection, request kukusetup.Request) error {
	if err := kukucheck.ConcreteTool(selected.CheckExecutable.Path); err != nil {
		wrapped := fmt.Errorf("check executable: %w", err)
		return initRemedyError{message: wrapped.Error(), fix: concreteToolInitRemedy, cause: wrapped}
	}
	if selected.CheckInterpreter != nil {
		if err := kukucheck.ConcreteTool(selected.CheckInterpreter.Path); err != nil {
			wrapped := fmt.Errorf("check interpreter: %w", err)
			return initRemedyError{message: wrapped.Error(), fix: concreteToolInitRemedy, cause: wrapped}
		}
	}
	_, _, err := kukulocal.CheckCommand(append([]string{request.CheckTool}, request.CheckArgs...), nil)
	return err
}

func showProjectTools(diag io.Writer, config kukuproject.Config, selected kukusetup.ToolSelection, request kukusetup.Request) error {
	_, err := fmt.Fprintf(diag, "Portable settings:\nProtected line: %s\nExact check command: %s\ngreen_reuse: %t\njj_guards: %t\nThis machine's actual tools:\nJujutsu: %q SHA256=%s\nGit: %q SHA256=%s\nCheck tool: %q SHA256=%s\nCheck executable: %q SHA256=%s\nExecution home: %q\n", config.Line, config.Command(), config.GreenReuse, config.JJGuards, selected.JJ.Path, selected.JJ.SHA256, selected.Git.Path, selected.Git.SHA256, selected.CheckTool.Path, selected.CheckTool.SHA256, selected.CheckExecutable.Path, selected.CheckExecutable.SHA256, request.Home)
	if err == nil && config.DirectMode != "" {
		_, err = fmt.Fprintf(diag, "direct_mode: %s\n", config.DirectMode)
	}
	if err == nil && config.Isolation != nil {
		_, err = fmt.Fprintf(diag, "isolation: %s\n", config.Isolation.Describe())
	}
	if err == nil && config.CheckUser != nil {
		_, err = fmt.Fprintf(diag, "check_user: %s\n", config.CheckUser.Describe())
	}
	if err == nil && config.JJGuardProfile != nil {
		var enabled []string
		for _, sw := range config.JJGuardProfile.Switches() {
			if sw.On {
				enabled = append(enabled, sw.Name)
			}
		}
		_, err = fmt.Fprintf(diag, "jj_guards switches: %s\n", strings.Join(enabled, ", "))
	}
	if err == nil && config.CheckArgsPrivate {
		actual := config
		actual.CheckArgsPrivate, actual.CheckTool, actual.CheckArgs = false, request.CheckTool, request.CheckArgs
		_, err = fmt.Fprintf(diag, "Private exact check command (not exported): %s\n", actual.Command())
	}
	if err == nil {
		_, err = fmt.Fprintf(diag, "Check child PATH: %q\n", kukusetup.CheckExecutionPath(request, selected))
	}
	if err == nil && projectRunnerSelected(request, selected) {
		_, err = fmt.Fprintf(diag, "This project runner will be copied into private, content-pinned tool custody. Its executable location and $0 change; only the committed candidate is the working directory. Child PATH is %q; the original room is not searched. Sidecar inputs must be selected relative to that directory, not the runner's location. Candidate runner bytes will not be executed.\n", kukusetup.CheckExecutionPath(request, selected))
	}
	if err == nil && selected.CheckInterpreter != nil {
		_, err = fmt.Fprintf(diag, "Check interpreter: %q SHA256=%s\n", selected.CheckInterpreter.Path, selected.CheckInterpreter.SHA256)
	}
	return err
}

type initRemedyError struct {
	message string
	fix     string
	cause   error
}

func (e initRemedyError) Error() string  { return e.message }
func (e initRemedyError) Remedy() string { return e.fix }
func (e initRemedyError) Unwrap() error  { return e.cause }

// gitOnlyInitRefusal refines a failed discovery only. It must never redirect
// an explicit location, cross a nested workspace or choose a backend.
func gitOnlyInitRefusal(requested string, cause error) error {
	dir := requested
	var err error
	if dir == "" {
		dir, err = os.Getwd()
	} else {
		dir, err = initPath(dir, false)
	}
	if err != nil {
		return cause
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return cause
	}
	for ; dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		if _, err := os.Lstat(filepath.Join(dir, ".jj")); !errors.Is(err, os.ErrNotExist) {
			return cause
		}
		git := filepath.Join(dir, ".git")
		meta, err := os.Lstat(git)
		if requested == "" && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !meta.IsDir() {
			return cause
		}

		for _, name := range []string{"HEAD", "config", "objects", "refs"} {
			info, err := os.Lstat(filepath.Join(git, name))
			directory := name == "objects" || name == "refs"
			if err != nil || directory && !info.IsDir() || !directory && !info.Mode().IsRegular() {
				return cause
			}
		}
		return initRemedyError{
			message: fmt.Sprintf("Git checkout %q has no colocated jj workspace", dir),
			fix:     "for jj mode, run jj git init --colocate . from that checkout root, then rerun kuku init there",
			cause:   cause,
		}
	}
	return cause
}

func initializeProject(ctx context.Context, request *kukusetup.Request, command string, seen map[string]bool, scanner *bufio.Scanner, terminal bool, diag io.Writer) (kukusetup.Result, error) {
	var result kukusetup.Result
	if seen["--check-user"] || request.CheckUser != nil {
		return result, initRemedyError{
			message: "check_user is not available in this release",
			fix:     "remove --check-user; dedicated check-user execution is not available in this release",
		}
	}
	workspace, repository, err := initProjectLocation(request.Repository)
	if err != nil {
		return result, gitOnlyInitRefusal(request.Repository, err)
	}
	request.Repository = repository
	request.CheckWorkspace = workspace
	if err = kukuproject.ReconcilePending(workspace); err != nil {
		return result, err
	}
	path := filepath.Join(workspace, kukuproject.Name)
	existing, original, err := kukuproject.Read(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return result, err
	}
	if original != nil {
		if existing.CheckUser != nil {
			return result, initRemedyError{
				message: "check_user is not available in this release",
				fix:     "remove [check_user] from kuku.toml; dedicated check-user execution is not available in this release",
			}
		}
		localConfig := existing
		if seen["--check"] || seen["--check-tool"] {
			localConfig.CheckArgsPrivate = false
		}
		var home []string
		if seen["--home"] {
			request.Home, err = initHomePath(request.Home)
			if err != nil {
				return result, err
			}
			home = []string{request.Home}
		}
		local, err := kukuproject.LocalRequest(repository, workspace, localConfig, home...)
		if err != nil {
			return result, err
		}
		inheritProjectSettings(request, existing, local, seen)
	}
	request.Admit, request.AdmitHome = kukulocal.Preflight, kukulocal.PreflightHome
	if err = prepareInit(ctx, request, workspace, command, scanner, terminal, diag); err != nil {
		return result, err
	}
	portableSelection := *request
	portableSelection.Repository = workspace
	request.ProjectCheck = strings.ContainsRune(kukuproject.FromRequest(portableSelection).CheckTool, '/')
	selected, err := kukusetup.PrepareTools(request)
	if err != nil {
		return result, err
	}
	if err := checkProjectTools(selected, *request); err != nil {
		return result, err
	}
	portable := *request
	portable.Repository = workspace
	config := kukuproject.FromRequest(portable)
	raw := kukuproject.Encode(config)
	if _, err = kukuproject.Decode(raw); err != nil {
		return result, err
	}
	if err = kukuproject.CheckHomeHistory(repository, request.Home); err != nil {
		return result, err
	}
	rewrite := original != nil && !sameProjectSettings(existing, config)
	var changes []string
	trusted := false
	if original != nil {
		previous, trustErr := kukuproject.Trusted(repository, original)
		if trustErr == nil {
			trusted = true
			previousTools, readErr := kukuproject.TrustedSourceTools(repository, original)
			if readErr != nil {
				return result, readErr
			}
			changes, err = projectToolChanges(previous, previousTools, selected)
			if err != nil {
				return result, err
			}
			if projectRunnerSelected(*request, selected) || config.CheckArgsPrivate || request.RetainedCheck {
				ref, parseErr := state.ParseReference(previous)
				if parseErr != nil {
					return result, parseErr
				}
				profile, loadErr := settings.Load(ref)
				if loadErr != nil {
					return result, loadErr
				}
				sets := profile.View().Qualification.CheckSets
				if len(sets) != 1 || len(sets[0].Checks) != 1 || len(sets[0].Checks[0].Argv) == 0 {
					return result, errors.New("trusted project profile has no single exact setup check; preserve it and use its explicit --profile recovery flow")
				}
				checks := sets[0].Checks[0].Argv
				if oldPath := profile.View().Qualification.ExecutionPath; oldPath == nil || *oldPath != kukusetup.CheckExecutionPath(*request, selected) {
					changes = append(changes, "The check execution PATH changes; review the displayed runner context before continuing.")
				}
				if config.CheckArgsPrivate && !slices.Equal(checks[1:], request.CheckArgs) {
					changes = append(changes, "The exact private check arguments changed; review the complete private command below.")
				}
				if projectRunnerSelected(*request, selected) && !strings.Contains(strings.Join(checks, "\x00"), filepath.Join(profile.View().Roots.Install, "tools", "check-")) {
					changes = append(changes, "Retain the exact project runner privately so it no longer depends on this workspace's lifetime; review its changed executable location.")
				}
			}
		} else if !errors.Is(trustErr, os.ErrNotExist) {
			return result, trustErr
		}
	}
	if original != nil && (!trusted || rewrite || len(changes) != 0) || original == nil && projectRunnerSelected(*request, selected) {
		if _, err = fmt.Fprintf(diag, "kuku: review project settings %q\n", path); err != nil {
			return result, err
		}
		if err = showProjectTools(diag, config, selected, *request); err != nil {
			return result, err
		}
		if rewrite {
			if _, err = fmt.Fprintf(diag, "Previous settings: %s\nReplacement settings: %s\nRewriting kuku.toml drops its comments and formatting.\n", kukuproject.Encode(existing), raw); err != nil {
				return result, err
			}
		}
		for _, change := range changes {
			if _, err = fmt.Fprintln(diag, change); err != nil {
				return result, err
			}
		}
		answer, err := askInit(scanner, terminal, diag, "Trust these exact settings and tool pins? Answer yes to continue.", "no")
		if err != nil || answer != "yes" {
			return result, errors.Join(errors.New("project settings were not accepted; configuration was not replaced"), err)
		}
	}
	if original != nil {
		_, current, err := kukuproject.Read(path)
		if err != nil || !bytes.Equal(original, current) {
			return result, errors.New("project config changed during setup review")
		}
	}
	if err = kukusetup.VerifyTools(*request); err != nil {
		return result, err
	}
	if err = prepareInitHome(ctx, request, scanner, terminal, diag); err != nil {
		return result, err
	}
	result, err = kukusetup.Run(ctx, *request)
	return result, retainProjectSetup(workspace, repository, original, raw, rewrite, result, err, *request)
}

// Preserve the setup result independently of whether its project settings could
// be saved. The renderer still obtains main-line disposition from setup custody.
type retainedPublicBoughHold struct {
	cause          error
	held           *kukusetup.ErrPublicBoughsHeld
	persistenceErr error
	saved          bool
}

func (h *retainedPublicBoughHold) Error() string { return h.cause.Error() }
func (h *retainedPublicBoughHold) Unwrap() error { return errors.Join(h.cause, h.persistenceErr) }

func retainProjectSetup(workspace, repository string, original, raw []byte, rewrite bool, result kukusetup.Result, setupErr error, request kukusetup.Request) error {
	var held *kukusetup.ErrPublicBoughsHeld
	if setupErr != nil {
		if !errors.As(setupErr, &held) || held == nil {
			return setupErr
		}
	}
	retained := &retainedPublicBoughHold{cause: setupErr, held: held}
	failure := func(err error) error {
		if held == nil {
			return err
		}
		retained.persistenceErr = err
		return retained
	}
	if original != nil && !rewrite {
		raw = original
	}
	if err := verifyProjectPersistence(workspace, repository, raw, request, result, setupErr); err != nil {
		return failure(err)
	}
	configuration, err := settings.Load(result.Profile)
	if err != nil {
		return failure(err)
	}
	lease, release, err := receipt.AcquireExistingGenerationLease(context.Background(), configuration.View().Roots.Receipts)
	if err != nil {
		return failure(err)
	}
	err = func() (err error) {
		defer func() { err = errors.Join(err, lease.Recheck(), release()) }()
		if err := verifyProjectPersistence(workspace, repository, raw, request, result, setupErr); err != nil {
			return err
		}
		if err := lease.Recheck(); err != nil {
			return err
		}
		if original == nil {
			err = kukuproject.Write(workspace, raw)
		} else if rewrite {
			err = kukuproject.Replace(workspace, original, raw)
		}
		if err == nil {
			err = kukuproject.Trust(repository, raw, result.ProfileReference)
		}
		return err
	}()
	if err != nil {
		return failure(err)
	}
	if held != nil {
		retained.saved = true
		return retained
	}
	return nil
}

// These literal checks can be returned with a nonzero Result only after Run
// durably writes current-profile. The early/ambiguous checks are not admitted.
func projectPersistenceHold(held *kukusetup.ErrPublicBoughsHeld) bool {
	if held == nil {
		return false
	}
	var witness *switchgate.NeverEnrolledError
	if errors.As(held.Cause, &witness) {
		if witness == nil || held.Check != witness.Reason+"/"+witness.Check {
			return false
		}
		if witness.Reason == "ENROLLMENT_HISTORY" {
			return witness.Check == "REPOSITORY_HISTORY"
		}
		if witness.Reason != "NEVER_ENROLLED_UNPROVEN" {
			return false
		}
		switch witness.Check {
		case "WITNESS_NOT_HELD", "CUSTODY_CHANGED", "RECORD_CHANGED", "IDENTITY_INVALID",
			"ROOT_CUSTODY", "INPUT_BOUND", "DIRECTORY_CUSTODY", "DIRECTORY_UNREADABLE",
			"BOUND_EXCEEDED", "LEGACY_LOCK_UNDECIDED", "REPAIR_EVIDENCE_UNDECIDED",
			"INSTALLED_GUARD_REQUIRES_HISTORY_VERIFICATION", "RECORD_CUSTODY",
			"COMPLETION_EVIDENCE_UNDECIDED", "LOCK_BODY_UNDECIDED",
			"INSTALLED_HISTORY_REQUIRES_SCHEMA_SEAM", "RETAINED_DUTY_EVIDENCE",
			"UNKNOWN_PERMANENT_ENTRY", "PARENT_CUSTODY", "PARENT_ENTRY_UNREADABLE":
			return true
		}
		return false
	}
	switch held.Check {
	case "PLATFORM_UNAVAILABLE", "IDENTITY_ENCODING", "JOURNAL_UNREADABLE",
		"EXISTING_INSTALLATION_WITHOUT_ATTEMPT", "INITIAL_CUSTODY_NOT_FRESH",
		"PROJECT_ID", "ATTEMPT_ID", "STATE_CUSTODY", "BOUGHS_CUSTODY",
		"ATTEMPT_DURABILITY", "JOURNAL_REOPEN", "ATTEMPT_PROFILE_CHANGED",
		"ORIGIN_CHECKPOINT_MISSING", "NEVER_ENROLLED_UNPROVEN",
		"ORIGIN_VERIFICATION", "GUARD_RECHECK", "WITNESS_CLOSE",
		"INIT_CLASSIFICATION", "INIT_RETRY_UNCERTAIN", "PRE_INITIALIZE_RECHECK",
		"INTERRUPTED", "STARTED_DURABILITY", "INITIALIZE_UNCERTAIN",
		"PRE_CONFIRM_RECHECK", "ORIGIN_CONFIRMATION", "ORIGIN_BINDING",
		"PRE_DONE_RECHECK", "DONE_DURABILITY", "CHECKPOINT_DURABILITY", "FINAL_RECHECK",
		"OFF_CHECKPOINT_REQUIRED", "CHECKPOINT_ROOT_BINDING", "SETUP_ORIGIN_BINDING",
		"SETUP_ORIGIN_CHECKPOINT", "REPOSITORY_CHANGED", "HOME_CHANGED",
		"INDEX_BINDING", "ORIGIN_INDEX_MISMATCH", "ENROLLED_DUTY_REQUIRES_D_T2",
		"PROSPECTIVE_INDEX_BINDING", "CAPTURE_INDEX_BINDING", "DUTY_RECHECK":
		return true
	}
	return false
}

// verifyProjectPersistence is observational. A returned frozen profile can be
// an early journal report, so neither a typed hold nor a valid ref is enough.
func verifyProjectPersistence(workspace, repository string, raw []byte, request kukusetup.Request, result kukusetup.Result, setupErr error) error {
	if setupErr != nil {
		var held *kukusetup.ErrPublicBoughsHeld
		if !errors.As(setupErr, &held) || !projectPersistenceHold(held) {
			return errors.New("setup result is report-only; project settings and trust were not changed")
		}
	}
	if request.Repository != repository || request.CheckWorkspace != workspace {
		return errors.New("setup request does not bind this project workspace")
	}
	if err := kukusetup.VerifyTools(request); err != nil {
		return err
	}
	prepared := request
	selected, err := kukusetup.PrepareTools(&prepared)
	if err != nil {
		return err
	}
	ref, err := state.ParseReference(result.ProfileReference)
	if err != nil || ref != result.Profile || result.ProfileReference != ref.Path+"@"+ref.SHA256 || result.Schema != "kuku.init-result.v1" || result.Authority || result.Activated {
		return errors.New("setup result has no canonical completed profile binding")
	}
	configuration, err := settings.Load(ref)
	if err != nil {
		return err
	}
	d := configuration.View()
	wantPrimary := request.PrimaryLine
	if wantPrimary == "" {
		wantPrimary = "main"
	}
	if d.Schema != settings.PortableSchema || d.Policy != "wild" || d.Mode() != settings.LandingLocal || !d.RequireLocalHistory || d.StonesMode() != settings.StonesOff || d.Roots.Repository != repository || d.ConfigHome != request.Home || d.RepositoryIdentity == nil || d.ConfigHomeIdentity == nil || d.Lines().Primary != wantPrimary || d.Lines().BoughPrefix != "bough/" || d.ObservesHistoricalMain() || ref.Path != filepath.Join(d.Roots.State, "profiles", ref.SHA256+".json") {
		return errors.New("setup profile does not match the requested local project and execution home")
	}
	if err := settings.VerifyRepositoryIdentity(repository, *d.RepositoryIdentity); err != nil {
		return err
	}
	if err := settings.VerifyConfigHome(d); err != nil {
		return err
	}
	if err := settings.VerifyLocalToolchain(configuration); err != nil {
		return err
	}
	current, err := kukusetup.ExistingProfile(repository, request.Home)
	if err != nil {
		return err
	}
	baseline, err := kukustate.ReadCurrentProfile(d.Roots.State)
	if err != nil || !reflect.DeepEqual(current, baseline) || baseline.ProfileReference != result.ProfileReference || baseline.ProfileSHA256 != ref.SHA256 || baseline.SourceTools == nil || !reflect.DeepEqual(*baseline.SourceTools, selected) {
		return errors.New("current setup baseline does not match this result and prepared tool selection")
	}
	config, err := kukuproject.Decode(raw)
	if err != nil {
		return err
	}
	portable := request
	portable.Repository = workspace
	if !sameProjectSettings(config, kukuproject.FromRequest(portable)) {
		return errors.New("project settings do not match the prepared setup request")
	}
	toolsRoot := filepath.Join(d.Roots.Install, "tools")
	if d.JJ.Binary != filepath.Join(toolsRoot, "jj-"+selected.JJ.SHA256) || d.JJ.BinarySHA256 != selected.JJ.SHA256 || result.JJ != (settings.Tool{Path: d.JJ.Binary, SHA256: d.JJ.BinarySHA256}) || result.CheckTool != selected.CheckExecutable {
		return errors.New("setup result tools do not match the prepared selection")
	}
	argv := append([]string{request.CheckTool}, request.CheckArgs...)
	if kukusetup.ProjectRunner(request, selected) {
		retained := filepath.Join(toolsRoot, "check-"+selected.CheckExecutable.SHA256)
		if argv[0] == "/usr/bin/env" || argv[0] == "/bin/env" {
			for index := 1; index < len(argv); index++ {
				if !strings.Contains(argv[index], "=") {
					argv[index] = retained
					break
				}
			}
		} else {
			argv[0] = retained
		}
	}
	executionPath := kukusetup.CheckExecutionPath(request, selected)
	qualification := plan.Profile{FullCheckSet: "full", CheckSets: []plan.CheckSet{{Name: "full", Execution: "local-static", Checks: []plan.Check{{ID: "local-check", SHA256: selected.CheckExecutable.SHA256, Argv: argv}}}}, Classes: []plan.PathClass{}, Qualification: &plan.QualificationPolicy{Local: true, OutputCapBytes: 262144}, MaxStackDepth: 8, QualificationConcurrency: 1, TrainAllocatorRoot: d.AllocatorRoot(), ExecutionPath: &executionPath}
	if request.GreenReuse {
		qualification.Qualification.GreenReuse = plan.GreenReuseExactContentV1
	}
	if request.Isolation != nil {
		qualification.Qualification.Isolation = request.Isolation.Clone()
	}
	if request.CheckUser != nil {
		qualification.Qualification.CheckUser = request.CheckUser.Clone()
	}
	qualification, err = plan.CanonicalProfile(qualification)
	if err != nil {
		return err
	}
	var interpreters map[string]settings.Tool
	if selected.CheckInterpreter != nil {
		interpreters = map[string]settings.Tool{"local-check": *selected.CheckInterpreter}
	}
	guards := &settings.JJGuards{}
	if request.JJGuardProfile != nil {
		guards = request.JJGuardProfile.Clone()
	} else if request.JJGuards {
		guards = settings.AllJJGuards()
	}
	if request.DirectMode != "" {
		guards.DirectMode = request.DirectMode
	}
	guards.Git = &settings.Tool{Path: filepath.Join(toolsRoot, "git-"+selected.Git.SHA256, "git"), SHA256: selected.Git.SHA256}
	if !reflect.DeepEqual(d.Qualification, qualification) || !reflect.DeepEqual(d.CheckInterpreters, interpreters) || !reflect.DeepEqual(d.JJGuards, guards) {
		return errors.New("setup profile check, interpreter, execution path or policy differs from the prepared request")
	}
	after, err := kukustate.ReadCurrentProfile(d.Roots.State)
	if err != nil || !reflect.DeepEqual(after, baseline) {
		return errors.New("current setup baseline changed during persistence verification")
	}
	return kukusetup.VerifyTools(request)
}
