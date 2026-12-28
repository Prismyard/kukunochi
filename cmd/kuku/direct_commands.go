package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/prismyard/kukunochi/internal/commandguard"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukupolicy"
	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

var installedDirectToolVerifier func(settings.Configuration) error
var installedDirectEvidence func(context.Context, settings.DTO) (map[string]bool, error)
var installedDirectProtectedName func(string) bool
var installedDirectPublish func([]string) bool

var errHouseDirectAdapter = errors.New("HOUSE_DIRECT_ADAPTER_UNAVAILABLE: complete installed direct adapter required")

func reportDirectCustodyRefusal(diag io.Writer, err error) int {
	code := "TOOL_CUSTODY_REFUSED"
	fix := "restore the exact configured retained tool; no fallback is used"
	switch {
	case errors.Is(err, settings.ErrConfigHome):
		code = "CONFIG_HOME_REFUSED"
		fix = "restore the configured home identity and custody; for a missing home, rerun kuku init with explicit --repo, --home, --jj and --check-tool"
	case errors.Is(err, errHouseDirectAdapter):
		code = "HOUSE_DIRECT_ADAPTER_UNAVAILABLE"
		fix = "restore the complete installed direct adapter; no portable fallback is used"
	}
	reason := err.Error()
	if reason == code {
		reason = fix
	} else {
		reason = strings.TrimPrefix(reason, code+": ")
	}
	fmt.Fprintf(diag, "kuku: %s: %q\nfix: %s\n", code, reason, fix)
	return 1
}

// Direct children have no serialized primary claim. Admit only observation
// forms whose full option/configuration effects the existing mandatory guard
// can verify. Neither an optional guide rail nor --override grants a move.
func directPublicObservation(kind, repository string, args []string) bool {
	if kind != "git" && kind != "jj" {
		return false
	}
	if slices.Equal(args, []string{"--version"}) {
		return true
	}
	if kind == "git" {

		targetFirst := len(args) >= 2 && args[0] == "-C" && args[1] == repository
		if targetFirst {
			args = args[2:]
		}
		if len(args) == 0 || args[0] != "--no-pager" {
			return false
		}
		args = args[1:]
		if !targetFirst && len(args) >= 2 && args[0] == "-C" && args[1] == repository {
			args = args[2:]
		}
		if len(args) == 0 {
			return false
		}
		cmd, options := args[0], args[1:]
		switch cmd {
		case "status":
			return directFlags(options, "--short", "-s", "--branch", "-b", "--porcelain", "--long", "-z", "--ignored")
		case "show-branch":
			return len(options) == 0
		case "remote":
			return len(options) == 0 || slices.Equal(options, []string{"-v"}) || slices.Equal(options, []string{"--verbose"})
		case "config":
			return len(options) == 2 && options[0] == "--get" && options[1] != "" && !strings.HasPrefix(options[1], "-")
		case "worktree":
			return len(options) > 0 && options[0] == "list" && directFlags(options[1:], "--porcelain", "-z", "-v", "--verbose")
		}
		return false
	}
	noPager, noSnapshot := false, false
	for len(args) > 0 {
		switch args[0] {
		case "--no-pager":
			noPager = true
		case "--ignore-working-copy":
			noSnapshot = true
		default:
			if !noPager || !noSnapshot {
				return false
			}
			switch args[0] {
			case "root", "status":
				return len(args) == 1
			case "log":
				return directFlags(args[1:], "--no-graph", "--reversed")
			case "show", "diff":
				return len(args) == 2 && directFlags(args[1:], "--git", "--summary", "--stat")
			case "bookmark":
				return len(args) > 1 && args[1] == "list" && directFlags(args[2:], "--all-remotes", "--tracked", "--conflicted", "--no-graph")
			}
			return false
		}
		args = args[1:]
	}
	return false
}

func directFlags(args []string, allowed ...string) bool {
	for _, arg := range args {
		if !slices.Contains(allowed, arg) {
			return false
		}
	}
	return true
}

type directScope struct {
	repository settings.RepositoryIdentity
	legacy     bool
}

func readDirectScope(cfg settings.Configuration) (directScope, error) {
	d := cfg.View()
	identity, err := settings.CaptureRepositoryIdentity(d.Roots.Repository)
	if err != nil {
		return directScope{}, err
	}
	if d.RepositoryIdentity != nil && identity != *d.RepositoryIdentity {
		return directScope{}, errors.New("configured repository identity changed")
	}
	legacy, err := kukulocal.LegacyPrimary(cfg)
	if err != nil {
		return directScope{}, err
	}
	return directScope{repository: identity, legacy: legacy}, nil
}

func directEvidence(ctx context.Context, d settings.DTO) (map[string]bool, error) {
	if d.Policy == "house" {
		if installedDirectEvidence == nil {
			return nil, errHouseDirectAdapter
		}
		return installedDirectEvidence(ctx, d)
	}
	snapshot, err := receipt.ReadRootSnapshot(d.Roots.Receipts, 4<<20)
	if err != nil {
		return nil, err
	}
	return receipt.CommitReferences(snapshot, receipt.ValidationPolicy{ReceiptRoot: d.Roots.Receipts, RepositoryRoot: d.Roots.Repository, PrimaryReference: d.Lines().Primary})
}

func runDirectCommand(ctx context.Context, args []string, out, diag io.Writer) int {
	if len(args) >= 2 && args[1] != "--profile" {
		ref, err := projectReference(ctx, os.Stdin, initTerminal(os.Stdin), diag)
		if err != nil {
			var pErr *kukupolicy.Error
			if errors.As(err, &pErr) {
				fmt.Fprintf(diag, "kuku: %s: %q\nfix: %s\n", pErr.Code, pErr.Message, pErr.Fix)
				return 1
			}
			return writeRefusal(diag, "PROJECT_CONFIG_REFUSED", err, "run kuku init here or pass --profile FILE@SHA256")
		}
		args = append([]string{args[0], "--profile", ref}, args[1:]...)
	}
	start, reason, override := 4, "", false
	if len(args) >= 6 && args[3] == "--override" && args[5] == "--" {
		start, reason, override = 6, args[4], true
	}
	if len(args) < start || args[1] != "--profile" || args[start-1] != "--" {
		return usageRefusal(diag, "direct command requires [--profile FILE@SHA256] [--override REASON] -- ARGV", "supply the original tool arguments after --; omit --profile inside a configured project")
	}
	if override && (!overrideText(reason, 1024) || strings.TrimSpace(reason) == "") {
		return usageRefusal(diag, "override reason must be nonempty UTF-8, at most 1024 bytes", "state the reason for this one command")
	}
	ref, err := state.ParseReference(args[2])
	if err != nil {
		return usageRefusal(diag, err.Error(), "supply an immutable settings reference")
	}
	c, err := settings.Load(ref)
	if err != nil {
		fmt.Fprintf(diag, "kuku: PROFILE_REFUSED: %q\nfix: inspect the exact immutable settings generation\n", err.Error())
		return 1
	}
	d := c.View()
	legacyHouse := d.Policy == "house" && d.ConfigHome == "" && d.ConfigHomeIdentity == nil
	verifyHome := func() error {
		if d.Policy == "house" {
			if installedDirectToolVerifier == nil || installedDirectEvidence == nil || installedDirectProtectedName == nil || installedDirectPublish == nil {
				return errHouseDirectAdapter
			}
			if legacyHouse {
				return nil
			}
		}
		return settings.VerifyConfigHome(d)
	}
	if err := verifyHome(); err != nil {
		return reportDirectCustodyRefusal(diag, err)
	}
	environment := os.Environ()
	if !legacyHouse {
		executionPath, err := c.ExecutionPath()
		if err != nil {
			return writeRefusal(diag, "PROFILE_REFUSED", err, "pass a valid immutable --profile FILE@SHA256 or rerun kuku init")
		}
		environment = []string{"PATH=" + executionPath, "HOME=" + d.ConfigHome, "LC_ALL=C", "TZ=UTC"}
	}
	version := slices.Equal(args[start:], []string{"--version"})
	var scope directScope
	if !version {
		scope, err = readDirectScope(c)
		if err == nil && scope.legacy && args[0] == "jj" && len(args[start:]) == 0 && d.JJ.Version != kukulocal.QualifiedJJ {
			err = errors.New("empty direct JJ dispatch requires the qualified version")
		}
		if err == nil && !scope.legacy && !directPublicObservation(args[0], d.Roots.Repository, args[start:]) {
			err = errors.New("direct command lacks a verified read-only form or serialized protected-line admission")
		}
		if err != nil {
			return writeRefusal(diag, "BOUGH_SCOPE_UNVERIFIED", err, "run a verified read-only command, use kuku land/bough for protected moves, or pass --override REASON for an audited direct command")
		}
	}
	verify := func() error {
		fresh, err := settings.Load(ref)
		if err != nil || fresh.Digest() != c.Digest() {
			return errors.New("immutable settings changed")
		}
		if err := verifyHome(); err != nil {
			return err
		}
		if d.JJ.Provenance == settings.LocalBytePin {
			return settings.VerifyLocalToolchain(c)
		}
		if installedDirectToolVerifier == nil {
			return errors.New("signed tool custody requires its installation adapter")
		}
		return installedDirectToolVerifier(c)
	}
	if err := verify(); err != nil {
		return reportDirectCustodyRefusal(diag, err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		return reportWriteFailure(diag, err)
	}
	q := commandguard.Request{Settings: d, Args: args[start:], CWD: cwd, Env: environment, Reader: jj.Reader{Executable: d.JJ.Binary, Dir: cwd, Env: environment}, Evidence: directEvidence}
	if d.Policy == "house" {
		q.ProtectedName = installedDirectProtectedName
		q.PublishAllowed = installedDirectPublish
	}
	tool := d.JJ.Binary
	var result commandguard.Result
	var assessment commandguard.OverrideAssessment
	verifySelected := verify
	if args[0] == "git" {
		if d.JJGuards == nil || d.JJGuards.Git == nil {
			fmt.Fprintln(diag, "kuku: GIT_TOOL_UNCONFIGURED\nfix: run kuku init --git FILE to retain this machine's Git; no PATH fallback is used")
			return 1
		}
		pin := d.JJGuards.Git
		verifyGit := func() error {
			raw, e := state.ReadExecutable(filepath.Dir(pin.Path), filepath.Base(pin.Path), 256<<20)
			if e != nil || state.Digest(raw) != pin.SHA256 {
				return errors.New("configured Git executable differs")
			}
			return nil
		}
		err = verifyGit()
		tool = pin.Path
		verifySelected = func() error { return errors.Join(verify(), verifyGit()) }
	}
	var legacyTarget commandguard.Target
	if err == nil && scope.legacy && !version {
		legacyTarget, err = commandguard.ObservePublicTarget(ctx, q, args[0], tool)
		if err != nil {
			return writeRefusal(diag, "BOUGH_SCOPE_UNVERIFIED", err, "run from the configured repository and check kuku doctor")
		}
	}
	if err == nil {
		if override {
			assessment, err = commandguard.CheckOverride(ctx, q, args[0], tool)
			result = assessment.Result
		} else if args[0] == "git" {
			result, err = commandguard.CheckGit(ctx, q, tool)
		} else {
			result, err = commandguard.CheckJJ(ctx, q)
		}
	}
	if len(result.NotInspected) > 0 {
		if _, e := fmt.Fprintln(diag, "kuku: not inspected (OFF):", strings.Join(result.NotInspected, ", ")); e != nil {
			return reportWriteFailure(diag, e)
		}
	}
	for _, warning := range result.Warnings {
		if _, e := fmt.Fprintf(diag, "kuku: warning: %q\n", warning); e != nil {
			return reportWriteFailure(diag, e)
		}
	}
	if err != nil {
		var f *land.Failure
		if errors.As(err, &f) {
			_, _ = diag.Write(f.Stderr)
		} else {
			fmt.Fprintf(diag, "kuku: COMMAND_GUARD_REFUSED: %q\nfix: inspect the named tool/evidence condition\n", err.Error())
		}
		fmt.Fprintf(diag, "kuku: guide rails only; raw tool emergency path: %q (manual review and incident ledger required)\n", tool)
		return 1
	}
	if err = verifySelected(); err != nil {
		return reportDirectCustodyRefusal(diag, err)
	}

	if !scope.legacy && !override && !version {
		if _, err := commandguard.CheckOverride(ctx, q, args[0], tool); err != nil {
			return writeRefusal(diag, "BOUGH_SCOPE_UNVERIFIED", err, "use kuku land/bough for protected moves or pass --override REASON for an audited direct command")
		}
	}
	recheckScope := func() error {
		if version {
			return nil
		}
		if scope.legacy {
			target, err := commandguard.ObservePublicTarget(ctx, q, args[0], tool)
			if err != nil || target != legacyTarget {
				return errors.Join(err, errors.New("legacy direct command target changed"))
			}
		}
		current, err := readDirectScope(c)
		if err != nil {
			return err
		}
		if current != scope {
			return errors.New("public setup or repository changed during direct admission")
		}
		return nil
	}
	if err := recheckScope(); err != nil {
		return writeRefusal(diag, "BOUGH_SCOPE_UNVERIFIED", err, "inspect kuku doctor and retry once the repository and setup state are stable")
	}
	child := exec.CommandContext(ctx, tool, args[start:]...)
	child.Dir = cwd
	child.Env = q.Env
	child.Stdin = os.Stdin
	child.Stdout = out
	child.Stderr = diag
	if override {
		attempt, e := beginOverride(ctx, ref, q, args[0], tool, reason, assessment)
		if e != nil {
			fmt.Fprintf(diag, "kuku: OVERRIDE_INTENT_REFUSED: %q\nfix: restore private state custody; the command was not launched\n", e.Error())
			return 4
		}
		defer attempt.close()
		_, runErr := fmt.Fprintf(diag, "kuku: override intent %s@%s; self-declared attribution, no authority granted\n", attempt.ref.Path, attempt.ref.SHA256)
		if runErr == nil {
			runErr = attempt.recheck()
		}
		if runErr == nil {
			runErr = verifySelected()
		}
		if runErr == nil {
			runErr = recheckScope()
		}
		if runErr == nil {
			runErr = verifyHome()
		}
		if runErr == nil {
			runErr = child.Run()
		} else {
			reason := runErr.Error()
			if len(reason) > 4096 {
				reason = reason[:4096]
			}
			fmt.Fprintf(diag, "kuku: OVERRIDE_PRELAUNCH_REFUSED: %q\nfix: restore private state custody and verify the selected tools and scope before retrying; the command was not launched\n", reason)
		}
		exit, signal, phase := commandExit(child, runErr)
		if e = attempt.finish(child, runErr); e != nil {
			fmt.Fprintf(diag, "kuku: OVERRIDE_OUTCOME_INCOMPLETE: %q; intent=%s@%s child_exit=%d signal=%d\nfix: preserve this attempt; never replay to fill a missing outcome\n", e.Error(), attempt.ref.Path, attempt.ref.SHA256, exit, signal)
			return 4
		}
		if phase == "io_or_wait_failed" {
			return 4
		}
		return exit
	}
	if err := verifyHome(); err != nil {
		return reportDirectCustodyRefusal(diag, err)
	}
	if err := child.Run(); err != nil {
		if ctx.Err() != nil {
			return 130
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode()
		}
		fmt.Fprintf(diag, "kuku: COMMAND_EXEC_FAILED: %q\nfix: inspect the configured executable\n", err.Error())
		return 4
	}
	return 0
}
