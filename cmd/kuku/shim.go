package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/prismyard/kukunochi/internal/commandguard"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukuproject"
	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

type shimToolStatus struct {
	Tool          string `json:"tool"`
	ShimPath      string `json:"shim_path"`
	Installed     bool   `json:"installed"`
	PointsToKuku  bool   `json:"points_to_kuku"`
	ShimFirstPath bool   `json:"shim_first_on_path"`
	RealTool      string `json:"real_tool,omitempty"`
	RealToolError string `json:"real_tool_error,omitempty"`
}

type shimReport struct {
	Schema     string           `json:"schema"`
	Action     string           `json:"action"`
	Dir        string           `json:"dir"`
	KukuBinary string           `json:"kuku_binary"`
	ExportLine string           `json:"export_line"`
	Tools      []shimToolStatus `json:"tools"`
}

func runInvocation(ctx context.Context, argv0 string, args []string, out, stderr io.Writer) int {
	base := filepath.Base(argv0)
	if base == "jj" || base == "git" {
		selfPath, _ := os.Executable()
		return runShimTool(ctx, base, selfPath, args, out, stderr)
	}
	return run(ctx, args, out, stderr)
}

func defaultShimDir() (string, error) {
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		if !filepath.IsAbs(xdg) {
			return "", errors.New("XDG_DATA_HOME must be an absolute path")
		}
		return filepath.Join(xdg, "kukunochi", "shims"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share", "kukunochi", "shims"), nil
}

func resolveShimDir(explicit string) (string, error) {
	if explicit == "" {
		return defaultShimDir()
	}
	abs, err := filepath.Abs(explicit)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

func resolveKukuSelf(explicit string) (string, error) {
	path := explicit
	if path == "" {
		var err error
		path, err = os.Executable()
		if err != nil {
			return "", err
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return "", errors.New("kuku binary path must be a regular executable")
	}
	return resolved, nil
}

func runShim(ctx context.Context, args []string, out, diag io.Writer) int {
	if len(args) == 0 {
		return usageRefusal(diag, "shim requires a subcommand: install, print-dir, status, or exec", "run kuku help shim")
	}
	switch args[0] {
	case "print-dir":
		return runShimPrintDir(args[1:], out, diag)
	case "install":
		return runShimInstall(args[1:], out, diag)
	case "status":
		return runShimStatus(args[1:], out, diag)
	case "exec":
		return runShimExec(ctx, args[1:], out, diag)
	default:
		return usageRefusal(diag, "unknown shim subcommand: "+args[0], "use install, print-dir, status, or exec")
	}
}

func runShimPrintDir(args []string, out, diag io.Writer) int {
	fs := flag.NewFlagSet("shim print-dir", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dirFlag := fs.String("dir", "", "explicit shim directory")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return writeHelp(out, diag, commandHelp("shim"))
		}
		return usageRefusal(diag, err.Error(), "run kuku shim print-dir [--dir DIR]")
	}
	if fs.NArg() != 0 {
		return usageRefusal(diag, "shim print-dir accepts no positional arguments", "run kuku shim print-dir [--dir DIR]")
	}
	dir, err := resolveShimDir(*dirFlag)
	if err != nil {
		fmt.Fprintf(diag, "kuku: SHIM_DIR_REFUSED: %q\nfix: pass an explicit --dir path\n", err.Error())
		return 1
	}
	if _, err := fmt.Fprintln(out, dir); err != nil {
		return reportWriteFailure(diag, err)
	}
	return 0
}

func runShimInstall(args []string, out, diag io.Writer) int {
	fs := flag.NewFlagSet("shim install", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dirFlag := fs.String("dir", "", "shim directory")
	kukuFlag := fs.String("kuku", "", "explicit kuku executable path")
	asJSON := fs.Bool("json", false, "write JSON report")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return writeHelp(out, diag, commandHelp("shim"))
		}
		return usageRefusal(diag, err.Error(), "run kuku shim install [--dir DIR] [--json]")
	}
	if fs.NArg() != 0 {
		return usageRefusal(diag, "shim install accepts no positional arguments", "run kuku shim install [--dir DIR] [--json]")
	}
	dir, err := resolveShimDir(*dirFlag)
	if err != nil {
		fmt.Fprintf(diag, "kuku: SHIM_INSTALL_REFUSED: %q\nfix: select a valid --dir path\n", err.Error())
		return 1
	}
	kukuBin, err := resolveKukuSelf(*kukuFlag)
	if err != nil {
		fmt.Fprintf(diag, "kuku: SHIM_INSTALL_REFUSED: %q\nfix: run from an installed kuku executable\n", err.Error())
		return 1
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		fmt.Fprintf(diag, "kuku: SHIM_INSTALL_REFUSED: %q\nfix: ensure --dir is writable\n", err.Error())
		return 1
	}
	kukuInfo, err := os.Stat(kukuBin)
	if err != nil {
		fmt.Fprintf(diag, "kuku: SHIM_INSTALL_REFUSED: %q\nfix: verify the kuku executable\n", err.Error())
		return 1
	}
	for _, tool := range []string{"jj", "git"} {
		linkPath := filepath.Join(dir, tool)
		if err := installSingleShim(linkPath, kukuBin, kukuInfo); err != nil {
			fmt.Fprintf(diag, "kuku: SHIM_INSTALL_REFUSED: %q\nfix: remove any conflicting non-shim entry at %q and retry\n", err.Error(), linkPath)
			return 1
		}
	}
	report := inspectShimDir("install", dir, kukuBin, os.Getenv("PATH"))
	return writeShimReport(out, diag, report, *asJSON)
}

func installSingleShim(linkPath, kukuBin string, kukuInfo os.FileInfo) error {
	existing, err := os.Lstat(linkPath)
	if err == nil {
		if existing.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("refusing to overwrite non-symlink file %s", linkPath)
		}
		if resolved, evalErr := filepath.EvalSymlinks(linkPath); evalErr == nil {
			if targetInfo, statErr := os.Stat(resolved); statErr == nil && os.SameFile(targetInfo, kukuInfo) {
				return nil
			}
		}
		if err := os.Remove(linkPath); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Symlink(kukuBin, linkPath)
}

func runShimStatus(args []string, out, diag io.Writer) int {
	fs := flag.NewFlagSet("shim status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dirFlag := fs.String("dir", "", "shim directory")
	kukuFlag := fs.String("kuku", "", "explicit kuku executable path")
	asJSON := fs.Bool("json", false, "write JSON report")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return writeHelp(out, diag, commandHelp("shim"))
		}
		return usageRefusal(diag, err.Error(), "run kuku shim status [--dir DIR] [--json]")
	}
	if fs.NArg() != 0 {
		return usageRefusal(diag, "shim status accepts no positional arguments", "run kuku shim status [--dir DIR] [--json]")
	}
	dir, err := resolveShimDir(*dirFlag)
	if err != nil {
		fmt.Fprintf(diag, "kuku: SHIM_STATUS_REFUSED: %q\nfix: select a valid --dir path\n", err.Error())
		return 1
	}
	kukuBin, err := resolveKukuSelf(*kukuFlag)
	if err != nil {
		fmt.Fprintf(diag, "kuku: SHIM_STATUS_REFUSED: %q\nfix: run from an installed kuku executable\n", err.Error())
		return 1
	}
	report := inspectShimDir("status", dir, kukuBin, os.Getenv("PATH"))
	return writeShimReport(out, diag, report, *asJSON)
}

func inspectShimDir(action, dir, kukuBin, envPATH string) shimReport {
	kukuInfo, _ := os.Stat(kukuBin)
	report := shimReport{
		Schema:     "kuku.shim.v1",
		Action:     action,
		Dir:        dir,
		KukuBinary: kukuBin,
		ExportLine: fmt.Sprintf("export PATH=%q:\"$PATH\"", dir),
		Tools:      make([]shimToolStatus, 0, 2),
	}
	for _, tool := range []string{"jj", "git"} {
		linkPath := filepath.Join(dir, tool)
		st := shimToolStatus{Tool: tool, ShimPath: linkPath}
		if linfo, err := os.Lstat(linkPath); err == nil && linfo.Mode()&os.ModeSymlink != 0 {
			st.Installed = true
			if resolved, evalErr := filepath.EvalSymlinks(linkPath); evalErr == nil && kukuInfo != nil {
				if targetInfo, statErr := os.Stat(resolved); statErr == nil && os.SameFile(targetInfo, kukuInfo) {
					st.PointsToKuku = true
				}
			}
		}
		if first, err := firstToolOnPATH(tool, envPATH); err == nil {
			if firstInfo, e1 := os.Stat(first); e1 == nil {
				if linkInfo, e2 := os.Stat(linkPath); e2 == nil && os.SameFile(firstInfo, linkInfo) {
					st.ShimFirstPath = true
				}
			}
		}
		if realPath, err := resolveRealTool(tool, kukuBin, envPATH); err == nil {
			st.RealTool = realPath
		} else {
			st.RealToolError = err.Error()
		}
		report.Tools = append(report.Tools, st)
	}
	return report
}

func writeShimReport(out, diag io.Writer, report shimReport, asJSON bool) int {
	if asJSON {
		if err := json.NewEncoder(out).Encode(report); err != nil {
			return reportWriteFailure(diag, err)
		}
		return 0
	}
	var b strings.Builder
	fmt.Fprintf(&b, "shim dir: %s\nkuku binary: %s\n", report.Dir, report.KukuBinary)
	for _, t := range report.Tools {
		stateText := "absent"
		if t.Installed && t.PointsToKuku {
			stateText = "installed"
		} else if t.Installed {
			stateText = "foreign-symlink"
		}
		realText := t.RealTool
		if realText == "" {
			realText = "unavailable (" + t.RealToolError + ")"
		}
		fmt.Fprintf(&b, "%s: %s (first_on_path=%t, real=%s)\n", t.Tool, stateText, t.ShimFirstPath, realText)
	}
	fmt.Fprintf(&b, "shell setup (manual; kuku never edits shell rc files):\n  %s\n", report.ExportLine)
	if _, err := io.WriteString(out, b.String()); err != nil {
		return reportWriteFailure(diag, err)
	}
	return 0
}

func runShimExec(ctx context.Context, args []string, out, diag io.Writer) int {
	if len(args) < 2 || (args[0] != "jj" && args[0] != "git") {
		return usageRefusal(diag, "shim exec requires (jj|git) [--self PATH] -- ARGV", "run kuku shim exec jj -- status")
	}
	toolName := args[0]
	rest := args[1:]
	selfPath := ""
	if len(rest) >= 2 && rest[0] == "--self" {
		selfPath = rest[1]
		rest = rest[2:]
	}
	if len(rest) == 0 || rest[0] != "--" {
		return usageRefusal(diag, "shim exec requires -- before forwarded arguments", "run kuku shim exec "+toolName+" -- ARGV")
	}
	if selfPath == "" {
		selfPath, _ = os.Executable()
	}
	return runShimTool(ctx, toolName, selfPath, rest[1:], out, diag)
}

func runShimTool(ctx context.Context, toolName, selfPath string, args []string, out, diag io.Writer) int {
	cwd, err := os.Getwd()
	if err != nil {
		return reportWriteFailure(diag, err)
	}
	candidates := shimCandidateDirs(toolName, cwd, args)
	for _, dir := range candidates {
		ref, configured, refErr := trustedProjectReference(toolName, dir)
		if configured {
			if refErr != nil {
				fmt.Fprintf(diag, "kuku: SHIM_PROJECT_REFUSED: %q\nfix: run kuku init inside the project to review and trust kuku.toml, or invoke the real %s binary explicitly\n", refErr.Error(), toolName)
				return 1
			}
			return runShimConfiguredProject(ctx, toolName, selfPath, ref, cwd, args, out, diag)
		}
	}
	realBin, err := resolveRealTool(toolName, selfPath, os.Getenv("PATH"))
	if err != nil {
		fmt.Fprintf(diag, "kuku: SHIM_REAL_TOOL_UNAVAILABLE: %q\nfix: install %s on PATH outside the shim directory\n", err.Error(), toolName)
		return 127
	}
	child := exec.CommandContext(ctx, realBin, args...)
	child.Dir = cwd
	child.Env = os.Environ()
	child.Stdin = os.Stdin
	child.Stdout = out
	child.Stderr = diag
	if err := child.Run(); err != nil {
		if ctx.Err() != nil {
			return 130
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		fmt.Fprintf(diag, "kuku: SHIM_EXEC_FAILED: %q\nfix: inspect %q\n", err.Error(), realBin)
		return 4
	}
	return 0
}

func runShimConfiguredProject(ctx context.Context, toolName, selfPath, refText, cwd string, args []string, out, diag io.Writer) int {
	ref, err := state.ParseReference(refText)
	if err != nil {
		fmt.Fprintf(diag, "kuku: PROFILE_REFUSED: %q\nfix: inspect the project's immutable settings generation\n", err.Error())
		return 1
	}
	cfg, err := settings.Load(ref)
	if err != nil {
		fmt.Fprintf(diag, "kuku: PROFILE_REFUSED: %q\nfix: inspect the exact immutable settings generation\n", err.Error())
		return 1
	}
	d := cfg.View()

	if d.Policy == "house" || (d.JJGuards != nil && d.JJGuards.DirectMode == "routed") {
		directArgs := make([]string, 0, len(args)+4)
		directArgs = append(directArgs, toolName, "--profile", refText, "--")
		directArgs = append(directArgs, args...)
		return runDirectCommand(ctx, directArgs, out, diag)
	}

	if toolName == "git" && (os.Getenv("GIT_DIR") != "" || os.Getenv("GIT_WORK_TREE") != "") {
		fmt.Fprintln(diag, "kuku: SHIM_GIT_ENV_REFUSED: \"ambient GIT_DIR or GIT_WORK_TREE cannot target a configured Kukunochi project through the shim\"\nfix: unset GIT_DIR and GIT_WORK_TREE and invoke git inside the project directory or with -C <repo>")
		return 1
	}
	if err := settings.VerifyConfigHome(d); err != nil {
		return reportDirectCustodyRefusal(diag, err)
	}
	executionPath, err := cfg.ExecutionPath()
	if err != nil {
		return writeRefusal(diag, "PROFILE_REFUSED", err, "pass a valid immutable --profile FILE@SHA256 or rerun kuku init")
	}
	env := []string{"PATH=" + executionPath, "HOME=" + d.ConfigHome, "LC_ALL=C", "TZ=UTC"}
	verify := func() error {
		fresh, e := settings.Load(ref)
		if e != nil || fresh.Digest() != cfg.Digest() {
			return errors.New("immutable settings changed")
		}
		if e := settings.VerifyConfigHome(d); e != nil {
			return e
		}
		if d.JJ.Provenance == settings.LocalBytePin {
			return settings.VerifyLocalToolchain(cfg)
		}
		if installedDirectToolVerifier == nil {
			return errors.New("signed tool custody requires its installation adapter")
		}
		return installedDirectToolVerifier(cfg)
	}
	if err := verify(); err != nil {
		return reportDirectCustodyRefusal(diag, err)
	}

	guardDTO := d
	wildRelaxedDefaultSnapshot := false
	if d.JJGuards != nil {
		cloned := d.JJGuards.Clone()

		if toolName == "jj" && cloned.DefaultRoomSnapshot {
			cloned.DefaultRoomSnapshot = false
			wildRelaxedDefaultSnapshot = true
		}
		guardDTO.JJGuards = cloned
	}

	q := commandguard.Request{
		Settings: guardDTO,
		Args:     args,
		CWD:      cwd,
		Env:      env,
		Reader:   jj.Reader{Executable: d.JJ.Binary, Dir: cwd, Env: env},
		Evidence: directEvidence,
	}
	tool := d.JJ.Binary
	verifySelected := verify
	if toolName == "git" {
		if d.JJGuards != nil && d.JJGuards.Git != nil {
			pin := d.JJGuards.Git
			verifyGit := func() error {
				raw, e := state.ReadExecutable(filepath.Dir(pin.Path), filepath.Base(pin.Path), 256<<20)
				if e != nil || state.Digest(raw) != pin.SHA256 {
					return errors.New("configured Git executable differs")
				}
				return nil
			}
			if err := verifyGit(); err != nil {
				return reportDirectCustodyRefusal(diag, err)
			}
			tool = pin.Path
			verifySelected = func() error { return errors.Join(verify(), verifyGit()) }
		} else if d.JJGuards != nil && d.JJGuards.Enabled() {
			fmt.Fprintln(diag, "kuku: GIT_TOOL_UNCONFIGURED\nfix: run kuku init --git FILE to retain this machine's Git; no PATH fallback is used")
			return 1
		} else {
			realBin, err := resolveRealTool("git", selfPath, os.Getenv("PATH"))
			if err != nil {
				fmt.Fprintf(diag, "kuku: SHIM_REAL_TOOL_UNAVAILABLE: %q\nfix: install git on PATH outside the shim directory\n", err.Error())
				return 127
			}
			tool = realBin
		}
	}

	var result commandguard.Result
	if toolName == "git" {
		result, err = commandguard.CheckGit(ctx, q, tool)
	} else {
		result, err = commandguard.CheckJJ(ctx, q)
	}
	var notInspected []string
	for _, name := range result.NotInspected {
		if wildRelaxedDefaultSnapshot && name == "default_room_snapshot" {
			continue
		}
		notInspected = append(notInspected, name)
	}
	if len(notInspected) > 0 {
		if _, e := fmt.Fprintln(diag, "kuku: not inspected (OFF):", strings.Join(notInspected, ", ")); e != nil {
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
	if err := verifySelected(); err != nil {
		return reportDirectCustodyRefusal(diag, err)
	}

	child := exec.CommandContext(ctx, tool, args...)
	child.Dir = cwd
	child.Env = q.Env
	child.Stdin = os.Stdin
	child.Stdout = out
	child.Stderr = diag
	if err := child.Run(); err != nil {
		if ctx.Err() != nil {
			return 130
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		fmt.Fprintf(diag, "kuku: COMMAND_EXEC_FAILED: %q\nfix: inspect the configured executable\n", err.Error())
		return 4
	}
	return 0
}

func shimCandidateDirs(toolName, cwd string, args []string) []string {
	dirs := []string{cwd}
	addFrom := func(base, raw string) string {
		if raw == "" {
			return base
		}
		p := raw
		if !filepath.IsAbs(p) {
			p = filepath.Join(base, p)
		}
		p = filepath.Clean(p)
		for _, existing := range dirs {
			if existing == p {
				return p
			}
		}
		dirs = append(dirs, p)
		return p
	}
	add := func(raw string) {
		_ = addFrom(cwd, raw)
	}
	if toolName == "jj" {
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "--" {
				break
			}
			if (a == "-R" || a == "--repository") && i+1 < len(args) {
				i++
				add(args[i])
			} else if strings.HasPrefix(a, "--repository=") {
				add(strings.TrimPrefix(a, "--repository="))
			} else if strings.HasPrefix(a, "-R") && len(a) > 2 {
				add(strings.TrimPrefix(a[2:], "="))
			}
		}
		return dirs
	}

	if wt := os.Getenv("GIT_WORK_TREE"); wt != "" {
		add(wt)
	}
	if gd := os.Getenv("GIT_DIR"); gd != "" {
		resolvedGD := addFrom(cwd, gd)
		if filepath.Base(resolvedGD) == ".git" {
			add(filepath.Dir(resolvedGD))
		}
	}

	curDir := cwd
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			break
		}
		if a == "-C" && i+1 < len(args) {
			i++
			curDir = addFrom(curDir, args[i])
			continue
		}
		if strings.HasPrefix(a, "-C") && len(a) > 2 {
			curDir = addFrom(curDir, strings.TrimPrefix(a[2:], "="))
			continue
		}
		if (a == "--work-tree" || a == "--git-dir") && i+1 < len(args) {
			i++
			val := args[i]
			resolved := addFrom(curDir, val)
			if a == "--git-dir" && filepath.Base(resolved) == ".git" {
				_ = addFrom(curDir, filepath.Dir(resolved))
			}
			continue
		}
		if strings.HasPrefix(a, "--work-tree=") {
			_ = addFrom(curDir, strings.TrimPrefix(a, "--work-tree="))
			continue
		}
		if strings.HasPrefix(a, "--git-dir=") {
			val := strings.TrimPrefix(a, "--git-dir=")
			resolved := addFrom(curDir, val)
			if filepath.Base(resolved) == ".git" {
				_ = addFrom(curDir, filepath.Dir(resolved))
			}
			continue
		}
		if (a == "-c" || a == "--namespace" || a == "--config-env") && i+1 < len(args) {
			i++
		}
	}
	return dirs
}

func trustedProjectReference(toolName, dir string) (string, bool, error) {
	workspace := ""
	if _, root, err := kukulocal.CallerDirectory(dir, ""); err == nil && root != "" {
		workspace = root
	} else if toolName == "git" {
		workspace = findGitProjectRoot(dir)
	}
	if workspace == "" {
		return "", false, nil
	}
	configPath := filepath.Join(workspace, kukuproject.Name)
	if _, err := os.Lstat(configPath); errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	} else if err != nil {
		return "", true, err
	}
	if err := kukuproject.ReconcilePending(workspace); err != nil {
		return "", true, err
	}
	_, raw, err := kukuproject.Read(configPath)
	if err != nil {
		return "", true, err
	}
	repo, err := kukulocal.ProjectRepository(workspace)
	if err != nil {
		return "", true, err
	}
	ref, err := kukuproject.Trusted(repo, raw)
	if err != nil {
		return "", true, err
	}
	return ref, true, nil
}

func findGitProjectRoot(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return ""
	}
	for cur := resolved; ; {
		if _, err := os.Lstat(filepath.Join(cur, ".git")); err == nil {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
}

func firstToolOnPATH(toolName, envPATH string) (string, error) {
	for _, entry := range filepath.SplitList(envPATH) {
		if entry == "" {
			continue
		}
		cand := filepath.Join(entry, toolName)
		info, err := os.Stat(cand)
		if err != nil || info.IsDir() || info.Mode().Perm()&0111 == 0 {
			continue
		}
		return cand, nil
	}
	return "", fmt.Errorf("%s not found on PATH", toolName)
}

// resolveRealTool walks PATH to locate the next executable named toolName that
// does not resolve to the running kuku binary itself (preventing self-recursion
// through symlinks or hardlinks).
func resolveRealTool(toolName, selfPath, envPATH string) (string, error) {
	var selfInfo, selfEvalInfo os.FileInfo
	if selfPath != "" {
		selfInfo, _ = os.Stat(selfPath)
		if resolved, err := filepath.EvalSymlinks(selfPath); err == nil {
			selfEvalInfo, _ = os.Stat(resolved)
		}
	}
	for _, entry := range filepath.SplitList(envPATH) {
		if entry == "" {
			continue
		}
		cand := filepath.Join(entry, toolName)
		info, err := os.Stat(cand)
		if err != nil || info.IsDir() || info.Mode().Perm()&0111 == 0 {
			continue
		}
		if sameExecutable(info, selfInfo, selfEvalInfo) {
			continue
		}
		if resolved, evalErr := filepath.EvalSymlinks(cand); evalErr == nil {
			if evalInfo, statErr := os.Stat(resolved); statErr == nil && sameExecutable(evalInfo, selfInfo, selfEvalInfo) {
				continue
			}
		}
		return cand, nil
	}
	return "", fmt.Errorf("real %s not found on PATH after skipping kuku shim", toolName)
}

func sameExecutable(cand, selfInfo, selfEvalInfo os.FileInfo) bool {
	if selfInfo != nil && os.SameFile(cand, selfInfo) {
		return true
	}
	if selfEvalInfo != nil && os.SameFile(cand, selfEvalInfo) {
		return true
	}
	return false
}
