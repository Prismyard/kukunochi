package qualification

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/kukupolicy"
)

// ErrCheckIsolationUnavailable reports that an explicitly selected check
// isolation boundary could not be enforced before check execution.
var ErrCheckIsolationUnavailable = errors.New("CHECK_ISOLATION_UNAVAILABLE: requested OS check isolation boundary is unavailable")

type checkIsolationContextKey struct{}
type isolationObserverKey struct{}

// WithCheckIsolationObserver reports a confirmed check launch to the local
// result renderer. The callback runs synchronously and grants no authority.
// A configured policy alone, including one that failed setup, is not a launch.
func WithCheckIsolationObserver(ctx context.Context, observe func(string)) context.Context {
	return context.WithValue(ctx, isolationObserverKey{}, observe)
}

func observeIsolation(ctx context.Context, policy *kukupolicy.CheckIsolationPolicy) {
	if observe, _ := ctx.Value(isolationObserverKey{}).(func(string)); observe != nil {
		observe(policy.Describe())
	}
}

// WithCheckIsolation attaches an explicit CheckIsolationPolicy to ctx for
// RunAdvice and RunFreshCommands.
func WithCheckIsolation(ctx context.Context, policy kukupolicy.CheckIsolationPolicy) context.Context {
	if ctx == nil {
		return nil
	}
	return context.WithValue(ctx, checkIsolationContextKey{}, policy.Effective())
}

// CheckIsolationFromContext retrieves an attached isolation policy, if any.
func CheckIsolationFromContext(ctx context.Context) (kukupolicy.CheckIsolationPolicy, bool) {
	if ctx == nil {
		return kukupolicy.CheckIsolationPolicy{}, false
	}
	policy, ok := ctx.Value(checkIsolationContextKey{}).(kukupolicy.CheckIsolationPolicy)
	return policy, ok
}

// IsolationFilterForArch returns the cBPF seccomp bytecode for the requested
// Linux architecture ("amd64" or "arm64") and network posture.
func IsolationFilterForArch(goarch string, blockNetwork bool) ([]byte, error) {
	return isoFilterForArch(goarch, blockNetwork)
}

type sealedExec struct {
	execPath   string
	execArgv   []string
	extraFiles []*os.File
	toolSHA    string
	interpPath string
	interpSHA  string
	owned      []*offSealedTool
	// copies replaces owned on macOS (iso_copy_exec.go); it is nil on Linux.
	copies []*isoCopiedTool
}

func (s *sealedExec) close() {
	if s == nil {
		return
	}
	for _, tool := range s.owned {
		tool.close()
	}
	for _, tool := range s.copies {
		tool.close()
	}
}

func (s *sealedExec) verify() error {
	if s != nil && len(s.owned) == 0 && len(s.copies) != 0 {
		for _, tool := range s.copies {
			if err := tool.verify(); err != nil {
				return err
			}
		}
		return nil
	}
	if s == nil || len(s.owned) == 0 {
		return errors.New("sealed execution descriptors unavailable")
	}
	for _, tool := range s.owned {
		if err := tool.verifySealed(); err != nil {
			return err
		}
	}
	return nil
}

// runIsolatedCheck executes one check under an explicit CheckIsolationPolicy.
// Modes other than "off" seal both ELF binaries and #! scripts + interpreters
// into kernel-sealed memfds before execution (closing the same-UID exec race)
// and fail closed with ErrCheckIsolationUnavailable if the boundary cannot be
// established.
func runIsolatedCheck(parent context.Context, policy kukupolicy.CheckIsolationPolicy, check AdviceCheck, limits AdviceLimits) (result AdviceResult, resultErr error) {
	eff := policy.Effective()
	if err := eff.Validate(false); err != nil {
		return AdviceResult{}, errors.Join(ErrCheckIsolationUnavailable, err)
	}
	if eff.Mode == kukupolicy.IsolationOff {
		return runAdviceCheck(parent, check, limits), nil
	}
	if runtime.GOOS != "linux" && (eff.Mode == kukupolicy.IsolationUnshare || eff.Mode == kukupolicy.IsolationBwrap) {
		return AdviceResult{}, errors.Join(ErrCheckIsolationUnavailable, errors.New(eff.Mode+" isolation needs Linux namespaces and is not available on "+runtime.GOOS+"; use isolation off or env"))
	}

	started := time.Now()
	defer func() {
		if resultErr == nil {
			h := sha256.Sum256(result.Output)
			result.OutputSHA256 = hex.EncodeToString(h[:])
			result.DurationMillis = time.Since(started).Milliseconds()
		}
	}()
	if eff.Mode == kukupolicy.IsolationBwrap {
		result, resultErr = isoRunBwrap(parent, eff, check, limits)

		if resultErr == nil {
			switch result.Code {
			case "GREEN", "CHECK_FAILED", "OUTPUT_CAPTURE", "PROCESS_CLEANUP":
				observeIsolation(parent, &eff)
			}
		}
		return result, resultErr
	}
	result = AdviceResult{
		ID:     check.ID,
		Argv:   append([]string{}, check.Argv...),
		Env:    append([]string{}, check.Env...),
		Dir:    check.Dir,
		SHA256: check.SHA256,
		RC:     255,
		Output: []byte{},
		Code:   "CHECK_INVALID",
	}
	if parent.Err() != nil {
		result.Code = "CHECK_CANCELLED"
		return result, nil
	}
	if !adviceText(check.ID, 128) || len(check.Argv) < 1 || len(check.Argv) > 256 || !advicePath(check.Argv[0]) || !runnerHex(check.SHA256, 64) {
		return result, nil
	}
	for _, arg := range check.Argv {
		if !utf8.ValidString(arg) || strings.ContainsRune(arg, 0) || len(arg) > 1<<20 {
			return result, nil
		}
	}
	if !adviceEnvironment(check.Env) {
		result.Code = "ENVIRONMENT_INVALID"
		return result, nil
	}
	directory, err := adviceDirectory(check.Dir)
	if err != nil {
		result.Code = "DIRECTORY_INVALID"
		return result, nil
	}

	var sealed *sealedExec
	var code string
	var sealErr error
	if runtime.GOOS == "darwin" {

		sealed, code, sealErr = isoCopyCommand(check.Argv, check.SHA256)
	} else {
		sealed, code, sealErr = isoSealCommand(check.Argv, check.SHA256, 3)
	}
	if sealErr != nil {
		if errors.Is(sealErr, ErrCheckIsolationUnavailable) {
			return AdviceResult{}, sealErr
		}
		if code != "" {
			result.Code = code
			return result, nil
		}
		result.Code = "TOOL_UNAVAILABLE"
		return result, nil
	}
	defer sealed.close()

	result.SHA256 = sealed.toolSHA
	result.ExecutedArgv = append([]string{}, sealed.execArgv...)
	result.InterpreterPath = sealed.interpPath
	result.InterpreterSHA256 = sealed.interpSHA

	if eff.ROTree {
		restore, roErr := makeTreeReadOnly(check.Dir)
		if roErr != nil {
			return AdviceResult{}, errors.Join(ErrCheckIsolationUnavailable, roErr)
		}
		defer restore()
	}

	deadline, stopDeadline := context.WithTimeout(parent, limits.Timeout)
	defer stopDeadline()
	ctx, cancel := context.WithCancelCause(deadline)
	defer cancel(nil)
	output := &adviceOutput{limit: limits.OutputBytes, cancel: cancel}

	cmd := exec.CommandContext(ctx, sealed.execPath)
	cmd.Path = sealed.execPath
	cmd.Args = append([]string{}, sealed.execArgv...)
	cmd.Env = append([]string{}, check.Env...)
	cmd.Dir = check.Dir
	cmd.ExtraFiles = sealed.extraFiles
	cmd.WaitDelay = adviceWaitDelay
	if eff.Mode == kukupolicy.IsolationUnshare {
		if err := isoConfigureUnshare(cmd, eff.Network); err != nil {
			return AdviceResult{}, errors.Join(ErrCheckIsolationUnavailable, err)
		}
	} else {
		isoConfigureCleanProcessGroup(cmd)
	}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return adviceKillGroup(cmd.Process.Pid)
	}

	waitErr, captureErr, cleanupErr := adviceExecute(cmd, output)
	if cmd.Process != nil {
		observeIsolation(parent, &eff)
	}
	if eff.Mode == kukupolicy.IsolationUnshare && waitErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(waitErr, &exitErr) && parent.Err() == nil && deadline.Err() == nil && !errors.Is(context.Cause(ctx), errAdviceOutputLimit) {
			return AdviceResult{}, errors.Join(ErrCheckIsolationUnavailable, waitErr)
		}
	}

	result.Output, result.OutputBytes, result.Truncated = output.snapshot()
	result.RC = adviceExitCode(waitErr)
	switch {
	case errors.Is(context.Cause(ctx), errAdviceOutputLimit):
		result.Code = "OUTPUT_LIMIT"
	case errors.Is(deadline.Err(), context.DeadlineExceeded):
		result.Code = "CHECK_TIMEOUT"
	case parent.Err() != nil:
		result.Code = "CHECK_CANCELLED"
	default:
		result.Code = adviceProcessCode(waitErr, captureErr, cleanupErr)
	}
	if sealed.verify() != nil {
		result.Code = "TOOL_CHANGED"
	}
	if after, e := adviceDirectory(check.Dir); e != nil || !os.SameFile(directory, after) {
		result.Code = "DIRECTORY_CHANGED"
	}
	return result, nil
}

type savedMode struct {
	path string
	mode fs.FileMode
}

func makeTreeReadOnly(root string) (func(), error) {
	var dirs []savedMode
	var files []savedMode
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		if info.IsDir() {
			dirs = append(dirs, savedMode{p, info.Mode().Perm()})
		} else if info.Mode().IsRegular() {
			files = append(files, savedMode{p, info.Mode().Perm()})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	restore := func() {
		for _, d := range dirs {
			_ = os.Chmod(d.path, d.mode|0200)
		}
		for _, f := range files {
			_ = os.Chmod(f.path, f.mode)
		}
		for i := len(dirs) - 1; i >= 0; i-- {
			_ = os.Chmod(dirs[i].path, dirs[i].mode)
		}
	}
	for _, f := range files {
		if err := os.Chmod(f.path, f.mode&^0222); err != nil {
			restore()
			return nil, err
		}
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := os.Chmod(dirs[i].path, dirs[i].mode&^0222); err != nil {
			restore()
			return nil, err
		}
	}
	return restore, nil
}

func parseShebangFromBytes(head []byte) (string, []string, string) {
	if len(head) < 2 || head[0] != '#' || head[1] != '!' {
		return "", nil, ""
	}
	newline := strings.IndexByte(string(head), '\n')
	if newline < 0 {
		if len(head) > 4096 {
			return "", nil, "INTERPRETER_INVALID"
		}
		newline = len(head)
	}
	line := strings.TrimSpace(string(head[2:newline]))
	fields := strings.Fields(line)
	if len(fields) == 0 || len(fields) > 2 || !advicePath(fields[0]) {
		return "", nil, "INTERPRETER_INVALID"
	}
	if fields[0] == "/usr/bin/env" || fields[0] == "/bin/env" {
		return "", nil, "INTERPRETER_UNPINNED"
	}
	return fields[0], fields, ""
}

// wrapRecordRootIsolation wraps argv in a bwrap user+mount namespace on Linux
// that mounts an inaccessible 0000 tmpfs over every existing guard record root
// so candidate check code cannot read or mutate guard records by absolute path.
func wrapRecordRootIsolation(argv []string, workDir string, scratchDirs []string, roots []string) ([]string, error) {
	if len(roots) == 0 {
		return argv, nil
	}
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("%w: record-root mount isolation requires Linux", ErrTransport)
	}
	if err := verifyRecordIsolationLauncher(offLauncherPath); err != nil {
		return nil, fmt.Errorf("%w: record-root isolation launcher unavailable: %v", ErrTransport, err)
	}

	cleanWork := filepath.Clean(workDir)
	cleanScratches := make([]string, 0, len(scratchDirs))
	for _, s := range scratchDirs {
		if s != "" {
			cleanScratches = append(cleanScratches, filepath.Clean(s))
		}
	}

	bwrapArgs := []string{
		offLauncherPath,
		"--unshare-user",
		"--die-with-parent",
		"--dev-bind", "/", "/",
	}
	masked := 0
	for _, root := range roots {
		cleanRoot := filepath.Clean(root)
		if !filepath.IsAbs(cleanRoot) || cleanRoot == "/" || cleanRoot != root {
			return nil, fmt.Errorf("%w: invalid protected record root %q", ErrTransport, root)
		}
		if pathOverlapsAncestor(cleanRoot, cleanWork) {
			return nil, fmt.Errorf("%w: protected record root %q overlaps candidate tree %q", ErrTransport, cleanRoot, cleanWork)
		}
		for _, s := range cleanScratches {
			if pathOverlapsAncestor(cleanRoot, s) {
				return nil, fmt.Errorf("%w: protected record root %q overlaps check scratch %q", ErrTransport, cleanRoot, s)
			}
		}
		info, statErr := os.Lstat(cleanRoot)
		if os.IsNotExist(statErr) {
			continue
		}
		if statErr != nil {
			return nil, fmt.Errorf("%w: stat protected record root %q: %v", ErrTransport, cleanRoot, statErr)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("%w: protected record root %q is not a directory", ErrTransport, cleanRoot)
		}
		bwrapArgs = append(bwrapArgs, "--perms", "0000", "--tmpfs", cleanRoot)
		masked++
	}
	if masked == 0 {
		return argv, nil
	}
	bwrapArgs = append(bwrapArgs, "--")
	bwrapArgs = append(bwrapArgs, argv...)
	return bwrapArgs, nil
}

func verifyRecordIsolationLauncher(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("invalid launcher path %q", path)
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid) != 0 || info.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("unsafe launcher directory %q", dir)
		}
		if dir == "/" {
			break
		}
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid) != 0 || info.Mode().Perm()&0111 == 0 || info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("unsafe launcher file %q", path)
	}
	return nil
}

func pathOverlapsAncestor(root, target string) bool {
	return target == root || strings.HasPrefix(target, root+"/")
}
