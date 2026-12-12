package qualification

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/kukupolicy"
)

var ErrCheckIsolationUnavailable = errors.New("CHECK_ISOLATION_UNAVAILABLE: requested OS check isolation boundary is unavailable")

type checkIsolationContextKey struct{}

func WithCheckIsolation(ctx context.Context, policy kukupolicy.CheckIsolationPolicy) context.Context {
	if ctx == nil {
		return nil
	}
	return context.WithValue(ctx, checkIsolationContextKey{}, policy.Effective())
}

func CheckIsolationFromContext(ctx context.Context) (kukupolicy.CheckIsolationPolicy, bool) {
	if ctx == nil {
		return kukupolicy.CheckIsolationPolicy{}, false
	}
	policy, ok := ctx.Value(checkIsolationContextKey{}).(kukupolicy.CheckIsolationPolicy)
	return policy, ok
}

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
}

func (s *sealedExec) close() {
	if s == nil {
		return
	}
	for _, tool := range s.owned {
		tool.close()
	}
}

func (s *sealedExec) verify() error {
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

func runIsolatedCheck(parent context.Context, policy kukupolicy.CheckIsolationPolicy, check AdviceCheck, limits AdviceLimits) (AdviceResult, error) {
	eff := policy.Effective()
	if err := eff.Validate(false); err != nil {
		return AdviceResult{}, errors.Join(ErrCheckIsolationUnavailable, err)
	}
	if eff.Mode == kukupolicy.IsolationOff {
		return runAdviceCheck(parent, check, limits), nil
	}
	if eff.Mode == kukupolicy.IsolationBwrap {
		return isoRunBwrap(parent, eff, check, limits)
	}

	started := time.Now()
	result := AdviceResult{
		ID:     check.ID,
		Argv:   append([]string{}, check.Argv...),
		Env:    append([]string{}, check.Env...),
		Dir:    check.Dir,
		SHA256: check.SHA256,
		RC:     255,
		Output: []byte{},
		Code:   "CHECK_INVALID",
	}
	finish := func() {
		h := sha256.Sum256(result.Output)
		result.OutputSHA256 = hex.EncodeToString(h[:])
		result.DurationMillis = time.Since(started).Milliseconds()
	}
	defer finish()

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

	sealed, code, sealErr := isoSealCommand(check.Argv, check.SHA256, 3)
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

