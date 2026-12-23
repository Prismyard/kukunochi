package qualification

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

type AdviceCheck struct {
	ID     string   `json:"id"`
	Argv   []string `json:"argv"`
	Env    []string `json:"env"`
	Dir    string   `json:"dir"`
	SHA256 string   `json:"sha256"`
}

type AdviceLimits struct {
	OutputBytes int64
	Timeout     time.Duration
}

type AdviceResult struct {
	ID                string   `json:"id"`
	Argv              []string `json:"argv"`
	ExecutedArgv      []string `json:"executed_argv,omitempty"`
	Env               []string `json:"env"`
	Dir               string   `json:"dir"`
	SHA256            string   `json:"sha256"`
	OutputSHA256      string   `json:"output_sha256"`
	RC                int      `json:"rc"`
	Output            []byte   `json:"output"`
	OutputBytes       int64    `json:"output_bytes"`
	Truncated         bool     `json:"truncated"`
	Code              string   `json:"code"`
	DurationMillis    int64    `json:"duration_millis"`
	InterpreterPath   string   `json:"interpreter_path,omitempty"`
	InterpreterSHA256 string   `json:"interpreter_sha256,omitempty"`
}

var errAdviceOutputLimit = errors.New("advice output limit exceeded")

var ErrOffDescendantContainmentUnavailable = errors.New("OFF_DESCENDANT_CONTAINMENT_UNAVAILABLE: no check started; required OS-enforced boundary unavailable")

type offDescendantRequirementKey struct{}
type offUnavailableRequirement struct{}

func RequireOffDescendantContainment(ctx context.Context) context.Context {
	if ctx == nil {
		return nil
	}
	if _, unavailable := ctx.Value(offDescendantRequirementKey{}).(offUnavailableRequirement); unavailable {
		return ctx
	}
	return context.WithValue(ctx, offDescendantRequirementKey{}, true)
}

func RequireUnavailableOffDescendantContainment(ctx context.Context) context.Context {
	if ctx == nil {
		return nil
	}
	return context.WithValue(ctx, offDescendantRequirementKey{}, offUnavailableRequirement{})
}

const adviceWaitDelay = time.Second

func RunAdvice(ctx context.Context, checks []AdviceCheck, limits AdviceLimits) ([]AdviceResult, error) {
	return RunFreshCommands(ctx, checks, limits)
}

func RunFreshCommands(ctx context.Context, checks []AdviceCheck, limits AdviceLimits) ([]AdviceResult, error) {
	if ctx == nil || len(checks) < 1 || len(checks) > 64 || limits.OutputBytes < 1 || limits.OutputBytes > 16<<20 || limits.Timeout <= 0 || limits.Timeout > 24*time.Hour {
		return nil, errors.New("ADVICE_LIMITS_INVALID: use 1-64 checks, 1-16777216 output bytes and a timeout up to 24 hours")
	}
	requirement := ctx.Value(offDescendantRequirementKey{})
	required, _ := requirement.(bool)
	_, unavailable := requirement.(offUnavailableRequirement)
	if required || unavailable {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if unavailable {
			return nil, ErrOffDescendantContainmentUnavailable
		}
		results := make([]AdviceResult, 0, len(checks))
		for _, check := range checks {
			run, err := RunOffProcess(ctx, check, limits)
			if err != nil {
				return results, err
			}
			results = append(results, run.Result)
		}
		return results, nil
	}
	if policy, ok := CheckIsolationFromContext(ctx); ok && policy.Effective().Mode != "off" {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		results := make([]AdviceResult, 0, len(checks))
		for _, check := range checks {
			res, err := runIsolatedCheck(ctx, policy, check, limits)
			if err != nil {
				return results, err
			}
			results = append(results, res)
		}
		return results, nil
	}
	results := make([]AdviceResult, 0, len(checks))
	for _, check := range checks {
		results = append(results, runAdviceCheck(ctx, check, limits))
	}
	return results, nil
}

func runAdviceCheck(parent context.Context, check AdviceCheck, limits AdviceLimits) (result AdviceResult) {
	return runAdviceCheckUsing(parent, check, limits, nil)
}

type OffProcessResult struct {
	Result      AdviceResult   `json:"-"`
	Stdout      []byte         `json:"-"`
	Stderr      []byte         `json:"-"`
	Containment OffContainment `json:"-"`
	invocation  [32]byte
}

type OffContainment struct {
	valid   bool
	binding [32]byte
}

func (c OffContainment) Verified() bool { return c.valid }

func (c OffContainment) Launcher() (path, sha256 string) {
	if !c.valid {
		return "", ""
	}
	return offLauncherPath, offLauncherSHA256
}

func (c OffContainment) Matches(check AdviceCheck, result OffProcessResult) bool {
	return c.valid && result.invocation != [32]byte{} && c.binding == offObservationBinding(check, result)
}

func offObservationBinding(check AdviceCheck, result OffProcessResult) [32]byte {
	raw, _ := json.Marshal(struct {
		Check      AdviceCheck
		Result     AdviceResult
		Stdout     []byte
		Stderr     []byte
		Invocation [32]byte
	}{check, result.Result, result.Stdout, result.Stderr, result.invocation})
	return sha256.Sum256(raw)
}

func RunOffProcess(ctx context.Context, check AdviceCheck, limits AdviceLimits) (OffProcessResult, error) {
	var result OffProcessResult
	if ctx == nil || limits.OutputBytes < 1 || limits.OutputBytes > 16<<20 || limits.Timeout <= 0 || limits.Timeout > 24*time.Hour {
		return result, errors.New("ADVICE_LIMITS_INVALID: use 1-16777216 output bytes and a timeout up to 24 hours")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	check.Argv = append([]string{}, check.Argv...)
	if check.Env != nil {
		check.Env = append([]string{}, check.Env...)
	}
	launch, err := newOffLaunch()
	if err != nil {
		return result, err
	}
	defer launch.close()
	if _, err := rand.Read(result.invocation[:]); err != nil {
		return result, errors.Join(ErrOffDescendantContainmentUnavailable, err)
	}
	result.Result = runAdviceCheckUsing(ctx, check, limits, launch)
	result.Stdout, result.Stderr = launch.streams()
	if launch.complete() {
		result.Containment = OffContainment{valid: true, binding: offObservationBinding(check, result)}
	}
	return result, launch.failure()
}

func runAdviceCheckUsing(parent context.Context, check AdviceCheck, limits AdviceLimits, launch *offLaunch) (result AdviceResult) {
	started := time.Now()
	result = AdviceResult{ID: check.ID, Argv: append([]string{}, check.Argv...), Env: append([]string{}, check.Env...), Dir: check.Dir, SHA256: check.SHA256, RC: 255, Output: []byte{}, Code: "CHECK_INVALID"}
	defer func() {
		h := sha256.Sum256(result.Output)
		result.OutputSHA256 = hex.EncodeToString(h[:])
		result.DurationMillis = time.Since(started).Milliseconds()
	}()
	if parent.Err() != nil {
		result.Code = "CHECK_CANCELLED"
		return result
	}
	if !adviceText(check.ID, 128) || len(check.Argv) < 1 || len(check.Argv) > 256 || !advicePath(check.Argv[0]) || !runnerHex(check.SHA256, 64) {
		return result
	}
	for _, arg := range check.Argv {
		if !utf8.ValidString(arg) || strings.ContainsRune(arg, 0) || len(arg) > 1<<20 {
			return result
		}
	}
	if !adviceEnvironment(check.Env) {
		result.Code = "ENVIRONMENT_INVALID"
		return result
	}
	directory, err := adviceDirectory(check.Dir)
	if err != nil {
		result.Code = "DIRECTORY_INVALID"
		return result
	}
	var sealedTool *offSealedTool
	if launch != nil && launch.native != nil && launch.native.tool != nil {
		sealedTool = launch.native.tool
	}
	var toolSHA string
	var argv []string
	var interpreter string
	if sealedTool != nil {
		if sealedTool.path != check.Argv[0] || sealedTool.verifySealed() != nil {
			result.Code = "TOOL_UNAVAILABLE"
			return result
		}
		toolSHA = sealedTool.sha256
		result.SHA256 = toolSHA
		if toolSHA != check.SHA256 {
			result.Code = "TOOL_PIN_MISMATCH"
			return result
		}
		argv = append([]string{}, check.Argv...)
		result.ExecutedArgv = append([]string{}, argv...)
	} else {
		toolSHA, err = ExecutableDigest(check.Argv[0])
		if err != nil {
			result.Code = "TOOL_UNAVAILABLE"
			return result
		}
		result.SHA256 = toolSHA
		if toolSHA != check.SHA256 {
			result.Code = "TOOL_PIN_MISMATCH"
			return result
		}
		tool, err := os.Lstat(check.Argv[0])
		if err != nil || tool.Mode().Perm()&0111 == 0 {
			result.Code = "TOOL_UNAVAILABLE"
			return result
		}
		var code string
		argv, interpreter, code = adviceArgv(check.Argv)
		if code != "" {
			result.Code = code
			return result
		}
		result.ExecutedArgv = append([]string{}, argv...)
		if interpreter != "" {
			result.InterpreterPath = interpreter
			result.InterpreterSHA256, err = ExecutableDigest(interpreter)
			if err != nil {
				result.Code = "INTERPRETER_UNAVAILABLE"
				return result
			}
		}
	}
	deadline, stopDeadline := context.WithTimeout(parent, limits.Timeout)
	defer stopDeadline()
	ctx, cancel := context.WithCancelCause(deadline)
	defer cancel(nil)
	output := &adviceOutput{limit: limits.OutputBytes, cancel: cancel}
	var waitErr, captureErr, cleanupErr error
	if launch != nil {
		waitErr, captureErr, cleanupErr = launch.execute(ctx, check, argv, output)
	} else {
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Env = append([]string{}, check.Env...)
		cmd.Dir = check.Dir
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.WaitDelay = adviceWaitDelay
		cmd.Cancel = func() error { return adviceKillGroup(cmd.Process.Pid) }
		waitErr, captureErr, cleanupErr = adviceExecute(cmd, output)
		if cmd.Process != nil {
			observeIsolation(parent, nil)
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

	if sealedTool != nil {
		if sealedTool.verifySealed() != nil {
			result.Code = "TOOL_CHANGED"
		}
	} else {
		if after, e := ExecutableDigest(check.Argv[0]); e != nil || after != toolSHA {
			result.Code = "TOOL_CHANGED"
		}
		if interpreter != "" {
			if after, e := ExecutableDigest(interpreter); e != nil || after != result.InterpreterSHA256 {
				result.Code = "INTERPRETER_CHANGED"
			}
		}
	}
	if after, e := adviceDirectory(check.Dir); e != nil || !os.SameFile(directory, after) {
		result.Code = "DIRECTORY_CHANGED"
	}
	return result
}

func adviceText(value string, max int) bool {
	return value != "" && len(value) <= max && utf8.ValidString(value) && !strings.ContainsAny(value, "\x00\r\n\t")
}

func advicePath(value string) bool {
	return adviceText(value, 4096) && filepath.IsAbs(value) && filepath.Clean(value) == value
}

func adviceDirectory(path string) (os.FileInfo, error) {
	if !advicePath(path) {
		return nil, errors.New("noncanonical advice directory")
	}
	physical, err := filepath.EvalSymlinks(path)
	if err != nil || physical != path {
		return nil, errors.New("advice directory must be physical")
	}
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		return nil, errors.New("advice directory unavailable")
	}
	return info, nil
}

func adviceEnvironment(environment []string) bool {
	if environment == nil || len(environment) > 256 {
		return false
	}
	seen := map[string]bool{}
	for _, row := range environment {
		key, _, ok := strings.Cut(row, "=")
		if !ok || key == "" || seen[key] || len(row) > 1<<20 || !utf8.ValidString(row) || strings.ContainsRune(row, 0) {
			return false
		}
		for i, c := range key {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '_' || i > 0 && c >= '0' && c <= '9') {
				return false
			}
		}
		seen[key] = true
	}
	return true
}

func AdviceCommand(input []string) ([]string, string, string) {
	if len(input) == 0 || !advicePath(input[0]) {
		return nil, "", "CHECK_INVALID"
	}
	return adviceArgv(input)
}

func adviceArgv(input []string) ([]string, string, string) {
	f, err := os.OpenFile(input[0], os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, "", "TOOL_UNAVAILABLE"
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return nil, "", "TOOL_UNAVAILABLE"
	}
	if !bytes.HasPrefix(raw, []byte("#!")) {
		return append([]string{}, input...), "", ""
	}
	line, _, found := bytes.Cut(raw, []byte{'\n'})
	if !found || len(line) > 4096 || bytes.ContainsAny(line, "\x00\r") {
		return nil, "", "INTERPRETER_INVALID"
	}
	parts := strings.Fields(string(line[2:]))
	if len(parts) < 1 || len(parts) > 2 || !advicePath(parts[0]) {
		return nil, "", "INTERPRETER_INVALID"
	}
	if filepath.Base(parts[0]) == "env" {
		return nil, "", "INTERPRETER_UNPINNED"
	}
	interpreter, err := filepath.EvalSymlinks(parts[0])
	if err != nil || !advicePath(interpreter) {
		return nil, "", "INTERPRETER_UNAVAILABLE"
	}

	i, err := os.OpenFile(interpreter, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, "", "INTERPRETER_UNAVAILABLE"
	}
	var magic [2]byte
	n, readErr := io.ReadFull(i, magic[:])
	closeErr = i.Close()
	if n != 2 || readErr != nil || closeErr != nil || string(magic[:]) == "#!" {
		return nil, "", "INTERPRETER_INVALID"
	}
	argv := []string{interpreter}
	if len(parts) == 2 {
		argv = append(argv, parts[1])
	}
	argv = append(argv, input...)
	return argv, interpreter, ""
}

func adviceKillGroup(pid int) error {
	err := syscall.Kill(-pid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}

func adviceExecute(cmd *exec.Cmd, output *adviceOutput) (waitErr, captureErr, cleanupErr error) {
	reader, writer, err := os.Pipe()
	if err != nil {
		return err, nil, nil
	}
	defer reader.Close()
	cmd.Stdout, cmd.Stderr = writer, writer
	captured := make(chan error, 1)
	go func() {
		_, err := io.Copy(output, reader)
		captured <- err
	}()
	if err := cmd.Start(); err != nil {
		_ = writer.Close()
		_ = reader.Close()
		<-captured
		return err, nil, nil
	}
	_ = writer.Close()
	waitErr = cmd.Wait()
	cleanupErr = adviceKillGroup(cmd.Process.Pid)
	if errors.Is(cleanupErr, os.ErrProcessDone) {
		cleanupErr = nil
	}

	_ = reader.SetReadDeadline(time.Now().Add(adviceWaitDelay))
	closeDrain := time.AfterFunc(adviceWaitDelay, func() { _ = reader.Close() })
	captureErr = <-captured
	closeDrain.Stop()
	if errors.Is(captureErr, errAdviceOutputLimit) {
		captureErr = nil
	}
	return waitErr, captureErr, cleanupErr
}

func adviceExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if exit.ExitCode() >= 0 {
			return exit.ExitCode()
		}
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			return 128 + int(status.Signal())
		}
	}
	var supervised offSupervisedExit
	if errors.As(err, &supervised) && supervised.valid() {
		return int(supervised)
	}
	return 255
}

func adviceCheckFailed(err error) bool {
	var exit *exec.ExitError
	var supervised offSupervisedExit
	return errors.As(err, &exit) || errors.As(err, &supervised) && supervised.valid()
}

func adviceProcessCode(waitErr, captureErr, cleanupErr error) string {
	switch {
	case cleanupErr != nil:
		return "PROCESS_CLEANUP"
	case captureErr != nil:
		return "OUTPUT_CAPTURE"
	case waitErr == nil:
		return "GREEN"
	case adviceCheckFailed(waitErr):
		return "CHECK_FAILED"
	default:
		return "EXEC_START"
	}
}

type offSupervisedExit int

func (e offSupervisedExit) valid() bool { return e > 0 && e <= 255 }
func (offSupervisedExit) Error() string { return "supervised OFF launcher exited unsuccessfully" }

type adviceOutput struct {
	mu        sync.Mutex
	bytes     []byte
	total     int64
	limit     int64
	truncated bool
	cancel    context.CancelCauseFunc
}

func (out *adviceOutput) Write(p []byte) (int, error) {
	out.mu.Lock()
	out.total += int64(len(p))
	remaining := out.limit - int64(len(out.bytes))
	out.bytes = append(out.bytes, p[:min(int64(len(p)), remaining)]...)
	exceeded := out.total > out.limit
	out.truncated = out.truncated || exceeded
	out.mu.Unlock()
	if exceeded {
		out.cancel(errAdviceOutputLimit)
		return len(p), errAdviceOutputLimit
	}
	return len(p), nil
}

func (out *adviceOutput) snapshot() ([]byte, int64, bool) {
	out.mu.Lock()
	defer out.mu.Unlock()
	return append([]byte{}, out.bytes...), out.total, out.truncated
}

func RemoveScratch(root string) error {
	first := os.RemoveAll(root)
	if first == nil {
		return nil
	}
	confined, err := os.OpenRoot(root)
	if err != nil {
		return first
	}

	_ = fs.WalkDir(confined.FS(), ".", func(path string, entry fs.DirEntry, _ error) error {
		if entry == nil || !entry.IsDir() {
			return nil
		}
		if info, statErr := confined.Lstat(path); statErr == nil && info.IsDir() && info.Mode().Perm()&0700 != 0700 {
			_ = confined.Chmod(path, info.Mode().Perm()|0700)
		}
		return nil
	})
	_ = confined.Close()
	return os.RemoveAll(root)
}
