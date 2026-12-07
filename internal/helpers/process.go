package helpers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/timing"
)

const DefaultOutputLimit = 1 << 20

type ProcessSpec struct {
	Path        string
	Args        []string
	Dir         string
	Env         []string
	Stdin       []byte
	OutputLimit int

	ExtraFiles []*os.File

	ContainDescendants bool
}

var ErrDescendantCustody = errors.New("descendant cleanup unconfirmed")

var descendantCleanupGrace = 10 * time.Second

var supervisorStartObserver func(pid int)

type ProcessResult struct {
	Stdout []byte
	Stderr []byte
	Exit   int
	Err    error
}

type ownProcessGroupKey struct{}

func WithOwnProcessGroup(ctx context.Context) context.Context {
	return context.WithValue(ctx, ownProcessGroupKey{}, true)
}

func ownsProcessGroup(ctx context.Context) bool {
	own, _ := ctx.Value(ownProcessGroupKey{}).(bool)
	return own
}

type boundedBuffer struct {
	buffer   bytes.Buffer
	limit    int
	overflow bool
}

var errOutputLimit = errors.New("process output exceeded its byte ceiling")

func (b *boundedBuffer) Len() int      { return b.buffer.Len() }
func (b *boundedBuffer) Bytes() []byte { return b.buffer.Bytes() }

func (b *boundedBuffer) Write(raw []byte) (int, error) {
	if len(raw) == 0 {
		return 0, nil
	}
	remaining := b.limit - b.Len()
	if remaining <= 0 {
		b.overflow = true
		return 0, errOutputLimit
	}
	if len(raw) > remaining {
		_, _ = b.buffer.Write(raw[:remaining])
		b.overflow = true
		return remaining, errOutputLimit
	}
	return b.buffer.Write(raw)
}

func RunProcess(ctx context.Context, spec ProcessSpec) ProcessResult {
	defer timing.Start(ctx, processTimingLabel(spec.Path))()
	if boundary := processBoundary(ctx); boundary != nil {
		return boundary.RunProcess(ctx, spec)
	}
	if err := ctx.Err(); err != nil {
		return ProcessResult{Err: err}
	}
	limit := spec.OutputLimit
	if limit <= 0 {
		limit = DefaultOutputLimit
	}
	stdout := &boundedBuffer{limit: limit}
	stderr := &boundedBuffer{limit: limit}
	childContext, cancel := context.WithCancel(ctx)
	defer cancel()
	exit, err, copyErr := runProcessOutput(childContext, cancel, spec, stdout, stderr)
	result := ProcessResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), Exit: exit}
	if spec.ContainDescendants {

		var limitErr error
		if (stdout.overflow || stderr.overflow) && !errors.Is(copyErr, errOutputLimit) {
			limitErr = errOutputLimit
		}
		result.Err = errors.Join(err, limitErr, ctx.Err(), copyErr)
		return result
	}
	if stdout.overflow || stderr.overflow {
		result.Err = errOutputLimit
		if errors.Is(copyErr, exec.ErrWaitDelay) {
			result.Err = errors.Join(result.Err, exec.ErrWaitDelay)
		}
		return result
	}
	if ctx.Err() != nil {
		result.Err = errors.Join(ctx.Err(), copyErr)
		return result
	}
	if copyErr != nil {
		result.Err = copyErr
		return result
	}
	result.Err = err
	return result
}

func runProcessOutput(ctx context.Context, cancel context.CancelFunc, spec ProcessSpec, stdout, stderr io.Writer) (int, error, error) {
	outRead, outWrite, err := os.Pipe()
	if err != nil {
		return 0, err, nil
	}
	defer outRead.Close()
	defer outWrite.Close()
	errRead, errWrite, err := os.Pipe()
	if err != nil {
		return 0, err, nil
	}
	defer errRead.Close()
	defer errWrite.Close()
	if spec.ContainDescendants {
		return runContainedProcessOutput(ctx, cancel, spec, outRead, outWrite, errRead, errWrite, stdout, stderr)
	}
	cmd := exec.CommandContext(ctx, spec.Path, spec.Args...)
	cmd.Dir = spec.Dir

	if spec.Env != nil {
		cmd.Env = append([]string{}, spec.Env...)
	}
	cmd.ExtraFiles = append([]*os.File(nil), spec.ExtraFiles...)
	if ownsProcessGroup(ctx) {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = bytes.NewReader(spec.Stdin)
	cmd.Stdout, cmd.Stderr = outWrite, errWrite
	if err := cmd.Start(); err != nil {
		return 0, err, nil
	}
	_ = outWrite.Close()
	_ = errWrite.Close()
	completed := make(chan error, 2)
	copyOutput := func(reader *os.File, writer io.Writer) {
		_, err := io.Copy(writer, reader)
		if err != nil {
			cancel()
		}
		_ = reader.Close()
		completed <- err
	}
	go copyOutput(outRead, stdout)
	go copyOutput(errRead, stderr)
	runErr := cmd.Wait()
	exitCode := 0
	var exit *exec.ExitError
	if errors.As(runErr, &exit) {
		exitCode, runErr = exit.ExitCode(), nil
	}
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	var copyErr error
	for pending := 2; pending != 0; pending-- {
		select {
		case err := <-completed:
			copyErr = errors.Join(copyErr, err)
		case <-timer.C:

			for pending != 0 {
				select {
				case err := <-completed:
					copyErr = errors.Join(copyErr, err)
					pending--
				default:
					goto forceClose
				}
			}
			return exitCode, runErr, copyErr
		forceClose:

			copyErr = errors.Join(copyErr, exec.ErrWaitDelay)
			_ = outRead.Close()
			_ = errRead.Close()
			for ; pending != 0; pending-- {

				_ = <-completed
			}
			return exitCode, runErr, copyErr
		}
	}
	return exitCode, runErr, copyErr
}

func runContainedProcessOutput(ctx context.Context, cancel context.CancelFunc, spec ProcessSpec, outRead, outWrite, errRead, errWrite *os.File, stdout, stderr io.Writer) (int, error, error) {
	cmd, containment, err := containedProcessCommand(ctx, spec)
	if err != nil {
		return 0, err, nil
	}
	cmd.Stdin = bytes.NewReader(spec.Stdin)
	cmd.Stdout, cmd.Stderr = outWrite, errWrite
	if err := cmd.Start(); err != nil {
		containment.Close()
		return 0, err, nil
	}
	containment.Started()
	if observe := supervisorStartObserver; observe != nil {
		go observe(cmd.Process.Pid)
	}
	_ = outWrite.Close()
	_ = errWrite.Close()
	completed := make(chan error, 2)
	copyOutput := func(reader *os.File, writer io.Writer) {
		_, err := io.Copy(writer, reader)
		if err != nil {
			cancel()
		}
		_ = reader.Close()
		completed <- err
	}
	go copyOutput(outRead, stdout)
	go copyOutput(errRead, stderr)
	type disposition struct {
		exit int
		err  error
	}
	settled := make(chan disposition, 1)
	go func() {
		runErr := cmd.Wait()
		if ctxErr := ctx.Err(); ctxErr != nil && runErr == ctxErr {

			runErr = nil
		}
		var exit *exec.ExitError
		if errors.As(runErr, &exit) {
			runErr = nil
		}
		code, err := containment.Result(runErr, exit)
		containment.Close()
		settled <- disposition{code, err}
	}()
	var outcome disposition
	var finished, graced bool
	var copyErr error
	var grace time.Duration
	var timer *time.Timer
	var bound <-chan time.Time
	pending, cleanup, awaited := 2, ctx.Done(), (<-chan disposition)(settled)
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for !finished || pending != 0 {
		select {
		case <-cleanup:
			cleanup, graced, grace = nil, true, descendantCleanupGrace
			containment.endLifetime()
			timer = time.NewTimer(grace)
			bound = timer.C
		case outcome = <-awaited:
			finished, awaited, cleanup = true, nil, nil
			if !graced {
				timer = time.NewTimer(2 * time.Second)
				bound = timer.C
			}
		case err := <-completed:
			copyErr = errors.Join(copyErr, err)
			pending--
		case <-bound:

			for observed := true; observed; {
				select {
				case err := <-completed:
					copyErr = errors.Join(copyErr, err)
					pending--
				case outcome = <-awaited:
					finished, awaited = true, nil
				default:
					observed = false
				}
			}
			if finished && pending == 0 {
				return outcome.exit, outcome.err, copyErr
			}
			if pending != 0 {

				copyErr = errors.Join(copyErr, exec.ErrWaitDelay)
				_ = outRead.Close()
				_ = errRead.Close()
				for ; pending != 0; pending-- {

					_ = <-completed
				}
			}
			if !graced {
				return outcome.exit, outcome.err, copyErr
			}
			if !finished {

				return -1, fmt.Errorf("%w: descendant supervisor still running after the %v cleanup grace", ErrDescendantCustody, grace), copyErr
			}
			return -1, errors.Join(fmt.Errorf("%w: process output still held after the %v cleanup grace", ErrDescendantCustody, grace), outcome.err), copyErr
		}
	}
	return outcome.exit, outcome.err, copyErr
}

type processContainment interface {
	Started()
	endLifetime()
	Result(error, *exec.ExitError) (int, error)
	Close()
}

func processTimingLabel(path string) string {
	switch filepath.Base(path) {
	case "jj":
		return "process.jj"
	case "python3":
		return "process.python3"
	case "zsh":
		return "process.zsh"
	default:
		return "process.other"
	}
}

func EnvValue(env []string, key string) (string, bool) {
	prefix := key + "="
	var value string
	found := false
	for _, item := range env {
		if strings.HasPrefix(item, prefix) {
			value = strings.TrimPrefix(item, prefix)
			found = true
		}
	}
	return value, found
}

func LookPath(pathValue, cwd, name string) (string, bool) {
	for _, directory := range filepath.SplitList(pathValue) {
		if directory == "" {
			directory = cwd
		} else if !filepath.IsAbs(directory) {
			directory = filepath.Join(cwd, directory)
		}
		candidate := filepath.Join(directory, name)
		info, err := os.Stat(candidate)
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return candidate, true
		}
	}
	return "", false
}

