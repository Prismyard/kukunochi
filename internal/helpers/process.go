// Package helpers contains small process-boundary primitives shared by the
// native guard.  They deliberately accept an explicit environment and working
// directory so tests do not need to mutate process-global state.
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

// ProcessSpec is one bounded, non-interactive child process invocation.
type ProcessSpec struct {
	Path        string
	Args        []string
	Dir         string
	Env         []string
	Stdin       []byte
	OutputLimit int
	// ExtraFiles remain open in the child and its descendants across exec. The
	// caller owns them and must keep them valid until RunProcess returns.
	ExtraFiles []*os.File
	// ContainDescendants uses a private Linux supervisor which outlives this
	// receiver long enough to kill and reap the command's descendants. It also
	// retains ExtraFiles until cleanup completes. Unsupported systems refuse, and
	// so does a Linux host where the supervisor cannot read every per-thread
	// /proc children list; either refusal comes before the command starts.
	// After a cancellation, an output limit or a copy failure while the
	// supervisor runs, RunProcess waits for that cleanup for at most one fixed
	// grace. If it is not confirmed by then, RunProcess returns
	// ErrDescendantCustody while the supervisor goes on reaping, and retaining
	// ExtraFiles, in the background.
	ContainDescendants bool
}

// ErrDescendantCustody reports that RunProcess returned before a contained
// command's descendant cleanup was confirmed: after cancellation, an output
// limit or a copy failure, the supervisor did not finish, or the command's
// output was still held, when the cleanup grace expired. The supervisor was
// not signalled. It goes on reaping, and retaining ExtraFiles, until no
// descendant is left.
var ErrDescendantCustody = errors.New("descendant cleanup unconfirmed")

// descendantCleanupGrace is the one fixed cleanup grace of a contained run.
// After cancellation, an output limit or a copy failure it bounds both the
// supervisor's completion and the output drain. Tests shorten it.
var descendantCleanupGrace = 10 * time.Second

// supervisorStartObserver is nil in production. A test may set it to learn the
// pid of each descendant supervisor right after the supervisor starts. It only
// observes: it runs on a goroutine of its own that nothing waits for, and the
// run reads nothing back from it.
var supervisorStartObserver func(pid int)

// ProcessResult keeps both byte streams and distinguishes an ordinary child
// exit from a spawn, wait, context, or output-custody failure.
type ProcessResult struct {
	Stdout []byte
	Stderr []byte
	Exit   int
	Err    error
}

type ownProcessGroupKey struct{}

// WithOwnProcessGroup makes every child that RunProcess and RunProcessTo start
// under the returned context, or under a context derived from it, the leader
// of a process group of its own.
//
// A terminal interrupt is delivered to the foreground process group. A child
// outside that group does not receive it and stops only when its context is
// cancelled, so a caller that has detached its context to finish an effect and
// its reconciliation keeps its child through the interrupt.
//
// Only a process that handles the interrupt itself and cancels this context
// from its handler may opt in. A process that dies by the signal's default
// action would leave such a child running with no one to stop it; without
// this mark the child stays in the foreground group and receives the
// interrupt together with its parent.
func WithOwnProcessGroup(ctx context.Context) context.Context {
	return context.WithValue(ctx, ownProcessGroupKey{}, true)
}

func ownsProcessGroup(ctx context.Context) bool {
	own, _ := ctx.Value(ownProcessGroupKey{}).(bool)
	return own
}

type boundedBuffer struct {
	// Do not embed Buffer: its promoted ReaderFrom lets io.Copy bypass Write.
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

// RunProcess captures bounded stdout and stderr. A non-zero child exit is a
// normal result with Err nil; callers decide whether that exit is an observed
// state or a hard refusal. A capture failure cancels the direct child; output
// drain after process wait is bounded to two seconds. Unless ContainDescendants
// is selected, this does not own descendants. It imposes no runtime deadline
// on a quiet child; callers provide one through ctx.
//
// With ContainDescendants, a cancellation, an output limit or a copy failure
// while the supervisor runs ends the supervisor's lifetime and starts one
// fixed cleanup grace, which then bounds both the supervisor's completion and
// the output drain. If either is still pending when it expires, the supervisor
// is not signalled: the output pipes are force-closed and RunProcess returns
// Exit -1 with an error that matches ErrDescendantCustody, while the
// supervisor goes on reaping in the background. On this path Err joins every
// observed cause: the containment or custody failure, the context, the output
// limit and any copy failure.
//
// Without ContainDescendants the child shares this process's group unless ctx
// carries WithOwnProcessGroup; a contained command always runs in the
// supervisor's new session, in a process group of its own. It is
// non-interactive either way and must not expect to read the controlling
// terminal.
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
		// A capture that overflowed reports the limit as its copy error, unless
		// a forced close discarded that copy's result.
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

// Own both output pipes and their terminal copy results. Cmd.Wait intentionally
// suppresses copy and WaitDelay errors on nonzero exit, so its result alone
// cannot establish complete capture. Passing *os.File writers also prevents
// Cmd.Wait from closing these readers before our copies reach EOF.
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

// runContainedProcessOutput is runProcessOutput for ContainDescendants. One
// goroutine owns the supervisor: only it waits for the supervisor, reads its
// result and closes the containment, and it ends by itself when the supervisor
// exits. The supervisor exits only after its last descendant is reaped. Unless
// cleanup starts, its completion is awaited without a bound, and the output
// drain after it is bounded to two seconds, as on the uncontained path.
//
// Cancellation, an output limit and a copy failure each cancel ctx. The first
// of them to come while the supervisor runs starts cleanup: it closes the
// lifetime pipe, once, and starts the one cleanup grace, which from then on
// bounds both the supervisor's completion and the output drain. At its expiry
// nothing signals or releases the supervisor. The output readers are
// force-closed and both copies joined, so the caller's writers receive nothing
// more, and the run returns Exit -1 with ErrDescendantCustody while the owner
// goroutine keeps waiting.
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

// processContainment is the receiver's side of a descendant supervisor.
// Started runs once the supervisor has started. endLifetime closes the
// supervisor's lifetime pipe, at most once however often it is called. Result
// reads the supervisor's disposition after it has exited, and Close releases
// what remains. Once the supervisor has started, only the goroutine that waits
// for it calls Result and Close.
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

// EnvValue implements the ordinary last-value environment lookup used by the
// process boundary while preserving the distinction between unset and empty.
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

// LookPath searches one explicit PATH without consulting the parent process.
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
