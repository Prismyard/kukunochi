package jj

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/helpers"
)

var ErrOperationAmbiguous = errors.New("operation snapshot is empty or ambiguous")

type Reader struct {
	Executable string
	Env        []string
	Dir        string
}

type QueryFailure struct {
	Stderr []byte
	Exit   int
	Err    error
}

func (f *QueryFailure) Error() string { return "pinned Jujutsu read failed" }

const DiagnosticLimit = 2048

func (f *QueryFailure) Diagnostic() []byte {
	if f == nil {
		return nil
	}
	text := BoundedDiagnostic(f.Stderr)
	if len(text) == 0 && f.Err != nil {
		text = BoundedDiagnostic([]byte(f.Err.Error()))
	}
	if len(text) == 0 {
		return []byte("jj exited " + strconv.Itoa(f.Exit) + " without a message")
	}
	return append([]byte("jj exited "+strconv.Itoa(f.Exit)+": "), text...)
}

func BoundedDiagnostic(raw []byte) []byte {
	text := bytes.TrimSpace(raw)
	if len(text) <= DiagnosticLimit {
		return append([]byte(nil), text...)
	}
	cut := DiagnosticLimit
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return append(append([]byte(nil), text[:cut]...), " [truncated]"...)
}

type ReadDiagnostics struct {
	Message string
	Stderr  []byte
}

func (e *ReadDiagnostics) Error() string { return e.Message }

func (e *ReadDiagnostics) Diagnostic() []byte {
	if e == nil {
		return nil
	}
	return append([]byte("jj succeeded but wrote: "), BoundedDiagnostic(e.Stderr)...)
}

func (r Reader) Query(ctx context.Context, root, operation string, args ...string) ([]byte, error) {
	stdout, _, err := r.QueryWithDiagnostics(ctx, root, operation, args...)
	return stdout, err
}

func (r Reader) QueryWithDiagnostics(ctx context.Context, root, operation string, args ...string) ([]byte, []byte, error) {
	argv := []string{"-R", root, "--at-operation", operation, "--ignore-working-copy"}
	argv = append(argv, args...)
	result := helpers.RunProcess(ctx, helpers.ProcessSpec{
		Path: r.Executable,
		Args: argv,
		Dir:  r.Dir,
		Env:  r.Env,
	})
	if result.Err != nil || result.Exit != 0 {
		return nil, nil, &QueryFailure{Stderr: append([]byte(nil), result.Stderr...), Exit: result.Exit, Err: result.Err}
	}
	return result.Stdout, result.Stderr, nil
}

func (r Reader) CaptureOperation(ctx context.Context, root string) (string, error) {
	raw, err := r.Query(ctx, root, "@", "op", "log", "--no-graph", "-n", "1", "-T", `id ++ "\n"`)
	if err != nil {
		return "", err
	}
	trimmed := bytes.TrimRight(raw, "\n")
	if len(trimmed) == 0 || bytes.IndexByte(trimmed, '\n') >= 0 {
		return "", ErrOperationAmbiguous
	}
	return string(trimmed), nil
}

const operationHeadsDiagnostic = `Error: The "@" expression resolved to more than one operation`

func OperationHeadsDiverged(err error) bool {
	var failure *QueryFailure
	if !errors.As(err, &failure) || failure == nil || failure.Err != nil || failure.Exit <= 0 {
		return false
	}
	for _, line := range bytes.Split(failure.Stderr, []byte{'\n'}) {
		if string(line) == operationHeadsDiagnostic {
			return true
		}
	}
	return false
}

type StablePolicy struct {
	Wait     time.Duration
	Poll     time.Duration
	Attempts int
}

type OperationUnsettled struct {
	Attempts int
	Waited   time.Duration
	Diverged bool
}

func (e *OperationUnsettled) Error() string {
	seen := "the operation head kept moving"
	if e.Diverged {
		seen = "the operation log kept more than one head"
	}
	text := fmt.Sprintf("HOLD: %s for %s", seen, e.Waited.Round(time.Millisecond))
	if e.Attempts > 0 {
		text += fmt.Sprintf("; %d comparison(s) were discarded and none stands", e.Attempts)
	}
	return text + "; nothing was reconciled"
}

type UnstableObservation struct{ Err error }

func (e *UnstableObservation) Error() string {
	return "the operation could not be observed again after the comparison"
}
func (e *UnstableObservation) Unwrap() error { return e.Err }

func (r Reader) settledHead(ctx context.Context, root string) (string, error) {
	op, err := r.CaptureOperation(ctx, root)
	if err != nil {
		return "", err
	}
	if len(op) != 128 {
		return "", ErrOperationAmbiguous
	}
	for _, c := range []byte(op) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", ErrOperationAmbiguous
		}
	}
	return op, nil
}

type stableRun struct {
	policy StablePolicy
	start  time.Time
	hold   *OperationUnsettled
	waited bool
}

func (s *stableRun) expired() bool { return time.Since(s.start) >= s.policy.Wait }

func (s *stableRun) held() error {
	s.hold.Waited = time.Since(s.start)
	return s.hold
}

func (s *stableRun) pause(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.waited = true
	remaining := s.policy.Wait - time.Since(s.start)
	if remaining <= 0 {
		return s.held()
	}
	step := s.policy.Poll
	if step <= 0 || step > remaining {
		step = remaining
	}
	timer := time.NewTimer(step)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	if s.expired() {
		return s.held()
	}
	return nil
}

func (s *stableRun) recovery(ctx context.Context) (context.Context, context.CancelFunc) {
	if !s.waited {
		return ctx, func() {}
	}
	return context.WithDeadline(ctx, s.start.Add(s.policy.Wait))
}

func (s *stableRun) ended(ctx, bound context.Context, err error) error {
	switch {
	case err == nil || !s.waited:
		return err
	case ctx.Err() != nil:
		return ctx.Err()
	case bound.Err() != nil:
		return s.held()
	default:
		return err
	}
}

func (r Reader) settle(ctx context.Context, root string, hold *OperationUnsettled) (op string, again bool, err error) {
	op, err = r.settledHead(ctx, root)
	if OperationHeadsDiverged(err) {
		hold.Diverged = true
		return "", true, nil
	}
	if err != nil {
		return "", false, err
	}
	raw, err := r.Query(ctx, root, op, "op", "log", "--no-graph", "-n", "1", "-T", `id ++ "\n"`)
	if err != nil {
		return "", false, err
	}
	if string(bytes.TrimRight(raw, "\n")) != op {
		return "", false, ErrOperationAmbiguous
	}
	proof, err := r.settledHead(ctx, root)
	switch {
	case err == nil && proof == op:
		return op, false, nil
	case err == nil:
		hold.Diverged = false
		return "", true, nil
	case OperationHeadsDiverged(err):
		hold.Diverged = true
		return "", true, nil
	default:
		return "", false, err
	}
}

func (r Reader) captureSettled(ctx context.Context, root string, s *stableRun) (string, error) {
	bound, cancel := s.recovery(ctx)
	op, err := r.settledHead(bound, root)
	err = s.ended(ctx, bound, err)
	cancel()
	if !OperationHeadsDiverged(err) {
		return op, err
	}
	s.hold.Diverged = true
	for {
		if err := s.pause(ctx); err != nil {
			return "", err
		}
		bound, cancel := s.recovery(ctx)
		op, again, err := r.settle(bound, root, s.hold)
		err = s.ended(ctx, bound, err)
		cancel()
		if err != nil {
			return "", err
		}
		if !again {
			return op, nil
		}
	}
}

func (r Reader) StableComparison(ctx context.Context, root string, policy StablePolicy, compare func(ctx context.Context, operation string) error) (string, error) {
	s := &stableRun{policy: policy, start: time.Now(), hold: &OperationUnsettled{}}
	for {
		op, err := r.captureSettled(ctx, root, s)
		if err != nil {
			return "", err
		}

		if s.waited && s.expired() {
			return "", s.held()
		}
		compared := compare(ctx, op)
		after, err := r.settledHead(ctx, root)
		if err == nil && after == op {
			return op, compared
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if err != nil && !OperationHeadsDiverged(err) {
			return "", &UnstableObservation{Err: err}
		}

		s.hold.Attempts++
		s.hold.Diverged = err != nil
		if s.hold.Attempts >= max(policy.Attempts, 1) {
			return "", s.held()
		}
		if err := s.pause(ctx); err != nil {
			return "", err
		}
	}
}

