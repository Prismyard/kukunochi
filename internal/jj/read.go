// Package jj provides operation-pinned, ignore-working-copy Jujutsu reads.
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

// Reader binds every query to one executable, environment and caller cwd.
type Reader struct {
	Executable string
	Env        []string
	Dir        string
}

// QueryFailure retains child diagnostics for callers whose oracle site exposes
// them, while allowing suppressing sites to replace them with their exact
// TRUNK_GATE_REFUSED line.
type QueryFailure struct {
	Stderr []byte
	Exit   int
	Err    error
}

func (f *QueryFailure) Error() string { return "pinned Jujutsu read failed" }

// DiagnosticLimit bounds the child text a refusal repeats to its reader.
const DiagnosticLimit = 2048

// Diagnostic returns a bounded excerpt of what the child itself reported, so a
// refusal can say why the read failed. Error keeps its fixed text for the
// sites that compare or suppress it.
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

// BoundedDiagnostic trims child output to DiagnosticLimit bytes on a rune
// boundary and marks the cut. Jujutsu prints its error before its hints, so
// the head is the part worth keeping.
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

// ReadDiagnostics reports a read that exited zero but wrote to stderr. Sites
// that require a silent child treat that as fatal; this keeps the child's own
// words available to the refusal instead of discarding them.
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

// Query runs one `jj_read_at` equivalent.
func (r Reader) Query(ctx context.Context, root, operation string, args ...string) ([]byte, error) {
	stdout, _, err := r.QueryWithDiagnostics(ctx, root, operation, args...)
	return stdout, err
}

// QueryWithDiagnostics is opt-in for oracle sites whose successful child stderr
// remains visible. Query retains its existing stdout-only success contract.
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

// CaptureOperation implements capture_read_operation at the unpinned @ head.
//
// It is one read and it waits for nothing: two operation heads, a failed child
// and unreadable output are each a refusal to its caller. Every caller but one
// relies on that. A caller that captures in order to write (the landing, room,
// train, rollback and product sequences) must refuse rather than wait, and a
// report shows what one read returned. Only the default-checkout comparison is
// a pure reader that can safely be made again, and it alone goes through
// StableComparison. capture_callers_test.go names every call site with its
// class; a call site that is not placed there fails that test.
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

// operationHeadsDiagnostic is Jujutsu's own line when the unpinned "@" names
// more than one operation head. A read made with --at-operation never
// reconciles heads, so it refuses with this line instead.
const operationHeadsDiagnostic = `Error: The "@" expression resolved to more than one operation`

// OperationHeadsDiverged reports whether err is exactly that refusal: a child
// that ran, exited nonzero and printed Jujutsu's line as one whole line. It is
// the one capture failure a bounded reader may wait out. No other failure is:
// a child that could not run, was cut short, or refused in other words proves
// nothing about the heads.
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

// StablePolicy bounds a comparison that must be made at one settled operation
// head. Wait is the one deadline, counted from the start: once the run has
// paused, no read of its recovery runs past it and no further comparison
// starts after it. It never cuts short the first attempt or a comparison that
// is already running, so a slow comparison at a head that stays put stands as
// it always did. Poll is the pause between observations. Attempts caps the
// comparisons made.
type StablePolicy struct {
	Wait     time.Duration
	Poll     time.Duration
	Attempts int
}

// OperationUnsettled is the typed HOLD of a bounded comparison: until the
// policy's deadline or attempt cap the operation log kept more than one head,
// or its head kept moving. No comparison stands and nothing was reconciled.
// Its text carries counts and a duration only, never child output.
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

// UnstableObservation reports that the observation after a comparison failed
// in a way that proves neither a settled head nor a moved one. The comparison
// is discarded and nothing is retried.
type UnstableObservation struct{ Err error }

func (e *UnstableObservation) Error() string {
	return "the operation could not be observed again after the comparison"
}
func (e *UnstableObservation) Unwrap() error { return e.Err }

// settledHead is the capture of the stable reader, which pins reads to what
// it returns and compares two of them. CaptureOperation accepts any single
// line; here only a full operation id is a head. Anything else on that line
// is unreadable output: it neither starts a comparison nor proves movement.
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

// stableRun is one StableComparison: its policy, its clock and its HOLD.
// waited turns true at the first pause; from then on the run is recovering.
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

// pause waits once inside the one deadline. The caller's own end comes first.
// The deadline is the HOLD, also when this pause used the last of the wait:
// nothing new starts after it.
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

// recovery gives a read its context. Before the run has paused it is the
// caller's own. After, the read is part of the recovery and ends at the
// deadline as well.
func (s *stableRun) recovery(ctx context.Context) (context.Context, context.CancelFunc) {
	if !s.waited {
		return ctx, func() {}
	}
	return context.WithDeadline(ctx, s.start.Add(s.policy.Wait))
}

// ended names what ended a failed recovery read: the caller's end, the
// deadline (the HOLD), or the read's own failure.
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

// settle makes one recovery observation: the single head, read once by its
// own name, then proved to be the only head still. again reports two heads,
// or a head that moved while it was read by name. No command here can
// reconcile heads or write an operation.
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

// captureSettled observes the single head a comparison is pinned to. A first
// observation that succeeds, or fails in any way but Jujutsu's divergent-heads
// refusal, returns at once. Only that refusal is polled, by the same
// non-integrating read, inside the deadline.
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

// StableComparison runs compare with one settled operation head to pin every
// read to, and lets its outcome stand only when that same operation is still
// the single head afterwards.
//
// When the head is unchanged it returns the operation and whatever compare
// returned, success or refusal: a refusal at a head that stayed is never
// retried. When the later observation proves another single head, or is
// Jujutsu's divergent-heads refusal, the whole attempt is discarded, its
// refusal included, and a fresh one starts from a new settled capture: at
// most policy.Attempts comparisons in all, and none admitted after
// policy.Wait. Past either bound it returns *OperationUnsettled. A later
// observation that fails in any other way, unreadable output included, returns
// *UnstableObservation at once, and a capture that fails before a comparison
// returns that failure at once. The caller's context ends every pause. On
// every error the returned operation is empty: no attempt stands.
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
