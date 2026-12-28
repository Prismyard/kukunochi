package qualification

import (
	"context"
	"errors"
	"fmt"
)

// LaneUnitError identifies the first observed failing singleton lane. Stderr is
// private diagnostic evidence, never part of Error's public text. Unavailable
// request/terminal/diagnostic information is explicitly marked, not inferred.
type LaneUnitError struct {
	CheckID         string
	Index           int
	RequestSHA256   string
	TerminalOutcome string
	Class           string
	ExitCode        *int
	Stderr          []byte
	StderrAvailable bool
	StderrTruncated bool
	cause           error
}

func (e *LaneUnitError) Error() string {
	return fmt.Sprintf("%v: lane unit failed; fix: restore the selected runner transport, then qualify again", ErrTransport)
}

// Is preserves sentinel comparisons without exposing an error chain that may
// contain private runner stderr. Diagnostic bytes travel only in Stderr.
func (e *LaneUnitError) Is(target error) bool { return errors.Is(e.cause, target) }

type runnerProcessError struct {
	requestSHA256   string
	terminalOutcome string
	exitCode        *int
	stderr          []byte
	stderrAvailable bool
	stderrTruncated bool
	cause           error
}

func (e *runnerProcessError) Error() string { return e.cause.Error() }
func (e *runnerProcessError) Unwrap() error { return e.cause }

func laneUnitError(id string, index int, cause error) *LaneUnitError {
	result := &LaneUnitError{CheckID: id, Index: index, RequestSHA256: "UNKNOWN", TerminalOutcome: "UNKNOWN", Class: "TRANSPORT", cause: cause}
	if errors.Is(cause, context.DeadlineExceeded) {
		result.Class = "TIMEOUT"
	} else if errors.Is(cause, context.Canceled) {
		result.Class = "CANCELLED"
	}
	var process *runnerProcessError
	if errors.As(cause, &process) {
		result.RequestSHA256 = process.requestSHA256
		result.TerminalOutcome = process.terminalOutcome
		result.ExitCode = process.exitCode
		result.Stderr = append([]byte(nil), process.stderr...)
		result.StderrAvailable = process.stderrAvailable
		result.StderrTruncated = process.stderrTruncated
	}
	return result
}
