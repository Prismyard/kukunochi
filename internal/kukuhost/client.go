package kukuhost

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/prismyard/kukunochi/internal/helpers"
)

var ErrStonesOff = errors.New("Stones is off")

// CommandRunner captures both output streams with a bound. Err denotes an
// incomplete transport observation; Exit is meaningful only when Err is nil.
type CommandRunner interface {
	Run(context.Context, helpers.ProcessSpec) helpers.ProcessResult
}

type CommandRunnerFunc func(context.Context, helpers.ProcessSpec) helpers.ProcessResult

func (f CommandRunnerFunc) Run(ctx context.Context, spec helpers.ProcessSpec) helpers.ProcessResult {
	return f(ctx, spec)
}

type ProcessCommandRunner struct{}

func (ProcessCommandRunner) Run(ctx context.Context, spec helpers.ProcessSpec) helpers.ProcessResult {
	return helpers.RunProcess(ctx, spec)
}

type Client struct {
	config ClientConfig
	runner CommandRunner
}

func NewClient(config ClientConfig, runner CommandRunner) (*Client, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if runner == nil {
		runner = ProcessCommandRunner{}
	}
	return &Client{config: config, runner: runner}, nil
}

// TransportError never asserts host refusal or absence. A submit may already
// have taken effect. Query the same retained request ID; do not choose a new ID
// or automatically submit again because this error was returned.
type TransportError struct {
	Request          Request
	Cause            error
	RemoteDiagnostic string
}

func (e *TransportError) Error() string {
	detail := fmt.Sprintf("Stones transport uncertain for request %s: %v", e.Request.RequestID, e.Cause)
	if e.RemoteDiagnostic != "" {
		detail += " (unverified remote diagnostic: " + e.RemoteDiagnostic + ")"
	}
	return detail
}
func (e *TransportError) Unwrap() error { return e.Cause }

// Keep one bounded printable ASCII line. CLI, SSH and host stderr share this
// stream, so even a recognizable message supplies no protocol evidence.
func remoteDiagnostic(stderr []byte) string {
	const limit = 256
	if len(stderr) > limit {
		stderr = stderr[:limit]
	}
	if end := bytes.IndexAny(stderr, "\r\n"); end >= 0 {
		stderr = stderr[:end]
	}
	return strings.TrimSpace(strings.Map(func(c rune) rune {
		if c < ' ' || c > '~' {
			return '?'
		}
		return c
	}, string(stderr)))
}

// RemoteRefusal is available only for a complete, validated, request-bound
// response in the REFUSED state. SSH exit status alone cannot prove refusal.
type RemoteRefusal struct{ Result Result }

// BlockedError is the transient, validated answer that the designated line is held by an UNCERTAIN request. It is
// neither a refusal nor a transport failure, and the request it answers was not recorded.
type BlockedError struct{ Blocked Blocked }

func (e *BlockedError) Error() string {
	return "designated line is blocked by an unresolved request; repeat this exact submit once the host operator has reconciled it"
}

func (e *RemoteRefusal) Error() string {
	return "Stones host refused request " + e.Result.Submission.RequestID + ": " + e.Result.Detail
}

func (c *Client) Submit(ctx context.Context, submission Submission, bundle []byte) (Result, error) {
	if c == nil || !c.config.Enabled() {
		return Result{}, ErrStonesOff
	}
	return c.exchange(ctx, NewSubmitRequest(submission), bytes.NewReader(bundle))
}

// Query needs only RequestID, Actor, Repository, and Line from submission. It
// never transmits bundle bytes or asks the host to repeat a mutation.
func (c *Client) Query(ctx context.Context, submission Submission) (Result, error) {
	if c == nil || !c.config.Enabled() {
		return Result{}, ErrStonesOff
	}
	return c.exchange(ctx, NewQueryRequest(submission), nil)
}

func (c *Client) exchange(ctx context.Context, request Request, bundle *bytes.Reader) (Result, error) {
	if request.Actor != c.config.Actor {
		return Result{}, errors.New("request actor differs from configured client actor")
	}
	if err := request.Validate(); err != nil {
		return Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	args, err := c.config.SSH.SSHArgs()
	if err != nil {
		return Result{}, err
	}
	var stdin bytes.Buffer
	if bundle == nil {
		err = EncodeRequest(&stdin, request, nil)
	} else {
		err = EncodeRequest(&stdin, request, bundle)
	}
	if err != nil {
		return Result{}, err
	}
	switch c.runner.(type) {
	case ProcessCommandRunner, *ProcessCommandRunner:
		if err := c.config.SSH.checkLocalFiles(); err != nil {
			return Result{}, fmt.Errorf("local SSH configuration: %w", err)
		}
	}
	output := c.runner.Run(ctx, helpers.ProcessSpec{Path: c.config.SSH.SSHPath, Args: args, Env: []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}, Stdin: stdin.Bytes(), OutputLimit: MaxResponseSize + len(wireMagic) + 4})
	diagnostic := output.Stderr
	uncertain := func(cause error) (Result, error) {
		return Result{}, &TransportError{Request: request, Cause: cause, RemoteDiagnostic: remoteDiagnostic(diagnostic)}
	}
	if output.Err != nil {
		return uncertain(output.Err)
	}
	if len(output.Stdout) > MaxResponseSize+len(wireMagic)+4 || len(output.Stderr) > MaxResponseSize+len(wireMagic)+4 {
		return uncertain(errors.New("SSH output exceeds bound"))
	}

	if report, ok := ctx.Value(cleanupDebtReportKey{}).(*CleanupDebtReport); ok && report != nil {
		diagnostic = report.fillFromDiagnostic(output.Stderr)
	}

	if output.Exit == 255 {
		return uncertain(errors.New("SSH transport failed"))
	}
	response, err := DecodeResponse(bytes.NewReader(output.Stdout))
	if err != nil {
		return uncertain(fmt.Errorf("invalid host response: %w", err))
	}
	if err := response.ValidateFor(request); err != nil {
		return uncertain(err)
	}
	if response.Blocked != nil {

		if output.Exit != 2 {
			return uncertain(fmt.Errorf("SSH exited %d with a blocked answer", output.Exit))
		}
		return Result{}, &BlockedError{Blocked: *response.Blocked}
	}
	if response.Result.State == Refused {

		if output.Exit != 1 {
			return uncertain(fmt.Errorf("SSH exited %d with a refusal body", output.Exit))
		}
		return response.Result, &RemoteRefusal{Result: response.Result}
	}

	wantExit := 0
	if response.Result.State == Reconciled {
		wantExit = 3
	}
	if output.Exit != wantExit {
		return uncertain(fmt.Errorf("SSH exited %d without a bound refusal", output.Exit))
	}
	if response.Absent != nil {
		return Result{}, ErrQueryAbsent
	}
	return response.Result, nil
}
