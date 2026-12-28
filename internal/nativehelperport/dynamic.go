package nativehelperport

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/timing"
)

// Query is an explicit process boundary for the Jujutsu authority. Implementors
// must retain both streams, preserve nonzero status, enforce context and stream
// ceilings, and must not invoke a shell. Nil uses the bounded native runner.
type Query func(context.Context, []string, []string) (stdout, stderr []byte, status int, err error)
type Dynamic struct {
	JJ, Workspace, Operation string
	Workers                  int
	Environment              []string
	Query                    Query
}
type limitedStream struct {
	// Do not embed bytes.Buffer: its promoted ReadFrom lets os/exec's
	// io.Copy bypass Write and allocate unbounded output before the check.
	buffer bytes.Buffer
	over   bool
	limit  int
	cancel context.CancelFunc
}

func (b *limitedStream) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.buffer.Len() {
		b.over = true
		b.cancel()
		return 0, errors.New("output ceiling")
	}
	return b.buffer.Write(p)
}
func boundedQuery(ctx context.Context, argv, env []string) ([]byte, []byte, int, error) {
	return boundedQueryAt(ctx, argv, env, byteLimit, "/")
}

func boundedQueryAt(ctx context.Context, argv, env []string, limit int, cwd string) ([]byte, []byte, int, error) {
	if helpers.HasProcessBoundary(ctx) {
		if len(argv) == 0 {
			return nil, nil, 0, dynamicError("JJ_SPAWN_FAILED", "the pinned jj executable is absent")
		}
		r := helpers.RunProcess(ctx, helpers.ProcessSpec{Path: argv[0], Args: argv[1:], Env: env, Dir: cwd, OutputLimit: limit})
		return r.Stdout, r.Stderr, r.Exit, r.Err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	out := &limitedStream{cancel: cancel, limit: limit}
	errout := &limitedStream{cancel: cancel, limit: limit}
	defer timing.Start(ctx, "helper.jj-query")()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)

	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 100 * time.Millisecond
	cmd.Dir = cwd
	cmd.Env = env
	cmd.Stdout = out
	cmd.Stderr = errout
	err := cmd.Run()
	if out.over {
		return nil, nil, 0, dynamicError("JJ_OUTPUT_OVERSIZE", "pinned jj stdout exceeded its byte ceiling")
	}
	if errout.over {
		return nil, nil, 0, dynamicError("JJ_OUTPUT_OVERSIZE", "pinned jj stderr exceeded its byte ceiling")
	}
	if ctx.Err() != nil || errors.Is(err, exec.ErrWaitDelay) {
		return nil, nil, 0, dynamicError("JJ_TIMEOUT", "a pinned jj query exceeded its deadline")
	}
	if err == nil {
		return out.buffer.Bytes(), errout.buffer.Bytes(), 0, nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return out.buffer.Bytes(), errout.buffer.Bytes(), exit.ExitCode(), nil
	}
	return nil, nil, 0, dynamicError("JJ_SPAWN_FAILED", "the pinned jj executable could not be started")
}
func dynamicAbsolute(p, label string) (string, error) {
	if p == "" || strings.ContainsRune(p, 0) || !strings.HasPrefix(p, "/") {
		return "", dynamicError("PATH_INVALID", label+" must be a non-empty absolute path")
	}
	return normpath(p), nil
}
func (d Dynamic) validate() (Dynamic, error) {
	if d.Workers < 1 || d.Workers > 4 {
		return d, dynamicError("WORKERS_INVALID", "workers must be between 1 and 4")
	}
	var err error
	d.JJ, err = dynamicAbsolute(d.JJ, "jj")
	if err != nil {
		return d, err
	}
	s, err := os.Lstat(d.JJ)
	if err != nil {
		return d, dynamicError("JJ_UNAVAILABLE", "the pinned jj executable cannot be inspected")
	}
	if !s.Mode().IsRegular() || syscall.Access(d.JJ, 1) != nil {
		return d, dynamicError("JJ_UNTRUSTED", "the pinned jj path is not an executable regular file")
	}
	d.Workspace, err = dynamicAbsolute(d.Workspace, "workspace")
	if err != nil {
		return d, err
	}
	s, err = os.Lstat(d.Workspace)
	if err != nil {
		return d, dynamicError("WORKSPACE_INVALID", "workspace cannot be inspected")
	}
	if !s.IsDir() || s.Mode()&os.ModeSymlink != 0 {
		return d, dynamicError("WORKSPACE_INVALID", "workspace is not a real directory")
	}
	if len(d.Operation) == 0 || len(d.Operation) > 256 {
		return d, dynamicError("VALUE_INVALID", "operation is empty, oversized, or contains a control byte")
	}
	for _, b := range []byte(d.Operation) {
		if b < 32 || b == 127 {
			return d, dynamicError("VALUE_INVALID", "operation is empty, oversized, or contains a control byte")
		}
	}
	return d, nil
}
func (d Dynamic) exact(ctx context.Context, args []string, label string) ([]byte, error) {
	argv := []string{d.JJ, "-R", d.Workspace, "--at-operation", d.Operation, "--ignore-working-copy"}
	argv = append(argv, args...)
	q := d.Query
	if helpers.HasProcessBoundary(ctx) && q != nil {
		return nil, dynamicError("JJ_SPAWN_FAILED", "a mandatory native boundary cannot use a replacement query")
	}
	if q == nil {
		q = boundedQuery
	}
	env := append(append([]string{}, d.Environment...), "LC_ALL=C", "NO_COLOR=1")
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, stderr, status, err := q(ctx, argv, env)
	if err != nil {
		return nil, err
	}
	if len(out) > byteLimit {
		return nil, dynamicError("JJ_OUTPUT_OVERSIZE", "pinned jj stdout exceeded its byte ceiling")
	}
	if len(stderr) > byteLimit {
		return nil, dynamicError("JJ_OUTPUT_OVERSIZE", "pinned jj stderr exceeded its byte ceiling")
	}
	if status != 0 {
		return nil, dynamicError("JJ_QUERY_FAILED", label+" exited nonzero")
	}
	if len(stderr) > 0 {
		return nil, dynamicError("JJ_DIAGNOSTIC", label+" emitted stderr")
	}
	return out, nil
}
func parseAlias(raw []byte, alias string) (string, error) {
	if len(raw) > 4096 || !bytes.HasSuffix(raw, []byte{'\n'}) {
		return "", dynamicError("ALIAS_REPORT_INVALID", alias+" did not report one bounded terminated value")
	}
	body := raw[:len(raw)-1]
	if len(body) == 0 || bytes.ContainsRune(body, 0) {
		return "", dynamicError("ALIAS_REPORT_INVALID", alias+" reported empty or NUL-bearing text")
	}
	if !utf8.Valid(body) {
		return "", dynamicError("ALIAS_REPORT_INVALID", alias+" reported non-UTF-8 text")
	}
	return string(body), nil
}
func parseCommits(raw []byte, label string) ([]string, error) {
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		return nil, dynamicError("REVSET_OUTPUT_INVALID", label+" did not end on a row boundary")
	}
	rows := []string{}
	if len(raw) > 0 {

		lines := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
		lines = bytes.ReplaceAll(lines, []byte("\r"), []byte("\n"))
		rows = strings.Split(string(lines[:len(lines)-1]), "\n")
	}
	seen := map[string]bool{}
	duplicate := false
	for _, row := range rows {
		if len(row) != 40 || strings.Trim(row, "0123456789abcdef") != "" {
			return nil, dynamicError("REVSET_OUTPUT_INVALID", label+" emitted a non-commit row")
		}
		if seen[row] {
			duplicate = true
		}
		seen[row] = true
	}
	if len(rows) > 10000 {
		return nil, dynamicError("REVSET_RESULT_OVERSIZE", label+" resolved more than 10000 commits")
	}
	if duplicate {
		return nil, dynamicError("REVSET_OUTPUT_INVALID", label+" emitted duplicate commit rows")
	}
	sort.Strings(rows)
	return rows, nil
}
func (d Dynamic) alias(ctx context.Context, alias string) (object, error) {
	raw, err := d.exact(ctx, []string{"config", "get", `revset-aliases."` + alias + `"`}, alias+" config query")
	if err != nil {
		return nil, err
	}
	text, err := parseAlias(raw, alias)
	if err != nil {
		return nil, err
	}
	eval := func(expr, label string) ([]string, error) {
		raw, err := d.exact(ctx, []string{"log", "--no-graph", "--limit=10001", "--revisions=" + expr, "-T", `commit_id ++ "\n"`}, label)
		if err != nil {
			return nil, err
		}
		return parseCommits(raw, label)
	}
	byName, err := eval(alias, alias+" name evaluation")
	if err != nil {
		return nil, err
	}
	byText, err := eval(text, alias+" text evaluation")
	if err != nil {
		return nil, err
	}
	if strings.Join(byName, "\n") != strings.Join(byText, "\n") {
		return nil, dynamicError("NAME_TEXT_DIVERGENCE", alias+" name and reported text resolve differently")
	}
	joined := strings.Join(byName, "\n")
	if len(byName) > 0 {
		joined += "\n"
	}
	return object{"alias": alias, "reported_text_sha256": digest([]byte(text)), "resolved_count": len(byName), "resolved_commits_sha256": digest([]byte(joined)), "status": "GREEN"}, nil
}

// Evaluate schedules aliases independently but selects errors in the oracle's
// alias order, waiting for all scheduled queries before returning a refusal.
func (d Dynamic) Evaluate(ctx context.Context) ([]byte, error) {
	var err error
	d, err = d.validate()
	if err != nil {
		return nil, err
	}
	results := make([]object, len(protectionAliases))
	errs := make([]error, len(protectionAliases))
	jobs := make(chan int, len(protectionAliases))
	for i := range protectionAliases {
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	for worker := 0; worker < d.Workers; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i], errs[i] = d.alias(ctx, protectionAliases[i])
			}
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	v := object{"schema": "bifrost.jj-protection-evaluation.v1", "status": "GREEN", "claim": "dynamic-name-vs-reported-text-at-pinned-operation", "operation_sha256": digest([]byte(d.Operation)), "workers": d.Workers, "aliases": results, "limits": object{"alias_text_bytes": 4096, "commits": 10000, "process_output_bytes": byteLimit, "timeout_seconds": jsonFloat15{}, "workers_hard_max": 4}}
	return emit(v)
}

// The Python contract serializes this one constant as 15.0, not 15.
type jsonFloat15 struct{}
