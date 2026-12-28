package helpers

import (
	"context"
	"errors"
	"io"

	"github.com/prismyard/kukunochi/internal/timing"
)

type processStreamWriter struct {
	destination io.Writer
	cancel      context.CancelFunc
	err         error
}

func (w *processStreamWriter) Write(raw []byte) (int, error) {
	n, err := w.destination.Write(raw)
	if n < 0 || n > len(raw) {
		n, err = 0, errors.Join(io.ErrShortWrite, err)
	} else if n != len(raw) && err == nil {
		err = io.ErrShortWrite
	}
	if err != nil {
		w.err = errors.Join(w.err, err)
		w.cancel()
	}
	return n, err
}

// RunProcessTo streams stdout without a total-byte ceiling. OutputLimit bounds
// stderr only. The destination must not block indefinitely; writes cannot be
// interrupted by context cancellation. No stdout bytes are retained in Result.
// Output drain is bounded independently of exit status. This is not a process
// group or sandbox. The direct child is the only process owned here.
func RunProcessTo(ctx context.Context, spec ProcessSpec, stdout io.Writer) ProcessResult {
	defer timing.Start(ctx, processTimingLabel(spec.Path))()
	if stdout == nil {
		return ProcessResult{Err: errors.New("process stdout destination is absent")}
	}
	if err := ctx.Err(); err != nil {
		return ProcessResult{Err: err}
	}
	if boundary := processBoundary(ctx); boundary != nil {
		result := boundary.RunProcess(ctx, spec)
		n, err := stdout.Write(result.Stdout)
		if n != len(result.Stdout) && err == nil {
			err = io.ErrShortWrite
		}
		result.Stdout = nil
		result.Err = errors.Join(result.Err, err, ctx.Err())
		return result
	}
	limit := spec.OutputLimit
	if limit <= 0 {
		limit = DefaultOutputLimit
	}
	childContext, cancel := context.WithCancel(ctx)
	defer cancel()
	stderr := &boundedBuffer{limit: limit}
	output := &processStreamWriter{destination: stdout, cancel: cancel}
	diagnostics := &processStreamWriter{destination: stderr, cancel: cancel}
	exit, runErr, copyErr := runProcessOutput(childContext, cancel, spec, output, diagnostics)
	result := ProcessResult{
		Stderr: append([]byte(nil), stderr.Bytes()...),
		Err:    errors.Join(output.err, diagnostics.err, ctx.Err()),
		Exit:   exit,
	}
	if stderr.overflow {
		result.Err = errors.Join(result.Err, errOutputLimit)
	}
	result.Err = errors.Join(result.Err, runErr, copyErr)
	return result
}
