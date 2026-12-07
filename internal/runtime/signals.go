package runtime

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"sync"
	"syscall"
)

type operatorSignal struct{ signal os.Signal }

func (s operatorSignal) Error() string { return "operator signal: " + s.signal.String() }

func OperatorContext(parent context.Context) (context.Context, func()) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	ctx, cancel := context.WithCancelCause(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case sig := <-signals:
			cancel(operatorSignal{sig})
		case <-ctx.Done():
		}
	}()
	var once sync.Once
	return ctx, func() { once.Do(func() { signal.Stop(signals); cancel(context.Canceled); <-done }) }
}

func OperatorStatus(ctx context.Context, rc int) int {
	var cause operatorSignal
	if errors.As(context.Cause(ctx), &cause) {
		switch cause.signal {
		case os.Interrupt:
			return 130
		case syscall.SIGTERM:
			return 143
		}
	}
	return rc
}

