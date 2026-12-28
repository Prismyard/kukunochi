// Package readwork schedules bounded independent reads within one observation
// phase. It neither caches evidence nor moves work across transaction barriers.
package readwork

import (
	"context"
	"sync"
)

const MaxWorkers = 16

type serialKey struct{}

// WithSerial is a fixture control for attributing this scheduler's effect while
// keeping the binary, environment and other worker budgets identical. Product
// entry points never attach it.
func WithSerial(ctx context.Context) context.Context {
	return context.WithValue(ctx, serialKey{}, true)
}

// Each reads at most workers items concurrently and accepts their results in
// ascending index order. The first read or acceptance failure in that order is
// returned, not the fastest failure. Later reads may already have started, so
// read must be independent and side-effect-free. Acceptance is synchronous.
// Every started read is cancelled and joined before return or propagated panic.
// Result memory and outstanding work are O(workers), not O(count).
func Each[T any](ctx context.Context, workers, count int, read func(context.Context, int) (T, error), accept func(int, T) error) error {
	if serial, _ := ctx.Value(serialKey{}).(bool); serial || workers < 1 {
		workers = 1
	}
	if workers > MaxWorkers {
		workers = MaxWorkers
	}
	if workers == 1 {
		for index := 0; index < count; index++ {
			value, err := read(ctx, index)
			if err != nil {
				return err
			}
			if err := accept(index, value); err != nil {
				return err
			}
		}
		return nil
	}
	return pool(ctx, min(workers, count), count, read, accept)
}

type result[T any] struct {
	value      T
	err        error
	panicked   bool
	panicValue any
}

func pool[T any](ctx context.Context, width, count int, read func(context.Context, int) (T, error), accept func(int, T) error) error {
	if width <= 0 {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	var joined sync.WaitGroup
	jobs := make(chan int, width)
	defer func() {
		cancel()
		close(jobs)
		joined.Wait()
	}()

	results := make([]chan result[T], width)
	for slot := range results {
		results[slot] = make(chan result[T], 1)
		jobs <- slot
	}
	for range width {
		joined.Add(1)
		go func() {
			defer joined.Done()
			for index := range jobs {
				readResult(ctx, index, read, results[index%width])
			}
		}()
	}
	for index := 0; index < count; index++ {
		got := <-results[index%width]
		if got.panicked {

			panic(got.panicValue)
		}
		if got.err != nil {
			return got.err
		}
		if err := accept(index, got.value); err != nil {
			return err
		}
		if next := index + width; next < count {
			jobs <- next
		}
	}
	return nil
}

func readResult[T any](ctx context.Context, index int, read func(context.Context, int) (T, error), output chan<- result[T]) {
	var got result[T]
	returned := false
	defer func() {
		if !returned {
			got.panicked, got.panicValue = true, recover()
		}
		output <- got
	}()
	got.value, got.err = read(ctx, index)
	returned = true
}
