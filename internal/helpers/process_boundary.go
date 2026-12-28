package helpers

import (
	"context"
	"errors"
	"os"
	"reflect"
)

// ProcessBoundary is an in-process source port. It is not imported evidence;
// its owner must verify the exact invocation and result before returning.
type ProcessBoundary interface {
	RunProcess(context.Context, ProcessSpec) ProcessResult
}

type processBoundaryKey struct{}

func WithProcessBoundary(ctx context.Context, boundary ProcessBoundary) (context.Context, error) {
	if ctx == nil || boundary == nil || reflect.ValueOf(boundary).Kind() == reflect.Pointer && reflect.ValueOf(boundary).IsNil() {
		return nil, errors.New("mandatory process boundary is absent")
	}
	if old, ok := ctx.Value(processBoundaryKey{}).(ProcessBoundary); ok {
		if reflect.TypeOf(old).Comparable() && reflect.TypeOf(boundary).Comparable() && old == boundary {
			return ctx, nil
		}
		return nil, errors.New("mandatory process boundary cannot be replaced")
	}
	return context.WithValue(ctx, processBoundaryKey{}, boundary), nil
}

func HasProcessBoundary(ctx context.Context) bool {
	return ctx != nil && ctx.Value(processBoundaryKey{}) != nil
}

// VerifyOffNativeFD is only a preflight of the source-owned acquisition. It
// proves neither execution nor containment; the native owner must still verify
// its sealed per-invocation completion after descendant teardown.
func VerifyOffNativeFD(ctx context.Context, file *os.File) error {
	b := processBoundary(ctx)
	v, ok := b.(interface {
		VerifyInheritedFile(context.Context, *os.File) error
	})
	if !ok || file == nil {
		return errors.New("exact OFF native inherited file is unavailable")
	}
	return v.VerifyInheritedFile(ctx, file)
}

func processBoundary(ctx context.Context) ProcessBoundary {
	if ctx == nil {
		return nil
	}
	b, _ := ctx.Value(processBoundaryKey{}).(ProcessBoundary)
	return b
}
