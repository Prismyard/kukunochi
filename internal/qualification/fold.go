package qualification

import (
	"context"
	"errors"
)

var ErrFoldBoundary = errors.New("qualification fold boundary unavailable")

type Acquire func(context.Context) (release func() error, err error)

type Fold func(ctx context.Context, currentOperation string, qualified *Seal) error

func GuardedFold(ctx context.Context, sealed *Seal, scope *Scope, payload []byte, acquire Acquire, fold Fold) (err error) {
	if acquire == nil || fold == nil {
		return ErrFoldBoundary
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	release, err := acquire(ctx)
	if err != nil {
		return err
	}
	if release == nil {
		return ErrFoldBoundary
	}
	defer func() { err = errors.Join(err, release()) }()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := sealed.Verify(scope, payload); err != nil {
		return err
	}
	operation, err := scope.recheck(ctx)
	if err != nil {
		return err
	}
	if !operationID(operation) {
		return ErrBinding
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return fold(ctx, operation, sealed)
}

func QualifyAndFold(ctx context.Context, scope *Scope, payload []byte, qualify Qualifier, acquire Acquire, fold Fold) error {
	if acquire == nil || fold == nil {
		return ErrFoldBoundary
	}
	sealed, err := Prepare(ctx, scope, payload, qualify)
	if err != nil {
		return err
	}
	return GuardedFold(ctx, sealed, scope, payload, acquire, fold)
}

