package qualification

import (
	"context"
	"errors"
)

var ErrFoldBoundary = errors.New("qualification fold boundary unavailable")

// Acquire is the existing generation-lock edge supplied by a native caller.
// On success it must hold that lock and return a nonnil release function. On
// error it must leave no lock held. This package does not implement a new lock.
type Acquire func(context.Context) (release func() error, err error)

// Fold consumes only the immutable sealed request/result and the freshly
// rechecked operation. It is reached with the caller's cooperative lock held.
// The caller remains responsible for every other transaction predicate and for
// its real fold/receipt implementation; a callback is not itself a landing.
type Fold func(ctx context.Context, currentOperation string, qualified *Seal) error

// GuardedFold has no qualifier argument or stored qualifier to invoke. After
// acquisition it runs only Verify and the already-available landing-scope
// recheck before calling fold. It never recaptures a scope or retries/requalifies
// a refusal under the lock. Release runs on every path after successful acquire.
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

// QualifyAndFold enforces the phase order for a caller that does not need to
// retain the seal between phases. Heavy qualification completes before acquire
// is invoked. The separate Prepare/GuardedFold API permits preparing a seal
// ahead of time and supplies the same guarded path without repeating heavy work.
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
