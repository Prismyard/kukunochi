package land

import (
	"context"

	"github.com/prismyard/kukunochi/internal/receipt"
)

type localGenerationLeaseKey struct{}

func withLocalGenerationLease(ctx context.Context, store *receipt.Store) (context.Context, error) {
	if ctx == nil || store == nil {
		return nil, receipt.ErrLockMissing
	}
	lease, err := store.HeldLease()
	if err != nil {
		return nil, err
	}
	return context.WithValue(ctx, localGenerationLeaseKey{}, lease), nil
}

// LocalGenerationLease returns the sampled lease for the transaction's current
// acquisition. The transaction owns its lifetime; a retained context cannot
// extend it beyond release or use it for a later acquisition.
func LocalGenerationLease(ctx context.Context) (*receipt.GenerationLease, error) {
	if ctx == nil {
		return nil, receipt.ErrLockMissing
	}
	lease, ok := ctx.Value(localGenerationLeaseKey{}).(*receipt.GenerationLease)
	if !ok || lease == nil {
		return nil, receipt.ErrLockMissing
	}
	if err := lease.Recheck(); err != nil {
		return nil, err
	}
	return lease, nil
}
