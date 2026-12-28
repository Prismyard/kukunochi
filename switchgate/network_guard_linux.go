//go:build linux

package switchgate

import (
	"context"
	"errors"
	"sync"

	"github.com/prismyard/kukunochi/internal/state"
)

// NetworkGuard holds the shared, outer machine commit guard for one bounded
// initiation. It gives no route, repository or provider authority. Callers
// must separately admit the exact operation, recheck directly before the
// effect and release before waiting for a reply. Never acquire it for OFF.
type NetworkGuard struct {
	mu         sync.Mutex
	machine    *machineLease
	lockSHA256 string
}

// HoldNetworkGuard borrows a shared lock on byte [0,1) of the permanent
// guard. It never creates the guard or repairs a missing switch record.
func HoldNetworkGuard(ctx context.Context, lockSHA256 string) (*NetworkGuard, error) {
	return machineFiles().holdNetwork(ctx, lockSHA256)
}

func (r routeFiles) holdNetwork(ctx context.Context, digest string) (*NetworkGuard, error) {
	if ctx == nil || !state.Hex(digest, 64) || digest == ZeroSHA256 {
		return nil, invalidGuard()
	}
	machine, err := r.holdMachine(ctx)
	if err != nil {
		return nil, err
	}
	g := &NetworkGuard{machine: machine, lockSHA256: digest}
	if err := g.Recheck(ctx); err != nil {
		return nil, errors.Join(err, g.Release())
	}
	return g, nil
}

// Release closes the sole descriptor for this OFD lock. It is idempotent and
// cannot unlock another holder, even in the same process.
func (g *NetworkGuard) Release() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.machine == nil {
		return nil
	}
	err := g.machine.guard.Close()
	g.machine = nil
	return err
}
