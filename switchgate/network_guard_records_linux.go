//go:build linux

package switchgate

import (
	"context"
	"errors"
	"os"

	"github.com/prismyard/kukunochi/internal/state"
)

// Recheck checks the machine barrier used by pre-enrollment host discovery.
func (g *NetworkGuard) Recheck(ctx context.Context) error {
	return g.recheck(ctx, "")
}

// RecheckProject additionally checks the barrier for the exact repository
// identity from the admitted project. A missing or invalid identity refuses
// rather than silently substituting a machine-only check.
func (g *NetworkGuard) RecheckProject(ctx context.Context, repositoryIdentitySHA256 string) error {
	if !state.Hex(repositoryIdentitySHA256, 64) || repositoryIdentitySHA256 == ZeroSHA256 {
		return invalid("INTENT_INVALID")
	}
	return g.recheck(ctx, repositoryIdentitySHA256)
}

func (g *NetworkGuard) recheck(ctx context.Context, project string) error {
	if g == nil || ctx == nil {
		return invalidGuard()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.machine == nil {
		return invalidGuard()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := g.machine.recheck(); err != nil {
		return err
	}
	lock, digest, err := g.machine.lock()
	if errors.Is(err, os.ErrNotExist) {
		return refused("STONES_HOST_CAPABILITY_REQUIRED", "ABSENT", "verify the machine switch")
	}
	if err != nil {
		return err
	}
	if digest != g.lockSHA256 {
		return refused("STONES_SWITCH_CHANGED", "switch digest changed", "restart admission on the current switch")
	}
	if lock.Enabled != "on" || lock.Provider != "nats" {
		return refused("STONES_HOST_CAPABILITY_REQUIRED", "MACHINE_OFF", "verify the machine switch")
	}
	if project != "" {
		matches := 0
		for _, row := range lock.Projects {
			if row.State == "admitted" && row.RepositoryIdentitySHA256 == project {
				matches++
			}
		}
		if matches != 1 {
			return refused("STONES_HOST_CAPABILITY_REQUIRED", "SCOPE", "verify the admitted project identity")
		}
	}
	if err := g.machine.checkBarriers(lock.Generation, digest, project); err != nil {
		return err
	}
	if err := g.machine.recheck(); err != nil {
		return err
	}
	return ctx.Err()
}
