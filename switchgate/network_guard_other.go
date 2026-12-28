//go:build !linux

package switchgate

import "context"

// NetworkGuard retains the route API on systems without Linux OFD locking.
// No instance, including the zero value, can authorize a network effect.
type NetworkGuard struct{}

func unsupportedNetworkGuard() error {
	return refused("STONES_COMMIT_GUARD_INVALID", "Linux OFD locking unavailable", "use a Linux host with a verified machine commit guard")
}

// HoldNetworkGuard refuses before opening any machine state.
func HoldNetworkGuard(context.Context, string) (*NetworkGuard, error) {
	return nil, unsupportedNetworkGuard()
}

func (*NetworkGuard) Recheck(context.Context) error { return unsupportedNetworkGuard() }

func (*NetworkGuard) RecheckProject(context.Context, string) error {
	return unsupportedNetworkGuard()
}

func (*NetworkGuard) Release() error { return nil }
