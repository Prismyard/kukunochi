//go:build !linux

package switchgate

import "context"

type NetworkGuard struct{}

func unsupportedNetworkGuard() error {
	return refused("STONES_COMMIT_GUARD_INVALID", "Linux OFD locking unavailable", "use a Linux host with a verified machine commit guard")
}

func HoldNetworkGuard(context.Context, string) (*NetworkGuard, error) {
	return nil, unsupportedNetworkGuard()
}

func (*NetworkGuard) Recheck(context.Context) error { return unsupportedNetworkGuard() }

func (*NetworkGuard) RecheckProject(context.Context, string) error {
	return unsupportedNetworkGuard()
}

func (*NetworkGuard) Release() error { return nil }

