package rescue

import (
	"context"
	"errors"
)

// LocalJJ requires the Linux capture and observation primitives.
func LocalJJ(string) Acquire {
	return func(context.Context) (Lease, error) {
		return nil, errors.New("local rescue unavailable on this platform")
	}
}
