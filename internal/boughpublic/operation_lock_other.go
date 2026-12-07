//go:build !linux

package boughpublic

func acquireOperation(Roots, Generation) (operationLease, error) {
	return nil, ErrPublicBoughsUnavailable
}

