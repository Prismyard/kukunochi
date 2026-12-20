//go:build !linux && !darwin

package boughpublic

func acquireOperation(Roots, Generation) (operationLease, error) {
	return nil, ErrPublicBoughsUnavailable
}

