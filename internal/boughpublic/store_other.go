//go:build !linux

package boughpublic

func Initialize(Roots, Held, Genesis) error {
	return ErrPublicBoughsUnavailable
}

