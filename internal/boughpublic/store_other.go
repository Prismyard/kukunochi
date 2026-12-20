//go:build !linux && !darwin

package boughpublic

func Initialize(Roots, Held, Genesis) error {
	return ErrPublicBoughsUnavailable
}

func PrepareCreate(Roots, Snapshot, Generation) (Snapshot, error) {
	return Snapshot{}, ErrPublicBoughsUnavailable
}

func Begin(Roots, Held, Snapshot, Intent, []byte, []byte) (Generation, string, error) {
	return Generation{}, "", ErrPublicBoughsUnavailable
}

func Advance(Roots, Held, Snapshot, Generation, string, PhaseUpdate) error {
	return ErrPublicBoughsUnavailable
}

