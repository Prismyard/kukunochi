//go:build !linux && !darwin

package boughpublic

func Initialize(Roots, Held, Genesis) error {
	return ErrPublicBoughsUnavailable
}

// The journal that create, land, fold and retire write runs on Linux and
// macOS. Other systems refuse here with the same error as Initialize.
func PrepareCreate(Roots, Snapshot, Generation) (Snapshot, error) {
	return Snapshot{}, ErrPublicBoughsUnavailable
}

func Begin(Roots, Held, Snapshot, Intent, []byte, []byte) (Generation, string, error) {
	return Generation{}, "", ErrPublicBoughsUnavailable
}

func Advance(Roots, Held, Snapshot, Generation, string, PhaseUpdate) error {
	return ErrPublicBoughsUnavailable
}
