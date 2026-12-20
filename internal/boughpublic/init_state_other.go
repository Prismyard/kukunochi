//go:build !linux && !darwin

package boughpublic

func captureInit(Roots) (InitState, Checkpoint, error) {
	return InitOther, Checkpoint{}, ErrPublicBoughsUnavailable
}

