//go:build !linux

package boughpublic

func captureInit(Roots) (InitState, Checkpoint, error) {
	return InitOther, Checkpoint{}, ErrPublicBoughsUnavailable
}

