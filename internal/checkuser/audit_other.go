//go:build !linux

package checkuser

func DefaultSystemLookup() SystemLookup {
	return nil
}

func currentProcessCreds() (ProcessCreds, error) {
	return ProcessCreds{}, ErrUnsupportedPlatform
}

