//go:build !linux

package checkuser

// DefaultSystemLookup returns nil on non-Linux hosts so custody audits fail
// closed cleanly without pretending a dedicated Linux check user exists.
func DefaultSystemLookup() SystemLookup {
	return nil
}

func currentProcessCreds() (ProcessCreds, error) {
	return ProcessCreds{}, ErrUnsupportedPlatform
}
