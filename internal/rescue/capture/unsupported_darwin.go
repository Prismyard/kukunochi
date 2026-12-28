package capture

import "errors"

var unsupported = errors.New("private capture unavailable on Darwin")

func Capture(checkout, store string, want Binding) (string, error) { return "", unsupported }
func SavedBinding(store, pin string) (Binding, error)              { return Binding{}, unsupported }
func Verify(store, pin string, want Binding) (Receipt, []byte, error) {
	return Receipt{}, nil, unsupported
}
func Export(store, pin string, want Binding, name string) (Receipt, error) {
	return Receipt{}, unsupported
}
func Erase(store, pin string, want Binding) error { return unsupported }
