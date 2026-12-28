//go:build !linux

package checkuser

import (
	"io"
	"net"
)

// ReadPeerCred fails closed on non-Linux hosts.
func ReadPeerCred(_ *net.UnixConn) (PeerCred, error) {
	return PeerCred{}, ErrUnsupportedPlatform
}

// ReadPeerCredFromReader fails closed on non-Linux hosts.
func ReadPeerCredFromReader(_ io.Reader) (PeerCred, bool, error) {
	return PeerCred{}, false, ErrUnsupportedPlatform
}

// EnablePassCred fails closed on non-Linux hosts.
func EnablePassCred(_ *net.UnixConn) error {
	return ErrUnsupportedPlatform
}

// SendWorkerCredHandshake fails closed on non-Linux hosts.
func SendWorkerCredHandshake(_ io.Writer) error {
	return ErrUnsupportedPlatform
}

// ReadWorkerCredHandshake fails closed on non-Linux hosts.
func ReadWorkerCredHandshake(_ *net.UnixConn) (PeerCred, []byte, error) {
	return PeerCred{}, nil, ErrUnsupportedPlatform
}

// readOwnedProfileFileFD fails closed on non-Linux hosts.
func readOwnedProfileFileFD(_ string, _ int, _ string) ([]byte, error) {
	return nil, ErrUnsupportedPlatform
}
