//go:build !linux

package checkuser

import "net"

func ReadPeerCred(_ *net.UnixConn) (PeerCred, error) {
	return PeerCred{}, ErrUnsupportedPlatform
}

