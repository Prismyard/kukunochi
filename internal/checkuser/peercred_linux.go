package checkuser

import (
	"errors"
	"net"
	"syscall"
)

func ReadPeerCred(conn *net.UnixConn) (PeerCred, error) {
	if conn == nil {
		return PeerCred{}, errors.New("nil unix connection")
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return PeerCred{}, err
	}
	var cred PeerCred
	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		ucred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if err != nil {
			sockErr = err
			return
		}
		cred = PeerCred{
			PID: int(ucred.Pid),
			UID: int(ucred.Uid),
			GID: int(ucred.Gid),
		}
	}); err != nil {
		return PeerCred{}, err
	}
	if sockErr != nil {
		return PeerCred{}, sockErr
	}
	return cred, nil
}

