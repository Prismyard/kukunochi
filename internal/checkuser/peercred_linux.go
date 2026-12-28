package checkuser

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ReadPeerCred returns the kernel-authenticated PID/UID/GID of the remote
// process connected to conn via SO_PEERCRED.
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

// ReadPeerCredFromReader extracts kernel SO_PEERCRED from a *net.UnixConn or a
// socket-backed *os.File (such as systemd StandardInput=socket). It returns
// ok=false when r is not backed by a Unix domain socket.
func ReadPeerCredFromReader(r io.Reader) (PeerCred, bool, error) {
	switch src := r.(type) {
	case *net.UnixConn:
		cred, err := ReadPeerCred(src)
		return cred, true, err
	case *os.File:
		rawConn, err := src.SyscallConn()
		if err != nil {
			return PeerCred{}, false, nil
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
			return PeerCred{}, false, err
		}
		if errors.Is(sockErr, syscall.ENOTSOCK) || errors.Is(sockErr, syscall.EOPNOTSUPP) {
			return PeerCred{}, false, nil
		}
		if sockErr != nil {
			return PeerCred{}, true, sockErr
		}
		return cred, true, nil
	default:
		return PeerCred{}, false, nil
	}
}

// EnablePassCred enables SO_PASSCRED on conn so the kernel attaches
// SCM_CREDENTIALS to incoming worker handshake messages.
func EnablePassCred(conn *net.UnixConn) error {
	if conn == nil {
		return errors.New("nil unix connection")
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_PASSCRED, 1)
	}); err != nil {
		return err
	}
	return sockErr
}

// SendWorkerCredHandshake sends the worker's kernel-verified SCM_CREDENTIALS
// over a Unix socket (*net.UnixConn or systemd StandardOutput=socket *os.File)
// so clients behind Accept=yes authenticate the actual unprivileged worker
// rather than systemd's listening UID 0. Non-socket writers (such as in-memory
// buffers in pipe unit tests) are left untouched.
func SendWorkerCredHandshake(w io.Writer) error {
	oob := syscall.UnixCredentials(&syscall.Ucred{
		Pid: int32(os.Getpid()),
		Uid: uint32(os.Getuid()),
		Gid: uint32(os.Getgid()),
	})
	switch dst := w.(type) {
	case *net.UnixConn:
		n, oobn, err := dst.WriteMsgUnix(workerCredMagic, oob, nil)
		if err != nil {
			return err
		}
		if n != len(workerCredMagic) || oobn != len(oob) {
			return io.ErrShortWrite
		}
		return nil
	case *os.File:
		rawConn, err := dst.SyscallConn()
		if err != nil {
			return nil
		}
		isUnixSock := false
		var checkErr error
		if err := rawConn.Control(func(fd uintptr) {
			_, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
			if err == nil {
				isUnixSock = true
			} else if !errors.Is(err, syscall.ENOTSOCK) && !errors.Is(err, syscall.EOPNOTSUPP) {
				checkErr = err
			}
		}); err != nil {
			return err
		}
		if checkErr != nil {
			return checkErr
		}
		if !isUnixSock {
			return nil
		}
		var sendErr error
		if err := rawConn.Write(func(fd uintptr) bool {
			err := syscall.Sendmsg(int(fd), workerCredMagic, oob, nil, 0)
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				return false
			}
			sendErr = err
			return true
		}); err != nil {
			return err
		}
		return sendErr
	default:
		return nil
	}
}

// ReadWorkerCredHandshake reads the worker's 8-byte handshake magic together
// with kernel-authenticated SCM_CREDENTIALS from conn. If the worker wrote a
// pre-handshake error Response header (wireMagic), header equals wireMagic.
func ReadWorkerCredHandshake(conn *net.UnixConn) (PeerCred, []byte, error) {
	if conn == nil {
		return PeerCred{}, nil, errors.New("nil unix connection")
	}
	header := make([]byte, len(workerCredMagic))
	oob := make([]byte, 128)
	var cred PeerCred
	gotCred := false
	total := 0
	for total < len(header) {
		n, oobn, flags, _, err := conn.ReadMsgUnix(header[total:], oob)
		if flags&syscall.MSG_CTRUNC != 0 {
			return PeerCred{}, nil, errors.New("control message truncated while reading worker SCM_CREDENTIALS")
		}
		if oobn > 0 {
			scms, parseErr := syscall.ParseSocketControlMessage(oob[:oobn])
			if parseErr != nil {
				return PeerCred{}, nil, fmt.Errorf("parse worker control message: %w", parseErr)
			}
			for _, scm := range scms {
				ucred, uerr := syscall.ParseUnixCredentials(&scm)
				if uerr == nil && ucred != nil {
					cred = PeerCred{
						PID: int(ucred.Pid),
						UID: int(ucred.Uid),
						GID: int(ucred.Gid),
					}
					gotCred = true
				}
			}
		}
		total += n
		if err != nil {
			if total == len(header) && errors.Is(err, io.EOF) {
				break
			}
			return PeerCred{}, nil, fmt.Errorf("read worker credential handshake: %w", err)
		}
		if n == 0 {
			return PeerCred{}, nil, io.ErrUnexpectedEOF
		}
	}
	if bytes.Equal(header, wireMagic) {
		return cred, header, nil
	}
	if !bytes.Equal(header, workerCredMagic) {
		return PeerCred{}, nil, errors.New("invalid worker credential handshake magic")
	}
	if !gotCred {
		return PeerCred{}, nil, errors.New("worker handshake missing kernel SCM_CREDENTIALS")
	}
	return cred, header, nil
}

// readOwnedProfileFileFD opens path step-by-step via Openat(O_NOFOLLOW) from
// trustedRoot (normally "/") verifying every directory in the chain is a real
// non-symlink directory with expected ownership and mode&0o022==0, then opens
// the final regular file with O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC,
// verifies its fstat ownership and mode&0o022==0, and reads strictly from the
// opened file descriptor (zero Lstat->ReadFile TOCTOU).
func readOwnedProfileFileFD(path string, requiredOwnerUID int, trustedRoot string) ([]byte, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || trimmed == "/" || !filepath.IsAbs(trimmed) || filepath.Clean(trimmed) != trimmed {
		return nil, fmt.Errorf("worker profile path %q must be a clean non-root absolute path", path)
	}
	if trustedRoot == "" {
		trustedRoot = "/"
	}
	trustedRoot = filepath.Clean(trustedRoot)
	rel, err := filepath.Rel(trustedRoot, trimmed)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return nil, fmt.Errorf("worker profile path %q escapes trusted root %q", trimmed, trustedRoot)
	}
	parts := strings.Split(rel, string(filepath.Separator))
	if len(parts) == 0 {
		return nil, fmt.Errorf("worker profile path %q has no components", trimmed)
	}

	dirFD, err := syscall.Open(trustedRoot, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open worker profile root %q: %w", trustedRoot, err)
	}
	defer func() {
		if dirFD >= 0 {
			_ = syscall.Close(dirFD)
		}
	}()

	checkDirStat := func(fd int, label string) error {
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			return fmt.Errorf("fstat %q: %w", label, err)
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			return fmt.Errorf("worker profile ancestor %q is not a directory", label)
		}
		if int(st.Uid) != requiredOwnerUID {
			return fmt.Errorf("worker profile ancestor %q is owned by UID %d, required UID %d", label, st.Uid, requiredOwnerUID)
		}
		if st.Mode&0o022 != 0 {
			return fmt.Errorf("worker profile ancestor %q mode %04o must not be group- or world-writable", label, st.Mode&0o7777)
		}
		return nil
	}

	if err := checkDirStat(dirFD, trustedRoot); err != nil {
		return nil, err
	}

	curLabel := trustedRoot
	for _, comp := range parts[:len(parts)-1] {
		if comp == "" || comp == "." || comp == ".." {
			return nil, fmt.Errorf("invalid path component %q in worker profile path %q", comp, trimmed)
		}
		nextFD, err := syscall.Openat(dirFD, comp, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			return nil, fmt.Errorf("open worker profile directory %q: %w", filepath.Join(curLabel, comp), err)
		}
		curLabel = filepath.Join(curLabel, comp)
		if err := checkDirStat(nextFD, curLabel); err != nil {
			_ = syscall.Close(nextFD)
			return nil, err
		}
		_ = syscall.Close(dirFD)
		dirFD = nextFD
	}

	leaf := parts[len(parts)-1]
	if leaf == "" || leaf == "." || leaf == ".." {
		return nil, fmt.Errorf("invalid leaf %q in worker profile path %q", leaf, trimmed)
	}
	fileFD, err := syscall.Openat(dirFD, leaf, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open worker profile %q: %w", trimmed, err)
	}
	f := os.NewFile(uintptr(fileFD), trimmed)
	defer f.Close()

	var st syscall.Stat_t
	if err := syscall.Fstat(fileFD, &st); err != nil {
		return nil, fmt.Errorf("fstat worker profile %q: %w", trimmed, err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, fmt.Errorf("worker profile %q must be a regular file", trimmed)
	}
	if int(st.Uid) != requiredOwnerUID {
		return nil, fmt.Errorf("worker profile %q is owned by UID %d, required UID %d", trimmed, st.Uid, requiredOwnerUID)
	}
	if st.Mode&0o022 != 0 {
		return nil, fmt.Errorf("worker profile %q mode %04o must not be group- or world-writable", trimmed, st.Mode&0o7777)
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxRequestBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read worker profile %q: %w", trimmed, err)
	}
	if len(raw) > MaxRequestBytes {
		return nil, fmt.Errorf("worker profile %q exceeds size limit %d", trimmed, MaxRequestBytes)
	}
	return raw, nil
}
