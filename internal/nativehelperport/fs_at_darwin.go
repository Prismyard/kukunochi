package nativehelperport

import (
	"errors"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/sysport"
)

// statAt is lstat relative to the held directory. macOS has no O_PATH (its
// 0x200000 is O_SYMLINK, a real open that blocks on a FIFO), so this uses
// fstatat with AT_SYMLINK_NOFOLLOW, which opens nothing.
func statAt(fd int, name string) (syscall.Stat_t, error) {
	return sysport.LstatAt(fd, name)
}

// linkAt reads one link relative to the held directory with readlinkat. Linux
// needs a /proc fd bridge for this; macOS has the call itself, so the read is
// bound to the held descriptor without any pathname. It is a point-in-time
// observation, as on Linux.
func linkAt(fd int, name string) (string, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return "", errors.New("invalid descriptor-relative link name")
	}
	if fd < 0 {
		return "", errors.New("invalid held directory descriptor")
	}
	buf := make([]byte, 4097)
	n, err := sysport.Readlinkat(fd, name, buf)
	if err != nil {
		return "", err
	}
	if n > 4096 {
		return "", errors.New("link is oversized")
	}
	return string(buf[:n]), nil
}

// systemJJDir is where jj reads its system-wide configuration. On macOS
// /etc is a symlink to /private/etc, and the capture walk refuses symlinked
// components, so the physical path is named here.
const systemJJDir = "/private/etc/jj"
