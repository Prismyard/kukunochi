package nativehelperport

import (
	"errors"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/sysport"
)

func statAt(fd int, name string) (syscall.Stat_t, error) {
	return sysport.LstatAt(fd, name)
}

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

const systemJJDir = "/private/etc/jj"

