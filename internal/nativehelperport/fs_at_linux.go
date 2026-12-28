package nativehelperport

import (
	"errors"
	"os"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/sysport"
)

func statAt(fd int, name string) (syscall.Stat_t, error) {

	n, err := sysport.Openat(fd, name, 0x200000|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return syscall.Stat_t{}, err
	}
	defer syscall.Close(n)
	var s syscall.Stat_t
	err = syscall.Fstat(n, &s)
	return s, err
}
func linkAt(fd int, name string) (string, error) {

	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return "", errors.New("invalid descriptor-relative link name")
	}
	proc, err := os.Open("/proc/self/fd")
	if err != nil {
		return "", err
	}
	defer proc.Close()
	return linkAtProc(fd, name, proc)
}

// systemJJDir is where jj reads its system-wide configuration.
const systemJJDir = "/etc/jj"
