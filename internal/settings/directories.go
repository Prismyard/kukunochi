package settings

import (
	"errors"
	"os"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

// EnsurePrivateRoot creates only missing physical components. It never follows
// links, repairs permissions or changes an existing directory's ownership.
func EnsurePrivateRoot(path string, forbidden []string) error {
	if err := state.ValidateRoot(path, forbidden); err != nil {
		return err
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		next, e := sysport.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if errors.Is(e, syscall.ENOENT) {
			if e = sysport.Mkdirat(fd, part, 0700); e != nil && !errors.Is(e, syscall.EEXIST) {
				syscall.Close(fd)
				return e
			}
			if e = syscall.Fsync(fd); e != nil {
				syscall.Close(fd)
				return e
			}
			next, e = sysport.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		}
		syscall.Close(fd)
		if e != nil {
			return e
		}
		fd = next
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		syscall.Close(fd)
		return errors.New("private directory descriptor")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok || s.Uid != uint32(os.Geteuid()) || info.Mode().Perm() != 0700 {
		return errors.New("existing root is not caller-owned and private")
	}
	return f.Sync()
}
