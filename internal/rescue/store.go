package rescue

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/sysport"
)

var badStore = errors.New("private storage unavailable")

const dirFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC

func openChild(parent *os.File, name string) (*os.File, error) {
	fd, e := sysport.Openat(int(parent.Fd()), name, dirFlags, 0)
	if e != nil {
		return nil, e
	}
	return os.NewFile(uintptr(fd), "rescue directory"), nil
}

// Only a direct child of the pinned existing state root can be created.
// The caller owns trusted mount topology and a stable generation lease.
func (c Context) store(create bool) (string, os.FileInfo, error) {
	if !eligible(c) {
		return "", nil, badStore
	}
	dir, err := os.Open("/")
	if err != nil {
		return "", nil, badStore
	}
	defer func() { _ = dir.Close() }()
	for _, part := range strings.Split(c.State[1:], "/") {
		if strings.EqualFold(part, ".git") || strings.EqualFold(part, ".jj") {
			return "", nil, badStore
		}
		next, e := openChild(dir, part)
		if e != nil {
			return "", nil, badStore
		}
		dir.Close()
		dir = next
		if !outsideRepository(dir) {
			return "", nil, badStore
		}
	}
	stateInfo, err := dir.Stat()
	if err != nil {
		return "", nil, badStore
	}
	h, ok := stateInfo.Sys().(*syscall.Stat_t)
	if !ok || uint64(h.Dev) != c.StateDevice || uint64(h.Ino) != c.StateInode || h.Uid != uint32(os.Geteuid()) || h.Mode&07777 != 0700 {
		return "", nil, badStore
	}
	child, err := openChild(dir, "rescue")
	if create && errors.Is(err, syscall.ENOENT) {
		if err = sysport.Mkdirat(int(dir.Fd()), "rescue", 0700); err != nil {
			return "", nil, badStore
		}
		child, err = openChild(dir, "rescue")
	}
	if err != nil {
		return "", nil, badStore
	}
	defer child.Close()
	if !outsideRepository(child) {
		return "", nil, badStore
	}
	fi, err := child.Stat()
	if err != nil {
		return "", nil, badStore
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != h.Uid || st.Dev != h.Dev || st.Mode&07777 != 0700 {
		return "", nil, badStore
	}
	if create && (sysport.FullSync(child) != nil || sysport.FullSync(dir) != nil) {
		return "", nil, badStore
	}
	return filepath.Join(c.State, "rescue"), fi, nil
}

// A marker of any kind, including a linked-worktree file, excludes the
// directory. No marker is opened for reading. Uncertain lookups refuse.
func outsideRepository(dir *os.File) bool {
	for _, marker := range []string{".git", ".jj"} {
		fd, e := sysport.Openat(int(dir.Fd()), marker, dirFlags, 0)
		if e == nil {
			syscall.Close(fd)
			return false
		}
		if !errors.Is(e, syscall.ENOENT) {
			return false
		}
	}
	return true
}
