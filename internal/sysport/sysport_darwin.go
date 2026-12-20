package sysport

import (
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func FullSync(f *os.File) error {
	c, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var e error
	if err = c.Control(func(fd uintptr) {
		for {
			if _, e = unix.FcntlInt(fd, unix.F_FULLFSYNC, 0); e != unix.EINTR {
				return
			}
		}
	}); err != nil {
		return err
	}
	if e != nil {
		return &os.PathError{Op: "fcntl F_FULLFSYNC", Path: f.Name(), Err: e}
	}
	return nil
}

func dir(fd int) int {
	if fd == -100 {
		return unix.AT_FDCWD
	}
	return fd
}

func Mtim(st *syscall.Stat_t) syscall.Timespec { return st.Mtimespec }
func Ctim(st *syscall.Stat_t) syscall.Timespec { return st.Ctimespec }
func Atim(st *syscall.Stat_t) syscall.Timespec { return st.Atimespec }

func Openat(dirfd int, path string, flags int, mode uint32) (int, error) {
	return unix.Openat(dir(dirfd), path, flags, mode)
}

func Mkdirat(dirfd int, path string, mode uint32) error { return unix.Mkdirat(dir(dirfd), path, mode) }

func Renameat(olddirfd int, oldpath string, newdirfd int, newpath string) error {
	return unix.Renameat(dir(olddirfd), oldpath, dir(newdirfd), newpath)
}

func Unlinkat(dirfd int, path string) error { return unix.Unlinkat(dir(dirfd), path, 0) }

func Faccessat(dirfd int, path string, mode uint32, flags int) error {
	if flags == 0x200 {
		flags = unix.AT_EACCESS
	}
	return unix.Faccessat(dir(dirfd), path, mode, flags)
}

func Nodename() string {
	var name unix.Utsname
	if unix.Uname(&name) != nil {
		return ""
	}
	return unix.ByteSliceToString(name.Nodename[:])
}

func MtimNano(st *syscall.Stat_t) int64 { return st.Mtimespec.Nano() }
func CtimNano(st *syscall.Stat_t) int64 { return st.Ctimespec.Nano() }
func AtimNano(st *syscall.Stat_t) int64 { return st.Atimespec.Nano() }

func LstatAt(dirfd int, path string) (syscall.Stat_t, error) {
	var u unix.Stat_t
	if err := unix.Fstatat(dir(dirfd), path, &u, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return syscall.Stat_t{}, err
	}
	return syscall.Stat_t{
		Dev: u.Dev, Mode: u.Mode, Nlink: u.Nlink, Ino: u.Ino, Uid: u.Uid, Gid: u.Gid, Rdev: u.Rdev,
		Atimespec:     syscall.Timespec{Sec: u.Atim.Sec, Nsec: u.Atim.Nsec},
		Mtimespec:     syscall.Timespec{Sec: u.Mtim.Sec, Nsec: u.Mtim.Nsec},
		Ctimespec:     syscall.Timespec{Sec: u.Ctim.Sec, Nsec: u.Ctim.Nsec},
		Birthtimespec: syscall.Timespec{Sec: u.Btim.Sec, Nsec: u.Btim.Nsec},
		Size:          u.Size, Blocks: u.Blocks, Blksize: u.Blksize, Flags: u.Flags, Gen: u.Gen,
	}, nil
}

func Readlinkat(dirfd int, path string, buf []byte) (int, error) {
	return unix.Readlinkat(dir(dirfd), path, buf)
}

func FsidVal(fs *syscall.Statfs_t) [2]int32 { return fs.Fsid.Val }

func FragmentSize(fs *syscall.Statfs_t) int64 { return int64(fs.Bsize) }

func IdentityNlink(isDir bool, nlink uint64) uint64 {
	if isDir {
		return 0
	}
	return nlink
}

func SameLinks(isDir bool, a, b uint64) bool { return isDir || a == b }

func DirLinksGrewBy(before, after, created uint64) bool { return true }

const OpenPathOnly = syscall.O_NONBLOCK

func PhysicalSystemPath(path string) string {
	for _, root := range []string{"/etc", "/var", "/tmp"} {
		if path == root || strings.HasPrefix(path, root+"/") {
			return "/private" + path
		}
	}
	return path
}

func OnSealedSystemVolume(f *os.File) bool {
	if f == nil {
		return false
	}
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &fs); err != nil {
		return false
	}
	const readOnly, rootFS = 0x1, 0x4000
	return fs.Flags&readOnly != 0 && fs.Flags&rootFS != 0
}

