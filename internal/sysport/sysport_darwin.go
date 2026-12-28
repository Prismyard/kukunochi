package sysport

import (
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// FullSync asks the file system and the drive to put f on stable storage
// with fcntl(F_FULLFSYNC). On macOS fsync(2) alone may leave the data in the
// drive's cache. os.File.Sync also uses F_FULLFSYNC but quietly falls back
// to fsync when the file system refuses it (ENOTSUP, for example on SMB);
// FullSync returns that error instead, so durability is never weaker in
// silence.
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

// Callers written for Linux pass Linux's numbers for "the current directory"
// (-100) and "check with the effective identity" (0x200). macOS uses other
// numbers, so they are translated here. TODO: name them at the call sites.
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

// Nodename is the node name as uname reports it, or "" when uname fails.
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

// LstatAt is fstatat with AT_SYMLINK_NOFOLLOW: the metadata of the named
// entry itself, relative to dirfd, without opening it. Linux callers get the
// same facts from an O_PATH descriptor; macOS has no O_PATH (its 0x200000 is
// O_SYMLINK, a real open that blocks on a FIFO), so they use this instead.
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

// Readlinkat reads the link named path relative to dirfd.
func Readlinkat(dirfd int, path string, buf []byte) (int, error) {
	return unix.Readlinkat(dir(dirfd), path, buf)
}

// FsidVal is the filesystem id as the kernel reports it.
func FsidVal(fs *syscall.Statfs_t) [2]int32 { return fs.Fsid.Val }

// FragmentSize is the unit in which the filesystem counts its blocks.
func FragmentSize(fs *syscall.Statfs_t) int64 { return int64(fs.Bsize) }

// IdentityNlink returns the link count to keep in a file identity that is
// compared across a transaction. On APFS and HFS+ a directory's st_nlink
// counts every entry in it, so it changes whenever a file is created or
// removed inside; device and inode still name the directory. A directory's
// count is therefore left out of the identity on macOS.
func IdentityNlink(isDir bool, nlink uint64) uint64 {
	if isDir {
		return 0
	}
	return nlink
}

// SameLinks reports whether two observations of one object agree on its link
// count. On APFS and HFS+ a directory's st_nlink counts every entry in it, so
// it moves with each file created or removed inside and says nothing about
// the directory's identity; only non-directories are compared on macOS.
func SameLinks(isDir bool, a, b uint64) bool { return isDir || a == b }

// DirLinksGrewBy cannot count created child directories on macOS, where the
// directory link count follows every entry. It accepts any count; device,
// inode, mode and owner are still compared by the caller. Weaker than Linux.
func DirLinksGrewBy(before, after, created uint64) bool { return true }

// OpenPathOnly stands in for Linux O_PATH, which macOS does not have. The
// number 0x200000 means O_SYMLINK here and would be a real, blocking open.
// O_NONBLOCK keeps a FIFO from blocking; the open is still a read open, so an
// entry this user cannot read is refused where Linux would describe it.
// Weaker than Linux; it fails closed.
const OpenPathOnly = syscall.O_NONBLOCK

// PhysicalSystemPath returns the path of a fixed system location with no
// symlinked component. On macOS /etc, /var and /tmp are symlinks into
// /private, and custody walks refuse symlinked components.
func PhysicalSystemPath(path string) string {
	for _, root := range []string{"/etc", "/var", "/tmp"} {
		if path == root || strings.HasPrefix(path, root+"/") {
			return "/private" + path
		}
	}
	return path
}

// OnSealedSystemVolume reports whether f lives on the signed system volume:
// the root file system, mounted read-only (macOS 11 and later). /bin, /sbin,
// /usr/bin and /System are there; /usr/local, /opt and every home are on the
// writable Data volume and report false.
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

// SetIPv4MulticastInterface selects the outbound IPv4 multicast interface on fd.
func SetIPv4MulticastInterface(fd int, ip4 [4]byte, _ int) error {
	return syscall.SetsockoptInet4Addr(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, ip4)
}
