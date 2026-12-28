// Package sysport holds platform-specific file and system operations.
// The descriptor and publication helpers below use Linux kernel semantics.
package sysport

import (
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// FullSync is fsync(2) through os.File.Sync, as callers used before.
func FullSync(f *os.File) error { return f.Sync() }

func Mtim(st *syscall.Stat_t) syscall.Timespec { return st.Mtim }
func Ctim(st *syscall.Stat_t) syscall.Timespec { return st.Ctim }
func Atim(st *syscall.Stat_t) syscall.Timespec { return st.Atim }

func Openat(dirfd int, path string, flags int, mode uint32) (int, error) {
	return syscall.Openat(dirfd, path, flags, mode)
}

func Mkdirat(dirfd int, path string, mode uint32) error { return syscall.Mkdirat(dirfd, path, mode) }

func Renameat(olddirfd int, oldpath string, newdirfd int, newpath string) error {
	return syscall.Renameat(olddirfd, oldpath, newdirfd, newpath)
}

func Unlinkat(dirfd int, path string) error { return syscall.Unlinkat(dirfd, path) }

func Faccessat(dirfd int, path string, mode uint32, flags int) error {
	return syscall.Faccessat(dirfd, path, mode, flags)
}

// Nodename is the node name as uname reports it, or "" when uname fails.
func Nodename() string {
	var name syscall.Utsname
	if syscall.Uname(&name) != nil {
		return ""
	}
	raw := make([]byte, 0, len(name.Nodename))
	for _, char := range name.Nodename {
		if char == 0 {
			break
		}
		raw = append(raw, byte(char))
	}
	return string(raw)
}

func MtimNano(st *syscall.Stat_t) int64 { return st.Mtim.Nano() }
func CtimNano(st *syscall.Stat_t) int64 { return st.Ctim.Nano() }
func AtimNano(st *syscall.Stat_t) int64 { return st.Atim.Nano() }

// FsidVal is the filesystem id as the kernel reports it.
func FsidVal(fs *syscall.Statfs_t) [2]int32 { return fs.Fsid.X__val }

// FragmentSize is the unit in which the filesystem counts its blocks.
func FragmentSize(fs *syscall.Statfs_t) int64 { return int64(fs.Frsize) }

// IdentityNlink returns the link count to keep in a file identity that is
// compared across a transaction. On Linux it is the count itself.
func IdentityNlink(isDir bool, nlink uint64) uint64 { return nlink }

// SameLinks reports whether two observations of one object agree on its link
// count. On Linux a directory's count changes only with its subdirectories.
func SameLinks(isDir bool, a, b uint64) bool { return a == b }

// DirLinksGrewBy reports whether a directory's link count grew by exactly the
// number of child directories created in it.
func DirLinksGrewBy(before, after, created uint64) bool {
	return after >= before && after-before == created
}

// OpenPathOnly is the open(2) flag for a descriptor that names an entry
// without opening it: Linux O_PATH (package syscall omits it on amd64).
const OpenPathOnly = 0x200000

// PhysicalSystemPath returns the path of a fixed system location with no
// symlinked component. On Linux the given path is already physical.
func PhysicalSystemPath(path string) string { return path }

// OnSealedSystemVolume reports whether f lives on a read-only, sealed system
// volume that no process of this user can rewrite. Linux has no such volume
// to rely on; sealed memfds serve that purpose there.
func OnSealedSystemVolume(f *os.File) bool { return false }

// SetIPv4MulticastInterface selects the outbound IPv4 multicast interface on fd.
func SetIPv4MulticastInterface(fd int, ip4 [4]byte, ifIndex int) error {
	mreq := &syscall.IPMreqn{
		Address: ip4,
		Ifindex: int32(ifIndex),
	}
	return syscall.SetsockoptIPMreqn(fd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, mreq)
}

// Capture must see Linux's exact inode, mode, link count and nanosecond
// timestamps. Keep the native representation and preserve returned errnos.
type FileStat = unix.Stat_t

const (
	CurrentDir      = unix.AT_FDCWD
	RenameNoReplace = unix.RENAME_NOREPLACE
	RenameExchange  = unix.RENAME_EXCHANGE
	EEXIST          = unix.EEXIST
	ENOENT          = unix.ENOENT
	EIO             = unix.EIO
	ENOSPC          = unix.ENOSPC
	ENOTTY          = unix.ENOTTY
	EWOULDBLOCK     = unix.EWOULDBLOCK
)

const (
	noLinks = unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS
	beneath = noLinks | unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV
)

// OpenDirNoLinks accepts a validated absolute root via CurrentDir. Every
// descendant stays beneath the held directory on the same mount. A kernel
// without openat2 returns an error, never a weaker path resolution.
func OpenDirNoLinks(parent int, name string) (int, error) {
	resolve := uint64(beneath)
	if parent == CurrentDir {
		resolve = noLinks
	}
	return unix.Openat2(parent, name, &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: resolve,
	})
}

// OpenPathBeneath pins an entry without opening a FIFO or device for I/O.
func OpenPathBeneath(dir int, name string) (int, error) {
	return unix.Openat2(dir, name, &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: beneath,
	})
}

// DirectoryFlags returns the native ioctl word, including any high bits.
func DirectoryFlags(fd int) (int, error) {
	return unix.IoctlGetInt(fd, unix.FS_IOC_GETFLAGS)
}

func AttributeListSize(fd int) (int, error) { return unix.Flistxattr(fd, nil) }

func CheckEntryNoFollow(dir int, name string) error {
	var st FileStat
	return unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW)
}

// ReopenHeldNoAtime reopens only the inode pinned by an O_PATH descriptor.
func ReopenHeldNoAtime(held int) (int, error) {
	return unix.Open("/proc/self/fd/"+strconv.Itoa(held), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOATIME, 0)
}

func OpenDirCursor(dir int) (int, error) {
	return Openat(dir, ".", unix.O_RDONLY|unix.O_NOATIME|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
}

func CreateExclusiveAt(dir int, name string, mode uint32) (int, error) {
	return Openat(dir, name, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, mode)
}

// Renameat2 allows only the two atomic operations used by publication,
// quarantine and repair. Never downgrade either to an ordinary rename.
func Renameat2(from int, old string, to int, name string, flags uint) error {
	if flags != RenameNoReplace && flags != RenameExchange {
		return syscall.EINVAL
	}
	return unix.Renameat2(from, old, to, name, flags)
}

func RemoveDirAt(parent int, name string) error {
	return unix.Unlinkat(parent, name, unix.AT_REMOVEDIR)
}

func TryFlock(fd int, exclusive bool) error {
	how := unix.LOCK_SH
	if exclusive {
		how = unix.LOCK_EX
	}
	return unix.Flock(fd, how|unix.LOCK_NB)
}

func IsRegular(st FileStat) bool       { return st.Mode&unix.S_IFMT == unix.S_IFREG }
func IsDirectory(st FileStat) bool     { return st.Mode&unix.S_IFMT == unix.S_IFDIR }
func Fstat(fd int, st *FileStat) error { return unix.Fstat(fd, st) }
func Fchmod(fd int, mode uint32) error { return unix.Fchmod(fd, mode) }
func Fsync(fd int) error               { return unix.Fsync(fd) }
func Close(fd int) error               { return unix.Close(fd) }

// The capture fault fixtures also need to create irregular entries and
// restore the sampled times without following a substituted symlink.
func Stat(path string, st *FileStat) error  { return unix.Stat(path, st) }
func Mkfifo(path string, mode uint32) error { return unix.Mkfifo(path, mode) }
func Setxattr(path, name string, data []byte, flags int) error {
	return unix.Setxattr(path, name, data, flags)
}
func RestoreTimesNoFollow(path string, st FileStat) error {
	return unix.UtimesNanoAt(CurrentDir, path, []unix.Timespec{st.Atim, st.Mtim}, unix.AT_SYMLINK_NOFOLLOW)
}
