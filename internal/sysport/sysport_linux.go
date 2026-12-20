package sysport

import (
	"os"
	"syscall"
)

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

func FsidVal(fs *syscall.Statfs_t) [2]int32 { return fs.Fsid.X__val }

func FragmentSize(fs *syscall.Statfs_t) int64 { return int64(fs.Frsize) }

func IdentityNlink(isDir bool, nlink uint64) uint64 { return nlink }

func SameLinks(isDir bool, a, b uint64) bool { return a == b }

func DirLinksGrewBy(before, after, created uint64) bool {
	return after >= before && after-before == created
}

const OpenPathOnly = 0x200000

func PhysicalSystemPath(path string) string { return path }

func OnSealedSystemVolume(f *os.File) bool { return false }

