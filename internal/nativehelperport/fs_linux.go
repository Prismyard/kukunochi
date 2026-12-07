package nativehelperport

import (
	"errors"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"
)

const dirFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
const fileFlags = syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC

func id(s *syscall.Stat_t) []any { return []any{uint64(s.Dev), s.Ino} }
func kind(s *syscall.Stat_t) string {
	switch s.Mode & syscall.S_IFMT {
	case syscall.S_IFREG:
		return "regular"
	case syscall.S_IFDIR:
		return "directory"
	case syscall.S_IFLNK:
		return "symlink"
	case syscall.S_IFIFO:
		return "fifo"
	case syscall.S_IFSOCK:
		return "socket"
	case syscall.S_IFCHR:
		return "character"
	case syscall.S_IFBLK:
		return "block"
	}
	return "other"
}
func statAt(fd int, name string) (syscall.Stat_t, error) {

	n, err := syscall.Openat(fd, name, 0x200000|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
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

func linkAtProc(fd int, name string, proc *os.File) (string, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return "", errors.New("invalid descriptor-relative link name")
	}
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(int(proc.Fd()), &fs); err != nil || fs.Type != 0x9fa0 {
		return "", errors.New("proc-fd bridge is unavailable")
	}
	check := func() bool {
		bridge, err := syscall.Openat(int(proc.Fd()), strconv.Itoa(fd), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if err != nil {
			return false
		}
		defer syscall.Close(bridge)
		var held, observed syscall.Stat_t
		return syscall.Fstat(fd, &held) == nil && syscall.Fstat(bridge, &observed) == nil && held.Dev == observed.Dev && held.Ino == observed.Ino && held.Mode == observed.Mode
	}
	if !check() {
		return "", errors.New("proc-fd bridge does not match held directory")
	}
	target, err := os.Readlink("/proc/self/fd/" + strconv.FormatUint(uint64(proc.Fd()), 10) + "/" + strconv.Itoa(fd) + "/" + name)
	if err != nil {
		return "", err
	}
	if len(target) > 4096 || !check() {
		return "", errors.New("proc-fd bridge changed or link is oversized")
	}
	return target, nil
}
func walkDirectory(path, label string, optional bool) (int, string, error) {
	if err := absolute(path, label); err != nil {
		return -1, "", err
	}
	fd, err := syscall.Open("/", dirFlags, 0)
	if err != nil {
		return -1, "", configError("PATH_UNREADABLE", "the filesystem root cannot be opened safely")
	}
	logical := []string{}
	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." {
			continue
		}
		next, e := syscall.Openat(fd, part, dirFlags, 0)
		syscall.Close(fd)
		if e != nil {

			if part == ".." {
				if optional {
					return -1, "", nil
				}
				return -1, "", configError("PATH_UNREADABLE", label+" cannot be traversed safely")
			}
			if optional && errors.Is(e, syscall.ENOENT) {
				return -1, "", nil
			}
			if errors.Is(e, syscall.ENOENT) {
				return -1, "", configError("PATH_MISSING", label+" is absent")
			}
			if errors.Is(e, syscall.ELOOP) || errors.Is(e, syscall.ENOTDIR) {
				return -1, "", configError("UNSAFE_LINK", label+" has a symlink or non-directory component")
			}
			return -1, "", configError("PATH_UNREADABLE", label+" cannot be opened safely")
		}
		fd = next
		if part == ".." {
			if len(logical) > 0 {
				logical = logical[:len(logical)-1]
			}
		} else {
			logical = append(logical, part)
		}
	}
	return fd, "/" + strings.Join(logical, "/"), nil
}
func parentEntry(path, label string, optional bool) (int, string, string, error) {
	if err := absolute(path, label); err != nil {
		return -1, "", "", err
	}
	p := strings.TrimRight(path, "/")
	idx := strings.LastIndexByte(p, '/')
	if idx < 0 || p == "" {
		return -1, "", "", configError("PATH_INVALID", label+" must name a non-root entry")
	}
	name := p[idx+1:]
	if name == "." || name == ".." {
		return -1, "", "", configError("PATH_INVALID", label+" has an unsafe final component")
	}
	parent := p[:idx]
	if parent == "" {
		parent = "/"
	}
	fd, canonical, err := walkDirectory(parent, label+" parent", optional)
	return fd, strings.TrimRight(canonical, "/") + "/" + name, name, err
}
func lstatPath(path, label string, optional bool) (*syscall.Stat_t, string, error) {
	fd, p, n, err := parentEntry(path, label, optional)
	if err != nil || fd < 0 {
		return nil, "", err
	}
	defer syscall.Close(fd)
	s, err := statAt(fd, n)
	if err != nil {
		if optional && errors.Is(err, syscall.ENOENT) {
			return nil, "", nil
		}
		if errors.Is(err, syscall.ENOENT) {
			return nil, "", configError("PATH_MISSING", label+" is absent")
		}
		return nil, "", configError("PATH_UNREADABLE", label+" cannot be inspected safely")
	}
	return &s, p, nil
}
func readRegular(path string, ceiling int, label string, optional bool) ([]byte, object, error) {
	parent, p, n, err := parentEntry(path, label, optional)
	if err != nil || parent < 0 {
		return nil, nil, err
	}
	defer syscall.Close(parent)
	fd, err := syscall.Openat(parent, n, fileFlags, 0)
	if err != nil {
		if optional && errors.Is(err, syscall.ENOENT) {
			return nil, nil, nil
		}
		if errors.Is(err, syscall.ENOENT) {
			return nil, nil, configError("SOURCE_MISSING", label+" is absent")
		}
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENXIO) {
			return nil, nil, configError("UNSAFE_LINK", label+" is a symlink or blocking special file")
		}
		return nil, nil, configError("SOURCE_UNREADABLE", label+" cannot be opened safely")
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	var s syscall.Stat_t
	if syscall.Fstat(fd, &s) != nil {
		return nil, nil, configError("SOURCE_UNREADABLE", label+" cannot be inspected safely")
	}
	if kind(&s) != "regular" {
		return nil, nil, configError("SOURCE_NOT_REGULAR", label+" is "+kind(&s)+", not a regular file")
	}
	if s.Size > int64(ceiling) {
		return nil, nil, configError("SOURCE_OVERSIZE", label+" exceeds its byte ceiling")
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(ceiling+1)))
	if err != nil {
		return nil, nil, configError("SOURCE_UNREADABLE", label+" cannot be read safely")
	}
	if len(data) > ceiling {
		return nil, nil, configError("SOURCE_OVERSIZE", label+" exceeds its byte ceiling")
	}
	return data, object{"path_sha256": pathDigest(p), "identity": id(&s), "mode": s.Mode & 07777, "links": uint64(s.Nlink), "size": len(data), "sha256": digest(data)}, nil
}

type member struct {
	name string
	s    syscall.Stat_t
}

func directoryRecord(path, role string, optional bool) (object, []member, string, error) {
	fd, p, err := walkDirectory(path, role, optional)
	if err != nil || fd < 0 {
		return nil, nil, "", err
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	var s syscall.Stat_t
	if syscall.Fstat(fd, &s) != nil {
		return nil, nil, "", configError("DIRECTORY_CHANGED", role+" changed during its census")
	}
	names, err := f.Readdirnames(1025)
	if err != nil && err != io.EOF {
		return nil, nil, "", configError("DIRECTORY_CHANGED", role+" changed during its census")
	}
	entries := make([]member, 0, len(names))
	for _, n := range names {

		if len(entries) >= 1024 {
			return nil, nil, "", configError("DIRECTORY_OVERSIZE", role+" exceeds its entry ceiling")
		}
		if !utf8.ValidString(n) {
			return nil, nil, "", configError("UNSUPPORTED_ENCODING", "non-UTF-8 directory names require surrogateescape equivalence")
		}
		st, e := statAt(fd, n)
		if e != nil {
			return nil, nil, "", configError("DIRECTORY_CHANGED", role+" changed during its census")
		}
		if kind(&st) == "symlink" {
			return nil, nil, "", configError("UNSAFE_LINK", role+" contains a symlink")
		}
		entries = append(entries, member{n, st})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	rows := make([]any, 0, len(entries))
	for _, e := range entries {
		rows = append(rows, []any{e.name, kind(&e.s), uint64(e.s.Dev), e.s.Ino})
	}
	encoded, err := canonical(rows)
	if err != nil {
		return nil, nil, "", err
	}
	return object{"role": role, "path_sha256": pathDigest(p), "state": "present", "identity": id(&s), "entries": len(rows), "membership_sha256": digest(encoded)}, entries, p, nil
}
func absent(path, role string) object {
	return object{"role": role, "path_sha256": pathDigest(path), "state": "absent"}
}

