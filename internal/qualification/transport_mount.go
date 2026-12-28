package qualification

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/state"
)

const transportOPath = 0x200000

// ObserveTransportMount reports namespace-local facts; IDs are intentionally
// never compared across the peer and the verifier's derived mount namespace.
func ObserveTransportMount(path string) (uint64, bool, string, error) {
	if path != "/" && !transportPath(path) {
		return 0, false, "", ErrTransport
	}

	parent, err := transportMountParent(path)
	if err != nil {
		return 0, false, "", err
	}
	defer parent.Close()
	name := filepath.Base(path)
	if path == "/" {
		name = "."
	}
	before, err := parent.Lstat(name)
	if err != nil || before.Mode()&os.ModeSymlink != 0 {
		return 0, false, "", ErrTransport
	}
	f, err := parent.OpenFile(name, transportOPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return 0, false, "", err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !sameTransportMountIdentity(before, opened) {
		return 0, false, "", ErrTransport
	}
	mountID, err := transportDescriptorMountID(f)
	if err != nil {
		return 0, false, "", err
	}
	mountinfo, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return 0, false, "", err
	}
	raw, err := io.ReadAll(io.LimitReader(mountinfo, 4<<20+1))
	closeErr := mountinfo.Close()
	if err != nil || closeErr != nil || len(raw) > 4<<20 {
		return 0, false, "", ErrTransport
	}
	id, ro, fs, err := parseTransportMount(raw, path, mountID)
	if err != nil {
		return 0, false, "", err
	}
	afterID, err := transportDescriptorMountID(f)
	if err != nil || afterID != mountID {
		return 0, false, "", ErrTransport
	}
	after, err := f.Stat()
	if err != nil || !sameTransportMountIdentity(opened, after) {
		return 0, false, "", ErrTransport
	}
	named, err := parent.Lstat(name)
	if err != nil || !sameTransportMountIdentity(opened, named) {
		return 0, false, "", ErrTransport
	}

	again, err := transportMountParent(path)
	if err != nil {
		return 0, false, "", err
	}
	defer again.Close()
	current, err := again.OpenFile(name, transportOPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return 0, false, "", err
	}
	defer current.Close()
	currentInfo, err := current.Stat()
	if err != nil || !sameTransportMountIdentity(opened, currentInfo) {
		return 0, false, "", ErrTransport
	}
	currentID, err := transportDescriptorMountID(current)
	if err != nil || currentID != mountID {
		return 0, false, "", ErrTransport
	}
	return id, ro, fs, nil
}
func transportMountParent(path string) (*os.Root, error) {
	if filepath.Dir(path) == "/" {
		return os.OpenRoot("/")
	}
	root, _, err := state.OpenReadRoot(filepath.Dir(path))
	return root, err
}
func sameTransportMountIdentity(a, b os.FileInfo) bool {
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)

	return xok && yok && os.SameFile(a, b) && a.Mode() == b.Mode() && x.Uid == y.Uid && x.Gid == y.Gid && (a.IsDir() || x.Nlink == y.Nlink)
}
func transportDescriptorMountID(f *os.File) (uint64, error) {
	info, err := os.Open(fmt.Sprintf("/proc/self/fdinfo/%d", f.Fd()))
	if err != nil {
		return 0, err
	}
	raw, err := io.ReadAll(io.LimitReader(info, 4097))
	closeErr := info.Close()
	if err != nil || closeErr != nil || len(raw) > 4096 {
		return 0, ErrTransport
	}
	return parseTransportDescriptorMountID(raw)
}
func parseTransportDescriptorMountID(raw []byte) (uint64, error) {
	var id uint64
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "mnt_id:" {
			continue
		}
		if len(fields) != 2 || id != 0 {
			return 0, ErrTransport
		}
		var err error
		id, err = strconv.ParseUint(fields[1], 10, 64)
		if err != nil || id == 0 {
			return 0, ErrTransport
		}
	}
	if id == 0 {
		return 0, ErrTransport
	}
	return id, nil
}
func parseTransportMount(raw []byte, path string, mountID uint64) (uint64, bool, string, error) {
	if mountID == 0 || path != "/" && !transportPath(path) {
		return 0, false, "", ErrTransport
	}
	var readonly bool
	var filesystem string
	found := false
	unescape := strings.NewReplacer("\\040", " ", "\\011", "\t", "\\012", "\n", "\\134", "\\")
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			return 0, false, "", errors.New("supervisor mountinfo shape")
		}
		id, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || id == 0 {
			return 0, false, "", ErrTransport
		}
		if id != mountID {
			continue
		}
		if found {
			return 0, false, "", errors.New("supervisor descriptor mount ID is not unique")
		}
		found = true
		separator := -1
		for i := 6; i < len(fields); i++ {
			if fields[i] == "-" {
				separator = i
				break
			}
		}
		if separator < 0 || separator+3 >= len(fields) {
			return 0, false, "", ErrTransport
		}
		mount := unescape.Replace(fields[4])
		if filepath.Clean(mount) != mount || !filepath.IsAbs(mount) || path != mount && mount != "/" && !strings.HasPrefix(path, mount+"/") {
			return 0, false, "", errors.New("supervisor descriptor mount target differs")
		}
		filesystem = fields[separator+1]
		policy := 0
		for _, option := range strings.Split(fields[5], ",") {
			if option == "ro" || option == "rw" {
				policy++
				readonly = option == "ro"
			}
		}
		if policy != 1 {
			return 0, false, "", ErrTransport
		}
	}
	if !found {
		return 0, false, "", ErrTransport
	}
	return mountID, readonly, filesystem, nil
}

// validateObservedSupervisorRoot binds an observation to the authorized root.
// Filesystem labels are retained as evidence, never used as authorization.
func validateObservedSupervisorRoot(binding SupervisorRootBinding, observed SupervisorObservedRoot) error {
	if observed.Role != binding.Role || observed.Root != binding.Logical || observed.Type != binding.Type ||
		observed.Mode != binding.Mode || observed.MountID == 0 || observed.ReadOnly != binding.VerifierReadOnly {
		return ErrTransport
	}
	return nil
}

func ObserveSupervisorRoots(c SupervisorContext) ([]SupervisorObservedRoot, error) {
	if err := c.CheckNamespaceRoots(); err != nil {
		return nil, err
	}
	roots := make([]SupervisorObservedRoot, 0, len(c.RootBindings))
	for _, binding := range c.RootBindings {
		id, ro, fs, err := ObserveTransportMount(binding.Logical.Path)
		if err != nil {
			return nil, err
		}
		observed := SupervisorObservedRoot{Role: binding.Role, Root: binding.Logical, Type: binding.Type, Mode: binding.Mode, MountID: id, ReadOnly: ro, Filesystem: fs}
		if validateObservedSupervisorRoot(binding, observed) != nil {
			return nil, errors.New("supervisor verifier root mount policy differs")
		}
		roots = append(roots, observed)
	}
	return roots, nil
}
