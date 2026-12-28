package room

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/procview"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

const processOPath = 0x200000
const processObjectLimit = 131072

type processObjectKey struct {
	Dev, Ino uint64
	Kind     uint32
}

type processObjectCensus struct {
	Target, FilesystemRoot, SHA256 string
	Device                         uint64
	Objects                        map[processObjectKey]string
}

func processObjectID(info os.FileInfo) (processObjectKey, error) {
	if info == nil {
		return processObjectKey{}, errors.New("object identity unavailable")
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok || s.Ino == 0 {
		return processObjectKey{}, errors.New("object identity unavailable")
	}
	return processObjectKey{uint64(s.Dev), s.Ino, uint32(s.Mode) & syscall.S_IFMT}, nil
}

type processFDInfo struct {
	MountID, Inode, Flags uint64
}

func parseProcessFDInfo(raw []byte) (processFDInfo, error) {
	var out processFDInfo
	if len(raw) == 0 || len(raw) > 65536 || raw[len(raw)-1] != '\n' {
		return out, errors.New("descriptor info bound or framing")
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			return out, errors.New("descriptor info empty row")
		}
		var dst *uint64
		base := 10
		switch fields[0] {
		case "mnt_id:":
			dst = &out.MountID
		case "ino:":
			dst = &out.Inode
		case "flags:":
			dst, base = &out.Flags, 8
		default:
			continue
		}
		if len(fields) != 2 || seen[fields[0]] {
			return out, errors.New("descriptor info duplicate or malformed")
		}
		value, err := strconv.ParseUint(fields[1], base, 64)
		if err != nil {
			return out, errors.New("descriptor info integer")
		}
		*dst, seen[fields[0]] = value, true
	}
	if len(seen) != 3 || out.MountID == 0 || out.Inode == 0 {
		return out, errors.New("descriptor info incomplete")
	}
	return out, nil
}

func processDescriptorInfo(file *os.File) (processFDInfo, error) {
	raw, err := procText(fmt.Sprintf("/proc/self/fdinfo/%d", file.Fd()), 65536)
	if err != nil {
		return processFDInfo{}, err
	}
	return parseProcessFDInfo(raw)
}

func exactProcessMount(mounts []procview.Mount, id, dev uint64) (procview.Mount, error) {
	var found procview.Mount
	count := 0
	major, minor := procview.LinuxDevicePair(dev)
	for _, mount := range mounts {
		if mount.ID == id {
			found, count = mount, count+1
		}
	}
	if id == 0 || count != 1 || found.Major != major || found.Minor != minor {
		return procview.Mount{}, errors.New("exact task mount unavailable")
	}
	return found, nil
}

func processPathWithin(path, root string) bool {
	return root == "/" && filepath.IsAbs(path) || within(path, root)
}

func processFilesystemPath(mount procview.Mount, path string) (string, error) {
	if path != "/" && !canonicalPath(path) || strings.ContainsAny(path, "\\\x00\n\r") || !processPathWithin(path, mount.Point) {
		return "", errors.New("reference mount coordinates unavailable")
	}
	rel, err := filepath.Rel(mount.Point, path)
	if err != nil || rel != "." && !filepath.IsLocal(rel) {
		return "", errors.New("reference mount coordinates ambiguous")
	}
	return filepath.Join(mount.Root, rel), nil
}

// Every directory descent uses a retained parent descriptor, never a symlink.
// The second complete census is the mutation fence; this is not a kernel lock.
func captureProcessObjectCensus(ctx context.Context, target string, limit int) (processObjectCensus, error) {
	out := processObjectCensus{Target: target, Objects: map[processObjectKey]string{}}
	if ctx == nil || !canonicalPath(target) || target == "/" || limit < 1 {
		return out, errors.New("invalid object census target or bound")
	}
	root, rootInfo, err := state.OpenReadRoot(target)
	if err != nil {
		return out, errors.New("object census target unavailable")
	}
	defer root.Close()
	directory, err := root.OpenFile(".", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return out, err
	}
	defer directory.Close()
	opened, err := directory.Stat()
	if err != nil || !sameMetadata(rootInfo, opened) {
		return out, errors.New("object census root changed")
	}
	id, err := processObjectID(opened)
	if err != nil {
		return out, err
	}
	out.Device = id.Dev
	mountRaw, err := procText("/proc/self/mountinfo", 4<<20)
	if err != nil || CheckProcessMounts(mountRaw, target, id.Dev) != nil {
		return out, errors.New("object census mount topology unavailable")
	}
	mounts, err := procview.ParseMountInfo(mountRaw)
	if err != nil {
		return out, err
	}
	fdInfo, err := processDescriptorInfo(directory)
	if err != nil || fdInfo.Inode != id.Ino {
		return out, errors.New("object census descriptor identity unavailable")
	}
	mount, err := exactProcessMount(mounts, fdInfo.MountID, id.Dev)
	if err != nil {
		return out, err
	}
	out.FilesystemRoot, err = processFilesystemPath(mount, target)
	if err != nil {
		return out, err
	}
	hash := sha256.New()
	count, pathBytes := 0, 0
	add := func(path string, info os.FileInfo) error {
		count++
		pathBytes += len(path)
		if count > limit || pathBytes > 16<<20 || ctx.Err() != nil {
			return errors.New("object census bound or deadline")
		}
		key, err := processObjectID(info)
		if err != nil || key.Dev != out.Device {
			return errors.New("object census crossed a device")
		}
		if _, exists := out.Objects[key]; !exists {
			out.Objects[key] = path
		}
		s := info.Sys().(*syscall.Stat_t)
		fmt.Fprintf(hash, "%d:%s:%d:%d:%d:%d:%d:%d:%d:%d:%d:%d:%d\n", len(path), path, key.Dev, key.Ino, s.Mode, s.Uid, s.Gid, s.Nlink, s.Size, sysport.Mtim(s).Sec, sysport.Mtim(s).Nsec, sysport.Ctim(s).Sec, sysport.Ctim(s).Nsec)
		return nil
	}
	var walk func(*os.File, string, int) error
	walk = func(dir *os.File, path string, depth int) error {
		if depth > 128 || ctx.Err() != nil {
			return errors.New("object census depth or deadline")
		}
		before, err := dir.Stat()
		if err != nil || !before.IsDir() {
			return errors.New("object census directory unavailable")
		}
		if err := add(path, before); err != nil {
			return err
		}
		names, readErr := dir.Readdirnames(limit + 1)
		if readErr != nil && !errors.Is(readErr, io.EOF) || len(names) > limit {
			return errors.New("object census directory bound")
		}
		slices.Sort(names)
		for _, name := range names {
			if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00\n\r") {
				return errors.New("object census malformed name")
			}
			fd, err := sysport.Openat(int(dir.Fd()), name, processOPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if err != nil {
				return err
			}
			object := os.NewFile(uintptr(fd), filepath.Join(path, name))
			info, statErr := object.Stat()
			if statErr == nil && info.IsDir() {
				childFD, openErr := sysport.Openat(int(dir.Fd()), name, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
				if openErr != nil {
					object.Close()
					return openErr
				}
				child := os.NewFile(uintptr(childFD), filepath.Join(path, name))
				childInfo, childErr := child.Stat()
				if childErr != nil || !sameMetadata(info, childInfo) {
					statErr = errors.New("object census child changed")
				} else {
					statErr = walk(child, filepath.Join(path, name), depth+1)
				}
				statErr = errors.Join(statErr, child.Close())
			} else if statErr == nil {
				statErr = add(filepath.Join(path, name), info)
			}
			after, afterErr := object.Stat()
			closeErr := object.Close()
			if statErr != nil || afterErr != nil || closeErr != nil || !sameMetadata(info, after) {
				return errors.New("object census entry changed or unreadable")
			}
		}
		after, err := dir.Stat()
		if err != nil || !sameMetadata(before, after) {
			return errors.New("object census directory changed")
		}
		return nil
	}
	if err := walk(directory, target, 0); err != nil {
		return out, err
	}
	current, err := root.Stat(".")
	if err != nil || !sameMetadata(rootInfo, current) {
		return out, errors.New("object census root changed")
	}
	out.SHA256 = hex.EncodeToString(hash.Sum(nil))
	return out, nil
}

type processReferenceInfo struct {
	Object     processObjectKey
	MountID    uint64
	Path       string
	Links      uint64
	Flags      uint64
	Filesystem uint64
}

func classifyProcessReference(index processObjectCensus, mounts []procview.Mount, reference processReferenceInfo, compatibleRoot bool) (string, bool, error) {
	if path, exists := index.Objects[reference.Object]; exists {
		return path, true, nil
	}
	if reference.Filesystem == 0x6e736673 {
		return "", false, errors.New("namespace filesystem object requires a scanned namespace proof")
	}
	if strings.HasPrefix(reference.Path, "mnt:") {
		return "", false, errors.New("mount namespace descriptor requires a scanned namespace proof")
	}
	if reference.Object.Kind == syscall.S_IFDIR {
		if _, err := exactProcessMount(mounts, reference.MountID, reference.Object.Dev); err != nil {
			return "", false, errors.New("detached mount tree descriptor")
		}
	}
	if reference.Object.Dev != index.Device {
		return "", false, nil
	}
	deleted := strings.HasSuffix(reference.Path, " (deleted)")
	if reference.Links > 0 && !deleted {
		return "", false, nil
	}
	mount, err := exactProcessMount(mounts, reference.MountID, reference.Object.Dev)
	if err != nil || !compatibleRoot {
		return "", false, errors.New("same-device reference attribution unavailable")
	}
	path := reference.Path
	if reference.Links == 0 || deleted {
		if !deleted {
			return "", false, errors.New("unlinked reference has no exact coordinate")
		}
		path = strings.TrimSuffix(path, " (deleted)")
	}
	coordinate, err := processFilesystemPath(mount, path)
	if err != nil {
		return "", false, err
	}
	if processPathWithin(coordinate, index.FilesystemRoot) {
		rel, err := filepath.Rel(index.FilesystemRoot, coordinate)
		if err != nil {
			return "", false, err
		}
		return filepath.Join(index.Target, rel), true, nil
	}
	return "", false, nil
}

func classifyProcessMap(index processObjectCensus, _ []procview.Mount, mapping processMapEntry, _ bool) (string, bool, error) {
	major, minor := procview.LinuxDevicePair(index.Device)
	if mapping.Inode == 0 {
		if mapping.Major != 0 || mapping.Minor != 0 || mapping.Path != "" && !(strings.HasPrefix(mapping.Path, "[") && strings.HasSuffix(mapping.Path, "]")) {
			return "", false, errors.New("zero-inode mapping attribution unavailable")
		}
		return "", false, nil
	}
	if mapping.Major != major || mapping.Minor != minor {
		return "", false, nil
	}
	key := processObjectKey{index.Device, mapping.Inode, syscall.S_IFREG}
	path, holder := index.Objects[key]
	if holder {
		return path, true, nil
	}
	if !strings.HasSuffix(mapping.Path, " (deleted)") {
		return "", false, nil
	}

	return "", false, errors.New("deleted mapping backing object unavailable")
}

func processMountLeasePaths(index processObjectCensus, mounts []procview.Mount) []string {
	major, minor := procview.LinuxDevicePair(index.Device)
	var out []string
	for _, mount := range mounts {
		if mount.Major == major && mount.Minor == minor && processPathWithin(mount.Root, index.FilesystemRoot) {
			rel, err := filepath.Rel(index.FilesystemRoot, mount.Root)
			if err == nil && (rel == "." || filepath.IsLocal(rel)) {
				out = append(out, filepath.Join(index.Target, rel))
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

type processTaskSnapshot struct {
	Directory        *os.File
	NamedPath, Path  string
	PID              int
	GroupPID         int
	Identity         processIdentity
	Namespaces       map[string]string
	NamespaceObjects map[string]processObjectKey
	MountRaw         []byte
	Mounts           []procview.Mount
	RootBefore       *processReferenceInfo
}

// A chroot-filtered table is not a namespace-wide absence proof.
func (v *processTaskSnapshot) FullMountView(hostRoot processObjectKey) bool {
	return v.RootBefore != nil && v.RootBefore.Object == hostRoot && v.RootBefore.Path == "/"
}

func retainProcessDirectory(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	opened, statErr := file.Stat()
	named, namedErr := os.Lstat(path)
	if statErr != nil || namedErr != nil || !opened.IsDir() || !os.SameFile(opened, named) {
		file.Close()
		return nil, errors.New("process directory identity unavailable")
	}
	return file, nil
}

func processNamespaceID(value, kind string) (uint64, error) {
	prefix := kind + ":["
	if !strings.HasPrefix(value, prefix) || !strings.HasSuffix(value, "]") {
		return 0, errors.New("namespace identity malformed")
	}
	raw := strings.TrimSuffix(strings.TrimPrefix(value, prefix), "]")
	id, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || id == 0 || strconv.FormatUint(id, 10) != raw {
		return 0, errors.New("namespace identity malformed")
	}
	return id, nil
}

func openProcessTaskSnapshot(directory *os.File, named string, pid int, namespaceHolds map[string]*os.File) (*processTaskSnapshot, error) {
	v := &processTaskSnapshot{
		Directory: directory, NamedPath: named, PID: pid,
		Path:       fmt.Sprintf("/proc/self/fd/%d", directory.Fd()),
		Namespaces: map[string]string{}, NamespaceObjects: map[string]processObjectKey{},
	}
	var err error
	v.Identity, err = readProcessIdentity(v.Path, pid)
	if err != nil {
		return nil, err
	}
	terminal := processIdentityTerminal(v.Identity)
	if terminal {
		return v, nil
	}
	for _, kind := range []string{"pid", "mnt", "user"} {
		path := filepath.Join(v.Path, "ns", kind)
		value, err := os.Readlink(path)
		if err != nil {
			return nil, err
		}
		id, err := processNamespaceID(value, kind)
		if err != nil {
			return nil, err
		}
		file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		info, statErr := file.Stat()
		key, keyErr := processObjectID(info)
		after, linkErr := os.Readlink(path)
		if statErr != nil || keyErr != nil || linkErr != nil || after != value || key.Ino != id {
			file.Close()
			return nil, errors.New("namespace object changed")
		}
		if retained, exists := namespaceHolds[value]; exists {
			retainedInfo, retainedErr := retained.Stat()
			file.Close()
			if retainedErr != nil || !os.SameFile(info, retainedInfo) {
				return nil, errors.New("namespace object reused")
			}
		} else {
			namespaceHolds[value] = file
		}
		v.Namespaces[kind], v.NamespaceObjects[kind] = value, key
	}
	v.MountRaw, err = procText(filepath.Join(v.Path, "mountinfo"), 4<<20)
	if err != nil {
		return nil, err
	}
	v.Mounts, err = procview.ParseMountInfo(v.MountRaw)
	if err != nil {
		return nil, err
	}
	reference, err := v.Reference("root", "")
	if err != nil {
		return nil, err
	}
	v.RootBefore = &reference
	return v, nil
}

func processIdentityTerminal(identity processIdentity) bool {
	return identity.State == 'Z' || identity.State == 'X' || identity.State == 'x' || identity.Flags&0x00200000 != 0
}

func (v *processTaskSnapshot) Recheck() error {
	after, err := readProcessIdentity(v.Path, v.PID)
	if err != nil || !stableProcess(v.Identity, after) {
		return errors.New("retained task identity changed")
	}
	opened, openedErr := v.Directory.Stat()
	named, namedErr := os.Lstat(v.NamedPath)
	if openedErr != nil || namedErr != nil || !os.SameFile(opened, named) {
		return errors.New("numeric task path no longer names retained task")
	}
	if processIdentityTerminal(v.Identity) {
		return nil
	}
	if v.RootBefore == nil {
		return errors.New("task root proof missing")
	}
	root, err := v.Reference("root", "")
	if err != nil || root != *v.RootBefore {
		return errors.New("task root changed")
	}
	for _, kind := range []string{"pid", "mnt", "user"} {
		path := filepath.Join(v.Path, "ns", kind)
		value, err := os.Readlink(path)
		if err != nil || value != v.Namespaces[kind] {
			return errors.New("task namespace changed")
		}
		file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		info, statErr := file.Stat()
		key, keyErr := processObjectID(info)
		closeErr := file.Close()
		if statErr != nil || keyErr != nil || closeErr != nil || key != v.NamespaceObjects[kind] {
			return errors.New("task namespace object changed")
		}
	}
	raw, err := procText(filepath.Join(v.Path, "mountinfo"), 4<<20)
	if err != nil || string(raw) != string(v.MountRaw) {
		return errors.New("task mount table changed")
	}
	return nil
}

func (v *processTaskSnapshot) Reference(leaf, descriptor string) (processReferenceInfo, error) {
	var reference processReferenceInfo
	var before processFDInfo
	var err error
	if descriptor != "" {
		raw, readErr := procText(filepath.Join(v.Path, "fdinfo", descriptor), 65536)
		if readErr != nil {
			return reference, readErr
		}
		before, err = parseProcessFDInfo(raw)
		if err != nil {
			return reference, err
		}
	}
	path := filepath.Join(v.Path, leaf)
	value, err := os.Readlink(path)
	if err != nil {
		return reference, err
	}

	fd, err := sysport.Openat(int(v.Directory.Fd()), leaf, processOPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		return reference, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return reference, err
	}
	key, err := processObjectID(info)
	if err != nil {
		return reference, err
	}
	held, err := processDescriptorInfo(file)
	if err != nil || held.Inode != key.Ino {
		return reference, errors.New("held object descriptor identity unavailable")
	}
	var filesystem syscall.Statfs_t
	if err := syscall.Fstatfs(int(file.Fd()), &filesystem); err != nil {
		return reference, err
	}
	flags := held.Flags
	if descriptor != "" {
		if before.Inode != key.Ino || before.MountID != held.MountID {
			return reference, errors.New("task descriptor differs from held object")
		}
		flags = before.Flags
	}
	againFD, err := sysport.Openat(int(v.Directory.Fd()), leaf, processOPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		return reference, err
	}
	again := os.NewFile(uintptr(againFD), path)
	againInfo, statErr := again.Stat()
	againKey, keyErr := processObjectID(againInfo)
	againHeld, heldErr := processDescriptorInfo(again)
	closeErr := again.Close()
	afterInfo, afterErr := file.Stat()
	var afterFilesystem syscall.Statfs_t
	filesystemErr := syscall.Fstatfs(int(file.Fd()), &afterFilesystem)
	afterKey, afterKeyErr := processObjectID(afterInfo)
	afterPath, pathErr := os.Readlink(path)
	if statErr != nil || keyErr != nil || heldErr != nil || closeErr != nil || afterErr != nil || afterKeyErr != nil || pathErr != nil ||
		againKey != key || afterKey != key || againHeld.MountID != held.MountID || againHeld.Inode != held.Inode || afterPath != value ||
		againInfo.Sys().(*syscall.Stat_t).Nlink != info.Sys().(*syscall.Stat_t).Nlink || afterInfo.Sys().(*syscall.Stat_t).Nlink != info.Sys().(*syscall.Stat_t).Nlink {
		return reference, errors.New("task reference changed")
	}
	if filesystemErr != nil || afterFilesystem.Type != filesystem.Type {
		return reference, errors.New("task reference filesystem changed")
	}
	if descriptor != "" {
		raw, err := procText(filepath.Join(v.Path, "fdinfo", descriptor), 65536)
		if err != nil {
			return reference, err
		}
		after, err := parseProcessFDInfo(raw)
		if err != nil || after != before {
			return reference, errors.New("task descriptor identity or flags changed")
		}
	}
	s := info.Sys().(*syscall.Stat_t)
	return processReferenceInfo{Object: key, MountID: held.MountID, Path: value, Links: uint64(s.Nlink), Flags: flags, Filesystem: uint64(filesystem.Type)}, nil
}

type processMountNamespaceProof struct {
	Object   processObjectKey
	Mounts   []procview.Mount
	Leases   []string
	Verified bool
}

func processInstrumentationReference(groupPID int, descriptor string, reference processReferenceInfo, holds map[string]*os.File) bool {
	if groupPID != os.Getpid() {
		return false
	}
	for _, hold := range holds {
		if strconv.FormatUint(uint64(hold.Fd()), 10) != descriptor {
			continue
		}
		info, err := hold.Stat()
		key, keyErr := processObjectID(info)
		if err == nil && keyErr == nil && key == reference.Object {
			return true
		}
	}
	return false
}

func classifyProcessNamespaceFD(index processObjectCensus, reference processReferenceInfo, proofs map[string]processMountNamespaceProof) (string, bool, error) {
	if path, exists := index.Objects[reference.Object]; exists {
		return path, true, nil
	}
	id, err := processNamespaceID(reference.Path, "mnt")
	if err != nil || id != reference.Object.Ino {
		return "", false, errors.New("mount namespace descriptor identity unavailable")
	}
	proof, ok := proofs[reference.Path]
	if !ok || !proof.Verified || proof.Object != reference.Object {
		return "", false, errors.New("taskless mount namespace descriptor")
	}
	if len(proof.Leases) != 0 {
		return proof.Leases[0], true, nil
	}
	return "", false, nil
}

func (v *processTaskSnapshot) MountLeases(ctx context.Context, index processObjectCensus) ([]string, error) {
	var paths []string
	var faults []error
	major, minor := procview.LinuxDevicePair(index.Device)
	for _, mount := range v.Mounts {
		if ctx == nil || ctx.Err() != nil {
			return paths, errors.New("mount observation deadline")
		}
		if mount.Type == "nsfs" {
			faults = append(faults, errors.New("unattributed namespace bind mount"))
			continue
		}
		if mount.Major != major || mount.Minor != minor {
			continue
		}
		if processPathWithin(mount.Root, index.FilesystemRoot) {
			rel, err := filepath.Rel(index.FilesystemRoot, mount.Root)
			if err != nil || rel != "." && !filepath.IsLocal(rel) {
				faults = append(faults, errors.New("mount root coordinates unavailable"))
			} else {
				paths = append(paths, filepath.Join(index.Target, rel))
			}
			continue
		}
		leaf := filepath.Join("root", strings.TrimPrefix(mount.Point, "/"))
		fd, err := sysport.Openat(int(v.Directory.Fd()), leaf, processOPath|syscall.O_CLOEXEC, 0)
		if err != nil {
			faults = append(faults, errors.New("mount root object unavailable"))
			continue
		}
		file := os.NewFile(uintptr(fd), mount.Point)
		info, statErr := file.Stat()
		key, keyErr := processObjectID(info)
		held, heldErr := processDescriptorInfo(file)
		if statErr != nil || keyErr != nil || heldErr != nil || held.Inode != key.Ino || key.Dev != index.Device {
			file.Close()
			faults = append(faults, errors.New("exact visible mount root unavailable"))
			continue
		}
		againFD, err := sysport.Openat(int(v.Directory.Fd()), leaf, processOPath|syscall.O_CLOEXEC, 0)
		if err != nil {
			file.Close()
			faults = append(faults, errors.New("mount root changed"))
			continue
		}
		again := os.NewFile(uintptr(againFD), mount.Point)
		againInfo, againErr := again.Stat()
		againKey, againKeyErr := processObjectID(againInfo)
		againHeld, againHeldErr := processDescriptorInfo(again)
		againCloseErr := again.Close()
		after, afterErr := file.Stat()
		closeErr := file.Close()
		if againErr != nil || againKeyErr != nil || againHeldErr != nil || againCloseErr != nil || afterErr != nil || closeErr != nil ||
			againKey != key || againHeld.MountID != held.MountID || !sameMetadata(info, after) {
			faults = append(faults, errors.New("mount root changed"))
			continue
		}
		if path, hit := index.Objects[key]; hit {
			paths = append(paths, path)
		} else if held.MountID != mount.ID {
			faults = append(faults, errors.New("visible mount root belongs to another mount"))
		} else if info.Sys().(*syscall.Stat_t).Nlink == 0 || strings.HasSuffix(mount.Root, " (deleted)") {
			faults = append(faults, errors.New("unlinked mount root unavailable"))
		}
	}
	slices.Sort(paths)
	return slices.Compact(paths), errors.Join(faults...)
}
