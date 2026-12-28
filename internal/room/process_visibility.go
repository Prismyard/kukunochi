package room

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/procview"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

const (
	ProcessUnknown   = "UNKNOWN"
	ProcessHolder    = "HOLDER"
	ProcessNonHolder = "VERIFIED_NON_HOLDER"
)

// ProcessState keeps observation and identity separate. Only inspection can
// establish NonHolder. An operator acknowledgment never changes this state.
type ProcessState struct {
	PID           int    `json:"pid"`
	StartTicks    string `json:"start_ticks"`
	State         string `json:"state"`
	Uninspectable bool   `json:"uninspectable"`
	Reason        string `json:"reason,omitempty"`
}

type ProcessVisibility struct {
	BootID    string                  `json:"boot_id"`
	Complete  bool                    `json:"complete"`
	Processes []ProcessState          `json:"processes"`
	Leases    []ProcessLease          `json:"leases"`
	Problems  []string                `json:"problems,omitempty"`
	Counts    ProcessDiagnosticCounts `json:"-"`
}

type ProcessDiagnosticCounts struct {
	Target, Identity, Namespace, Mount, Reference, Mapping, Bounds, Domain uint64
}

func (v *ProcessVisibility) count(category string) {
	switch category {
	case "target":
		v.Counts.Target++
	case "identity":
		v.Counts.Identity++
	case "namespace":
		v.Counts.Namespace++
	case "mount":
		v.Counts.Mount++
	case "reference":
		v.Counts.Reference++
	case "mapping":
		v.Counts.Mapping++
	case "bounds":
		v.Counts.Bounds++
	case "domain":
		v.Counts.Domain++
	}
}

// Only fixed categories and counts cross the command's diagnostic boundary.
func ProcessVisibilityDiagnostics(v ProcessVisibility) []byte {
	if v.Complete {
		return nil
	}
	c := v.Counts
	return []byte(fmt.Sprintf("ROOM_PROCESS_UNKNOWN target=%d identity=%d namespace=%d mount=%d reference=%d mapping=%d bounds=%d domain=%d\n", c.Target, c.Identity, c.Namespace, c.Mount, c.Reference, c.Mapping, c.Bounds, c.Domain))
}

type processIdentity struct {
	Start string
	State byte
	Flags uint64
	UIDs  [4]uint32
}

func procText(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, errors.Join(err, errors.New("proc text bound"))
	}
	return raw, nil
}

func readProcessIdentity(dir string, pid int) (out processIdentity, err error) {
	raw, err := procText(filepath.Join(dir, "stat"), 1<<20)
	if err != nil {
		return out, err
	}
	s := string(raw)
	open, close := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if open < 1 || close <= open || strings.TrimSpace(s[:open]) != strconv.Itoa(pid) {
		return out, errors.New("malformed process stat")
	}
	f := strings.Fields(s[close+1:])
	if len(f) < 20 || len(f[0]) != 1 {
		return out, errors.New("incomplete process stat")
	}
	out.State = f[0][0]
	out.Flags, err = strconv.ParseUint(f[6], 10, 64)
	if err != nil {
		return out, err
	}
	n, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != f[19] {
		return out, errors.New("malformed process start ticks")
	}
	out.Start = f[19]
	raw, err = procText(filepath.Join(dir, "status"), 1<<20)
	if err != nil {
		return out, err
	}
	found := false
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		if found {
			return out, errors.New("duplicate process UID")
		}
		found = true
		values := strings.Fields(strings.TrimPrefix(line, "Uid:"))
		if len(values) != 4 {
			return out, errors.New("malformed process UID")
		}
		for i, value := range values {
			n, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				return out, err
			}
			out.UIDs[i] = uint32(n)
		}
	}
	if !found {
		return out, errors.New("process UID absent")
	}
	return out, nil
}

func stableProcess(a, b processIdentity) bool {
	terminal := func(s byte) bool { return s == 'Z' || s == 'X' || s == 'x' }
	return a.Start == b.Start && a.Flags == b.Flags && a.UIDs == b.UIDs && terminal(a.State) == terminal(b.State)
}

// ProcessIdentity is used only to recheck an explicit acknowledgment. It says
// nothing about whether the process holds the leaf.
func ProcessIdentity(pid int) (boot, start string, err error) {
	if pid < 1 {
		return "", "", errors.New("invalid PID")
	}
	boot, err = processBootID()
	if err != nil {
		return "", "", err
	}
	id, err := readProcessIdentity(filepath.Join("/proc", strconv.Itoa(pid)), pid)
	return boot, id.Start, err
}

func processBootID() (string, error) {
	raw, err := procText("/proc/sys/kernel/random/boot_id", 128)
	if err != nil {
		return "", err
	}
	s := strings.TrimSuffix(string(raw), "\n")
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' || !state.Hex(strings.ReplaceAll(s, "-", ""), 32) {
		return "", errors.New("boot identity unavailable")
	}
	return s, nil
}

func numericNames(path string) ([]string, error) {
	d, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	names, readErr := d.Readdirnames(65537)
	closeErr := d.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) > 65536 {
		return nil, errors.New("proc enumeration incomplete")
	}
	result := []string{}
	for _, name := range names {
		n, err := strconv.ParseUint(name, 10, 31)
		if err != nil {
			continue
		}
		if strconv.FormatUint(n, 10) != name {
			return nil, errors.New("malformed numeric proc entry")
		}
		result = append(result, name)
	}
	slices.Sort(result)
	return result, nil
}

// CheckProcessMounts shares the census mountinfo parser and rejects containing
// or nested FUSE, nested mounts and alternate mounts of the target device.
func CheckProcessMounts(raw []byte, target string, dev uint64) error {
	point, err := procview.UniqueFullRootMount(raw, dev)
	if err != nil {
		return err
	}
	if !within(target, point) && point != "/" {
		return errors.New("target outside its unique mount")
	}
	mounts, err := procview.ParseMountInfo(raw)
	if err != nil {
		return err
	}
	for _, m := range mounts {
		intersects := within(m.Point, target) || within(target, m.Point) || m.Point == "/"
		if intersects && (m.Type == "fuse" || m.Type == "fuseblk" || strings.HasPrefix(m.Type, "fuse.")) {
			return errors.New("FUSE intersects process target")
		}
		if within(m.Point, target) {
			return errors.New("mount intersects process target")
		}
	}
	return nil
}

// observedProcessPath distinguishes real absolute paths from proc's
// non-filesystem link spellings. Containment is decided before any name-based
// exclusion: "/memfd:" is also a valid physical directory name.
func observedProcessPath(value, target string) (string, bool, error) {
	candidate := strings.TrimSuffix(value, " (deleted)")
	if utf8.ValidString(candidate) && !strings.ContainsAny(candidate, "\x00\\\n\r") && filepath.IsAbs(candidate) && filepath.Clean(candidate) == candidate {
		return candidate, within(candidate, target), nil
	}
	if strings.HasPrefix(candidate, "socket:[") || strings.HasPrefix(candidate, "pipe:[") || strings.HasPrefix(candidate, "anon_inode:") || strings.HasPrefix(candidate, "memfd:") {
		return "", false, nil
	}
	return "", false, errors.New("malformed path")
}

// ObserveProcessVisibility observes the current Linux proc domain. uid=-1
// selects every user; a nonnegative uid selects every task carrying that UID.
// Completeness is observational and does not prevent a later process race.
func ObserveProcessVisibility(ctx context.Context, target string, uid int) ProcessVisibility {
	if ctx == nil {
		return ProcessVisibility{Problems: []string{"domain"}, Counts: ProcessDiagnosticCounts{Domain: 1}}
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var out ProcessVisibility
	for attempt := 0; attempt < 3; attempt++ {
		out = observeProcessVisibility(ctx, target, uid)
		if out.Complete || len(out.Leases) != 0 || ctx.Err() != nil {
			return out
		}
		for _, p := range out.Processes {
			if p.Uninspectable {
				return out
			}
		}
	}
	return out
}

func observeProcessVisibility(ctx context.Context, target string, uid int) ProcessVisibility {
	out := ProcessVisibility{Processes: []ProcessState{}, Leases: []ProcessLease{}}
	problem := func(s string) {
		out.count(s)
		if len(out.Problems) < 128 {
			out.Problems = append(out.Problems, s)
		}
	}
	if runtime.GOOS != "linux" || !canonicalPath(target) || target == "/" || uid < -1 {
		problem("target")
		return out
	}
	boot, err := processBootID()
	if err != nil {
		problem("domain")
		return out
	}
	out.BootID = boot
	index, err := captureProcessObjectCensus(ctx, target, processObjectLimit)
	if err != nil {
		problem("target")
		return out
	}
	mounts, err := procText("/proc/self/mountinfo", 4<<20)
	if err != nil || CheckProcessMounts(mounts, target, index.Device) != nil {
		problem("mount")
		return out
	}
	names, err := numericNames("/proc")
	if err != nil {
		problem("identity")
		return out
	}
	selfRoot, err := os.Stat("/")
	if err != nil {
		problem("domain")
		return out
	}
	selfRootKey, err := processObjectID(selfRoot)
	if err != nil {
		problem("domain")
		return out
	}
	type retainedProcess struct {
		directory *os.File
		path      string
		pid       int
		identity  processIdentity
		tasks     []string
	}
	var processes []retainedProcess
	var tasks []*processTaskSnapshot
	namespaceHolds := map[string]*os.File{}
	namespaceProofs := map[string]processMountNamespaceProof{}
	namespaceRaw := map[string]string{}
	namespaceBad := map[string]bool{}
	defer func() {
		for _, task := range tasks {
			task.Directory.Close()
		}
		for _, process := range processes {
			process.directory.Close()
		}
		for _, hold := range namespaceHolds {
			hold.Close()
		}
	}()
	metadataBytes := 0
	leaseBytes := 0
	tasksObserved := 0

collectTasks:
	for _, name := range names {
		if ctx.Err() != nil {
			problem("bounds")
			break
		}
		pid, _ := strconv.Atoi(name)
		base := filepath.Join("/proc", name)
		directory, err := retainProcessDirectory(base)
		if err != nil {
			problem("identity")
			continue
		}
		anchor := fmt.Sprintf("/proc/self/fd/%d", directory.Fd())
		identity, err := readProcessIdentity(anchor, pid)
		if err != nil {
			directory.Close()
			problem("identity")
			continue
		}
		taskNames, err := numericNames(filepath.Join(anchor, "task"))
		if err != nil || len(taskNames) == 0 {
			directory.Close()
			problem("identity")
			continue
		}
		processes = append(processes, retainedProcess{directory, base, pid, identity, taskNames})
		for _, tidName := range taskNames {
			tasksObserved++
			if tasksObserved > 131072 || ctx.Err() != nil {
				problem("bounds")
				break collectTasks
			}
			tid, _ := strconv.Atoi(tidName)
			fd, err := sysport.Openat(int(directory.Fd()), "task/"+tidName, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if err != nil {
				out.Processes = append(out.Processes, ProcessState{PID: tid, State: ProcessUnknown, Reason: "identity unavailable", Uninspectable: errors.Is(err, os.ErrPermission)})
				out.count("identity")
				continue
			}
			file := os.NewFile(uintptr(fd), filepath.Join(base, "task", tidName))
			initialIdentity, identityErr := readProcessIdentity(fmt.Sprintf("/proc/self/fd/%d", file.Fd()), tid)
			selected := uid == -1
			for _, value := range initialIdentity.UIDs {
				selected = selected || int(value) == uid
			}
			if identityErr == nil && !selected {
				file.Close()
				continue
			}
			if identityErr != nil {
				file.Close()
				out.Processes = append(out.Processes, ProcessState{PID: tid, State: ProcessUnknown, Reason: "identity unavailable"})
				out.count("identity")
				continue
			}
			task, err := openProcessTaskSnapshot(file, filepath.Join(base, "task", tidName), tid, namespaceHolds)
			if err != nil {
				file.Close()
				out.Processes = append(out.Processes, ProcessState{PID: tid, StartTicks: initialIdentity.Start, State: ProcessUnknown, Reason: "task snapshot unavailable", Uninspectable: errors.Is(err, os.ErrPermission)})
				out.count("namespace")
				continue
			}
			tasks = append(tasks, task)
			task.GroupPID = pid
			metadataBytes += len(task.MountRaw)
			if metadataBytes > 64<<20 {
				problem("bounds")
				break collectTasks
			}
			if !processIdentityTerminal(task.Identity) && task.FullMountView(selfRootKey) {
				key := task.Namespaces["mnt"]
				if previous, ok := namespaceRaw[key]; ok && previous != string(task.MountRaw) {
					problem("mount")
					namespaceBad[key] = true
				} else {
					namespaceRaw[key] = string(task.MountRaw)
					namespaceProofs[key] = processMountNamespaceProof{Object: task.NamespaceObjects["mnt"], Mounts: task.Mounts}
				}
			}
		}
	}
	mountLeases := map[*processTaskSnapshot][]string{}
	for _, task := range tasks {
		if processIdentityTerminal(task.Identity) {
			continue
		}
		paths, err := task.MountLeases(ctx, index)
		mountLeases[task] = paths
		key := task.Namespaces["mnt"]
		proof := namespaceProofs[key]
		if proof.Object != task.NamespaceObjects["mnt"] {
			problem("mount")
			namespaceBad[key] = true
		}
		if err != nil {
			problem("mount")
			namespaceBad[key] = true
		}
		proof.Leases = append(proof.Leases, paths...)
		slices.Sort(proof.Leases)
		proof.Leases = slices.Compact(proof.Leases)
		proof.Verified = !namespaceBad[key]
		namespaceProofs[key] = proof
	}
	for key := range namespaceBad {
		proof := namespaceProofs[key]
		proof.Verified = false
		namespaceProofs[key] = proof
	}
	for _, task := range tasks {
		identity, tid, path := task.Identity, task.PID, task.Path
		selected := uid == -1
		for _, value := range identity.UIDs {
			selected = selected || int(value) == uid
		}
		if !selected {
			continue
		}
		row := ProcessState{PID: tid, StartTicks: identity.Start, State: ProcessNonHolder}
		permissionOnly := true
		fail := func(err error, category string) {
			row.State, row.Reason = ProcessUnknown, category
			permissionOnly = permissionOnly && errors.Is(err, os.ErrPermission)
			out.count(category)
		}
		add := func(kind, candidate string, holds bool, err error) {
			if err != nil {
				fail(err, "reference")
			}
			if !holds {
				return
			}
			if !canonicalPath(candidate) || !within(candidate, target) || len(out.Leases) >= 16384 || leaseBytes+len(candidate)+64 > 1<<20 {
				fail(errors.New("lease bound or coordinate"), "bounds")
				return
			}
			out.Leases = append(out.Leases, ProcessLease{tid, kind, candidate})
			leaseBytes += len(candidate) + 64
		}
		terminal := processIdentityTerminal(identity)
		compatibleRoot := false
		if !terminal {
			rootReference, err := task.Reference("root", "")
			if err != nil {
				fail(err, "reference")
			} else {
				compatibleRoot = task.FullMountView(selfRootKey) && rootReference == *task.RootBefore
				candidate, holds, err := classifyProcessReference(index, task.Mounts, rootReference, compatibleRoot)
				add("root", candidate, holds, err)
			}
			cwd, err := task.Reference("cwd", "")
			if err != nil {
				fail(err, "reference")
			} else {
				candidate, holds, err := classifyProcessReference(index, task.Mounts, cwd, compatibleRoot)
				add("cwd", candidate, holds, err)
			}
			for _, candidate := range mountLeases[task] {
				add("mount", candidate, true, nil)
			}
		} else {
			for _, leaf := range []string{"root", "cwd"} {
				if _, err := os.Readlink(filepath.Join(path, leaf)); !errors.Is(err, os.ErrNotExist) {
					fail(err, "reference")
				}
			}
		}
		fds, err := numericNames(filepath.Join(path, "fd"))
		if err != nil {
			fail(err, "reference")
		} else {
			for _, descriptor := range fds {
				if ctx.Err() != nil {
					fail(ctx.Err(), "bounds")
					break
				}
				reference, err := task.Reference("fd/"+descriptor, descriptor)
				if err != nil {
					if errors.Is(err, os.ErrNotExist) {
						if _, gone := os.Lstat(filepath.Join(path, "fd", descriptor)); errors.Is(gone, os.ErrNotExist) {
							continue
						}
					}
					fail(err, "reference")
					continue
				}

				if processInstrumentationReference(task.GroupPID, descriptor, reference, namespaceHolds) {
					continue
				}
				if strings.HasPrefix(reference.Path, "mnt:") {
					candidate, holds, err := classifyProcessNamespaceFD(index, reference, namespaceProofs)
					add("mount", candidate, holds, err)
				} else {
					candidate, holds, err := classifyProcessReference(index, task.Mounts, reference, compatibleRoot)
					add("fd", candidate, holds, err)
				}
			}
			if terminal && len(fds) != 0 {
				fail(errors.New("terminal descriptors"), "reference")
			}
			after, err := numericNames(filepath.Join(path, "fd"))
			if err != nil || !slices.Equal(fds, after) {
				fail(errors.New("descriptor set changed"), "reference")
			}
		}
		maps, err := procText(filepath.Join(path, "maps"), 16<<20)
		if err != nil {
			fail(err, "mapping")
		} else if len(maps) > 0 && maps[len(maps)-1] != '\n' {
			fail(errors.New("maps framing"), "mapping")
		} else {
			for _, line := range strings.Split(strings.TrimSuffix(string(maps), "\n"), "\n") {
				if ctx.Err() != nil {
					fail(ctx.Err(), "bounds")
					break
				}
				if line == "" {
					continue
				}
				mapping, err := parseProcessMap(line)
				if err != nil {
					fail(err, "mapping")
					continue
				}
				candidate, holds, err := classifyProcessMap(index, task.Mounts, mapping, compatibleRoot)
				if err != nil {
					fail(err, "mapping")
				}
				add("mapping", candidate, holds, nil)
			}
			after, err := procText(filepath.Join(path, "maps"), 16<<20)
			if err != nil || !bytes.Equal(maps, after) {
				fail(errors.New("maps changed"), "mapping")
			}
			if terminal && len(maps) != 0 {
				fail(errors.New("terminal mappings"), "mapping")
			}
		}
		if err := task.Recheck(); err != nil {
			fail(err, "namespace")
		}
		for _, lease := range out.Leases {
			if lease.PID == tid {
				row.State = ProcessHolder
				permissionOnly = false
				break
			}
		}
		row.Uninspectable = row.State == ProcessUnknown && permissionOnly
		out.Processes = append(out.Processes, row)
	}

	for _, task := range tasks {
		if err := task.Recheck(); err != nil {
			problem("identity")
		}
	}
	for _, process := range processes {
		anchor := fmt.Sprintf("/proc/self/fd/%d", process.directory.Fd())
		afterTasks, err := numericNames(filepath.Join(anchor, "task"))
		if err != nil || !slices.Equal(process.tasks, afterTasks) {
			problem("identity")
		}
		afterID, err := readProcessIdentity(anchor, process.pid)
		if err != nil || !stableProcess(process.identity, afterID) {
			problem("identity")
		}
		held, heldErr := process.directory.Stat()
		named, namedErr := os.Lstat(process.path)
		if heldErr != nil || namedErr != nil || !os.SameFile(held, named) {
			problem("identity")
		}
	}
	afterNames, err := numericNames("/proc")
	if err != nil || !slices.Equal(names, afterNames) {
		problem("identity")
	}
	afterMounts, err := procText("/proc/self/mountinfo", 4<<20)
	if err != nil || !bytes.Equal(mounts, afterMounts) {
		problem("mount")
	}
	afterIndex, err := captureProcessObjectCensus(ctx, target, processObjectLimit)
	if err != nil || afterIndex.SHA256 != index.SHA256 || afterIndex.FilesystemRoot != index.FilesystemRoot || afterIndex.Device != index.Device {
		problem("target")
	}
	afterBoot, err := processBootID()
	if err != nil || afterBoot != boot {
		problem("domain")
	}
	slices.SortFunc(out.Leases, func(a, b ProcessLease) int {
		if a.PID != b.PID {
			return a.PID - b.PID
		}
		if a.Kind != b.Kind {
			return strings.Compare(a.Kind, b.Kind)
		}
		return strings.Compare(a.Path, b.Path)
	})
	out.Leases = slices.Compact(out.Leases)
	slices.SortFunc(out.Processes, func(a, b ProcessState) int { return a.PID - b.PID })
	out.Complete = len(out.Problems) == 0 && len(out.Processes) != 0
	for _, row := range out.Processes {
		if row.State == ProcessUnknown || row.Reason != "" {
			out.Complete = false
		}
	}
	if ctx.Err() != nil {
		out.Complete = false
		problem("bounds")
	}
	return out
}

// ProcessVisibilityFrame buffers the decision before emitting its first byte.
func ProcessVisibilityFrame(v ProcessVisibility) []byte {
	var b strings.Builder
	status := "UNKNOWN"
	if v.Complete {
		status = "COMPLETE"
	}
	fmt.Fprintf(&b, "bifrost.room-process.v1\x00%s\x00", status)
	if !v.Complete {
		return []byte(b.String())
	}
	for _, l := range v.Leases {
		fmt.Fprintf(&b, "%d\x00%s\x00%s\x00", l.PID, l.Kind, l.Path)
	}
	return []byte(b.String())
}
