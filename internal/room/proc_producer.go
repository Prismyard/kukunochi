package room

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/state"
)

// ProcProducer is a read-only candidate for a future pinned root-assisted
// helper. It has no configurable production proc root and NO qualification
// switch. Kernel namespace/mount/proc visibility must be qualified separately.
type ProcProducer struct{}

func (ProcProducer) Observe(ctx context.Context, target string) (ProcessObservation, error) {
	v := ObserveProcessVisibility(ctx, target, -1)
	v.Complete = false
	return ProcessObservation{Leases: v.Leases, Raw: ProcessVisibilityFrame(v), Diagnostics: []byte("UNQUALIFIED_ALL_USER_PRODUCER: use the installed host-qualified observer")}, errors.New("all-user candidate observation is not qualification")
}
func scanProcCandidate(ctx context.Context, proc, target string) (ProcessObservation, error) {
	return scanProcCandidateObserved(ctx, proc, target, nil)
}
func scanProcCandidateObserved(ctx context.Context, proc, target string, afterTasks func()) (ProcessObservation, error) {
	observed := ProcessObservation{Leases: []ProcessLease{}, Raw: []byte{}, Diagnostics: []byte{}}
	var failures []string
	diagnosticBound := false
	fail := func(message string) {
		if len(failures) < 128 {
			failures = append(failures, message)
		} else {
			diagnosticBound = true
		}
	}
	finish := func() (ProcessObservation, error) {
		if diagnosticBound {
			failures = append(failures, "diagnostic output bound exceeded")
		}
		failures = append(failures, "UNQUALIFIED_ALL_USER_PRODUCER: namespace/mount/proc visibility not qualified")
		observed.Diagnostics = []byte(strings.Join(failures, "\n"))
		return observed, errors.New("all-user candidate observation is not qualification")
	}
	if !canonicalPath(target) {
		fail("invalid target")
		return finish()
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	root, _, err := state.OpenReadRoot(proc)
	if err != nil {
		fail("proc root inaccessible")
		return finish()
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		fail("proc enumeration inaccessible")
		return finish()
	}
	names, err := dir.Readdirnames(65537)
	dir.Close()
	if (err != nil && !errors.Is(err, io.EOF)) || len(names) > 65536 {
		fail("proc enumeration incomplete/bounded")
		return finish()
	}
	namespace := map[string]string{}
	for _, kind := range []string{"pid", "mnt"} {
		value, e := root.Readlink("self/ns/" + kind)
		if e != nil {
			fail("self namespace inaccessible")
		} else {
			namespace[kind] = value
		}
	}
	bytesRead := int64(0)
	leaseBytes := 0
	lease := func(pid int, kind, path string) {
		if !utf8.ValidString(path) || strings.ContainsAny(path, "\x00\\\n\r") || !filepath.IsAbs(path) || filepath.Clean(path) != path {
			fail(fmt.Sprintf("pid %d malformed/escaped %s path", pid, kind))
			return
		}
		bindingPath := path
		if strings.HasSuffix(path, " (deleted)") {
			fail(fmt.Sprintf("task %d deleted reference uncertain", pid))
			bindingPath = strings.TrimSuffix(path, " (deleted)")
		}
		if within(bindingPath, target) {
			if len(observed.Leases) >= 16384 || leaseBytes+len(path)+64 > 1<<20 {
				fail("lease output bound")
				return
			}
			observed.Leases = append(observed.Leases, ProcessLease{pid, kind, path})
			leaseBytes += len(path) + 64
		}
	}
	type taskJob struct {
		path string
		id   int
		info os.FileInfo
	}
	type taskSet struct {
		path  string
		names []string
		info  os.FileInfo
	}
	jobs := []taskJob{}
	sets := []taskSet{}
	for _, name := range names {
		pid, e := strconv.Atoi(name)
		if e != nil || pid < 1 {
			continue
		}
		if strconv.Itoa(pid) != name {
			fail("malformed numeric process entry")
			continue
		}
		info, e := root.Lstat(name)
		if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			fail("process directory inaccessible/racing")
			continue
		}
		taskPath := name + "/task"
		taskInfo, e := root.Lstat(taskPath)
		if e != nil || !taskInfo.IsDir() || taskInfo.Mode()&os.ModeSymlink != 0 {
			fail(fmt.Sprintf("pid %d task enumeration inaccessible", pid))
			jobs = append(jobs, taskJob{name, pid, info})
			continue
		}
		tasks, e := root.Open(taskPath)
		if e != nil {
			fail("task enumeration inaccessible")
			continue
		}
		tids, e := tasks.Readdirnames(65537)
		tasks.Close()
		if (e != nil && !errors.Is(e, io.EOF)) || len(tids) > 65536 {
			fail("task enumeration incomplete/bounded")
			continue
		}
		slices.Sort(tids)
		sets = append(sets, taskSet{taskPath, tids, taskInfo})
		leader := false
		for _, tid := range tids {
			if ctx.Err() != nil {
				fail("task enumeration time/context bound")
				break
			}
			id, e := strconv.Atoi(tid)
			if e != nil || id < 1 || strconv.Itoa(id) != tid {
				fail("malformed task id")
				continue
			}
			if id == pid {
				leader = true
			}
			path := taskPath + "/" + tid
			info, e := root.Lstat(path)
			if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				fail("task directory inaccessible/racing")
				continue
			}
			if len(jobs) >= 65536 {
				fail("total task bound")
				break
			}
			jobs = append(jobs, taskJob{path, id, info})
		}
		if !leader {
			fail(fmt.Sprintf("pid %d leader task inaccessible/racing", pid))
		}
	}
	if afterTasks != nil {
		afterTasks()
	}
	for _, job := range jobs {
		name, pid := job.path, job.id
		if ctx.Err() != nil {
			fail("proc observation time/context bound")
			break
		}
		for _, kind := range []string{"pid", "mnt"} {
			ns, e := root.Readlink(name + "/ns/" + kind)
			if e != nil || namespace[kind] == "" || ns != namespace[kind] {
				fail(fmt.Sprintf("pid %d namespace inaccessible/different", pid))
			}
		}
		cwd, e := root.Readlink(name + "/cwd")
		if e != nil {
			fail(fmt.Sprintf("pid %d cwd inaccessible", pid))
		} else {
			lease(pid, "cwd", cwd)
		}
		fds, e := root.Open(name + "/fd")
		if e != nil {
			fail(fmt.Sprintf("pid %d fd inaccessible", pid))
		} else {
			fdnames, e := fds.Readdirnames(65537)
			fds.Close()
			if (e != nil && !errors.Is(e, io.EOF)) || len(fdnames) > 65536 {
				fail("fd enumeration incomplete/bounded")
			} else {
				for _, fd := range fdnames {
					if _, e := strconv.ParseUint(fd, 10, 32); e != nil {
						fail("malformed fd entry")
						continue
					}
					path, e := root.Readlink(name + "/fd/" + fd)
					if e != nil {
						fail(fmt.Sprintf("pid %d fd inaccessible", pid))
						continue
					}
					if strings.HasPrefix(path, "socket:[") || strings.HasPrefix(path, "pipe:[") || strings.HasPrefix(path, "anon_inode:") {
						continue
					}
					lease(pid, "fd", path)
				}
			}
		}
		maps, e := root.OpenFile(name+"/maps", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			fail(fmt.Sprintf("pid %d maps inaccessible", pid))
			continue
		}
		mapsInfo, e := maps.Stat()
		if e != nil || !mapsInfo.Mode().IsRegular() {
			maps.Close()
			fail("maps is not an accessible regular proc file")
			continue
		}

		buffer := make([]byte, 32768)
		var raw []byte
		for {
			n, re := maps.Read(buffer)
			bytesRead += int64(n)
			if bytesRead > 8<<20 {
				fail("proc map output bound")
				break
			}
			raw = append(raw, buffer[:n]...)
			if re != nil {
				if !errors.Is(re, io.EOF) {
					fail("maps read failed")
				}
				break
			}
			if ctx.Err() != nil {
				fail("maps time bound")
				break
			}
		}
		maps.Close()
		if len(raw) > 0 && raw[len(raw)-1] != '\n' {
			fail("truncated maps")
			continue
		}
		for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
			if line == "" {
				continue
			}
			path, parseErr := procMapsPath(line)
			if parseErr != nil {
				fail("malformed maps")
				continue
			}
			if path != "" {
				if strings.HasPrefix(path, "[") && strings.HasSuffix(path, "]") {
					continue
				}
				lease(pid, "mapping", path)
			}
		}
		after, e := root.Lstat(name)
		if e != nil || !sameMetadata(job.info, after) {
			fail(fmt.Sprintf("task %d identity changed/inaccessible", pid))
		}
	}
	for _, set := range sets {
		info, e := root.Lstat(set.path)
		if e != nil || !sameMetadata(set.info, info) {
			fail("task set changed/inaccessible")
			continue
		}
		dir, e := root.Open(set.path)
		if e != nil {
			fail("task set recheck inaccessible")
			continue
		}
		now, e := dir.Readdirnames(65537)
		dir.Close()
		slices.Sort(now)
		if (e != nil && !errors.Is(e, io.EOF)) || !slices.Equal(now, set.names) {
			fail("task set changed/incomplete")
		}
	}
	// Raw candidate framing is explicitly UNKNOWN, not a forged COMPLETE frame.
	var framed strings.Builder
	framed.WriteString("bifrost.room-process.v1\x00UNKNOWN\x00")
	for _, item := range observed.Leases {
		fmt.Fprintf(&framed, "%d\x00%s\x00%s\x00", item.PID, item.Kind, item.Path)
	}
	observed.Raw = []byte(framed.String())
	return finish()
}

// Consume only the five fixed header columns and their padding. Do not Fields
// or TrimSpace the pathname: repeated and trailing spaces are literal bytes.
type processMapEntry struct {
	Start, End, Offset, Major, Minor, Inode uint64
	Permissions, Path                       string
}

func procMapsPath(line string) (string, error) {
	entry, err := parseProcessMap(line)
	return entry.Path, err
}

func parseProcessMap(line string) (processMapEntry, error) {
	var entry processMapEntry
	at := 0
	headers := make([]string, 0, 5)
	for range 5 {
		for at < len(line) && (line[at] == ' ' || line[at] == '\t') {
			at++
		}
		start := at
		for at < len(line) && line[at] != ' ' && line[at] != '\t' {
			at++
		}
		if at == start {
			return entry, errors.New("short maps header")
		}
		headers = append(headers, line[start:at])
	}
	address := strings.Split(headers[0], "-")
	device := strings.Split(headers[3], ":")
	hex := func(s string) bool { return len(s) > 0 && len(s) <= 16 && state.Hex(s, len(s)) }
	if len(address) != 2 || !hex(address[0]) || !hex(address[1]) || !hex(headers[2]) || len(device) != 2 || !hex(device[0]) || !hex(device[1]) || len(headers[1]) != 4 {
		return entry, errors.New("malformed maps header")
	}
	mode := headers[1]
	if !strings.ContainsRune("r-", rune(mode[0])) || !strings.ContainsRune("w-", rune(mode[1])) || !strings.ContainsRune("x-", rune(mode[2])) || !strings.ContainsRune("ps", rune(mode[3])) {
		return entry, errors.New("malformed maps permissions")
	}
	start, _ := strconv.ParseUint(address[0], 16, 64)
	end, _ := strconv.ParseUint(address[1], 16, 64)
	inode, err := strconv.ParseUint(headers[4], 10, 64)
	if end <= start || err != nil || strconv.FormatUint(inode, 10) != headers[4] {
		return entry, errors.New("malformed maps range/inode")
	}
	for at < len(line) && (line[at] == ' ' || line[at] == '\t') {
		at++
	}
	entry.Start, entry.End, entry.Inode = start, end, inode
	entry.Offset, _ = strconv.ParseUint(headers[2], 16, 64)
	entry.Major, err = strconv.ParseUint(device[0], 16, 32)
	if err != nil {
		return entry, errors.New("malformed maps major device")
	}
	entry.Minor, err = strconv.ParseUint(device[1], 16, 32)
	if err != nil {
		return entry, errors.New("malformed maps minor device")
	}
	entry.Permissions, entry.Path = mode, line[at:]
	return entry, nil
}
