package room

import (
	"bytes"
	"context"
	"errors"
	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/state"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

type ProcessLease struct {
	PID  int    `json:"pid"`
	Kind string `json:"kind"`
	Path string `json:"path"`
}
type ProcessObservation struct {
	Complete    bool           `json:"complete"`
	Leases      []ProcessLease `json:"leases" nullable:"true"`
	Raw         []byte         `json:"raw" nullable:"true"`
	Diagnostics []byte         `json:"diagnostics" nullable:"true"`
}

// NUL frames are schema, COMPLETE, then zero or more pid/kind/absolute-path
// triples. A complete scan with positive leases differs from unknown visibility.
func ParseProcessObservation(raw, diagnostics []byte) ProcessObservation {
	result := ProcessObservation{Raw: append([]byte{}, raw...), Diagnostics: append([]byte{}, diagnostics...)}
	if len(diagnostics) != 0 || len(raw) > 1<<20 || !utf8.Valid(raw) || !bytes.HasSuffix(raw, []byte{0}) {
		return result
	}
	fields := bytes.Split(raw, []byte{0})
	if len(fields) < 3 || (len(fields)-3)%3 != 0 || string(fields[0]) != "bifrost.room-process.v1" || string(fields[1]) != "COMPLETE" || len(fields[len(fields)-1]) != 0 {
		return result
	}
	leases := []ProcessLease{}
	for i := 2; i < len(fields)-1; i += 3 {
		pid, err := strconv.Atoi(string(fields[i]))
		kind, path := string(fields[i+1]), string(fields[i+2])
		if err != nil || pid < 1 || strconv.Itoa(pid) != string(fields[i]) || (kind != "cwd" && kind != "fd" && kind != "mapping" && kind != "root" && kind != "mount") || !canonicalPath(path) || strings.Contains(path, "\\") {
			return result
		}
		leases = append(leases, ProcessLease{pid, kind, path})
	}
	result.Complete = true
	result.Leases = leases
	return result
}

type ProcessProfile struct {
	Executable  string
	SHA256      string
	StableDir   string
	Environment []string
}

func within(path, root string) bool {
	return path == root || strings.HasPrefix(path, root+string(os.PathSeparator))
}
func (p ProcessProfile) Observe(ctx context.Context, target string) (ProcessObservation, error) {
	unknown := func(message string) (ProcessObservation, error) {
		return ProcessObservation{Raw: []byte{}, Diagnostics: []byte{}}, errors.New(message)
	}
	if !canonicalPath(p.Executable) || !canonicalPath(p.StableDir) || !canonicalPath(target) || !state.Hex(p.SHA256, 64) {
		return unknown("all-user process helper binding unavailable")
	}
	if within(p.StableDir, target) || within(p.Executable, target) {
		return unknown("process helper executable/cwd inside target")
	}
	targetRoot, targetInfo, err := physicalRoot(target)
	if err != nil {
		return unknown("process target is not physical")
	}
	targetRoot.Close()
	stableRoot, stableInfo, err := state.OpenReadRoot(p.StableDir)
	if err != nil {
		return unknown("stable cwd is not canonical physical")
	}
	defer stableRoot.Close()
	if os.SameFile(stableInfo, targetInfo) {
		return unknown("observer cwd aliases target")
	}
	executableRoot, executableParentInfo, err := state.OpenReadRoot(filepath.Dir(p.Executable))
	if err != nil {
		return unknown("executable ancestry is not physical")
	}
	defer executableRoot.Close()
	name := filepath.Base(p.Executable)
	before, err := executableRoot.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0111 == 0 || before.Mode().Perm()&0022 != 0 {
		return unknown("unsafe process executable")
	}
	file, err := executableRoot.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return unknown("process executable cannot be retained")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !sameMetadata(before, opened) || before.Size() > 128<<20 {
		return unknown("process executable identity changed")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 128<<20+1))
	if err != nil || int64(len(raw)) != opened.Size() || state.Digest(raw) != p.SHA256 {
		return unknown("process executable digest mismatch")
	}
	bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	result := helpers.RunProcess(bounded, helpers.ProcessSpec{Path: p.Executable, Args: []string{"--nul", "--all-users", "--root", target}, Dir: p.StableDir, Env: p.Environment, OutputLimit: 1 << 20})
	observed := ParseProcessObservation(result.Stdout, result.Stderr)
	after, statErr := file.Stat()
	named, namedErr := executableRoot.Lstat(name)
	physicalDir, physicalInfo, physicalErr := state.OpenReadRoot(p.StableDir)
	if physicalErr == nil {
		physicalDir.Close()
	}
	exeParent, parentInfo, ancestryErr := state.OpenReadRoot(filepath.Dir(p.Executable))
	var physicalNamed os.FileInfo
	var physicalNamedErr error
	if ancestryErr == nil {
		physicalNamed, physicalNamedErr = exeParent.Lstat(name)
		exeParent.Close()
	}
	if statErr != nil || namedErr != nil || physicalErr != nil || ancestryErr != nil || physicalNamedErr != nil || !sameMetadata(executableParentInfo, parentInfo) || !sameMetadata(before, after) || !sameMetadata(after, named) || !sameMetadata(after, physicalNamed) || !sameMetadata(stableInfo, physicalInfo) {
		observed.Complete = false
		return observed, errors.New("process executable/cwd replaced or metadata changed")
	}
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		observed.Complete = false
		return observed, err
	}
	again, err := io.ReadAll(io.LimitReader(file, 128<<20+1))
	if err != nil || state.Digest(again) != p.SHA256 {
		observed.Complete = false
		return observed, errors.New("process executable bytes changed")
	}
	if result.Err != nil || result.Exit != 0 || !observed.Complete {
		observed.Complete = false
		return observed, errors.New("all-user process visibility unknown")
	}
	for _, lease := range observed.Leases {
		if !within(lease.Path, target) {
			observed.Complete = false
			return observed, errors.New("producer returned a lease outside exact target")
		}
	}
	return observed, nil
}

func (p ProcessProfile) ObserveForClose(ctx context.Context, target string) (ProcessObservation, error) {
	return p.Observe(ctx, target)
}
