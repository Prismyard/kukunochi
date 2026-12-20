package roompool

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/room"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

type Failure struct{ Kind, Code, Detail string }

func (e *Failure) Error() string         { return e.Code + ": " + e.Detail }
func mismatch(code, detail string) error { return &Failure{"MISMATCH", code, detail} }
func unreadable(e error) error           { return &Failure{"UNREADABLE", "POOL_UNREADABLE", e.Error()} }

type Inspection struct {
	RootIdentity        string `json:"root_identity"`
	JJIdentity          string `json:"jj_identity"`
	JJRepoPointerSHA256 string `json:"jj_repo_pointer_sha256"`
	StatSealSHA256      string `json:"stat_seal_sha256"`
	Entries             int64  `json:"entries"`
	Bytes               int64  `json:"bytes"`
	ControlState        string `json:"control_state"`
}
type ProcessObservation struct {
	State  string `json:"state"`
	Reason string `json:"reason"`
}

func Observe(ctx context.Context, root string) ProcessObservation {
	v := room.ObserveProcessVisibility(ctx, root, os.Geteuid())
	if len(v.Leases) > 0 {
		return ProcessObservation{"BUSY", "visible process reference"}
	}
	if !v.Complete {
		return ProcessObservation{"UNKNOWN", "same-UID process visibility incomplete"}
	}
	return ProcessObservation{"CLEAR", "same-UID process visibility complete"}
}
func statID(i os.FileInfo) string {
	s := i.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d", s.Dev, s.Ino)
}
func safeRecord(i os.FileInfo) bool {
	s, ok := i.Sys().(*syscall.Stat_t)
	return ok && i.Mode().IsRegular() && i.Mode().Perm() == 0444 && i.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0 && s.Uid == uint32(os.Geteuid()) && s.Nlink == 1 && i.Size() <= 4<<20
}
func exactNames(path string, want []string) (bool, error) {
	entries, e := os.ReadDir(path)
	if e != nil {
		return false, e
	}
	names := []string{}
	for _, v := range entries {
		names = append(names, v.Name())
	}
	slices.Sort(names)
	slices.Sort(want)
	return slices.Equal(names, want), nil
}
func Inspect(root string) (Inspection, error) {
	out := Inspection{ControlState: "MISMATCH"}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" || !utf8.ValidString(root) || strings.ContainsAny(root, "\x00\n\r\\") {
		return out, mismatch("POOL_ROOT", "noncanonical root")
	}
	current := string(os.PathSeparator)
	for _, part := range strings.Split(strings.TrimPrefix(root, current), string(os.PathSeparator)) {
		current = filepath.Join(current, part)
		info, e := os.Lstat(current)
		if e != nil {
			return out, unreadable(e)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return out, mismatch("POOL_ROOT", "symlink or non-directory ancestry")
		}
	}
	retained, before, e := state.OpenReadRoot(root)
	if e != nil {
		return out, unreadable(e)
	}
	defer retained.Close()
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0700 {
		return out, mismatch("POOL_ROOT", "root must be private and owned")
	}
	out.RootIdentity = statID(before)
	mounts, e := os.ReadFile("/proc/self/mountinfo")
	if e != nil {
		return out, unreadable(e)
	}
	if e = room.CheckProcessMounts(mounts, root, uint64(st.Dev)); e != nil {
		return out, mismatch("POOL_MOUNT", e.Error())
	}
	jj, e := retained.Lstat(".jj")
	if e != nil {
		return out, unreadable(e)
	}
	if !jj.IsDir() || jj.Mode()&os.ModeSymlink != 0 {
		return out, mismatch("POOL_CONTROL", ".jj is not a directory")
	}
	out.JJIdentity = statID(jj)
	if jj.Sys().(*syscall.Stat_t).Dev != st.Dev {
		return out, mismatch("POOL_MOUNT", "control directory device differs")
	}
	for _, p := range []string{filepath.Join(root, ".jj", "working_copy.lock"), filepath.Join(root, ".jj", "working_copy", "working_copy.lock")} {
		if _, e := os.Lstat(p); e == nil {
			out.ControlState = "BUSY"
			return out, nil
		} else if !os.IsNotExist(e) {
			return out, unreadable(e)
		}
	}
	same, e := exactNames(filepath.Join(root, ".jj"), []string{"repo", "working_copy"})
	if e != nil {
		return out, unreadable(e)
	}
	if !same {
		return out, mismatch("POOL_CONTROL", "unexpected .jj entries")
	}
	wc, e := retained.Lstat(".jj/working_copy")
	if e != nil {
		return out, unreadable(e)
	}
	if !wc.IsDir() || wc.Mode()&os.ModeSymlink != 0 {
		return out, mismatch("POOL_CONTROL", "unsafe working_copy")
	}
	same, e = exactNames(filepath.Join(root, ".jj", "working_copy"), []string{"checkout", "tree_state", "type"})
	if e != nil {
		return out, unreadable(e)
	}
	if !same {
		return out, mismatch("POOL_CONTROL", "unexpected working_copy entries")
	}
	for _, p := range []string{".jj/repo", ".jj/working_copy/checkout", ".jj/working_copy/tree_state", ".jj/working_copy/type"} {
		i, e := retained.Lstat(p)
		if e != nil {
			return out, unreadable(e)
		}
		if !i.Mode().IsRegular() {
			return out, mismatch("POOL_CONTROL", "control file is not regular")
		}
	}
	pointer, e := retained.ReadFile(".jj/repo")
	if e != nil {
		return out, unreadable(e)
	}
	if len(pointer) > 4096 {
		return out, mismatch("POOL_CONTROL", "repo pointer bound")
	}
	out.JJRepoPointerSHA256 = state.Digest(pointer)
	h := sha256.New()
	count := 0
	rows := [][]string{}
	e = filepath.WalkDir(root, func(path string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if path == root {
			return nil
		}
		rel, e := filepath.Rel(root, path)
		if e != nil {
			return e
		}
		if rel == ".jj" {
			return filepath.SkipDir
		}
		count++
		if count > 250000 {
			return mismatch("POOL_BOUND", "stat entry bound")
		}
		if !utf8.ValidString(rel) || strings.ContainsAny(rel, "\x00\n\r\\") {
			return mismatch("POOL_PATH", "unrepresentable path")
		}
		for _, r := range rel {
			if r < 32 || r == 127 {
				return mismatch("POOL_PATH", "control byte in path")
			}
		}
		i, e := os.Lstat(path)
		if e != nil {
			return e
		}
		s := i.Sys().(*syscall.Stat_t)
		if s.Dev != st.Dev {
			return mismatch("POOL_MOUNT", "entry device differs")
		}
		kind := "f"
		if i.IsDir() {
			kind = "d"
		} else if i.Mode()&os.ModeSymlink != 0 {
			kind = "l"
		} else if !i.Mode().IsRegular() {
			return mismatch("POOL_TYPE", "unsupported file type")
		}
		fields := []string{filepath.ToSlash(rel), kind, strconv.FormatUint(uint64(s.Mode&07777), 10), strconv.FormatUint(uint64(s.Uid), 10), strconv.FormatInt(s.Size, 10), strconv.FormatInt(sysport.Mtim(s).Sec*1e9+sysport.Mtim(s).Nsec, 10), strconv.FormatInt(sysport.Ctim(s).Sec*1e9+sysport.Ctim(s).Nsec, 10), strconv.FormatUint(s.Ino, 10)}
		rows = append(rows, fields)
		out.Entries++
		out.Bytes += s.Blocks * 512
		return nil
	})
	if e != nil {
		if _, ok := e.(*Failure); ok {
			return out, e
		}
		return out, unreadable(e)
	}
	after, e := os.Lstat(root)
	if e != nil {
		return out, unreadable(e)
	}
	if !os.SameFile(before, after) {
		return out, mismatch("POOL_ROOT", "root changed")
	}
	slices.SortFunc(rows, func(a, b []string) int { return strings.Compare(a[0], b[0]) })
	for _, fields := range rows {
		for _, v := range fields {
			fmt.Fprintf(h, "%d:%s,", len([]byte(v)), v)
		}
	}
	out.StatSealSHA256 = hex.EncodeToString(h.Sum(nil))
	out.ControlState = "CLEAR"
	return out, nil
}

