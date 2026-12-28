package switchgate

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

// NeverEnrolledError reports a failed system check without record contents.
type NeverEnrolledError struct{ Path, Check, Reason string }

func (e *NeverEnrolledError) Error() string { return e.Reason + ": " + e.Path + ": " + e.Check }

type neverDirectory struct {
	path       string
	file       *os.File
	info       os.FileInfo
	names      []string
	enumerated bool
	residue    bool
}

type neverRecord struct {
	dir  *os.File
	name string
	file *os.File
	info os.FileInfo
}

type neverResidueRule struct {
	role string
	mode os.FileMode
	max  int64
}

type neverResidueHook func(role, name string) (neverResidueRule, bool)

// A source-owned adapter may classify inert metadata. Public exports leave
// this hook nil; a name never authorizes reading a residue file's contents.
var classifyNeverObserverResidue neverResidueHook

type neverResidueRecord struct {
	dir  *os.File
	name string
	file *os.File
	info os.FileInfo
	rule neverResidueRule
}

func neverResidueDirectory(info os.FileInfo, uid, gid uint32) bool {
	if info == nil || !info.IsDir() {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uid && stat.Gid == gid && stat.Mode&07777 == 0755
}

func neverResidueFile(info os.FileInfo, rule neverResidueRule, uid, gid uint32) bool {
	if info == nil || !info.Mode().IsRegular() || rule.role != "" || rule.max < 1 || rule.max > 128<<20 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uid && stat.Gid == gid && stat.Nlink == 1 && uint32(stat.Mode)&07777 == uint32(rule.mode) &&
		info.Size() >= 1 && info.Size() <= rule.max
}

func neverResidueOpen(dir *os.File, name string) (*os.File, error) {
	fd, err := sysport.Openat(int(dir.Fd()), name, pathOnly|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func neverDirectoryNames(dir *os.File, limit int) ([]string, error) {
	if limit < 0 || limit > 256 {
		return nil, errors.New("directory enumeration bound")
	}
	fd, err := sysport.Openat(int(dir.Fd()), ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), ".")
	names, readErr := f.Readdirnames(limit + 1)
	closeErr := f.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) > limit {
		return nil, errors.New("directory enumeration unavailable or exceeds bound")
	}
	slices.Sort(names)
	return names, nil
}

// NeverEnrolledWitness retains a complete bounded root-custody observation.
// It proves local integrity under the permanent-residue law, not authenticity.
type NeverEnrolledWitness struct {
	kind    string
	dirs    []neverDirectory
	records []neverRecord
	residue []neverResidueRecord
	uid     uint32
	gid     uint32
	closed  bool
}

func (w *NeverEnrolledWitness) Kind() string { return w.kind }

func (w *NeverEnrolledWitness) recheckDirectories() error {
	for _, d := range w.dirs {
		named, e1 := os.Lstat(d.path)
		retained, e2 := d.file.Stat()
		if e1 != nil || e2 != nil || !parentCustody(named, w.uid) || !parentCustody(retained, w.uid) ||
			!sameSnapshot(d.info, named) || !sameSnapshot(d.info, retained) || d.residue && (!neverResidueDirectory(named, w.uid, w.gid) || !neverResidueDirectory(retained, w.uid, w.gid)) {
			return &NeverEnrolledError{Path: d.path, Check: "CUSTODY_CHANGED", Reason: "NEVER_ENROLLED_UNPROVEN"}
		}
		if d.enumerated {
			names, err := neverDirectoryNames(d.file, len(d.names))
			after, statErr := d.file.Stat()
			if err != nil || statErr != nil || !slices.Equal(d.names, names) || !sameSnapshot(d.info, after) {
				return &NeverEnrolledError{Path: d.path, Check: "NAMESPACE_CHANGED", Reason: "NEVER_ENROLLED_UNPROVEN"}
			}
		}
	}
	return nil
}

func (w *NeverEnrolledWitness) Recheck() error {
	if w == nil || w.closed || w.kind == "" {
		return &NeverEnrolledError{Check: "WITNESS_NOT_HELD", Reason: "NEVER_ENROLLED_UNPROVEN"}
	}
	if err := w.recheckDirectories(); err != nil {
		return err
	}
	for _, record := range w.residue {
		named, e1 := namedStat(record.dir, record.name)
		retained, e2 := record.file.Stat()
		if e1 != nil || e2 != nil || !sameSnapshot(record.info, named) || !sameSnapshot(record.info, retained) ||
			!neverResidueFile(named, record.rule, w.uid, w.gid) || !neverResidueFile(retained, record.rule, w.uid, w.gid) {
			return &NeverEnrolledError{Path: filepath.Join(record.dir.Name(), record.name), Check: "RESIDUE_CHANGED", Reason: "NEVER_ENROLLED_UNPROVEN"}
		}
	}
	for _, record := range w.records {
		named, e1 := namedStat(record.dir, record.name)
		retained, e2 := record.file.Stat()
		if e1 != nil || e2 != nil || !sameSnapshot(record.info, named) || !sameSnapshot(record.info, retained) || ownedFile(named, MaxLockBytes, w.uid) != nil || ownedFile(retained, MaxLockBytes, w.uid) != nil {
			return &NeverEnrolledError{Path: filepath.Join(record.dir.Name(), record.name), Check: "RECORD_CHANGED", Reason: "NEVER_ENROLLED_UNPROVEN"}
		}
	}
	return w.recheckDirectories()
}

func (w *NeverEnrolledWitness) Close() (err error) {
	if w == nil || w.closed {
		return nil
	}
	w.closed = true
	for i := len(w.residue) - 1; i >= 0; i-- {
		err = errors.Join(err, w.residue[i].file.Close())
	}
	for i := len(w.records) - 1; i >= 0; i-- {
		err = errors.Join(err, w.records[i].file.Close())
	}
	for i := len(w.dirs) - 1; i >= 0; i-- {
		err = errors.Join(err, w.dirs[i].file.Close())
	}
	return err
}

type neverReader struct {
	etcParent, varParent string
	uid                  uint32
	gid                  uint32
	open                 func(string, bool) (*os.File, error)
	root                 string
	residue              neverResidueHook
}

// CaptureNeverEnrolled reads only the fixed permanent Stones namespaces.
// There is no production environment or command-line path override.
func CaptureNeverEnrolled(ctx context.Context, repositorySHA256 string) (*NeverEnrolledWitness, error) {
	return (neverReader{etcParent: sysport.PhysicalSystemPath("/etc/kukunochi"), varParent: sysport.PhysicalSystemPath("/var/lib/kukunochi"), uid: 0, gid: 0, open: openRootOwned, root: "/", residue: classifyNeverObserverResidue}).capture(ctx, repositorySHA256)
}

var neverLogName = regexp.MustCompile(`^[0-9]{20}-[0-9a-f]{64}\.(json|aborted|durable)$`)

func (r neverReader) capture(ctx context.Context, repositorySHA256 string) (w *NeverEnrolledWitness, err error) {
	w = &NeverEnrolledWitness{uid: r.uid, gid: r.gid}
	fail := func(path, check, reason string) error {
		return &NeverEnrolledError{Path: path, Check: check, Reason: reason}
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, w.Close())
			w = nil
		}
	}()
	if ctx == nil || ctx.Err() != nil || !state.Hex(repositorySHA256, 64) {
		return w, fail(r.varParent, "IDENTITY_INVALID", "NEVER_ENROLLED_UNPROVEN")
	}
	deadline := time.Now().Add(2 * time.Second)
	if r.root != "" {
		file, e := r.open(r.root, true)
		if e != nil {
			return w, fail(r.root, "ROOT_CUSTODY", "NEVER_ENROLLED_UNPROVEN")
		}
		info, e := file.Stat()
		if e != nil || !parentCustody(info, r.uid) {
			_ = file.Close()
			return w, fail(r.root, "ROOT_CUSTODY", "NEVER_ENROLLED_UNPROVEN")
		}
		w.dirs = append(w.dirs, neverDirectory{path: r.root, file: file, info: info})
	}
	budget := 256
	rootAbsent := true
	var inspect func(string, string, bool) error
	inspect = func(path, role string, residue bool) error {
		if ctx.Err() != nil || time.Now().After(deadline) {
			return fail(path, "INPUT_BOUND", "NEVER_ENROLLED_UNPROVEN")
		}
		file, e := r.open(path, true)
		if e != nil {
			return fail(path, "DIRECTORY_CUSTODY", "NEVER_ENROLLED_UNPROVEN")
		}
		info, e := file.Stat()
		if e != nil || !parentCustody(info, r.uid) || residue && !neverResidueDirectory(info, r.uid, r.gid) {
			_ = file.Close()
			return fail(path, "DIRECTORY_CUSTODY", "NEVER_ENROLLED_UNPROVEN")
		}
		directory := len(w.dirs)
		w.dirs = append(w.dirs, neverDirectory{path: path, file: file, info: info, residue: residue})
		names, e := neverDirectoryNames(file, budget)
		if e != nil {
			return fail(path, "DIRECTORY_UNREADABLE_OR_BOUND", "NEVER_ENROLLED_UNPROVEN")
		}
		w.dirs[directory].names = names
		w.dirs[directory].enumerated = true
		budget -= len(names)
		for _, name := range names {
			child := filepath.Join(path, name)
			if ctx.Err() != nil || time.Now().After(deadline) {
				return fail(child, "INPUT_BOUND", "NEVER_ENROLLED_UNPROVEN")
			}
			switch {
			case role == "etc" && name == ".stones-switch.lock":
				return fail(child, "LEGACY_LOCK_UNDECIDED", "NEVER_ENROLLED_UNPROVEN")
			case role == "var" && (name == "stones-switch" || name == "stones-admitted"):
				if e := inspect(child, name, false); e != nil {
					return e
				}
				continue
			case role == "stones-switch" && name == "disable-intents":
				if e := inspect(child, "intents", false); e != nil {
					return e
				}
				continue
			case role == "stones-switch" && name == "repairs":
				return fail(child, "REPAIR_EVIDENCE_UNDECIDED", "NEVER_ENROLLED_UNPROVEN")
			case role == "var" && name == "stones-switch.commit-guard":
				return fail(child, "INSTALLED_GUARD_REQUIRES_HISTORY_VERIFICATION", "NEVER_ENROLLED_UNPROVEN")
			case role == "etc" && name == "stones.json", role == "stones-switch" && (neverLogName.MatchString(name) || name == "last-uninstall.json"):

				before, e := namedStat(file, name)
				if e != nil {
					return fail(child, "RECORD_CUSTODY", "NEVER_ENROLLED_UNPROVEN")
				}
				raw, e := ReadOwned(file, name, MaxLockBytes, r.uid)
				if e != nil {
					return fail(child, "RECORD_CUSTODY", "NEVER_ENROLLED_UNPROVEN")
				}
				retained, e := openedFile(file, name)
				if e != nil {
					return fail(child, "RECORD_CUSTODY", "NEVER_ENROLLED_UNPROVEN")
				}
				after, e := retained.Stat()
				if e != nil || !sameSnapshot(before, after) || ownedFile(after, MaxLockBytes, r.uid) != nil {
					_ = retained.Close()
					return fail(child, "RECORD_CHANGED", "NEVER_ENROLLED_UNPROVEN")
				}
				w.records = append(w.records, neverRecord{file, name, retained, before})
				if strings.HasSuffix(name, ".durable") {
					return fail(child, "COMPLETION_EVIDENCE_UNDECIDED", "NEVER_ENROLLED_UNPROVEN")
				}
				lock, _, e := decodeLock(raw)
				if e != nil {
					return fail(child, "LOCK_BODY_UNDECIDED", "NEVER_ENROLLED_UNPROVEN")
				}
				for _, row := range lock.Projects {
					if row.RepositoryIdentitySHA256 == repositorySHA256 {
						return fail(child, "REPOSITORY_HISTORY", "ENROLLMENT_HISTORY")
					}
				}
				return fail(child, "INSTALLED_HISTORY_REQUIRES_SCHEMA_SEAM", "NEVER_ENROLLED_UNPROVEN")
			case role == "stones-admitted", role == "intents":

				return fail(child, "RETAINED_DUTY_EVIDENCE", "NEVER_ENROLLED_UNPROVEN")
			default:
				if r.residue != nil {
					rule, known := r.residue(role, name)
					if known {
						if rule.role != "" {
							if rule.mode != 0755 || rule.max != 0 {
								return fail(child, "RESIDUE_RULE_INVALID", "NEVER_ENROLLED_UNPROVEN")
							}
							if err := inspect(child, rule.role, true); err != nil {
								return err
							}
							continue
						}
						before, err := namedStat(file, name)
						if err != nil || !neverResidueFile(before, rule, r.uid, r.gid) {
							return fail(child, "RESIDUE_CUSTODY", "NEVER_ENROLLED_UNPROVEN")
						}
						retained, err := neverResidueOpen(file, name)
						if err != nil {
							return fail(child, "RESIDUE_CUSTODY", "NEVER_ENROLLED_UNPROVEN")
						}
						after, statErr := retained.Stat()
						if statErr != nil || !sameSnapshot(before, after) || !neverResidueFile(after, rule, r.uid, r.gid) {
							_ = retained.Close()
							return fail(child, "RESIDUE_CHANGED", "NEVER_ENROLLED_UNPROVEN")
						}
						w.residue = append(w.residue, neverResidueRecord{file, name, retained, before, rule})
						continue
					}
				}
				return fail(child, "UNKNOWN_PERMANENT_ENTRY", "NEVER_ENROLLED_UNPROVEN")
			}
		}
		return nil
	}
	for _, target := range []struct{ path, role string }{{r.etcParent, "etc"}, {r.varParent, "var"}} {
		parent := filepath.Dir(target.path)
		file, e := r.open(parent, true)
		if e != nil {
			return w, fail(parent, "PARENT_CUSTODY", "NEVER_ENROLLED_UNPROVEN")
		}
		info, e := file.Stat()
		if e != nil || !parentCustody(info, r.uid) {
			_ = file.Close()
			return w, fail(parent, "PARENT_CUSTODY", "NEVER_ENROLLED_UNPROVEN")
		}
		w.dirs = append(w.dirs, neverDirectory{path: parent, file: file, info: info})
		_, e = os.Lstat(target.path)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return w, fail(target.path, "PARENT_ENTRY_UNREADABLE", "NEVER_ENROLLED_UNPROVEN")
		}
		rootAbsent = false
		if e := inspect(target.path, target.role, false); e != nil {
			return w, e
		}
	}
	if ctx.Err() != nil || time.Now().After(deadline) {
		return w, fail(r.etcParent, "INPUT_BOUND", "NEVER_ENROLLED_UNPROVEN")
	}
	w.kind = "ROOT_CUSTODY_NO_REPOSITORY_HISTORY"
	if rootAbsent {
		w.kind = "PERMANENT_PARENTS_NEVER_CREATED"
	}
	if err = w.Recheck(); err != nil {
		return w, err
	}
	if ctx.Err() != nil || time.Now().After(deadline) {
		return w, fail(r.etcParent, "INPUT_BOUND", "NEVER_ENROLLED_UNPROVEN")
	}
	return w, nil
}
