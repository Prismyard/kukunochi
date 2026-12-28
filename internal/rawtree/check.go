// Package rawtree compares a raw Git tree with physical workspace bytes without
// consulting an index, checkout filters, or any modification-time cache.
package rawtree

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/sysport"
)

const maxWorkers = 16

// Options names the expected immutable commit and physical tree. ExcludeRoots
// names only root-level control entries; callers normally pass .jj and .git.
// Environment is explicit when non-nil. No Git index or JJ command is used.
type Options struct {
	GitDir                   string
	Commit                   string
	Workspace                string
	ExcludeRoots             []string
	AllowTrackedIgnoreExtras bool
	Environment              []string
	Workers                  int
	// GitExecutable is retained for caller compatibility; it is never executed.
	GitExecutable string
	// A nil slice means a full checkout; an explicit empty slice means no
	// tracked path is required on disk. Present tracked bytes are always checked.
	SparsePaths []string
}

// Result describes the complete successful observation, not a write exclusion
// or an atomic snapshot. BytesCompared includes symlink target bytes.
type Result struct {
	Entries       int
	Directories   int
	BytesCompared uint64
	Workers       int
}

// Refusal preserves the Python oracle's refusal reason and diagnostic spelling.
type Refusal struct{ Reason string }

func (e *Refusal) Error() string      { return e.Reason }
func (e *Refusal) Diagnostic() string { return "RAW_TREE_CHECK_REFUSED: " + e.Reason }

func refuse(format string, args ...any) *Refusal {
	return &Refusal{Reason: fmt.Sprintf(format, args...)}
}

type treeEntry struct {
	mode string
	id   string
}

type fileJob struct {
	path  string
	entry treeEntry
	info  os.FileInfo
}

type jobResult struct {
	bytes uint64
	err   error
}

// An observation belongs to one Check. Keep the original directory open
// across observations so replacing the workspace cannot satisfy a retry.
type observation struct {
	previouslySeen map[string]bool
	// Only allocated for a fresh comparison. A second disappearance
	// requires verifying every listing, never another retry.
	listed      map[string]directoryListing
	tracked     map[string]treeEntry
	directories map[string]bool
	missing     map[string]bool
	workspace   string
	lstat       func(string) (os.FileInfo, error)
	root        *os.File
	rootInfo    os.FileInfo
	vanished    *Refusal
	path        string
}

func (o *observation) inspect(relative string, extra bool, format string) (os.FileInfo, error) {
	info, err := o.lstat(filepath.Join(o.workspace, relative))
	if err == nil {
		return info, nil
	}
	failure := refuse(format, bytesRepr(relative))

	if pe, ok := err.(*os.PathError); ok && pe.Err == syscall.ENOENT && extra {
		o.vanished, o.path = failure, relative
	}
	return nil, failure
}

func (o *observation) sameRoot(info os.FileInfo) bool {
	return os.SameFile(o.rootInfo, info) && o.rootInfo.Mode() == info.Mode()
}

// Check opens and compares every present tracked file on success; a full
// checkout also requires every tracked path to exist. The traversal
// and error selection follow the oracle's filesystem enumeration order even
// though independent file comparisons run concurrently. An uncooperative writer
// can still race this point-in-time observation; callers own coordination.
func Check(ctx context.Context, options Options) (Result, error) {
	return check(ctx, options, os.Lstat)
}

func check(ctx context.Context, options Options, lstat func(string) (os.FileInfo, error)) (Result, error) {
	o := observation{workspace: options.Workspace, lstat: lstat}
	defer func() {
		if o.root != nil {
			o.root.Close()
		}
	}()
	result, err := o.compare(ctx, options)
	if o.vanished == nil || err != o.vanished || ctx.Err() != nil {
		return result, err
	}

	path := o.path
	o.vanished = nil
	o.listed = make(map[string]directoryListing)
	o.missing = make(map[string]bool)
	result, err = o.compare(ctx, options)
	if err == nil {
		current, statErr := os.Lstat(options.Workspace)
		if statErr != nil || !o.sameRoot(current) || ctx.Err() != nil {
			return Result{}, refuse("workspace root could not be verified after repeated comparison")
		}
	}
	if refusal, ok := err.(*Refusal); ok {
		return Result{}, refuse("%s (rechecked once after an untracked path disappeared: %s)", refusal.Reason, bytesRepr(path))
	}
	return result, err
}

func (o *observation) compare(ctx context.Context, options Options) (Result, error) {
	for _, pattern := range options.SparsePaths {
		if pattern != "." && (pattern == "" || filepath.IsAbs(pattern) || filepath.Clean(pattern) != pattern || pattern == ".." || strings.HasPrefix(pattern, "../") || strings.ContainsAny(pattern, "\x00\n\r")) {
			return Result{}, refuse("sparse path is not a normalized repository-relative literal")
		}
	}
	excluded := make(map[string]bool, len(options.ExcludeRoots))
	for _, name := range options.ExcludeRoots {
		if name == "" || strings.ContainsAny(name, "/\x00") || name == "." || name == ".." {
			return Result{}, refuse("root control exclusion is not one path component")
		}
		excluded[name] = true
	}
	reader := gitReader{options: options}
	if !fullCommit(options.Commit) {
		return Result{}, refuse("expected commit is not a full lowercase hexadecimal Git ID")
	}
	store, err := gitobject.Open(options.GitDir)
	if err != nil {
		return Result{}, refuse("could not read the expected raw Git object tree")
	}
	storeClosed := false
	defer func() {
		if !storeClosed && store.Close() != nil {
			o.vanished = nil
		}
	}()
	entries, directories, err := reader.treeWithStore(ctx, store, excluded)
	if err != nil {
		return Result{}, err
	}
	rootInfo, err := os.Lstat(options.Workspace)
	if err != nil {
		return Result{}, refuse("workspace root cannot be inspected")
	}
	if !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return Result{}, refuse("workspace root must be a real directory")
	}
	if o.root == nil {
		o.root, err = openDirectory(options.Workspace)
		if err != nil {
			return Result{}, refuse("could not enumerate workspace directory: %s", bytesRepr(""))
		}
		o.rootInfo, err = o.root.Stat()
		if err != nil || !o.sameRoot(rootInfo) {
			return Result{}, refuse("workspace root changed while opening")
		}
	} else if !o.sameRoot(rootInfo) {
		return Result{}, refuse("workspace root changed before repeated comparison")
	}
	o.tracked, o.directories = entries, directories
	jobs, extras, seen, scanErr := o.inventory(entries, directories, excluded, options.AllowTrackedIgnoreExtras, options.SparsePaths != nil)

	required := o.previouslySeen
	if options.SparsePaths != nil {
		o.previouslySeen = seen
	}

	if o.listed != nil && scanErr == nil {
		if len(extras) > 0 {
			scanErr = o.assertExtrasWithStore(ctx, store, entries, extras)
			extras = nil
		} else if len(o.missing) > 0 {
			scanErr = o.verifyPublication(ctx, nil)
		}
	}
	workers := options.Workers
	if workers <= 0 {
		workers = min(runtime.GOMAXPROCS(0), maxWorkers)
	}
	workers = min(max(workers, 1), maxWorkers, max(len(jobs), 1))
	results := make([]jobResult, len(jobs))
	var nextIndex atomic.Int64
	var failedIndex atomic.Int64
	failedIndex.Store(int64(len(jobs)))
	activeWorkers := min(workers, len(jobs))
	var wait sync.WaitGroup
	for worker := 0; worker < activeWorkers; worker++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			blobs := newBlobReader(ctx, store)
			for {
				index := int(nextIndex.Add(1) - 1)
				if index >= len(jobs) || int64(index) >= failedIndex.Load() {
					return
				}
				job := jobs[index]
				if ctx.Err() != nil {
					results[index].err = refuse("raw Git object reader failed")
					for prev := failedIndex.Load(); int64(index) < prev && !failedIndex.CompareAndSwap(prev, int64(index)); prev = failedIndex.Load() {
					}
					return
				}
				if job.entry.mode == "120000" {
					results[index].bytes, results[index].err = compareSymlink(filepath.Join(options.Workspace, job.path), job.path, job.entry, job.info, blobs)
				} else {
					results[index].bytes, results[index].err = compareRegular(filepath.Join(options.Workspace, job.path), job.path, job.entry, job.info, blobs)
				}
				if results[index].err != nil {
					for prev := failedIndex.Load(); int64(index) < prev && !failedIndex.CompareAndSwap(prev, int64(index)); prev = failedIndex.Load() {
					}
					return
				}
			}
		}()
	}
	wait.Wait()
	result := Result{Entries: len(entries), Directories: len(directories), Workers: activeWorkers}
	for _, compared := range results {
		if compared.err != nil {
			return Result{}, compared.err
		}
		result.BytesCompared += compared.bytes
	}
	if scanErr != nil {
		return Result{}, scanErr
	}
	missing := make([]string, 0)
	for path := range required {
		if !seen[path] {
			missing = append(missing, path)
		}
	}
	for path := range entries {
		if !seen[path] && !required[path] && sparseMaterializes(path, options.SparsePaths) {
			missing = append(missing, path)
		}
	}
	if len(missing) != 0 {
		sort.Strings(missing)
		return Result{}, refuse("expected workspace entry is missing: %s", bytesRepr(missing[0]))
	}
	if len(extras) != 0 {
		if err := o.assertExtrasWithStore(ctx, store, entries, extras); err != nil {
			return Result{}, err
		}
	}
	storeClosed = true
	if closeErr := store.Close(); closeErr != nil || ctx.Err() != nil {
		return Result{}, refuse("raw Git object reader failed")
	}
	return result, nil
}

func sparseMaterializes(path string, patterns []string) bool {
	if patterns == nil {
		return true
	}
	for _, pattern := range patterns {
		if pattern == "." || path == pattern || strings.HasPrefix(path, pattern+"/") {
			return true
		}
	}
	return false
}

// inventory records work in readdir order, not Go's sorted os.ReadDir order.
// A later shape failure must not mask an earlier raw-byte failure.
func (o *observation) inventory(entries map[string]treeEntry, directories, excluded map[string]bool, allowExtras, sparse bool) ([]fileJob, []string, map[string]bool, error) {
	var jobs []fileJob
	var extras []string
	seen := make(map[string]bool)
	var walk func(string) error
	walk = func(relativeDir string) error {
		listing, err := listDirectory(filepath.Join(o.workspace, relativeDir), o.listed != nil)
		names := listing.names
		if err != nil {
			return refuse("could not enumerate workspace directory: %s", bytesRepr(relativeDir))
		}
		if o.listed != nil {
			o.listed[relativeDir] = listing
		}
		prefix := relativeDir
		if prefix != "" {
			prefix += "/"
		}
		if sparse {

			for _, name := range names {
				path := prefix + name
				if _, tracked := entries[path]; tracked || directories[path] {
					seen[path] = true
				}
			}
		}
		for _, name := range names {
			relative := prefix + name
			if relativeDir == "" && excluded[name] {
				continue
			}
			entry, ok := entries[relative]
			extra := !ok && !directories[relative]
			info, err := o.inspect(relative, extra, "workspace entry vanished while scanning: %s")
			if err != nil {
				if o.listed == nil || err != o.vanished {
					return err
				}
				o.missing[relative] = true
				if allowExtras {
					extras = append(extras, relative)
				}
				continue
			}
			if directories[relative] {
				if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
					return refuse("expected directory has another type: %s", bytesRepr(relative))
				}
				if err := walk(relative); err != nil {
					return err
				}
				continue
			}
			if !ok {
				if allowExtras {
					extras = append(extras, relative)
					continue
				}
				return refuse("extra workspace entry: %s", bytesRepr(relative))
			}
			jobs = append(jobs, fileJob{path: relative, entry: entry, info: info})
			seen[relative] = true
		}
		return nil
	}
	err := walk("")
	return jobs, extras, seen, err
}

func openDirectory(path string) (*os.File, error) {
	descriptor, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(descriptor), path), nil
}

type directoryListing struct {
	names []string
	info  os.FileInfo
}

func listDirectory(path string, captureIdentity bool) (directoryListing, error) {
	file, err := openDirectory(path)
	if err != nil {
		return directoryListing{}, err
	}
	defer file.Close()
	var listing directoryListing
	if captureIdentity {
		listing.info, err = file.Stat()
		if err != nil {
			return directoryListing{}, err
		}
	}
	listing.names, err = file.Readdirnames(-1)
	return listing, err
}

type regularFacts struct {
	dev, ino uint64
	mode     uint32
	size     int64
	mtime    syscall.Timespec
}

func fileFacts(info os.FileInfo) (regularFacts, bool) {
	value, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return regularFacts{}, false
	}
	return regularFacts{dev: uint64(value.Dev), ino: value.Ino, mode: uint32(value.Mode) & (syscall.S_IFMT | 0o7111), size: value.Size, mtime: sysport.Mtim(value)}, true
}

func compareRegular(path, relative string, entry treeEntry, before os.FileInfo, blobs *blobReader) (uint64, error) {
	if before == nil {
		var err error
		before, err = os.Lstat(path)
		if err != nil {
			return 0, refuse("workspace entry vanished while scanning: %s", bytesRepr(relative))
		}
	}
	if !before.Mode().IsRegular() {
		return 0, refuse("expected regular file has another type: %s", bytesRepr(relative))
	}
	if before.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return 0, refuse("regular file has unrepresented special mode bits: %s", bytesRepr(relative))
	}
	if (before.Mode().Perm()&0o111 != 0) != (entry.mode == "100755") {
		return 0, refuse("executable flag differs: %s", bytesRepr(relative))
	}
	beforeFacts, valid := fileFacts(before)
	if !valid {
		return 0, refuse("platform lacks O_NOFOLLOW for raw regular-file comparison")
	}
	descriptor, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0, refuse("could not open expected regular file without following links: %s", bytesRepr(relative))
	}
	file := os.NewFile(uintptr(descriptor), path)
	defer file.Close()
	return compareOpenedRegular(path, relative, entry, blobs, file, beforeFacts)
}

func compareOpenedRegular(path, relative string, entry treeEntry, blobs *blobReader, file *os.File, beforeFacts regularFacts) (uint64, error) {
	opened, err := file.Stat()
	if err != nil {
		return 0, refuse("regular file changed while opening: %s", bytesRepr(relative))
	}
	openedFacts, valid := fileFacts(opened)
	if !valid || !opened.Mode().IsRegular() || openedFacts != beforeFacts {
		return 0, refuse("regular file changed while opening: %s", bytesRepr(relative))
	}
	count, err := blobs.compareFile(entry.id, file, relative)
	if err != nil {
		return 0, err
	}
	after, err := file.Stat()
	if err != nil {
		return 0, refuse("regular file changed while reading: %s", bytesRepr(relative))
	}
	afterFacts, valid := fileFacts(after)
	if !valid || afterFacts != openedFacts {
		return 0, refuse("regular file changed while reading: %s", bytesRepr(relative))
	}

	current, err := os.Lstat(path)
	if err != nil || !current.Mode().IsRegular() {
		return 0, refuse("regular file path changed while reading: %s", bytesRepr(relative))
	}
	currentFacts, valid := fileFacts(current)
	if !valid || currentFacts != afterFacts {
		return 0, refuse("regular file path changed while reading: %s", bytesRepr(relative))
	}
	return count, nil
}

func compareSymlink(path, relative string, entry treeEntry, info os.FileInfo, blobs *blobReader) (uint64, error) {
	if info == nil {
		var err error
		info, err = os.Lstat(path)
		if err != nil {
			return 0, refuse("expected symlink has another type: %s", bytesRepr(relative))
		}
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return 0, refuse("expected symlink has another type: %s", bytesRepr(relative))
	}
	target, err := os.Readlink(path)
	if err != nil {
		return 0, refuse("expected symlink has another type: %s", bytesRepr(relative))
	}
	expected, err := blobs.readBlob(entry.id)
	if err != nil {
		return 0, err
	}
	if len(expected) != len(target) || !bytes.Equal(expected, []byte(target)) {
		return 0, refuse("symlink target differs: %s", bytesRepr(relative))
	}
	if err := blobs.ctx.Err(); err != nil {
		return 0, err
	}
	return uint64(len(expected)), nil
}

func bytesRepr(value string) string {
	quote := byte('\'')
	if strings.Contains(value, "'") && !strings.Contains(value, `"`) {
		quote = '"'
	}
	var result strings.Builder
	result.WriteByte('b')
	result.WriteByte(quote)
	const hex = "0123456789abcdef"
	for index := 0; index < len(value); index++ {
		char := value[index]
		switch char {
		case '\\', quote:
			result.WriteByte('\\')
			result.WriteByte(char)
		case '\n':
			result.WriteString(`\n`)
		case '\r':
			result.WriteString(`\r`)
		case '\t':
			result.WriteString(`\t`)
		default:
			if char < 0x20 || char >= 0x7f {
				result.WriteString(`\x`)
				result.WriteByte(hex[char>>4])
				result.WriteByte(hex[char&15])
			} else {
				result.WriteByte(char)
			}
		}
	}
	result.WriteByte(quote)
	return result.String()
}
