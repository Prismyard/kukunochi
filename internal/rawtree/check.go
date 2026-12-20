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

type Options struct {
	GitDir                   string
	Commit                   string
	Workspace                string
	ExcludeRoots             []string
	AllowTrackedIgnoreExtras bool
	Environment              []string
	Workers                  int

	GitExecutable string

	SparsePaths []string
}

type Result struct {
	Entries       int
	Directories   int
	BytesCompared uint64
	Workers       int
}

type Refusal struct{ Reason string }

func (e *Refusal) Error() string      { return e.Reason }
func (e *Refusal) Diagnostic() string { return "RAW_TREE_CHECK_REFUSED: " + e.Reason }

func refuse(format string, args ...any) error {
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

func Check(ctx context.Context, options Options) (Result, error) {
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
		if !storeClosed {
			_ = store.Close()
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
	jobs, extras, seen, scanErr := inventory(options.Workspace, entries, directories, excluded, options.AllowTrackedIgnoreExtras)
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
	for path := range entries {
		if !seen[path] && sparseMaterializes(path, options.SparsePaths) {
			missing = append(missing, path)
		}
	}
	if len(missing) != 0 {
		sort.Strings(missing)
		return Result{}, refuse("expected workspace entry is missing: %s", bytesRepr(missing[0]))
	}
	if len(extras) != 0 {
		if err := reader.assertExtrasWithStore(ctx, store, entries, extras); err != nil {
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

func inventory(root string, entries map[string]treeEntry, directories, excluded map[string]bool, allowExtras bool) ([]fileJob, []string, map[string]bool, error) {
	var jobs []fileJob
	var extras []string
	seen := make(map[string]bool)
	var walk func(string) error
	walk = func(relativeDir string) error {
		names, err := readNames(filepath.Join(root, relativeDir))
		if err != nil {
			return refuse("could not enumerate workspace directory: %s", bytesRepr(relativeDir))
		}
		for _, name := range names {
			relative := name
			if relativeDir != "" {
				relative = relativeDir + "/" + name
			}
			if relativeDir == "" && excluded[name] {
				continue
			}
			info, err := os.Lstat(filepath.Join(root, relative))
			if err != nil {
				return refuse("workspace entry vanished while scanning: %s", bytesRepr(relative))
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
			entry, ok := entries[relative]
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

func readNames(path string) ([]string, error) {
	descriptor, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(descriptor), path)
	defer file.Close()
	return file.Readdirnames(-1)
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

