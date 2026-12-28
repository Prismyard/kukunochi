package bundle

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/readwork"
	"github.com/prismyard/kukunochi/internal/sysport"
)

const PortableSchema = "kukucheck.portable-tree.v1"
const DefaultPortableMaxBytes int64 = 256 << 20

var ErrPortable = errors.New("portable clean tree refused")

// ErrTrackedSourceChanged identifies an observed difference in a staged
// tracked path. An inability to read or inspect that path is a separate error.
var ErrTrackedSourceChanged = fmt.Errorf("%w: tracked source changed", ErrPortable)

func trackedPathError(name string, err error) error {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return fmt.Errorf("%w: missing path %q", ErrTrackedSourceChanged, name)
	}
	return fmt.Errorf("%w: inspect %q: %w", ErrPortable, name, err)
}

// ErrSourceBound marks a tree whose tracked bytes exceed the build's bound. It
// also matches ErrPortable; its text is the established refusal sentence.
var ErrSourceBound = errors.New("portable clean tree exceeds its source byte bound")

type sourceBoundError struct{ bound int64 }

func (e *sourceBoundError) Error() string {
	return fmt.Sprintf("%v: source exceeds %d byte bound", ErrPortable, e.bound)
}

func (e *sourceBoundError) Is(target error) bool {
	return target == ErrPortable || target == ErrSourceBound
}

type PortableTree struct {
	gitDir    string
	commit    string
	tree      string
	entries   []objectEntry
	canonical string
	digest    string
	byteCount int64
}

func (t *PortableTree) Commit() string {
	if t == nil {
		return ""
	}
	return t.commit
}

func (t *PortableTree) Tree() string {
	if t == nil {
		return ""
	}
	return t.tree
}

func (t *PortableTree) Digest() string {
	if t == nil {
		return ""
	}
	return t.digest
}

func (t *PortableTree) ByteCount() int64 {
	if t == nil {
		return 0
	}
	return t.byteCount
}

func (t *PortableTree) PathCount() int {
	if t == nil {
		return 0
	}
	return len(t.entries)
}

func (t *PortableTree) CanonicalManifest() []byte {
	if t == nil {
		return nil
	}
	return []byte(t.canonical)
}

// BuildPortable reads verified objects, never checkout bytes or Git commands.
// A zero byte bound selects DefaultPortableMaxBytes. No accepted path is omitted.
func BuildPortable(ctx context.Context, gitDir, commit string, maxBytes int64) (result *PortableTree, resultErr error) {
	if !filepath.IsAbs(gitDir) || !hexID(commit, 40) {
		return nil, fmt.Errorf("%w: absolute Git directory and full lowercase SHA-1 commit required", ErrPortable)
	}
	if maxBytes == 0 {
		maxBytes = DefaultPortableMaxBytes
	}
	if maxBytes < 0 {
		return nil, fmt.Errorf("%w: negative byte bound", ErrPortable)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	store, err := gitobject.Open(gitDir)
	if err != nil {
		return nil, fmt.Errorf("%w: local SHA-1 object store (shallow stores and alternates unsupported): %v", ErrPortable, err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			result = nil
			resultErr = errors.Join(resultErr, fmt.Errorf("%w: object store: %v", ErrPortable, err))
		}
	}()
	commitObject, err := store.Commit(ctx, commit)
	if err != nil {
		return nil, fmt.Errorf("%w: commit unavailable: %v", ErrPortable, err)
	}
	rows, err := portableEntries(ctx, store, commitObject.Tree)
	if err != nil {
		return nil, err
	}
	m := Manifest{Schema: PortableSchema, Commit: commit, Tree: commitObject.Tree, Paths: len(rows), Entries: make([]Entry, 0, len(rows))}
	boundHeader := m
	boundHeader.Bytes = maxBytes
	headerJSON, err := json.Marshal(boundHeader)
	if err != nil {
		return nil, err
	}
	manifestBytes := len(headerJSON) + 1
	links := make(map[string]string)
	type portableMeta struct {
		bytes  int64
		sha256 string
		link   string
	}
	workers := min(runtime.GOMAXPROCS(0), readwork.MaxWorkers)
	err = readwork.Each(ctx, workers, len(rows), func(ctx context.Context, i int) (portableMeta, error) {
		object, err := store.Read(ctx, rows[i].object)
		if err != nil || object.Kind != "blob" {
			return portableMeta{}, fmt.Errorf("%w: tracked blob unavailable %q: %v", ErrPortable, rows[i].Path, err)
		}
		sum := sha256.Sum256(object.Data)
		meta := portableMeta{bytes: int64(len(object.Data)), sha256: hex.EncodeToString(sum[:])}
		if rows[i].Mode == "120000" {
			meta.link = string(object.Data)
		}
		return meta, nil
	}, func(i int, meta portableMeta) error {
		if meta.bytes > maxBytes-m.Bytes {
			return &sourceBoundError{bound: maxBytes}
		}
		rows[i].Bytes = meta.bytes
		rows[i].SHA256 = meta.sha256
		if rows[i].Mode == "120000" {
			if !portableSafeLink(rows[i].Path, meta.link) {
				return fmt.Errorf("%w: unsafe symlink %q", ErrPortable, rows[i].Path)
			}
			links[rows[i].Path] = meta.link
		}
		m.Bytes += meta.bytes
		manifestBytes += 108 + len(rows[i].Path)
		if manifestBytes > MaxManifestBytes {
			return fmt.Errorf("%w: manifest byte bound", ErrPortable)
		}
		m.Entries = append(m.Entries, rows[i].Entry)
		return nil
	})
	if err != nil {
		return nil, err
	}
	for name := range links {
		if err := portableResolveLink(name, links); err != nil {
			return nil, err
		}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if len(raw) > MaxManifestBytes {
		return nil, fmt.Errorf("%w: manifest byte bound", ErrPortable)
	}
	sum := sha256.Sum256(raw)
	return &PortableTree{gitDir: gitDir, commit: commit, tree: m.Tree, entries: rows, canonical: string(raw), digest: hex.EncodeToString(sum[:]), byteCount: m.Bytes}, nil
}

// The native object reader supplies verified raw trees. Walking them here also
// catches empty directory records, which a flattened leaf listing would omit.
func portableEntries(ctx context.Context, store *gitobject.Store, tree string) ([]objectEntry, error) {
	rows := make([]objectEntry, 0)
	count := 0
	pathBytes := 0
	var walk func(string, string, int) error
	walk = func(id, prefix string, depth int) error {
		if depth > 256 {
			return fmt.Errorf("%w: tree depth bound", ErrPortable)
		}
		object, err := store.Read(ctx, id)
		if err != nil || object.Kind != "tree" {
			return fmt.Errorf("%w: tree unavailable: %v", ErrPortable, err)
		}
		if len(object.Data) == 0 && prefix != "" {
			return fmt.Errorf("%w: empty tracked directory unsupported %q", ErrPortable, strings.TrimSuffix(prefix, "/"))
		}
		raw := object.Data
		previous := ""
		names := make(map[string]bool)
		for len(raw) != 0 {
			header, rest, ok := bytes.Cut(raw, []byte{0})
			mode, name, modeOK := strings.Cut(string(header), " ")
			fullName := prefix + name
			if !ok || !modeOK || len(rest) < 20 || strings.Contains(name, "/") || !safePath(fullName) || names[name] {
				return fmt.Errorf("%w: malformed or unsafe tree path %q", ErrPortable, fullName)
			}
			names[name] = true
			key := name
			switch mode {
			case "40000":
				key += "/"
			case "100644", "100755", "120000":
			case "160000":
				return fmt.Errorf("%w: submodules/gitlinks unsupported %q", ErrPortable, prefix+name)
			default:
				return fmt.Errorf("%w: unsupported Git mode %q", ErrPortable, mode)
			}
			if previous != "" && previous >= key {
				return fmt.Errorf("%w: noncanonical tree ordering", ErrPortable)
			}
			previous = key
			count++
			pathBytes += len(fullName)
			if count > MaxPaths || pathBytes > MaxManifestBytes {
				return fmt.Errorf("%w: tree path count or byte bound", ErrPortable)
			}
			objectID := hex.EncodeToString(rest[:20])
			raw = rest[20:]
			if mode == "40000" {
				if err := walk(objectID, fullName+"/", depth+1); err != nil {
					return err
				}
			} else {
				rows = append(rows, objectEntry{Entry: Entry{Path: fullName, Mode: mode}, object: objectID})
			}
		}
		return nil
	}
	if err := walk(tree, "", 0); err != nil {
		return nil, err
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Path < rows[j].Path })
	return rows, nil
}

func portableSafeLink(name, target string) bool {
	return utf8.ValidString(target) && safeLink(name, target)
}

// Resolve components in filesystem order: a symlink before '..' must expand
// before that component is evaluated. Lexical path.Clean alone is insufficient.
func portableResolveLink(name string, links map[string]string) error {
	todo := strings.Split(path.Join(path.Dir(name), "."), "/")
	todo = append(todo, strings.Split(links[name], "/")...)
	resolved := make([]string, 0)
	expansions := 0
	for len(todo) != 0 {
		part := todo[0]
		todo = todo[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			if len(resolved) == 0 {
				return fmt.Errorf("%w: symlink chain escapes tree %q", ErrPortable, name)
			}
			resolved = resolved[:len(resolved)-1]
			continue
		}
		resolved = append(resolved, part)
		if target, ok := links[strings.Join(resolved, "/")]; ok {
			expansions++
			if expansions > 40 {
				return fmt.Errorf("%w: symlink loop or chain bound %q", ErrPortable, name)
			}
			resolved = resolved[:len(resolved)-1]
			todo = append(strings.Split(target, "/"), todo...)
		}
	}
	return nil
}

func portableBlob(ctx context.Context, store *gitobject.Store, row objectEntry) ([]byte, error) {
	object, err := store.Read(ctx, row.object)
	if err != nil || object.Kind != "blob" || int64(len(object.Data)) != row.Bytes {
		return nil, fmt.Errorf("%w: source blob differs %q: %v", ErrPortable, row.Path, err)
	}
	sum := sha256.Sum256(object.Data)
	if hex.EncodeToString(sum[:]) != row.SHA256 {
		return nil, fmt.Errorf("%w: source blob digest differs %q", ErrPortable, row.Path)
	}
	return object.Data, nil
}

// ReadFile returns the exact committed blob, not a checkout file, and never
// follows a symlink. The explicit bound also applies to zero-length files.
func (t *PortableTree) ReadFile(name string, maxBytes int64) (data []byte, resultErr error) {
	if t == nil || !safePath(name) || maxBytes < 0 {
		return nil, fmt.Errorf("%w: invalid file request", ErrPortable)
	}
	i := sort.Search(len(t.entries), func(i int) bool { return t.entries[i].Path >= name })
	if i == len(t.entries) || t.entries[i].Path != name {
		return nil, fmt.Errorf("%w: %q: %w", ErrPortable, name, os.ErrNotExist)
	}
	row := t.entries[i]
	if row.Mode == "120000" {
		return nil, fmt.Errorf("%w: file request is a symlink %q", ErrPortable, name)
	}
	if row.Bytes > maxBytes {
		return nil, fmt.Errorf("%w: file exceeds %d byte bound %q", ErrPortable, maxBytes, name)
	}
	store, err := gitobject.Open(t.gitDir)
	if err != nil {
		return nil, fmt.Errorf("%w: object store: %v", ErrPortable, err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			data = nil
			resultErr = errors.Join(resultErr, fmt.Errorf("%w: object store: %v", ErrPortable, err))
		}
	}()
	return portableBlob(context.Background(), store, row)
}

func (t *PortableTree) directories() []string {
	seen := make(map[string]bool)
	for _, row := range t.entries {
		for dir := path.Dir(row.Path); dir != "."; dir = path.Dir(dir) {
			seen[dir] = true
		}
	}
	dirs := make([]string, 0, len(seen))
	for dir := range seen {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	return dirs
}

// Stage requires a new absolute root, creates it privately, writes one verified
// blob at a time, creates links last, then independently verifies the full tree.
func (t *PortableTree) Stage(ctx context.Context, directory string) error {
	return t.StageTracked(ctx, directory, nil)
}

// StageTracked reports each newly created entry, relative to directory ("."
// for the root), before creating the next. A failing stage may be partial.
func (t *PortableTree) StageTracked(ctx context.Context, directory string, created func(string, os.FileInfo) error) (resultErr error) {
	if t == nil || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || directory == string(filepath.Separator) {
		return fmt.Errorf("%w: new absolute clean root required", ErrPortable)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	store, err := gitobject.Open(t.gitDir)
	if err != nil {
		return fmt.Errorf("%w: object store: %v", ErrPortable, err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("%w: object store: %v", ErrPortable, err))
		}
	}()
	parent, err := os.OpenRoot(filepath.Dir(directory))
	if err != nil {
		return err
	}
	defer parent.Close()
	base := filepath.Base(directory)
	if err := parent.Mkdir(base, 0700); err != nil {
		return fmt.Errorf("%w: root must be new: %v", ErrPortable, err)
	}
	r, err := parent.OpenRoot(base)
	if err != nil {
		return err
	}
	defer r.Close()
	record := func(name string, file *os.File) error {
		if created == nil {
			return nil
		}
		var info os.FileInfo
		var err error
		if file != nil {
			info, err = file.Stat()
		} else {
			info, err = r.Lstat(name)
		}
		if err != nil {
			return err
		}
		return created(name, info)
	}
	if err := record(".", nil); err != nil {
		return err
	}
	if err := portableDirectoryMode(r, ".", 0700); err != nil {
		return err
	}
	for _, dir := range t.directories() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := r.Mkdir(dir, 0755); err != nil {
			return err
		}
		if err := record(dir, nil); err != nil {
			return err
		}
		if err := portableDirectoryMode(r, dir, 0755); err != nil {
			return err
		}
	}
	type link struct{ name, target string }
	links := make([]link, 0)
	workers := min(runtime.GOMAXPROCS(0), 8)
	if created == nil {
		err = readwork.Each(ctx, workers, len(t.entries), func(ctx context.Context, i int) (string, error) {
			row := t.entries[i]
			data, err := portableBlob(ctx, store, row)
			if err != nil {
				return "", err
			}
			if row.Mode == "120000" {
				return string(data), nil
			}
			mode := os.FileMode(0644)
			if row.Mode == "100755" {
				mode = 0755
			}
			file, err := r.OpenFile(row.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, mode)
			if err != nil {
				return "", err
			}
			n, writeErr := writeAllContext(ctx, file, data)
			chmodErr := file.Chmod(mode)
			closeErr := file.Close()
			if writeErr != nil || n != row.Bytes || chmodErr != nil || closeErr != nil {
				return "", fmt.Errorf("%w: writing %q: %v", ErrPortable, row.Path, errors.Join(writeErr, chmodErr, closeErr))
			}
			return "", nil
		}, func(i int, target string) error {
			if t.entries[i].Mode == "120000" {
				links = append(links, link{t.entries[i].Path, target})
			}
			return nil
		})
		if err != nil {
			return err
		}
	} else {
		const maxPrefetchBlob = 8 << 20
		err = readwork.Each(ctx, workers, len(t.entries), func(ctx context.Context, i int) ([]byte, error) {
			row := t.entries[i]
			if row.Bytes > maxPrefetchBlob {
				return nil, nil
			}
			return portableBlob(ctx, store, row)
		}, func(i int, data []byte) error {
			row := t.entries[i]
			if data == nil {
				var readErr error
				data, readErr = portableBlob(ctx, store, row)
				if readErr != nil {
					return readErr
				}
			}
			if row.Mode == "120000" {
				links = append(links, link{row.Path, string(data)})
				return nil
			}
			mode := os.FileMode(0644)
			if row.Mode == "100755" {
				mode = 0755
			}
			file, err := r.OpenFile(row.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, mode)
			if err != nil {
				return err
			}
			if err := record(row.Path, file); err != nil {
				return errors.Join(err, file.Close())
			}
			n, writeErr := writeAllContext(ctx, file, data)
			chmodErr := file.Chmod(mode)
			closeErr := file.Close()
			if writeErr != nil || n != row.Bytes || chmodErr != nil || closeErr != nil {
				return fmt.Errorf("%w: writing %q: %v", ErrPortable, row.Path, errors.Join(writeErr, chmodErr, closeErr))
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	for _, link := range links {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := r.Symlink(link.target, link.name); err != nil {
			return err
		}
		if err := record(link.name, nil); err != nil {
			return err
		}
	}
	return t.Verify(ctx, directory)
}

func writeAllContext(ctx context.Context, file *os.File, data []byte) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if len(data) <= 256<<10 {
		n, err := file.Write(data)
		return int64(n), err
	}
	return io.Copy(file, contextBlobReader{ctx, bytes.NewReader(data)})
}

func portableDirectoryMode(r *os.Root, name string, mode os.FileMode) error {
	file, err := r.OpenFile(name, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	chmodErr := file.Chmod(mode)
	return errors.Join(chmodErr, file.Close())
}

func portableSameFile(a, b os.FileInfo) bool {
	x, ok := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	return ok && ok2 && x.Dev == y.Dev && x.Ino == y.Ino && x.Mode == y.Mode && x.Size == y.Size && sysport.Mtim(x) == sysport.Mtim(y) && sysport.Ctim(x) == sysport.Ctim(y)
}

// Verify compares every leaf, implicit directory, mode, and byte, refusing extra
// paths (including empty directories) and unsafe or changed symlink chains.
func (t *PortableTree) Verify(ctx context.Context, directory string) error {
	return t.verify(ctx, directory, false)
}

// VerifyTracked permits untracked check outputs but still verifies every
// committed byte, type, mode, physical parent directory, and symlink chain.
func (t *PortableTree) VerifyTracked(ctx context.Context, directory string) error {
	return t.verify(ctx, directory, true)
}

func (t *PortableTree) verify(ctx context.Context, directory string, trackedOnly bool) error {
	if t == nil || !filepath.IsAbs(directory) {
		return fmt.Errorf("%w: absolute tree root required", ErrPortable)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	sameDirectory := portableSameFile
	if trackedOnly {

		sameDirectory = func(a, b os.FileInfo) bool {
			return os.SameFile(a, b) && a.Mode() == b.Mode()
		}
	}
	before, err := os.Lstat(directory)
	if err != nil {
		return trackedPathError(directory, err)
	}
	if !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: physical tree root required", ErrTrackedSourceChanged)
	}
	r, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer r.Close()
	opened, err := r.Stat(".")
	if err != nil {
		return err
	}
	if !sameDirectory(before, opened) {
		return fmt.Errorf("%w: tree root changed while opening", ErrTrackedSourceChanged)
	}
	directoryNames := append([]string{"."}, t.directories()...)
	dirs := map[string]bool{".": true}
	for _, dir := range directoryNames {
		dirs[dir] = true
	}
	observedDirs := make(map[string]os.FileInfo)
	actual := make([]string, 0, len(t.entries))
	observeDirectory := func(name string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := r.Lstat(name)
		if err != nil {
			return trackedPathError(name, err)
		}
		if !info.IsDir() || name != "." && info.Mode() != os.ModeDir|0755 {
			return fmt.Errorf("%w: directory differs %q", ErrTrackedSourceChanged, name)
		}
		observedDirs[name] = info
		return nil
	}
	if trackedOnly {
		for _, dir := range directoryNames {
			if err := observeDirectory(dir); err != nil {
				return err
			}
		}
	} else {
		err = fs.WalkDir(r.FS(), ".", func(name string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if d.IsDir() {
				if !dirs[name] {
					return fmt.Errorf("%w: unexpected directory %q", ErrPortable, name)
				}
				return observeDirectory(name)
			}
			actual = append(actual, name)
			if len(actual) > len(t.entries) {
				return fmt.Errorf("%w: extra tree path", ErrPortable)
			}
			return nil
		})
		if err != nil {
			return err
		}
		sort.Strings(actual)
		if len(actual) != len(t.entries) {
			return fmt.Errorf("%w: tree path count differs", ErrPortable)
		}
	}
	workers := min(runtime.GOMAXPROCS(0), readwork.MaxWorkers)
	err = readwork.Each(ctx, workers, len(t.entries), func(ctx context.Context, i int) (struct{}, error) {
		row := t.entries[i]
		if err := ctx.Err(); err != nil {
			return struct{}{}, err
		}
		if !trackedOnly && actual[i] != row.Path {
			return struct{}{}, fmt.Errorf("%w: tree path set differs", ErrPortable)
		}
		info, err := r.Lstat(row.Path)
		if err != nil {
			return struct{}{}, trackedPathError(row.Path, err)
		}
		if info.Size() != row.Bytes {
			return struct{}{}, fmt.Errorf("%w: tree entry size differs %q", ErrTrackedSourceChanged, row.Path)
		}
		sum := sha256.New()
		var n int64
		if row.Mode == "120000" {
			if info.Mode() != os.ModeSymlink|0777 {
				return struct{}{}, fmt.Errorf("%w: symlink type differs %q", ErrTrackedSourceChanged, row.Path)
			}
			target, err := r.Readlink(row.Path)
			if err != nil {
				return struct{}{}, trackedPathError(row.Path, err)
			}
			if !portableSafeLink(row.Path, target) {
				return struct{}{}, fmt.Errorf("%w: unsafe symlink %q", ErrTrackedSourceChanged, row.Path)
			}
			resolved, resolveErr := r.OpenFile(row.Path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
			if resolved != nil {
				if err := resolved.Close(); err != nil {
					return struct{}{}, err
				}
			}
			if resolveErr != nil && !errors.Is(resolveErr, os.ErrNotExist) && !errors.Is(resolveErr, syscall.ENOTDIR) {
				return struct{}{}, fmt.Errorf("%w: symlink chain refused %q: %v", ErrPortable, row.Path, resolveErr)
			}
			_, _ = sum.Write([]byte(target))
			n = int64(len(target))
		} else {
			mode := os.FileMode(0644)
			if row.Mode == "100755" {
				mode = 0755
			}
			if info.Mode() != mode {
				return struct{}{}, fmt.Errorf("%w: file mode differs %q", ErrTrackedSourceChanged, row.Path)
			}
			file, err := r.OpenFile(row.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				return struct{}{}, err
			}
			opened, statErr := file.Stat()
			if statErr != nil {
				return struct{}{}, errors.Join(statErr, file.Close())
			}
			if !portableSameFile(info, opened) {
				_ = file.Close()
				return struct{}{}, fmt.Errorf("%w: file changed while opening %q", ErrTrackedSourceChanged, row.Path)
			}
			var copyBuf [32 << 10]byte
			n, err = io.CopyBuffer(sum, contextBlobReader{ctx, io.LimitReader(file, row.Bytes+1)}, copyBuf[:])
			after, statErr := file.Stat()
			closeErr := file.Close()
			if err := errors.Join(err, statErr, closeErr); err != nil {
				return struct{}{}, err
			}
			if !portableSameFile(info, after) {
				return struct{}{}, fmt.Errorf("%w: file changed while reading %q", ErrTrackedSourceChanged, row.Path)
			}
		}
		after, err := r.Lstat(row.Path)
		if err != nil {
			return struct{}{}, trackedPathError(row.Path, err)
		}
		if !portableSameFile(info, after) || n != row.Bytes || hex.EncodeToString(sum.Sum(nil)) != row.SHA256 {
			return struct{}{}, fmt.Errorf("%w: tree content differs %q", ErrTrackedSourceChanged, row.Path)
		}
		return struct{}{}, nil
	}, func(_ int, _ struct{}) error { return nil })
	if err != nil {
		return err
	}
	for name, info := range observedDirs {
		after, err := r.Lstat(name)
		if err != nil {
			return trackedPathError(name, err)
		}
		if !sameDirectory(info, after) {
			return fmt.Errorf("%w: directory changed while verifying %q", ErrTrackedSourceChanged, name)
		}
	}
	named, err := os.Lstat(directory)
	if err != nil {
		return trackedPathError(directory, err)
	}
	if !sameDirectory(opened, named) {
		return fmt.Errorf("%w: tree root changed while verifying", ErrTrackedSourceChanged)
	}
	return ctx.Err()
}

// WriteArchive emits a deterministic PAX tar stream of t's committed blobs matching
// the exact member format that ExtractPortableForRunner verifies against
// t.CanonicalManifest().
func (t *PortableTree) WriteArchive(ctx context.Context, w io.Writer) (resultErr error) {
	if t == nil {
		return fmt.Errorf("%w: nil portable tree", ErrPortable)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	store, err := gitobject.Open(t.gitDir)
	if err != nil {
		return fmt.Errorf("%w: object store: %v", ErrPortable, err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("%w: object store: %v", ErrPortable, err))
		}
	}()
	tw := tar.NewWriter(w)
	const maxPrefetchBlob = 8 << 20
	workers := min(runtime.GOMAXPROCS(0), readwork.MaxWorkers)
	err = readwork.Each(ctx, workers, len(t.entries), func(ctx context.Context, i int) ([]byte, error) {
		if t.entries[i].Bytes > maxPrefetchBlob {
			return nil, nil
		}
		return portableBlob(ctx, store, t.entries[i])
	}, func(i int, data []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		r := t.entries[i]
		if data == nil {
			var rerr error
			data, rerr = portableBlob(ctx, store, r)
			if rerr != nil {
				return rerr
			}
		}
		h := &tar.Header{
			Name:     r.Path,
			Mode:     0644,
			Size:     r.Bytes,
			Typeflag: tar.TypeReg,
			ModTime:  time.Unix(0, 0),
			Format:   tar.FormatPAX,
		}
		if r.Mode == "100755" {
			h.Mode = 0755
		}
		if r.Mode == "120000" {
			h.Mode = 0777
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		n, err := tw.Write(data)
		if err != nil || int64(n) != r.Bytes {
			return fmt.Errorf("%w: incomplete portable blob %q: %v", ErrPortable, r.Path, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return tw.Close()
}

// DecodePortableManifest validates and decodes a canonical PortableTree manifest.
func DecodePortableManifest(canonical []byte) (Manifest, error) {
	var m Manifest
	if len(canonical) == 0 || len(canonical) > MaxManifestBytes {
		return m, fmt.Errorf("%w: portable manifest size out of bounds", ErrPortable)
	}
	dec := json.NewDecoder(bytes.NewReader(canonical))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("%w: decode portable manifest: %v", ErrPortable, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Manifest{}, fmt.Errorf("%w: portable manifest trailing data", ErrPortable)
	}
	if m.Schema != PortableSchema || !hexID(m.Commit, 40) || !hexID(m.Tree, 40) {
		return Manifest{}, fmt.Errorf("%w: unsupported portable manifest header", ErrPortable)
	}
	if m.Paths != len(m.Entries) || m.Paths < 0 || m.Paths > MaxPaths || m.Bytes < 0 {
		return Manifest{}, fmt.Errorf("%w: portable manifest counts invalid", ErrPortable)
	}
	var total int64
	previous := ""
	for _, row := range m.Entries {
		if !safePath(row.Path) || (previous != "" && previous >= row.Path) {
			return Manifest{}, fmt.Errorf("%w: portable manifest path order or safety invalid %q", ErrPortable, row.Path)
		}
		previous = row.Path
		if row.Mode != "100644" && row.Mode != "100755" && row.Mode != "120000" {
			return Manifest{}, fmt.Errorf("%w: portable manifest unsupported mode %q", ErrPortable, row.Mode)
		}
		if row.Bytes < 0 || !hexID(row.SHA256, 64) {
			return Manifest{}, fmt.Errorf("%w: portable manifest entry invalid %q", ErrPortable, row.Path)
		}
		total += row.Bytes
	}
	if total != m.Bytes {
		return Manifest{}, fmt.Errorf("%w: portable manifest byte sum mismatch", ErrPortable)
	}
	reencoded, err := json.Marshal(m)
	if err != nil {
		return Manifest{}, err
	}
	if !bytes.Equal(append(reencoded, '\n'), canonical) {
		return Manifest{}, fmt.Errorf("%w: portable manifest is not canonical", ErrPortable)
	}
	return m, nil
}

// ExtractPortableForRunner extracts a PortableTree tar stream into a new
// receiver directory, verifying every archive member against canonical.
func ExtractPortableForRunner(ctx context.Context, input io.Reader, directory string, canonical []byte) error {
	m, err := DecodePortableManifest(canonical)
	if err != nil {
		return err
	}
	if err := os.Mkdir(directory, 0700); err != nil {
		return fmt.Errorf("%w: receiver root must be new: %v", ErrPortable, err)
	}
	r, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer r.Close()
	return extractRunnerArchive(ctx, input, r, m)
}

// VerifyManifestTree verifies that every tracked file, mode, symlink, and parent
// directory in directory still matches canonicalManifest (accepting both
// PortableSchema and bundle Schema), while permitting untracked check outputs.
func VerifyManifestTree(ctx context.Context, directory string, canonicalManifest []byte) error {
	m, err := DecodePortableManifest(canonicalManifest)
	if err != nil {
		var berr error
		m, berr = DecodeManifest(canonicalManifest)
		if berr != nil {
			return err
		}
	}
	entries := make([]objectEntry, len(m.Entries))
	for i, row := range m.Entries {
		entries[i] = objectEntry{Entry: row}
	}
	pt := &PortableTree{
		commit:    m.Commit,
		tree:      m.Tree,
		entries:   entries,
		byteCount: m.Bytes,
	}
	return pt.verify(ctx, directory, true)
}
