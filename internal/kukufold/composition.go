// Package kukufold prepares foreground fold inputs without moving protected
// lines. Composition is not admission, integration proof or a lifecycle record.
package kukufold

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/procview"
	"github.com/prismyard/kukunochi/internal/readwork"
	"github.com/prismyard/kukunochi/internal/state"
)

var (
	ErrComposition = errors.New("BOUGH_COMPOSITION_REFUSED")
	ErrConflict    = errors.New("BOUGH_COMPOSITION_CONFLICT")
	ErrClosed      = errors.New("bough composition is closed")
)

const defaultCommitLimit = 4096
const maxCommitLimit = 65536

// ComposeRequest names already captured immutable commits in a local colocated
// object store. The caller must separately verify the formation, epoch base,
// scopes, conflict/mutable-workspace census, profile and protected-line history.
// No request here can authorize a protected effect. ScratchRoot must already
// exist, be private, and be physically disjoint from Repository.
type ComposeRequest struct {
	Repository   string
	ScratchRoot  string
	scratchOwner *foldScratch
	Base         string
	Main         string
	Bough        string
	MaxBytes     int64
	MaxCommits   int
}

// Composition owns one disposable object directory containing the final tree
// and candidate commit, without refs, configuration, alternates or a checkout.
// It is ephemeral input for checks; it is not a durable fold/store record.
type Composition struct {
	mu         sync.RWMutex
	name       string
	identity   os.FileInfo
	gitDir     string
	base       string
	main       string
	bough      string
	portable   *bundle.PortableTree
	maxBytes   int64
	noChange   bool
	closed     bool
	closeError error
	roots      *compositionRoots
}

func (c *Composition) Base() string  { return c.base }
func (c *Composition) Main() string  { return c.main }
func (c *Composition) Bough() string { return c.bough }
func (c *Composition) Candidate() string {
	return c.portable.Commit()
}
func (c *Composition) Tree() string { return c.portable.Tree() }
func (c *Composition) GitDirectory() string {
	return c.gitDir
}
func (c *Composition) Portable() *bundle.PortableTree { return c.portable }

// NoTreeChange means only that the composed content equals captured main.
// Even identical content on unrelated branches is not proof of an earlier
// governed landing, a completed fold, or permission to skip a lifecycle phase.
func (c *Composition) NoTreeChange() bool { return c.noChange }

// Verify re-reads the complete private candidate after checks. A check runner
// must also verify its staged working tree. The result is still not admission.
func (c *Composition) Verify(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("%w: context required", ErrComposition)
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed {
		return ErrClosed
	}
	if err := c.roots.recheck(); err != nil {
		return errors.Join(ErrComposition, err)
	}
	info, err := c.roots.dirs[1].Lstat(c.name)
	if err != nil || !os.SameFile(info, c.identity) {
		return fmt.Errorf("%w: private object directory changed", ErrComposition)
	}
	current, err := bundle.BuildPortable(ctx, c.gitDir, c.Candidate(), c.maxBytes)
	if err != nil {
		return errors.Join(ErrComposition, err)
	}
	if current.Digest() != c.portable.Digest() {
		return fmt.Errorf("%w: private candidate differs", ErrComposition)
	}
	if err := c.roots.recheck(); err != nil {
		return errors.Join(ErrComposition, err)
	}
	return nil
}

// Close releases handles and deliberately RETAINS scratch. A pathname identity
// precheck cannot make a later RemoveAll safe against substitution. Cleanup is
// left to the enclosing owned-world lifecycle; this function never deletes a
// directory, including on an error path. It is idempotent.
func (c *Composition) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return c.closeError
	}
	c.closed = true
	info, err := c.roots.dirs[1].Lstat(c.name)
	if err == nil && !os.SameFile(info, c.identity) {
		err = errors.New("private composition directory replaced; scratch retained")
	} else if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	c.closeError = errors.Join(err, c.roots.close())
	return c.closeError
}

// Compose performs a conservative three-way merge of exact Git entries. Equal
// entries include mode, type and blob identity; delete/modify and file/directory
// conflicts refuse. It does not attempt text conflict resolution. Exclusive
// public Bough scopes make supported main/Bough changes disjoint, but that
// reservation gate belongs to the caller, not this content-only helper.
//
// The implementation invokes no program and writes only its private scratch
// directory. It never imports objects into Repository or promotes a bookmark.
func Compose(ctx context.Context, request ComposeRequest) (result *Composition, err error) {
	if owner := request.scratchOwner; owner != nil {
		owner.mu.Lock()
		defer owner.mu.Unlock()
		if owner.closed || owner.Path() != request.ScratchRoot {
			return nil, ErrClosed
		}
	}
	if ctx == nil {
		return nil, fmt.Errorf("%w: context required", ErrComposition)
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if request.MaxCommits == 0 {
		request.MaxCommits = defaultCommitLimit
	}
	if request.MaxBytes == 0 {
		request.MaxBytes = bundle.DefaultPortableMaxBytes
	}
	if !objectIDValid(request.Base) || !objectIDValid(request.Main) || !objectIDValid(request.Bough) || request.MaxBytes < 0 || request.MaxBytes > bundle.DefaultPortableMaxBytes || request.MaxCommits < 1 || request.MaxCommits > maxCommitLimit {
		return nil, fmt.Errorf("%w: exact commits and positive bounds required", ErrComposition)
	}
	roots, err := openCompositionRoots(request.Repository, request.ScratchRoot)
	if err != nil {
		return nil, errors.Join(ErrComposition, err)
	}
	defer func() {
		if roots != nil {
			err = errors.Join(err, roots.close())
		}
	}()
	gitDir := filepath.Join(request.Repository, ".git")

	for _, id := range []string{request.Base, request.Main, request.Bough} {
		if _, err = bundle.BuildPortable(ctx, gitDir, id, request.MaxBytes); err != nil {
			return nil, errors.Join(ErrComposition, err)
		}
	}
	source, err := gitobject.Open(gitDir)
	if err != nil {
		return nil, errors.Join(ErrComposition, err)
	}
	defer func() {
		err = errors.Join(err, source.Close())
		if err != nil && result != nil {
			err = errors.Join(err, result.Close())
			result = nil
		}
	}()
	for _, head := range []string{request.Main, request.Bough} {
		if err = proveAncestor(ctx, source, request.Base, head, request.MaxCommits); err != nil {
			return nil, errors.Join(ErrComposition, err)
		}
	}
	inputs := make([][]gitobject.Entry, 0, 3)
	mainTree := ""
	for _, id := range []string{request.Base, request.Main, request.Bough} {
		commit, readErr := source.Commit(ctx, id)
		if readErr != nil {
			return nil, errors.Join(ErrComposition, readErr)
		}
		if id == request.Main {
			mainTree = commit.Tree
		}
		entries, readErr := source.Entries(ctx, commit.Tree)
		if readErr != nil {
			return nil, errors.Join(ErrComposition, readErr)
		}
		inputs = append(inputs, entries)
	}
	entries, err := mergeEntries(ctx, inputs[0], inputs[1], inputs[2])
	if err != nil {
		return nil, err
	}
	prepared, world, err := newComposition(request, roots)
	if err != nil {
		return nil, errors.Join(ErrComposition, err)
	}
	roots = nil
	defer func() {
		err = errors.Join(err, world.Close())
		if err != nil {
			err = errors.Join(err, prepared.Close())
			result = nil
		}
	}()
	writer := objectWriter{root: world, seen: make(map[string]bool), owner: request.scratchOwner}
	uniqueBlobs := make([]string, 0, len(entries))
	queuedBlobs := make(map[string]bool, len(entries))
	for _, entry := range entries {
		if !queuedBlobs[entry.ID] {
			queuedBlobs[entry.ID] = true
			uniqueBlobs = append(uniqueBlobs, entry.ID)
		}
	}
	type encodedObject struct {
		id         string
		compressed []byte
	}
	workers := min(runtime.GOMAXPROCS(0), 8)
	err = readwork.Each(ctx, workers, len(uniqueBlobs), func(ctx context.Context, i int) (encodedObject, error) {
		blob, readErr := source.Read(ctx, uniqueBlobs[i])
		if readErr != nil || blob.Kind != "blob" {
			return encodedObject{}, errors.Join(ErrComposition, errors.New("composed blob unavailable"), readErr)
		}
		id, compressed, compErr := encodeLooseObject("blob", blob.Data)
		if compErr != nil {
			return encodedObject{}, compErr
		}
		return encodedObject{id: id, compressed: compressed}, nil
	}, func(_ int, encoded encodedObject) error {
		return writer.putEncoded(encoded.id, encoded.compressed)
	})
	if err != nil {
		return nil, err
	}
	tree, err := writeTree(ctx, &writer, entries)
	if err != nil {
		return nil, err
	}
	prepared.noChange = tree == mainTree
	var commitData []byte
	if prepared.noChange {
		object, readErr := source.Read(ctx, request.Main)
		if readErr != nil {
			return nil, readErr
		}
		commitData = object.Data
	} else {

		commitData = []byte("tree " + tree + "\nparent " + request.Main + "\nparent " + request.Bough +
			"\nauthor Kuku <composition@kuku.invalid> 0 +0000\ncommitter Kuku <composition@kuku.invalid> 0 +0000\n\nBough fold composition\n\nbase " + request.Base + "\n")
	}
	candidate, err := writer.put("commit", commitData)
	if err != nil {
		return nil, err
	}
	prepared.portable, err = bundle.BuildPortable(ctx, prepared.gitDir, candidate, request.MaxBytes)
	if err != nil {
		return nil, errors.Join(ErrComposition, err)
	}
	if err = prepared.Verify(ctx); err != nil {
		return nil, err
	}
	return prepared, nil
}

func objectIDValid(id string) bool {
	return len(id) == 40 && strings.Trim(id, "0123456789abcdef") == ""
}

type compositionRoots struct {
	dirs     [2]*os.Root
	mountSHA string
}

func (r *compositionRoots) close() (err error) {
	for _, dir := range r.dirs {
		if dir != nil {
			err = errors.Join(err, dir.Close())
		}
	}
	return err
}

func (r *compositionRoots) recheck() (err error) {
	current, err := openCompositionRoots(r.dirs[0].Name(), r.dirs[1].Name())
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, current.close()) }()
	for i, dir := range r.dirs {
		pinned, a := dir.Stat(".")
		named, b := current.dirs[i].Stat(".")
		if a != nil || b != nil || !os.SameFile(pinned, named) {
			return errors.Join(errors.New("composition root directory changed"), a, b)
		}
	}
	if r.mountSHA != current.mountSHA {
		return errors.New("repository or scratch mount topology changed during composition")
	}
	return nil
}

func openCompositionRoots(repository, scratch string) (_ *compositionRoots, err error) {
	r := new(compositionRoots)
	defer func() {
		if err != nil {
			err = errors.Join(err, r.close())
		}
	}()
	var identities [2]os.FileInfo
	for i, name := range []string{repository, scratch} {
		if !filepath.IsAbs(name) || filepath.Clean(name) != name || name == "/" {
			return nil, errors.New("physical absolute repository and scratch directories required")
		}
		held, info, err := state.OpenReadRoot(name)
		if err != nil {
			return nil, errors.Join(errors.New("composition directory unavailable"), err)
		}
		r.dirs[i], identities[i] = held, info
		if name == scratch {
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0077 != 0 {
				return nil, errors.New("scratch directory must be private and owned by this user")
			}
		}
	}
	if repository == scratch || strings.HasPrefix(scratch, repository+string(os.PathSeparator)) || strings.HasPrefix(repository, scratch+string(os.PathSeparator)) {
		return nil, errors.New("scratch must be disjoint from the entire source repository")
	}
	if os.SameFile(identities[0], identities[1]) {
		return nil, errors.New("source and scratch are physical aliases")
	}
	raw, err := compositionMountInfo()
	if err != nil {
		return nil, err
	}
	var devices [2]uint64
	for i, info := range identities {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil, errors.New("physical directory device unavailable")
		}
		devices[i] = uint64(stat.Dev)
	}
	r.mountSHA, err = compositionMountDigest(raw, repository, scratch, devices)
	if err != nil {
		return nil, err
	}
	return r, nil
}

func compositionMountDigest(raw []byte, repository, scratch string, devices [2]uint64) (string, error) {
	mounts, err := procview.ParseMountInfo(raw)
	if err != nil {
		return "", err
	}
	for n, name := range []string{repository, scratch} {
		mount, err := effectiveCompositionMount(mounts, name)
		if err != nil {
			return "", err
		}
		major, minor := procview.LinuxDevicePair(devices[n])
		if mount.Major != major || mount.Minor != minor {
			return "", errors.New("physical directory and mount observation disagree")
		}
	}
	if err := compositionMountsDisjoint(mounts, repository, scratch); err != nil {
		return "", err
	}

	lines := bytes.Split(bytes.TrimSuffix(raw, []byte{'\n'}), []byte{'\n'})
	if len(lines) != len(mounts) {
		return "", errors.New("incomplete composition mount observation")
	}
	selected := make([]int, 0)
	points := map[string]bool{}
	for i, m := range mounts {
		if !compositionWithin(repository, m.Point) && !compositionWithin(m.Point, repository) && !compositionWithin(scratch, m.Point) && !compositionWithin(m.Point, scratch) {
			continue
		}
		if points[m.Point] {
			return "", errors.New("ambiguous stacked composition mount")
		}
		points[m.Point] = true
		selected = append(selected, i)
	}
	sort.Slice(selected, func(i, j int) bool { return mounts[selected[i]].ID < mounts[selected[j]].ID })
	var rows bytes.Buffer
	for _, i := range selected {
		rows.Write(lines[i])
		rows.WriteByte('\n')
	}
	return state.Digest(rows.Bytes()), nil
}

func compositionMountInfo() ([]byte, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	return raw, errors.Join(readErr, f.Close())
}

func compositionWithin(path, prefix string) bool {
	return prefix == "/" || path == prefix || strings.HasPrefix(path, prefix+"/")
}
func effectiveCompositionMount(mounts []procview.Mount, path string) (procview.Mount, error) {
	var selected procview.Mount
	for _, m := range mounts {
		if compositionWithin(path, m.Point) && len(m.Point) >= len(selected.Point) {
			if m.Point == selected.Point {
				return procview.Mount{}, errors.New("ambiguous stacked mount point")
			}
			selected = m
		}
	}
	if selected.ID == 0 {
		return selected, errors.New("containing mount is unverified")
	}
	return selected, nil
}

// Compare filesystem coordinates, including nested mounts, rather than lexical
// mount-point names. This catches observed same-device bind aliases without a
// repository scan. It is a bracketed topology observation, not containment
// against a concurrent privileged mount change or a malicious same-UID process.
func compositionMountsDisjoint(mounts []procview.Mount, repository, scratch string) error {
	type region struct {
		major, minor uint64
		root         string
	}
	regions := func(path string) ([]region, error) {
		containing, err := effectiveCompositionMount(mounts, path)
		if err != nil {
			return nil, err
		}
		relative, err := filepath.Rel(containing.Point, path)
		if err != nil {
			return nil, err
		}
		result := []region{{containing.Major, containing.Minor, filepath.Join(containing.Root, relative)}}
		for _, mount := range mounts {
			if (compositionWithin(path, mount.Point) || compositionWithin(mount.Point, path)) && (mount.Type == "fuse" || mount.Type == "fuseblk" || strings.HasPrefix(mount.Type, "fuse.")) {
				return nil, errors.New("FUSE intersects composition custody")
			}
			if mount.Point != path && compositionWithin(mount.Point, path) {
				result = append(result, region{mount.Major, mount.Minor, mount.Root})
				if len(result) > 256 {
					return nil, errors.New("composition mount region bound exceeded")
				}
			}
		}
		return result, nil
	}
	left, err := regions(repository)
	if err != nil {
		return err
	}
	right, err := regions(scratch)
	if err != nil {
		return err
	}
	for _, a := range left {
		for _, b := range right {
			if a.major == b.major && a.minor == b.minor && (compositionWithin(a.root, b.root) || compositionWithin(b.root, a.root)) {
				return errors.New("source and scratch overlap through observed mount aliases")
			}
		}
	}
	return nil
}

func proveAncestor(ctx context.Context, source *gitobject.Store, base, head string, limit int) error {
	queue := []string{head}
	seen := map[string]bool{head: true}
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		id := queue[0]
		queue = queue[1:]
		if id == base {
			return nil
		}
		commit, err := source.Commit(ctx, id)
		if err != nil {
			return err
		}

		for _, parent := range commit.Parents {
			if parent == base {
				return nil
			}
		}
		for _, parent := range commit.Parents {
			if !seen[parent] {
				if len(seen) >= limit {
					return errors.New("base ancestry exceeds its proof bound")
				}
				seen[parent] = true
				queue = append(queue, parent)
			}
		}
	}
	return errors.New("captured base is not an ancestor of both inputs")
}

func mergeEntries(ctx context.Context, base, main, bough []gitobject.Entry) ([]gitobject.Entry, error) {
	maps := [3]map[string]gitobject.Entry{}
	names := make(map[string]bool)
	for i, rows := range [][]gitobject.Entry{base, main, bough} {
		maps[i] = make(map[string]gitobject.Entry, len(rows))
		for _, row := range rows {
			maps[i][row.Path], names[row.Path] = row, true
		}
	}
	paths := make([]string, 0, len(names))
	for name := range names {
		paths = append(paths, name)
	}
	sort.Strings(paths)
	merged := make(map[string]gitobject.Entry)
	conflicts := []string{}
	for _, name := range paths {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ancestor, left, right := maps[0][name], maps[1][name], maps[2][name]
		var selected gitobject.Entry
		switch {
		case left == right:
			selected = left
		case left == ancestor:
			selected = right
		case right == ancestor:
			selected = left
		default:
			conflicts = append(conflicts, name)
		}
		if selected.Path != "" {
			merged[name] = selected
		}
	}
	if len(conflicts) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrConflict, strings.Join(conflicts, ", "))
	}
	result := make([]gitobject.Entry, 0, len(merged))
	for _, name := range paths {
		entry, exists := merged[name]
		if !exists {
			continue
		}
		for parent := filepath.ToSlash(filepath.Dir(name)); parent != "."; parent = filepath.ToSlash(filepath.Dir(parent)) {
			if _, exists := merged[parent]; exists {
				return nil, fmt.Errorf("%w: file/directory collision at %s and %s", ErrConflict, parent, name)
			}
		}
		result = append(result, entry)
	}
	return result, nil
}

func newComposition(request ComposeRequest, roots *compositionRoots) (*Composition, *os.Root, error) {
	if err := roots.recheck(); err != nil {
		return nil, nil, err
	}
	parent := roots.dirs[1]
	if owner := request.scratchOwner; owner != nil {
		if !owner.Bound(parent) {
			return nil, nil, errors.New("scratch root replaced")
		}
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, nil, err
	}
	name := "kuku-compose-" + hex.EncodeToString(nonce[:])
	if err := parent.Mkdir(name, 0700); err != nil {
		return nil, nil, err
	}
	world, err := parent.OpenRoot(name)
	if err != nil {
		return nil, nil, err
	}
	info, err := parent.Lstat(name)
	if err != nil {
		return nil, nil, errors.Join(err, world.Close())
	}
	opened, err := world.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		return nil, nil, errors.Join(errors.New("private directory changed while opening"), err, world.Close())
	}
	if request.scratchOwner != nil {
		if err = request.scratchOwner.Claim(parent, name, world); err != nil {
			return nil, nil, errors.Join(err, world.Close())
		}
	}
	if err = world.Mkdir("objects", 0700); err != nil {
		return nil, nil, errors.Join(err, world.Close())
	}
	if err = request.scratchOwner.record(world, "objects", nil); err != nil {
		return nil, nil, errors.Join(err, world.Close())
	}
	if err = roots.recheck(); err != nil {
		return nil, nil, errors.Join(err, world.Close())
	}
	return &Composition{name: name, identity: info, gitDir: filepath.Join(request.ScratchRoot, name), base: request.Base, main: request.Main, bough: request.Bough, maxBytes: request.MaxBytes, roots: roots}, world, nil
}

var foldZlibWriterPool sync.Pool

func encodeLooseObject(kind string, data []byte) (string, []byte, error) {
	var hdrBuf [64]byte
	header := append(hdrBuf[:0], kind...)
	header = append(header, ' ')
	header = strconv.AppendInt(header, int64(len(data)), 10)
	header = append(header, 0)
	hash := sha1.New()
	_, _ = hash.Write(header)
	_, _ = hash.Write(data)
	var sum [20]byte
	id := hex.EncodeToString(hash.Sum(sum[:0]))
	var out bytes.Buffer
	zw, _ := foldZlibWriterPool.Get().(*zlib.Writer)
	if zw == nil {
		var err error
		zw, err = zlib.NewWriterLevel(&out, zlib.BestSpeed)
		if err != nil {
			return "", nil, err
		}
	} else {
		zw.Reset(&out)
	}
	_, headerErr := zw.Write(header)
	_, dataErr := zw.Write(data)
	closeErr := zw.Close()
	if headerErr == nil && dataErr == nil && closeErr == nil {
		zw.Reset(io.Discard)
		foldZlibWriterPool.Put(zw)
	}
	if err := errors.Join(headerErr, dataErr, closeErr); err != nil {
		return "", nil, err
	}
	return id, out.Bytes(), nil
}

type objectWriter struct {
	root  *os.Root
	seen  map[string]bool
	owner *foldScratch
	bw    *bufio.Writer
	zw    *zlib.Writer
}

func (w *objectWriter) putEncoded(id string, compressed []byte) error {
	if w.seen[id] {
		return nil
	}
	if err := w.root.Mkdir("objects/"+id[:2], 0700); err == nil {
		if err = w.owner.record(w.root, "objects/"+id[:2], nil); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}
	path := "objects/" + id[:2] + "/" + id[2:]
	file, err := w.root.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(compressed)
	err = errors.Join(writeErr, w.owner.record(w.root, path, file), file.Close())
	if err != nil {
		return err
	}
	w.seen[id] = true
	return nil
}

func (w *objectWriter) put(kind string, data []byte) (string, error) {
	var hdrBuf [64]byte
	header := append(hdrBuf[:0], kind...)
	header = append(header, ' ')
	header = strconv.AppendInt(header, int64(len(data)), 10)
	header = append(header, 0)
	hash := sha1.New()
	_, _ = hash.Write(header)
	_, _ = hash.Write(data)
	var sum [20]byte
	id := hex.EncodeToString(hash.Sum(sum[:0]))
	if w.seen[id] {
		return id, nil
	}
	if err := w.root.Mkdir("objects/"+id[:2], 0700); err == nil {
		if err = w.owner.record(w.root, "objects/"+id[:2], nil); err != nil {
			return "", err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return "", err
	}
	path := "objects/" + id[:2] + "/" + id[2:]
	file, err := w.root.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	if w.bw == nil {
		w.bw = bufio.NewWriterSize(file, 32<<10)
	} else {
		w.bw.Reset(file)
	}
	if w.zw == nil {
		w.zw, err = zlib.NewWriterLevel(w.bw, zlib.BestSpeed)
		if err != nil {
			_ = file.Close()
			return "", err
		}
	} else {
		w.zw.Reset(w.bw)
	}
	_, headerErr := w.zw.Write(header)
	_, dataErr := w.zw.Write(data)
	err = errors.Join(headerErr, dataErr, w.zw.Close(), w.bw.Flush(), w.owner.record(w.root, path, file), file.Close())
	if err != nil {
		return "", err
	}
	w.seen[id] = true
	return id, nil
}

func writeTree(ctx context.Context, writer *objectWriter, entries []gitobject.Entry) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	type treeEntry struct{ name, mode, id string }
	rows := []treeEntry{}
	children := make(map[string][]gitobject.Entry)
	for _, entry := range entries {
		name, rest, nested := strings.Cut(entry.Path, "/")
		if nested {
			entry.Path = rest
			children[name] = append(children[name], entry)
		} else {
			rows = append(rows, treeEntry{name, entry.Mode, entry.ID})
		}
	}
	for name, entries := range children {
		id, err := writeTree(ctx, writer, entries)
		if err != nil {
			return "", err
		}
		rows = append(rows, treeEntry{name, "40000", id})
	}
	key := func(row treeEntry) string {
		if row.mode == "40000" {
			return row.name + "/"
		}
		return row.name
	}
	sort.Slice(rows, func(i, j int) bool { return key(rows[i]) < key(rows[j]) })
	var raw bytes.Buffer
	for _, row := range rows {
		id, err := hex.DecodeString(row.id)
		if err != nil || len(id) != 20 {
			return "", errors.Join(ErrComposition, errors.New("invalid composed object ID"), err)
		}
		_, _ = fmt.Fprintf(&raw, "%s %s\x00", row.mode, row.name)
		_, _ = raw.Write(id)
	}
	return writer.put("tree", raw.Bytes())
}
