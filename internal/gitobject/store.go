// Package gitobject reads local Git-format objects without invoking a program,
// consulting configuration, following alternates, or acquiring mutation locks.
package gitobject

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"container/list"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/prismyard/kukunochi/internal/sysport"
)

const maxObject = 512 << 20
const maxIndex = 256 << 20

type Object struct {
	Kind       string
	Data       []byte
	deltaDepth int
}
type Commit struct {
	Tree    string
	Parents []string
}
type Entry struct{ Path, Mode, Kind, ID string }
type packIndex struct {
	name     string
	fanout   [256]uint32
	ids      []byte
	offsets  []uint64
	checksum []byte
}
type heldPack struct {
	file *os.File
	info os.FileInfo
}
type Store struct {
	root     *os.Root
	packs    []packIndex
	mu       sync.RWMutex
	packMu   sync.Mutex
	held     map[string]*heldPack
	closed   bool
	closeErr error
}

// The limits count resident payload bytes, not object-reading working memory or
// map/list overhead. They are process-wide, so opening concurrent Stores cannot
// multiply either allowance. Delta entries belong to one Store and are removed
// at Close; only immutable parsed indexes can be reused by another Store.
// Index eviction bounds memo ownership; live Stores can still pin their required
// index metadata. Returned objects and temporary decode/copy buffers are not
// retained cache bytes and keep the existing per-object bound.
const deltaCacheBytes = 64 << 20
const indexCacheBytes = 64 << 20

type baseKey struct {
	store  *Store
	pack   string
	offset uint64
	id     string
}
type baseEntry struct {
	key    baseKey
	object Object
}

var deltaBases = struct {
	sync.Mutex
	bytes   int
	lru     list.List
	entries map[baseKey]*list.Element
}{entries: map[baseKey]*list.Element{}}

func copyObject(object Object) Object {
	object.Data = append([]byte(nil), object.Data...)
	return object
}

var zlibReaderPool sync.Pool
var bufioReaderPool sync.Pool

func cachedBase(key baseKey) (Object, bool) {
	deltaBases.Lock()
	defer deltaBases.Unlock()
	e := deltaBases.entries[key]
	if e == nil {
		return Object{}, false
	}
	deltaBases.lru.MoveToFront(e)
	return copyObject(e.Value.(baseEntry).object), true
}

func cachedBaseReadOnly(key baseKey) (Object, bool) {
	deltaBases.Lock()
	defer deltaBases.Unlock()
	e := deltaBases.entries[key]
	if e == nil {
		return Object{}, false
	}
	deltaBases.lru.MoveToFront(e)
	return e.Value.(baseEntry).object, true
}

func rememberBase(key baseKey, object Object) {
	n := len(object.Data)
	if n == 0 || n > deltaCacheBytes {
		return
	}
	deltaBases.Lock()
	defer deltaBases.Unlock()
	if e := deltaBases.entries[key]; e != nil {
		deltaBases.lru.MoveToFront(e)
		return
	}
	for deltaBases.bytes+n > deltaCacheBytes {
		e := deltaBases.lru.Back()
		entry := e.Value.(baseEntry)
		deltaBases.bytes -= len(entry.object.Data)
		delete(deltaBases.entries, entry.key)
		deltaBases.lru.Remove(e)
	}
	e := deltaBases.lru.PushFront(baseEntry{key, copyObject(object)})
	deltaBases.entries[key] = e
	deltaBases.bytes += n
}

func forgetBases(store *Store) {
	deltaBases.Lock()
	defer deltaBases.Unlock()
	for key, e := range deltaBases.entries {
		if key.store == store {
			deltaBases.bytes -= len(e.Value.(baseEntry).object.Data)
			delete(deltaBases.entries, key)
			deltaBases.lru.Remove(e)
		}
	}
}

type indexIdentity struct {
	dev, ino     uint64
	size         int64
	mtime, ctime syscall.Timespec
}
type indexEntry struct {
	key   indexIdentity
	index packIndex
	bytes int
}

var parsedIndexes = struct {
	sync.Mutex
	bytes   int
	lru     list.List
	entries map[indexIdentity]*list.Element
}{entries: map[indexIdentity]*list.Element{}}

func physicalIndexIdentity(info os.FileInfo) (indexIdentity, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return indexIdentity{}, errors.New("pack index physical identity unavailable")
	}
	return indexIdentity{uint64(stat.Dev), stat.Ino, stat.Size, sysport.Mtim(stat), sysport.Ctim(stat)}, nil
}

func (s *Store) loadIndex(name string) (packIndex, error) {
	f, info, err := s.openFile(name)
	if err != nil {
		return packIndex{}, err
	}
	defer f.Close()
	if info.Size() < 0 || info.Size() > maxIndex {
		return packIndex{}, errors.New("object source exceeds bound")
	}
	key, err := physicalIndexIdentity(info)
	if err != nil {
		return packIndex{}, err
	}

	parsedIndexes.Lock()
	defer parsedIndexes.Unlock()
	if e := parsedIndexes.entries[key]; e != nil {
		if err := s.stable(f, info, name); err != nil {
			return packIndex{}, err
		}
		parsedIndexes.lru.MoveToFront(e)
		return e.Value.(indexEntry).index, nil
	}

	for old, e := range parsedIndexes.entries {
		if old.dev == key.dev && old.ino == key.ino {
			parsedIndexes.bytes -= e.Value.(indexEntry).bytes
			delete(parsedIndexes.entries, old)
			parsedIndexes.lru.Remove(e)
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxIndex+1))
	if err != nil || int64(len(raw)) != info.Size() {
		return packIndex{}, errors.New("incomplete object source")
	}
	if err = s.stable(f, info, name); err != nil {
		return packIndex{}, err
	}
	index, err := parseIndex(raw)
	if err != nil {
		return packIndex{}, err
	}
	n := len(index.ids) + len(index.offsets)*8 + len(index.checksum)
	if n <= indexCacheBytes {
		for parsedIndexes.bytes+n > indexCacheBytes {
			e := parsedIndexes.lru.Back()
			entry := e.Value.(indexEntry)
			parsedIndexes.bytes -= entry.bytes
			delete(parsedIndexes.entries, entry.key)
			parsedIndexes.lru.Remove(e)
		}
		e := parsedIndexes.lru.PushFront(indexEntry{key, index, n})
		parsedIndexes.entries[key] = e
		parsedIndexes.bytes += n
	}

	return index, nil
}

func validID(id string) bool {
	if len(id) != 40 {
		return false
	}
	for i := 0; i < 40; i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func decodeID(id string) ([20]byte, bool) {
	var out [20]byte
	if !validID(id) {
		return out, false
	}
	for i := 0; i < 20; i++ {
		hi := id[i*2]
		lo := id[i*2+1]
		if hi <= '9' {
			hi -= '0'
		} else {
			hi -= 'a' - 10
		}
		if lo <= '9' {
			lo -= '0'
		} else {
			lo -= 'a' - 10
		}
		out[i] = (hi << 4) | lo
	}
	return out, true
}

func Open(directory string) (*Store, error) {
	if !filepath.IsAbs(directory) {
		var err error
		directory, err = filepath.Abs(directory)
		if err != nil {
			return nil, err
		}
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	s := &Store{root: root, held: make(map[string]*heldPack)}
	fail := func(err error) (*Store, error) { _ = root.Close(); return nil, err }
	info, err := root.Lstat("objects")
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fail(errors.New("local object directory unavailable"))
	}
	for _, name := range []string{"objects/info/alternates", "objects/info/http-alternates", "shallow"} {
		if _, e := root.Lstat(name); !errors.Is(e, os.ErrNotExist) {
			return fail(errors.New("external or shallow object store refused"))
		}
	}
	packDir, err := root.OpenRoot("objects/pack")
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return fail(err)
	}
	defer packDir.Close()
	packInfo, err := root.Lstat("objects/pack")
	if err != nil || !packInfo.IsDir() || packInfo.Mode()&os.ModeSymlink != 0 {
		return fail(errors.New("pack directory must be physical"))
	}
	dir, err := packDir.Open(".")
	if err != nil {
		return fail(err)
	}
	names, err := dir.Readdirnames(-1)
	_ = dir.Close()
	if err != nil {
		return fail(err)
	}
	sort.Strings(names)
	for _, name := range names {
		if !strings.HasSuffix(name, ".idx") {
			continue
		}
		if !strings.HasPrefix(name, "pack-") || !validID(strings.TrimSuffix(strings.TrimPrefix(name, "pack-"), ".idx")) {
			return fail(errors.New("noncanonical pack index name"))
		}
		index, e := s.loadIndex("objects/pack/" + name)
		if e != nil {
			return fail(e)
		}
		index.name = "objects/pack/" + strings.TrimSuffix(name, ".idx") + ".pack"
		s.packs = append(s.packs, index)
	}
	return s, nil
}

// Close rechecks every held pack's physical identity before releasing it.
// Callers must propagate this error: successful reads alone do not establish
// source stability for the Store's lifetime. It waits for active Reads.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return s.closeErr
	}
	s.closed = true
	for name, pack := range s.held {
		s.closeErr = errors.Join(s.closeErr, s.stable(pack.file, pack.info, name), pack.file.Close())
	}
	forgetBases(s)
	s.held = nil
	s.closeErr = errors.Join(s.closeErr, s.root.Close())
	return s.closeErr
}

func sameFile(a, b os.FileInfo) bool {
	x, ok := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	return ok && ok2 && x.Dev == y.Dev && x.Ino == y.Ino && x.Mode == y.Mode && x.Size == y.Size && sysport.Mtim(x) == sysport.Mtim(y) && sysport.Ctim(x) == sysport.Ctim(y)
}

func (s *Store) openFile(name string) (*os.File, os.FileInfo, error) {
	// Root confines every lookup; reject symlinks at each object-store component.
	var before os.FileInfo
	for i := 0; ; {
		slash := strings.IndexByte(name[i:], '/')
		var prefix string
		if slash < 0 {
			prefix = name
		} else {
			prefix = name[:i+slash]
		}
		info, err := s.root.Lstat(prefix)
		if err != nil {
			return nil, nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, nil, errors.New("object-store symlink refused")
		}
		if slash < 0 {
			before = info
			break
		}
		i += slash + 1
	}
	if before == nil || !before.Mode().IsRegular() {
		return nil, nil, errors.New("physical regular object source required")
	}
	f, err := s.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	opened, err := f.Stat()
	if err != nil || !sameFile(before, opened) {
		_ = f.Close()
		return nil, nil, errors.New("object source changed while opening")
	}
	return f, opened, nil
}

func (s *Store) stable(f *os.File, before os.FileInfo, name string) error {
	var named os.FileInfo
	for i := 0; ; {
		slash := strings.IndexByte(name[i:], '/')
		var prefix string
		if slash < 0 {
			prefix = name
		} else {
			prefix = name[:i+slash]
		}
		info, err := s.root.Lstat(prefix)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("object source changed while reading")
		}
		if slash < 0 {
			named = info
			break
		}
		i += slash + 1
	}
	after, err := f.Stat()
	if err != nil || named == nil || !sameFile(before, after) || !sameFile(after, named) {
		return errors.New("object source changed while reading")
	}
	return nil
}

func (s *Store) readFile(name string, limit int64) ([]byte, error) {
	f, info, err := s.openFile(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info.Size() < 0 || info.Size() > limit {
		return nil, errors.New("object source exceeds bound")
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) != info.Size() {
		return nil, errors.New("incomplete object source")
	}
	if err = s.stable(f, info, name); err != nil {
		return nil, err
	}
	return raw, nil
}

func parseIndex(raw []byte) (packIndex, error) {
	bad := errors.New("malformed or unsupported pack index")
	if len(raw) < 8+1024+40 || !bytes.Equal(raw[:4], []byte{255, 't', 'O', 'c'}) || binary.BigEndian.Uint32(raw[4:8]) != 2 {
		return packIndex{}, bad
	}
	sum := sha1.Sum(raw[:len(raw)-20])
	if !bytes.Equal(sum[:], raw[len(raw)-20:]) {
		return packIndex{}, bad
	}
	var fanout [256]uint32
	var previous uint32
	for i := 0; i < 256; i++ {
		n := binary.BigEndian.Uint32(raw[8+i*4:])
		if n < previous {
			return packIndex{}, bad
		}
		fanout[i] = n
		previous = n
	}
	n := int(previous)
	if n > (len(raw)-8-1024-40)/28 {
		return packIndex{}, bad
	}
	ids := raw[1032 : 1032+n*20]
	var counts [256]uint32
	for i := 0; i < n; i++ {
		if i > 0 && bytes.Compare(ids[(i-1)*20:i*20], ids[i*20:(i+1)*20]) >= 0 {
			return packIndex{}, bad
		}
		counts[ids[i*20]]++
	}
	var cumulative uint32
	for i := 0; i < 256; i++ {
		cumulative += counts[i]
		if fanout[i] != cumulative {
			return packIndex{}, bad
		}
	}
	offsetAt := 1032 + n*24
	largeAt := offsetAt + n*4
	largeBytes := len(raw) - 40 - largeAt
	if largeBytes < 0 || largeBytes%8 != 0 {
		return packIndex{}, bad
	}
	offsets := make([]uint64, n)
	for i := range offsets {
		v := binary.BigEndian.Uint32(raw[offsetAt+i*4:])
		if v&0x80000000 == 0 {
			offsets[i] = uint64(v)
		} else {
			j := int(v & 0x7fffffff)
			if j >= largeBytes/8 {
				return packIndex{}, bad
			}
			offsets[i] = binary.BigEndian.Uint64(raw[largeAt+j*8:])
		}
		if offsets[i] < 12 || offsets[i] > uint64(^uint64(0)>>1) {
			return packIndex{}, bad
		}
	}
	return packIndex{fanout: fanout, ids: append([]byte(nil), ids...), offsets: offsets, checksum: append([]byte(nil), raw[len(raw)-40:len(raw)-20]...)}, nil
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func inflate(ctx context.Context, reader io.Reader, limit, expectedSize int64) ([]byte, error) {
	br, _ := bufioReaderPool.Get().(*bufio.Reader)
	if br == nil {
		br = bufio.NewReaderSize(contextReader{ctx, reader}, 16<<10)
	} else {
		br.Reset(contextReader{ctx, reader})
	}
	defer func() {
		br.Reset(nil)
		bufioReaderPool.Put(br)
	}()
	var z io.ReadCloser
	var err error
	if pooled := zlibReaderPool.Get(); pooled != nil {
		z = pooled.(io.ReadCloser)
		err = z.(zlib.Resetter).Reset(br, nil)
	} else {
		z, err = zlib.NewReader(br)
	}
	if err != nil {
		return nil, err
	}
	var raw []byte
	if expectedSize >= 0 && expectedSize <= 256<<10 && expectedSize <= limit {
		buf := make([]byte, int(expectedSize)+1)
		n, readErr := io.ReadFull(z, buf)
		if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			raw = buf[:n]
			err = nil
		} else if readErr == nil {
			raw = buf
			err = nil
		} else {
			err = readErr
		}
	} else {
		raw, err = io.ReadAll(io.LimitReader(z, limit+1))
	}
	closeErr := z.Close()
	if err == nil && closeErr == nil {
		zlibReaderPool.Put(z)
	}
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("inflated object exceeds bound")
	}
	return raw, ctx.Err()
}

func (s *Store) Read(ctx context.Context, id string) (Object, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return Object{}, os.ErrClosed
	}
	return s.read(ctx, id, 0)
}
func (s *Store) read(ctx context.Context, id string, depth int) (Object, error) {
	wanted, ok := decodeID(id)
	if !ok || depth > 64 {
		return Object{}, errors.New("invalid object identity or delta depth")
	}
	if err := ctx.Err(); err != nil {
		return Object{}, err
	}
	name := "objects/" + id[:2] + "/" + id[2:]
	f, info, err := s.openFile(name)
	var result Object
	if err == nil {
		defer f.Close()
		raw, e := inflate(ctx, f, maxObject+128, -1)
		if e != nil {
			return Object{}, e
		}
		if e = s.stable(f, info, name); e != nil {
			return Object{}, e
		}
		header, data, ok := bytes.Cut(raw, []byte{0})
		kind, size, ok2 := strings.Cut(string(header), " ")
		n, e := strconv.ParseInt(size, 10, 64)
		if !ok || !ok2 || e != nil || n != int64(len(data)) || strconv.FormatInt(n, 10) != size {
			return Object{}, errors.New("malformed loose object")
		}
		result = Object{Kind: kind, Data: data}
	} else {
		if !errors.Is(err, os.ErrNotExist) {
			return Object{}, err
		}
		// Loose lookup remains first, even when this id was a REF base earlier.
		var cached bool
		if depth == 0 {
			result, cached = cachedBase(baseKey{store: s, id: id})
		} else {
			result, cached = cachedBaseReadOnly(baseKey{store: s, id: id})
		}
		if !cached {
			found := false
			first := wanted[0]
			for _, index := range s.packs {
				lo := 0
				if first > 0 {
					lo = int(index.fanout[first-1])
				}
				hi := int(index.fanout[first])
				i := lo + sort.Search(hi-lo, func(k int) bool {
					at := (lo + k) * 20
					return bytes.Compare(index.ids[at:at+20], wanted[:]) >= 0
				})
				if i < hi && bytes.Equal(index.ids[i*20:(i+1)*20], wanted[:]) {
					result, err = s.packed(ctx, index, index.offsets[i], depth)
					found = true
					break
				}
			}
			if !found {
				return Object{}, fmt.Errorf("object unavailable: %s", id)
			}
			if err != nil {
				return Object{}, err
			}
		}
	}
	if depth+result.deltaDepth > 64 {
		return Object{}, errors.New("delta depth exceeded")
	}
	if result.Kind != "blob" && result.Kind != "tree" && result.Kind != "commit" && result.Kind != "tag" {
		return Object{}, errors.New("unknown object kind")
	}
	var hdrBuf [64]byte
	hdr := append(hdrBuf[:0], result.Kind...)
	hdr = append(hdr, ' ')
	hdr = strconv.AppendInt(hdr, int64(len(result.Data)), 10)
	hdr = append(hdr, 0)
	h := sha1.New()
	_, _ = h.Write(hdr)
	_, _ = h.Write(result.Data)
	var sum [20]byte
	h.Sum(sum[:0])
	if sum != wanted {
		return Object{}, errors.New("object identity mismatch")
	}
	return result, nil
}

func (s *Store) pack(index packIndex) (*heldPack, error) {
	s.packMu.Lock()
	defer s.packMu.Unlock()
	if pack := s.held[index.name]; pack != nil {
		return pack, nil
	}
	f, info, err := s.openFile(index.name)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*heldPack, error) { return nil, errors.Join(err, f.Close()) }
	if info.Size() < 32 {
		return fail(errors.New("pack offset outside source"))
	}
	var head [12]byte
	var tail [20]byte
	if _, err = f.ReadAt(head[:], 0); err != nil {
		return fail(err)
	}
	if string(head[:4]) != "PACK" || (binary.BigEndian.Uint32(head[4:8]) != 2 && binary.BigEndian.Uint32(head[4:8]) != 3) || binary.BigEndian.Uint32(head[8:]) != uint32(len(index.offsets)) {
		return fail(errors.New("pack header mismatch"))
	}
	if _, err = f.ReadAt(tail[:], info.Size()-20); err != nil || !bytes.Equal(tail[:], index.checksum) {
		return fail(errors.New("pack/index identity mismatch"))
	}
	pack := &heldPack{f, info}
	s.held[index.name] = pack
	return pack, nil
}

func (s *Store) packed(ctx context.Context, index packIndex, offset uint64, depth int) (Object, error) {
	if depth > 64 {
		return Object{}, errors.New("delta depth exceeded")
	}
	if err := ctx.Err(); err != nil {
		return Object{}, err
	}
	pack, err := s.pack(index)
	if err != nil {
		return Object{}, err
	}
	f, info := pack.file, pack.info
	if offset < 12 || offset >= uint64(info.Size()-20) {
		return Object{}, errors.New("pack offset outside source")
	}
	key := baseKey{store: s, pack: index.name, offset: offset}
	var cached Object
	var ok bool
	if depth == 0 {
		cached, ok = cachedBase(key)
	} else {
		cached, ok = cachedBaseReadOnly(key)
	}
	if ok {
		if depth+cached.deltaDepth > 64 {
			return Object{}, errors.New("delta depth exceeded")
		}
		return cached, nil
	}
	packEnd := info.Size() - 20
	remaining := packEnd - int64(offset)
	var head [4096]byte
	want := len(head)
	if remaining < int64(want) {
		want = int(remaining)
	}
	n, err := f.ReadAt(head[:want], int64(offset))
	if n != want || (err != nil && !errors.Is(err, io.EOF)) {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return Object{}, err
	}
	buf := head[:want]
	pos := 0
	if pos >= len(buf) {
		return Object{}, io.ErrUnexpectedEOF
	}
	b := buf[pos]
	pos++
	kind := (b >> 4) & 7
	size := uint64(b & 15)
	shift := uint(4)
	for b&128 != 0 {
		if shift > 60 {
			return Object{}, errors.New("pack size overflow")
		}
		if pos >= len(buf) {
			return Object{}, io.ErrUnexpectedEOF
		}
		b = buf[pos]
		pos++
		size |= uint64(b&127) << shift
		shift += 7
	}
	if size > maxObject {
		return Object{}, errors.New("packed object exceeds bound")
	}
	var base Object
	if kind == 6 {
		if pos >= len(buf) {
			return Object{}, io.ErrUnexpectedEOF
		}
		b = buf[pos]
		pos++
		distance := uint64(b & 127)
		for b&128 != 0 {
			if distance > (uint64(1)<<56)-2 {
				return Object{}, errors.New("delta offset overflow")
			}
			if pos >= len(buf) {
				return Object{}, io.ErrUnexpectedEOF
			}
			b = buf[pos]
			pos++
			distance = ((distance + 1) << 7) | uint64(b&127)
		}
		if distance == 0 || distance > offset-12 {
			return Object{}, errors.New("invalid delta base offset")
		}
		baseOffset := offset - distance
		base, err = s.packed(ctx, index, baseOffset, depth+1)
		if err != nil {
			return Object{}, err
		}
		rememberBase(baseKey{store: s, pack: index.name, offset: baseOffset}, base)
	} else if kind == 7 {
		if pos+20 > len(buf) {
			return Object{}, io.ErrUnexpectedEOF
		}
		baseID := hex.EncodeToString(buf[pos : pos+20])
		pos += 20
		base, err = s.read(ctx, baseID, depth+1)
		if err != nil {
			return Object{}, err
		}
		rememberBase(baseKey{store: s, id: baseID}, base)
	}
	var r io.Reader
	if int64(want) == remaining {
		r = bytes.NewReader(buf[pos:])
	} else {
		r = io.MultiReader(bytes.NewReader(buf[pos:]), io.NewSectionReader(f, int64(offset)+int64(want), remaining-int64(want)))
	}
	raw, err := inflate(ctx, r, int64(size), int64(size))
	if err != nil || uint64(len(raw)) != size {
		return Object{}, errors.New("packed object size or inflation mismatch")
	}
	if kind == 6 || kind == 7 {
		data, err := applyDelta(base.Data, raw)
		return Object{Kind: base.Kind, Data: data, deltaDepth: base.deltaDepth + 1}, err
	}
	var name string
	switch kind {
	case 1:
		name = "commit"
	case 2:
		name = "tree"
	case 3:
		name = "blob"
	case 4:
		name = "tag"
	default:
		return Object{}, errors.New("unsupported packed object type")
	}
	return Object{Kind: name, Data: raw}, nil
}

func deltaSize(raw []byte, at *int) (uint64, error) {
	var n uint64
	for shift := uint(0); shift <= 63; shift += 7 {
		if *at >= len(raw) {
			break
		}
		b := raw[*at]
		*at = *at + 1
		if shift == 63 && b > 1 {
			break
		}
		n |= uint64(b&127) << shift
		if b&128 == 0 {
			return n, nil
		}
	}
	return 0, errors.New("malformed delta size")
}

func applyDelta(base, delta []byte) ([]byte, error) {
	at := 0
	from, err := deltaSize(delta, &at)
	if err != nil || from != uint64(len(base)) {
		return nil, errors.New("delta base size mismatch")
	}
	to, err := deltaSize(delta, &at)
	if err != nil || to > maxObject {
		return nil, errors.New("delta result size refused")
	}
	out := make([]byte, 0, int(to))
	for at < len(delta) {
		command := delta[at]
		at++
		if command&128 == 0 {
			n := int(command)
			if n == 0 || n > len(delta)-at || uint64(len(out)+n) > to {
				return nil, errors.New("malformed delta insertion")
			}
			out = append(out, delta[at:at+n]...)
			at += n
			continue
		}
		var offset, count uint64
		for i := uint(0); i < 7; i++ {
			if command&(1<<i) == 0 {
				continue
			}
			if at >= len(delta) {
				return nil, errors.New("truncated delta copy")
			}
			if i < 4 {
				offset |= uint64(delta[at]) << (8 * i)
			} else {
				count |= uint64(delta[at]) << (8 * (i - 4))
			}
			at++
		}
		if count == 0 {
			count = 65536
		}
		if offset > uint64(len(base)) || count > uint64(len(base))-offset || count > to-uint64(len(out)) {
			return nil, errors.New("delta copy outside object")
		}
		out = append(out, base[int(offset):int(offset+count)]...)
	}
	if uint64(len(out)) != to {
		return nil, errors.New("incomplete delta result")
	}
	return out, nil
}

func (s *Store) Commit(ctx context.Context, id string) (Commit, error) {
	object, err := s.Read(ctx, id)
	if err != nil {
		return Commit{}, err
	}
	if object.Kind != "commit" {
		return Commit{}, errors.New("expected commit object")
	}
	headers, _, ok := bytes.Cut(object.Data, []byte("\n\n"))
	if !ok {
		return Commit{}, errors.New("malformed commit headers")
	}
	result := Commit{Parents: []string{}}
	for _, line := range strings.Split(string(headers), "\n") {
		if strings.HasPrefix(line, "tree ") {
			if result.Tree != "" {
				return Commit{}, errors.New("duplicate commit tree")
			}
			result.Tree = strings.TrimPrefix(line, "tree ")
			if !validID(result.Tree) {
				return Commit{}, errors.New("invalid commit tree")
			}
		}
		if strings.HasPrefix(line, "parent ") {
			parent := strings.TrimPrefix(line, "parent ")
			if !validID(parent) {
				return Commit{}, errors.New("invalid commit parent")
			}
			result.Parents = append(result.Parents, parent)
		}
	}
	if result.Tree == "" {
		return Commit{}, errors.New("missing commit tree")
	}
	return result, nil
}

func (s *Store) Entries(ctx context.Context, tree string) ([]Entry, error) {
	entries := []Entry{}
	seen := map[string]bool{}
	var walk func(string, string, int) error
	walk = func(id, prefix string, depth int) error {
		if depth > 256 {
			return errors.New("tree depth exceeded")
		}
		object, err := s.Read(ctx, id)
		if err != nil {
			return err
		}
		if object.Kind != "tree" {
			return errors.New("expected tree object")
		}
		raw := object.Data
		previous := ""
		names := map[string]bool{}
		for len(raw) > 0 {
			header, rest, ok := bytes.Cut(raw, []byte{0})
			mode, name, ok2 := strings.Cut(string(header), " ")
			if !ok || !ok2 || len(rest) < 20 || name == "" || name == "." || name == ".." || strings.Contains(name, "/") || names[name] {
				return errors.New("malformed tree entry")
			}
			names[name] = true
			key := name
			kind := "blob"
			switch mode {
			case "40000":
				key += "/"
				kind = "tree"
			case "100644", "100755", "120000":
			case "160000":
				kind = "commit"
			default:
				return errors.New("unsupported tree mode")
			}
			if previous != "" && previous >= key {
				return errors.New("noncanonical tree ordering")
			}
			previous = key
			entryID := hex.EncodeToString(rest[:20])
			raw = rest[20:]
			path := prefix + name
			if kind == "tree" {
				if err = walk(entryID, path+"/", depth+1); err != nil {
					return err
				}
				continue
			}
			if seen[path] || len(entries) >= 250000 {
				return errors.New("tree path count or collision")
			}
			seen[path] = true
			entries = append(entries, Entry{path, mode, kind, entryID})
		}
		return nil
	}
	if err := walk(tree, "", 0); err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, nil
}

func ResolveTree(ctx context.Context, directory, commit string) (string, error) {
	s, err := Open(directory)
	if err != nil {
		return "", err
	}
	c, err := s.Commit(ctx, commit)
	err = errors.Join(err, s.Close())
	if err != nil {
		return "", err
	}
	return c.Tree, nil
}
