//go:build linux || darwin

package boughpublic

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/sysport"
)

const (
	initFile   = "public-bough-init.v1.json"
	anchorFile = "public-bough-anchor.v1.json"
)

type writerDir struct {
	path string
	root *os.Root
	info os.FileInfo
}

func openWriterDir(path string) (*writerDir, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("invalid custody path")
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(path[1:], "/") {
		next, e := sysport.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		ce := syscall.Close(fd)
		if e != nil {
			return nil, errors.Join(e, ce)
		}
		fd = next
		if ce != nil {
			return nil, errors.Join(ce, syscall.Close(fd))
		}
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	err = errors.Join(err, f.Close())
	if err != nil {
		return nil, err
	}
	if info.Mode() != (os.ModeDir|0700) || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("unsafe custody directory")
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	named, err := root.Stat(".")
	if err != nil || !os.SameFile(info, named) {
		return nil, errors.Join(errors.New("custody directory changed"), err, root.Close())
	}
	return &writerDir{path, root, info}, nil
}
func (d *writerDir) recheck() error {
	n, err := openWriterDir(d.path)
	if err != nil {
		return err
	}
	if !os.SameFile(d.info, n.info) {
		err = errors.New("custody directory was replaced")
	}
	return errors.Join(err, n.root.Close())
}
func (d *writerDir) sync() error {
	f, err := d.root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(sysport.FullSync(f), f.Close(), d.recheck())
}
func (d *writerDir) child(name string, create bool) (*writerDir, error) {
	if create {
		err := d.root.Mkdir(name, 0700)
		if err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if err = d.sync(); err != nil {
			return nil, err
		}
	}
	c, err := openWriterDir(filepath.Join(d.path, name))
	if err != nil {
		return nil, err
	}
	info, err := d.root.Lstat(name)
	if err != nil || !os.SameFile(info, c.info) {
		return nil, errors.Join(errors.New("child directory changed"), err, c.root.Close())
	}
	return c, nil
}
func safeFile(info os.FileInfo, mode os.FileMode) bool {
	if info == nil || info.Mode() != mode {
		return false
	}
	st := info.Sys().(*syscall.Stat_t)
	return st.Uid == uint32(os.Geteuid()) && st.Nlink == 1
}
func fileStamp(info os.FileInfo) Stamp {
	st := info.Sys().(*syscall.Stat_t)
	return Stamp{sysport.CtimNano(st), uint64(st.Dev), st.Ino, uint64(info.Size()), sysport.MtimNano(st)}
}
func (d *writerDir) open(name string, flags int, mode os.FileMode) (*os.File, error) {
	before, err := d.root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !safeFile(before, mode) {
		return nil, errors.New("unsafe " + name)
	}
	f, err := d.root.OpenFile(name, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil || !safeFile(opened, mode) || !os.SameFile(before, opened) {
		return nil, errors.Join(errors.New("file changed during open"), err, f.Close())
	}
	return f, nil
}
func (d *writerDir) read(name string, mode os.FileMode, limit int) (raw []byte, err error) {
	f, err := d.open(name, os.O_RDONLY, mode)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	first, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if first.Size() <= 0 || first.Size() > int64(limit) {
		return nil, errors.New("record size out of range")
	}
	raw = make([]byte, first.Size())
	if _, err = io.ReadFull(f, raw); err != nil {
		return nil, err
	}
	last, err := d.root.Lstat(name)
	if err != nil || !safeFile(last, mode) || fileStamp(last) != fileStamp(first) {
		return nil, errors.Join(errors.New("record changed while reading"), err)
	}
	return raw, nil
}

// Publish bytes through a synced private temporary inode. An ambiguous link,
// rename or fsync result is reported to the caller as an incomplete operation.
func (d *writerDir) publish(name string, raw []byte, mode os.FileMode, replace bool) (err error) {
	if err = d.recheck(); err != nil {
		return err
	}
	if !replace {
		existing, e := d.read(name, mode, len(raw))
		if e == nil {
			if !bytes.Equal(existing, raw) {
				return errors.New("immutable record differs")
			}
			return d.sync()
		}
		if !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	temp := ".publish-" + rand.Text()
	f, err := d.root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	original, err := f.Stat()
	if err != nil {
		return err
	}
	defer func() {
		if temp != "" {
			named, statErr := d.root.Lstat(temp)
			if statErr == nil && os.SameFile(original, named) {
				err = errors.Join(err, d.root.Remove(temp))
			} else {
				err = errors.Join(err, errors.New("temporary publication identity changed"), statErr)
			}
		}
	}()
	n, e := f.Write(raw)
	if e == nil && n != len(raw) {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = f.Chmod(mode)
	}
	if e == nil {
		e = sysport.FullSync(f)
	}
	if e != nil {
		return e
	}
	staged, err := d.root.Lstat(temp)
	if err != nil || !safeFile(staged, mode) || !os.SameFile(original, staged) {
		return errors.Join(errors.New("staged publication identity changed"), err)
	}
	if replace {
		err = d.root.Rename(temp, name)
		if err == nil {
			temp = ""
		}
	} else {
		err = d.root.Link(temp, name)
		if err == nil {
			err = d.root.Remove(temp)
			if err == nil {
				temp = ""
			}
		}
	}
	if err != nil {
		return err
	}
	if err = d.sync(); err != nil {
		return err
	}
	after, err := d.read(name, mode, len(raw))
	if err != nil || !bytes.Equal(raw, after) {
		return errors.Join(errors.New("publication readback differs"), err)
	}
	return nil
}

type writer struct {
	state, bough, pack, ids, requests *writerDir
	history                           *os.File
	held                              Held
	roots                             Roots
	checkpoint                        Checkpoint
}

func (w *writer) close() error {
	var e error
	if w.history != nil {
		e = w.history.Close()
	}
	for _, d := range []*writerDir{w.requests, w.ids, w.pack, w.bough, w.state} {
		if d != nil {
			e = errors.Join(e, d.root.Close())
		}
	}
	return e
}
func openWriter(r Roots, h Held) (w *writer, err error) {
	if h == nil || !isHex(r.RepositorySHA256, 64) || overlap(r.Boughs, r.State) {
		return nil, errors.New("independent custody roots and held repository guard required")
	}
	if err = h.Recheck(); err != nil {
		return nil, err
	}
	w = &writer{roots: r, held: h}
	if w.state, err = openWriterDir(r.State); err != nil {
		return nil, err
	}
	if w.bough, err = openWriterDir(r.Boughs); err != nil {
		return nil, errors.Join(err, w.close())
	}
	if os.SameFile(w.state.info, w.bough.info) {
		return nil, errors.Join(errors.New("custody roots alias the same directory"), w.close())
	}
	return w, nil
}
func (w *writer) openPack(create bool) error {
	var err error
	if w.pack, err = w.bough.child("public-v1", create); err != nil {
		return err
	}
	if w.ids, err = w.pack.child("ids", create); err != nil {
		return err
	}
	if w.requests, err = w.pack.child("requests", create); err != nil {
		return err
	}
	if create {
		f, e := w.pack.root.OpenFile("history", os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
		if e == nil {
			e = errors.Join(sysport.FullSync(f), f.Close(), w.pack.sync())
		} else if errors.Is(e, os.ErrExist) {
			e = nil
		}
		if e != nil {
			return e
		}
	}
	w.history, err = w.pack.open("history", os.O_RDWR|os.O_APPEND, 0600)
	return err
}
func (w *writer) stamp() (Stamp, error) {
	st, err := w.history.Stat()
	if err != nil {
		return Stamp{}, err
	}
	named, err := w.pack.root.Lstat("history")
	if err != nil || !safeFile(named, 0600) || !os.SameFile(named, st) || fileStamp(st) != fileStamp(named) {
		return Stamp{}, errors.Join(errors.New("history custody changed"), err)
	}
	return fileStamp(st), nil
}
func (w *writer) recheck() error {
	for _, d := range []*writerDir{w.state, w.bough, w.pack, w.ids, w.requests} {
		if err := d.recheck(); err != nil {
			return err
		}
	}
	return w.held.Recheck()
}
func readPayload(f *os.File, s Span, limit int, end uint64) ([]byte, error) {
	if !validSpan(s, uint64(limit)) || s.Offset+s.Length > end {
		return nil, errors.New("invalid history span")
	}
	var h [8]byte
	if _, e := f.ReadAt(h[:], int64(s.Offset)-8); e != nil {
		return nil, e
	}
	if binary.BigEndian.Uint64(h[:]) != s.Length {
		return nil, errors.New("history frame length differs")
	}
	raw := make([]byte, s.Length)
	if _, e := f.ReadAt(raw, int64(s.Offset)); e != nil {
		return nil, e
	}
	if digest(raw) != s.SHA256 {
		return nil, errors.New("history frame digest differs")
	}
	return raw, nil
}

type batch struct {
	start uint64
	data  bytes.Buffer
}

func (b *batch) push(raw []byte) Span {
	n := uint64(len(raw))
	pos := b.start + uint64(b.data.Len()) + 8
	var h [8]byte
	binary.BigEndian.PutUint64(h[:], n)
	b.data.Write(h[:])
	b.data.Write(raw)
	return Span{n, pos, digest(raw)}
}
func (b *batch) record(v any, limit int) (Span, error) {
	raw, err := encode(v)
	if err != nil {
		return Span{}, err
	}
	if len(raw) > limit {
		return Span{}, errors.New("record exceeds publication limit")
	}
	return b.push(raw), nil
}
func (w *writer) matchAnchor(expected string) error {
	raw, e := w.state.read(anchorFile, 0600, AnchorLimit)
	if expected == "" && errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	if digest(raw) != expected {
		return &Fault{"INCOMPLETE", "snapshot anchor changed"}
	}
	return nil
}

// Handles are independent files: losing one does not change the pack stamp.
// Recheck them before consuming a previously captured snapshot for mutation.
func (w *writer) checkHandles(idx Index) error {
	if idx.Live == nil || len(idx.Live) > MaxLive {
		return errors.New("invalid live index")
	}
	for _, row := range idx.Live {
		if !validSpan(row.Formation, FormationLimit) || !validSpan(row.Intent, RecordLimit) {
			return errors.New("invalid indexed formation or intent")
		}
		sha := row.Formation.SHA256
		key := Generation{sha[:32], sha}
		binding, err := w.ids.read(key.BoughID+".json", 0444, RecordLimit)
		var actual Generation
		if err != nil || decode(binding, RecordLimit, &actual) != nil || actual != key {
			return errors.Join(errors.New("live ID binding unavailable or changed"), err)
		}
		handle, err := w.requests.read(row.Intent.SHA256+".json", 0444, RecordLimit)
		if err != nil || digest(handle) != row.Intent.SHA256 {
			return errors.Join(errors.New("live request handle unavailable or changed"), err)
		}
	}
	return nil
}

func (w *writer) baseline(s Snapshot) error {
	if !s.valid || s.anchor.RepositorySHA256 != w.roots.RepositorySHA256 || s.genesis.RepositorySHA256 != w.roots.RepositorySHA256 || len(s.index.Live) != len(s.live) {
		return errors.New("incomplete or foreign snapshot")
	}
	if err := w.matchAnchor(s.anchorSHA256); err != nil {
		return err
	}
	marker, err := w.state.read(initFile, 0444, AnchorLimit)
	if err != nil || digest(marker) != s.anchor.GenesisSHA256 {
		return errors.Join(errors.New("setup genesis pin differs"), err)
	}
	st, err := w.stamp()
	if err != nil {
		return err
	}
	if st != s.anchor.History {
		return &Fault{"INCOMPLETE", "history differs from committed snapshot; inspect the exact retained operation"}
	}
	raw, err := readPayload(w.history, s.anchor.Index, IndexLimit, st.Length)
	if err != nil {
		return err
	}
	w.checkpoint, err = captureCheckpoint(w.roots, s.genesis, s.anchor, s.index, raw)
	if err != nil {
		return err
	}
	if err = w.checkHandles(s.index); err != nil {
		return err
	}
	return w.recheck()
}
func (w *writer) commit(b *batch, index Span, seq uint64, genesisSHA, old string, previous Stamp) (err error) {
	if err := w.recheck(); err != nil {
		return err
	}
	if err := w.matchAnchor(old); err != nil {
		return err
	}
	st, err := w.stamp()
	if err != nil {
		return err
	}
	if st != previous || st.Length != b.start || uint64(b.data.Len()) > math.MaxInt64-st.Length {
		return errors.New("unexpected history before append")
	}

	defer func() {
		if err != nil {
			err = errors.Join(&Fault{"INCOMPLETE", "confirm the exact retained publication before proceeding"}, err)
		}
	}()
	if n, e := w.history.Write(b.data.Bytes()); e != nil || n != b.data.Len() {
		return errors.Join(errors.New("history append incomplete"), e)
	}
	if err = sysport.FullSync(w.history); err != nil {
		return err
	}
	st, err = w.stamp()
	if err != nil {
		return err
	}
	if st.Length != index.Offset+index.Length {
		return errors.New("unexpected history suffix")
	}
	if _, err = readPayload(w.history, index, IndexLimit, st.Length); err != nil {
		return err
	}
	a := Anchor{genesisSHA, st, index, w.roots.RepositorySHA256, schema("anchor"), seq}
	raw, err := encode(a)
	if err != nil {
		return err
	}
	if err = w.recheck(); err != nil {
		return err
	}
	if err = w.matchAnchor(old); err != nil {
		return err
	}
	if err = w.state.publish(anchorFile, raw, 0600, old != ""); err != nil {
		return err
	}
	after, err := w.stamp()
	if err != nil || after != st {
		return errors.Join(errors.New("history changed after publication"), err)
	}
	return w.recheck()
}

// Initialize is entered only by the setup owner after its fresh-history or
// original-setup recovery checks. It never chooses a project ID on retry.
func Initialize(r Roots, h Held, g Genesis) (err error) {
	if err = validateGenesis(g); err != nil {
		return err
	}
	if g.RepositorySHA256 != r.RepositorySHA256 {
		return errors.New("genesis physical binding differs")
	}
	raw, err := encode(g)
	if err != nil {
		return err
	}
	w, err := openWriter(r, h)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, w.close()) }()
	marker, e := w.state.read(initFile, 0444, AnchorLimit)
	fresh := errors.Is(e, os.ErrNotExist)
	if !fresh && (e != nil || !bytes.Equal(marker, raw)) {
		return errors.Join(errors.New("setup intent differs"), e)
	}
	if fresh {
		if _, e = w.state.root.Lstat(anchorFile); !errors.Is(e, os.ErrNotExist) {
			return errors.New("anchor exists or is unreadable without genesis")
		}
		dir, e := w.bough.root.Open(".")
		if e != nil {
			return e
		}
		names, e := dir.Readdirnames(1)
		ce := dir.Close()
		if len(names) != 0 || e != io.EOF || ce != nil {
			return errors.Join(errors.New("new genesis requires an empty fresh custody root"), ce)
		}
		if err = w.state.publish(initFile, raw, 0444, false); err != nil {
			return err
		}
	}
	if err = w.openPack(fresh); err != nil {
		return err
	}
	st, err := w.stamp()
	if err != nil {
		return err
	}
	b := batch{}
	gs := b.push(raw)
	idx := Index{Genesis: gs, Live: []Row{}, Schema: schema("index")}
	is, err := b.record(idx, IndexLimit)
	if err != nil {
		return err
	}
	aRaw, e := w.state.read(anchorFile, 0600, AnchorLimit)
	if e == nil {
		var a Anchor
		if err = decode(aRaw, AnchorLimit, &a); err != nil {
			return err
		}
		if a.Schema != schema("anchor") || a.GenesisSHA256 != gs.SHA256 || a.RepositorySHA256 != r.RepositorySHA256 || a.History != st || !validSpan(a.Index, IndexLimit) || a.Index.Offset+a.Index.Length != st.Length {
			return errors.New("existing setup anchor differs")
		}
		indexRaw, e := readPayload(w.history, a.Index, IndexLimit, st.Length)
		if e != nil {
			return e
		}
		var existing Index
		if e = decode(indexRaw, IndexLimit, &existing); e != nil {
			return e
		}
		if existing.Genesis != gs || existing.Schema != schema("index") || existing.Sequence != a.Sequence || existing.Live == nil || len(existing.Live) > MaxLive {
			return errors.New("existing setup index differs")
		}
		if a.Sequence == 0 && (a.Index != is || len(existing.Live) != 0 || existing.PreviousIndex != "") ||
			a.Sequence > 0 && (!isHex(existing.PreviousIndex, 64) || existing.PreviousIndex == a.Index.SHA256) {
			return errors.New("invalid setup index predecessor")
		}
		if _, e = readPayload(w.history, gs, AnchorLimit, st.Length); e != nil {
			return e
		}
		if e = w.checkHandles(existing); e != nil {
			return e
		}
		return errors.Join(sysport.FullSync(w.history), w.state.sync(), w.recheck())
	}
	if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if st.Length == 0 && fresh {
		return w.commit(&b, is, 0, gs.SHA256, "", st)
	}

	if st.Length != uint64(b.data.Len()) {
		return errors.New("incomplete or lost genesis publication")
	}
	retained := make([]byte, st.Length)
	if _, e = w.history.ReadAt(retained, 0); e != nil || !bytes.Equal(retained, b.data.Bytes()) {
		return errors.New("unrecognized genesis suffix")
	}
	if e = sysport.FullSync(w.history); e != nil {
		return e
	}
	a := Anchor{gs.SHA256, st, is, r.RepositorySHA256, schema("anchor"), 0}
	aRaw, e = encode(a)
	if e != nil {
		return e
	}
	if e = w.recheck(); e != nil {
		return e
	}
	return w.state.publish(anchorFile, aRaw, 0600, false)
}

const historyAuditBytes = 256 << 20
const historyAuditFrames = 65536

// A budget stop is an incomplete lookup and cannot certify absence.
func scanFrames(f *os.File, end uint64, deadline time.Time, visit func(Span, []byte) (bool, error)) error {
	if end > historyAuditBytes {
		return &Fault{"INCOMPLETE", "history lookup exceeds byte budget"}
	}
	var h [8]byte
	var buf []byte
	var offset uint64
	for n := 0; offset < end; n++ {
		if n >= historyAuditFrames || time.Now().After(deadline) {
			return &Fault{"INCOMPLETE", "history lookup budget exceeded"}
		}
		if end-offset < 8 {
			return errors.New("partial history framing")
		}
		if _, e := f.ReadAt(h[:], int64(offset)); e != nil {
			return e
		}
		length := binary.BigEndian.Uint64(h[:])
		offset += 8
		if length == 0 || length > FormationLimit || length > end-offset {
			return errors.New("invalid history payload length")
		}
		if uint64(cap(buf)) < length {
			buf = make([]byte, length)
		} else {
			buf = buf[:length]
		}
		if _, e := f.ReadAt(buf, int64(offset)); e != nil {
			return e
		}
		stop, e := visit(Span{length, offset, digest(buf)}, buf)
		if e != nil || stop {
			return e
		}
		offset += length
	}
	return nil
}

// withCapturedHistory brackets an off-guard lookup with independent anchor and
// physical history checks. No result escapes if a descriptor fails to close.
func withCapturedHistory(r Roots, s Snapshot, inspect func(*os.File) error) (err error) {
	if !s.valid || s.anchor.RepositorySHA256 != r.RepositorySHA256 || overlap(r.State, r.Boughs) {
		return errors.New("history lookup requires an exact captured repository")
	}
	state, e := openWriterDir(r.State)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, state.root.Close()) }()
	bough, e := openWriterDir(r.Boughs)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, bough.root.Close()) }()
	pack, e := bough.child("public-v1", false)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, pack.root.Close()) }()
	history, e := pack.open("history", os.O_RDONLY, 0600)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, history.Close()) }()
	check := func() error {
		raw, e := state.read(anchorFile, 0600, AnchorLimit)
		if e != nil || digest(raw) != s.anchorSHA256 {
			return errors.Join(errors.New("anchor changed during history lookup"), e)
		}
		st, e := history.Stat()
		if e != nil {
			return e
		}
		named, e := pack.root.Lstat("history")
		if e != nil || !safeFile(named, 0600) || fileStamp(named) != s.anchor.History || fileStamp(st) != s.anchor.History {
			return errors.Join(errors.New("history instance changed"), e)
		}
		return errors.Join(state.recheck(), pack.recheck(), bough.recheck())
	}
	if e = check(); e != nil {
		return e
	}
	if e = inspect(history); e != nil {
		return e
	}
	return check()
}

// PrepareCreate performs the historical lookup before repository serialization.
func PrepareCreate(r Roots, s Snapshot, key Generation) (Snapshot, error) {
	if !validateKey(key) {
		return Snapshot{}, errors.New("invalid create preparation")
	}
	err := withCapturedHistory(r, s, func(history *os.File) error {
		return scanFrames(history, s.anchor.History.Length, time.Now().Add(5*time.Second), func(span Span, raw []byte) (bool, error) {
			if strings.HasPrefix(span.SHA256, key.BoughID) {
				if _, found, e := DecodeFormation(raw); e == nil && found.BoughID == key.BoughID {
					return false, errors.New("formation ID already occurs in retained history")
				}
			}
			return false, nil
		})
	})
	if err != nil {
		return Snapshot{}, err
	}
	s.prepared = createExclusion{r, s.anchorSHA256, s.anchor.History, key}
	return s, nil
}

// PrepareCreateCancellation verifies the original reservation history outside
// repository serialization. It grants no authority for cancellation.
func PrepareCreateCancellation(r Roots, s Snapshot, key Generation, intentSHA256 string) (Snapshot, error) {
	pos, err := findLive(s, key)
	if err != nil {
		return Snapshot{}, err
	}
	row := s.index.Live[pos]
	if row.Intent.SHA256 != intentSHA256 || s.live[pos].Event.IntentSHA256 != intentSHA256 {
		return Snapshot{}, errors.New("original cancellation intent differs")
	}
	var reserved string
	err = withCapturedHistory(r, s, func(history *os.File) error {
		var scanErr error
		reserved, scanErr = replayCancellation(history, s, pos, time.Now().Add(5*time.Second))
		return scanErr
	})
	if err != nil {
		return Snapshot{}, err
	}
	s.cancelReplay = cancellationBinding(r, s, pos, reserved)
	return s, nil
}

func cancellationBinding(r Roots, s Snapshot, pos int, reserved string) cancellationReplay {
	row := s.index.Live[pos]
	return cancellationReplay{
		capture:      createExclusion{r, s.anchorSHA256, s.anchor.History, s.live[pos].Key},
		intentSHA256: row.Intent.SHA256, eventSHA256: row.Event.SHA256, reservationSHA256: reserved,
	}
}

func verifiedEmptyGenesis(s Snapshot) bool {
	g, ix := s.index.Genesis, s.anchor.Index
	return s.valid && s.index.Sequence == 0 && s.anchor.Sequence == 0 && len(s.index.Live) == 0 && s.index.Live != nil && s.index.PreviousIndex == "" && s.index.Schema == schema("index") && g.Offset == 8 && validSpan(g, AnchorLimit) && g.SHA256 == s.anchor.GenesisSHA256 && ix.Offset == g.Offset+g.Length+8 && validSpan(ix, IndexLimit) && ix.Offset+ix.Length == s.anchor.History.Length
}
func nextIndex(s Snapshot, rows []Row) (Index, error) {
	if s.index.Sequence == math.MaxUint64 || len(rows) > MaxLive {
		return Index{}, errors.New("index counter or population overflow")
	}
	return Index{Genesis: s.index.Genesis, Live: rows, PreviousIndex: s.anchor.Index.SHA256, Schema: schema("index"), Sequence: s.index.Sequence + 1}, nil
}
func (w *writer) verifyNext(verifier DutyVerifier, b *batch, next Index, ix Span) error {
	c := w.checkpoint
	if !c.valid || verifier == nil {
		return errors.New("independent duty checkpoint unavailable")
	}
	if c.current.Sequence == math.MaxUint64 || next.Sequence != c.current.Sequence+1 ||
		next.Genesis != c.current.Genesis || next.PreviousIndex != c.anchor.Index.SHA256 ||
		b.start != c.anchor.History.Length || !validSpan(ix, IndexLimit) || ix.Offset < b.start || ix.Offset-b.start < 8 {
		return errors.New("prospective duty checkpoint predecessor differs")
	}
	data := b.data.Bytes()
	offset := ix.Offset - b.start
	if offset > uint64(len(data)) || ix.Length != uint64(len(data))-offset ||
		binary.BigEndian.Uint64(data[offset-8:offset]) != ix.Length || digest(data[offset:]) != ix.SHA256 {
		return errors.New("prospective duty checkpoint frame differs")
	}
	if err := bindCheckpointIndex(next, data[offset:]); err != nil {
		return err
	}
	c.next, c.nextRaw = cloneCheckpointIndex(next), string(data[offset:])
	return verifier.VerifyCheckpoint(c)
}

func Begin(r Roots, h Held, s Snapshot, i Intent, formation, wall []byte) (key Generation, reference string, err error) {
	w, err := openWriter(r, h)
	if err != nil {
		return Generation{}, "", err
	}
	defer func() { err = errors.Join(err, w.close()) }()
	if err = w.openPack(false); err != nil {
		return Generation{}, "", err
	}
	if err = w.baseline(s); err != nil {
		return Generation{}, "", err
	}
	key = i.Bough
	var row Row
	var prior *Live
	var previousSHA string
	var pos int
	b := batch{start: s.anchor.History.Length}
	if i.Kind == "create" {
		f, k, e := DecodeFormation(formation)
		if e != nil {
			return Generation{}, "", e
		}
		v, e := DecodeWall(wall)
		if e != nil {
			return Generation{}, "", e
		}
		if e = CheckCreate(s, f.Name, f.Scope); e != nil {
			return Generation{}, "", e
		}
		if key != k || f.Bookmark != s.genesis.BoughPrefix+f.Name || f.Primary != s.genesis.Primary || f.ProjectID != s.genesis.ProjectID || i.ExpectedMain != f.BaseCommit || i.Observation != f.OriginOperation || i.CheckedTree != "" && i.CheckedTree != f.BaseTree || f.WallSHA256 != digest(wall) || v.Bough != f.Name || !slices.Equal(v.Scope, f.Scope) {
			return Generation{}, "", errors.New("formation, wall, project or intent mismatch")
		}
		if !verifiedEmptyGenesis(s) && s.prepared != (createExclusion{r, s.anchorSHA256, s.anchor.History, key}) {
			return Generation{}, "", errors.New("new generation requires an exact prepared history lookup")
		}
		var found bool
		pos, found = slices.BinarySearchFunc(s.live, key.BoughID, func(v Live, id string) int { return strings.Compare(v.Key.BoughID, id) })
		if found {
			return Generation{}, "", errors.New("duplicate or colliding Bough ID")
		}
		row.Formation = b.push(formation)
		row.Wall = b.push(wall)
	} else {
		if len(formation) != 0 || len(wall) != 0 {
			return Generation{}, "", errors.New("existing generation cannot replace formation or wall")
		}
		pos, err = findLive(s, key)
		if err != nil {
			return Generation{}, "", err
		}
		prior = &s.live[pos]
		row = s.index.Live[pos]
		previousSHA = row.Event.SHA256
	}
	e, err := makeReservation(i, s.genesis, prior, previousSHA)
	if err != nil {
		return Generation{}, "", err
	}
	raw, err := encode(i)
	if err != nil {
		return Generation{}, "", err
	}
	if len(raw) > RecordLimit {
		return Generation{}, "", errors.New("intent exceeds bound")
	}
	row.Intent = b.push(raw)
	e.IntentSHA256 = row.Intent.SHA256
	if err = validateEventForIntent(i, e); err != nil {
		return Generation{}, "", err
	}
	row.Event, err = b.record(e, RecordLimit)
	if err != nil {
		return Generation{}, "", err
	}
	rows := slices.Clone(s.index.Live)
	if prior == nil {
		rows = slices.Insert(rows, pos, row)
	} else {
		rows[pos] = row
	}
	idx, err := nextIndex(s, rows)
	if err != nil {
		return Generation{}, "", err
	}
	ix, err := b.record(idx, IndexLimit)
	if err != nil {
		return Generation{}, "", err
	}
	if err = w.verifyNext(s.evidence, &b, idx, ix); err != nil {
		return Generation{}, "", err
	}
	if err = w.recheck(); err != nil {
		return Generation{}, "", err
	}
	if prior == nil {
		binding, e := encode(key)
		if e != nil {
			return Generation{}, "", e
		}
		if e = w.ids.publish(key.BoughID+".json", binding, 0444, false); e != nil {
			return Generation{}, "", e
		}
	}
	name := row.Intent.SHA256 + ".json"
	if err = w.requests.publish(name, raw, 0444, false); err != nil {
		return Generation{}, "", err
	}
	if err = w.commit(&b, ix, idx.Sequence, s.anchor.GenesisSHA256, s.anchorSHA256, s.anchor.History); err != nil {
		return Generation{}, "", err
	}
	return key, filepath.Join(w.requests.path, name) + "@" + row.Intent.SHA256, nil
}

// A hold keeps the exact preceding phase. Charge this exceptional lookup to
// a short explicit budget; exhaustion leaves the original hold in place.
func (w *writer) origin(v Live, current Span) (Event, error) {
	if v.Event.Phase != "hold" {
		return v.Event, nil
	}
	var result Event
	err := scanFrames(w.history, current.Offset-8, time.Now().Add(250*time.Millisecond), func(span Span, raw []byte) (bool, error) {
		if span.SHA256 != v.Event.PreviousEvent {
			return false, nil
		}
		if e := decode(raw, RecordLimit, &result); e != nil {
			return false, e
		}
		if e := validateEventForIntent(v.Intent, result); e != nil {
			return false, e
		}
		if result.Phase == "hold" || result.Base != v.Event.Base || result.Head != v.Event.Head || result.Epoch != v.Event.Epoch {
			return false, errors.New("held predecessor differs")
		}
		return true, nil
	})
	if err != nil || result.Phase == "" {
		return Event{}, errors.Join(errors.New("held predecessor unavailable"), err)
	}
	return result, nil
}

// Advance publishes metadata for the original request. Proof payloads come
// from their typed native or D/T2 validator. This is an internal owner join;
// feeding it unvalidated bytes from a CLI would break the custody contract.
func Advance(r Roots, h Held, s Snapshot, key Generation, intentSHA string, u PhaseUpdate) (err error) {
	pos, err := findLive(s, key)
	if err != nil {
		return err
	}
	row, v := s.index.Live[pos], s.live[pos]
	if row.Intent.SHA256 != intentSHA || v.Event.IntentSHA256 != intentSHA || v.Intent.Bough != key {
		return errors.New("original intent and selected generation differ")
	}
	w, err := openWriter(r, h)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, w.close()) }()
	if err = w.openPack(false); err != nil {
		return err
	}
	if err = w.baseline(s); err != nil {
		return err
	}
	handle, err := w.requests.read(intentSHA+".json", 0444, RecordLimit)
	if err != nil || digest(handle) != intentSHA {
		return errors.Join(errors.New("exact request handle unavailable"), err)
	}
	origin := v.Event
	preparedReservation := ""
	if u.Phase == "create_cancelled" {
		preparedReservation = s.cancelReplay.reservationSHA256
		if !isHex(preparedReservation, 64) || s.cancelReplay != cancellationBinding(r, s, pos, preparedReservation) {
			return errors.New("stale or foreign cancellation replay")
		}
		origin.Phase = "reserved"
	} else {
		origin, err = w.origin(v, row.Event)
		if err != nil {
			return err
		}
	}
	if err = validateUpdate(v, origin.Phase, u); err != nil {
		return err
	}
	if u.Phase == "create_cancelled" && row.Adoption != nil {
		return errors.New("adopted generation cannot cancel creation")
	}
	b := batch{start: s.anchor.History.Length}
	e := Event{Base: u.Base, Bough: key, Epoch: u.Epoch, Head: u.Head, IntentSHA256: intentSHA, Phase: u.Phase, PreviousEvent: row.Event.SHA256, Proofs: []Proof{}, Schema: schema("event")}
	if v.Event.Phase == "line_draining" && u.Phase == "line_draining" {
		e.Proofs = slices.Clone(v.Event.Proofs)
	}
	for _, p := range u.Proofs {
		span := b.push(p.Bytes)
		if p.Kind == "adoption" {
			if row.Adoption != nil && row.Adoption.SHA256 != span.SHA256 {
				return errors.New("adoption binding replacement refused")
			}
			row.Adoption = &span
		}
		e.Proofs = append(e.Proofs, Proof{p.Kind, span})
	}
	slices.SortFunc(e.Proofs, func(a, b Proof) int { return strings.Compare(a.Kind, b.Kind) })
	for _, p := range u.Proofs {
		if networkProof(p.Kind) && row.Adoption == nil {
			return errors.New("network lifecycle evidence lacks adoption binding")
		}
	}
	if row.Adoption != nil {
		if e.Phase == "complete" && (!hasProof(e, "apply") || !hasProof(e, "release")) {
			return errors.New("enrolled completion requires durable apply and exact release")
		}
		if e.Phase == "retired" {
			if origin.Phase != "line_draining" {
				return errors.New("enrolled retirement has outstanding line duties")
			}
			for _, kind := range []string{"retirement", "apply", "release", "drain"} {
				if !hasProof(origin, kind) {
					return errors.New("terminal checkpoint lacks retained " + kind)
				}
			}
		}
	}
	if err = validateEventForIntent(v.Intent, e); err != nil {
		return err
	}
	row.Event, err = b.record(e, RecordLimit)
	if err != nil {
		return err
	}
	rows := slices.Clone(s.index.Live)
	if e.Phase == "retired" || e.Phase == "create_cancelled" {
		rows = slices.Delete(rows, pos, pos+1)
	} else {
		rows[pos] = row
	}
	idx, err := nextIndex(s, rows)
	if err != nil {
		return err
	}
	ix, err := b.record(idx, IndexLimit)
	if err != nil {
		return err
	}
	if e.Phase == "create_cancelled" {
		if err = w.verifyCancellation(s, pos, ix, preparedReservation, e.Proofs[0].Span.SHA256, u.Proofs[0].Bytes); err != nil {
			return err
		}
	}
	if err = w.verifyNext(s.evidence, &b, idx, ix); err != nil {
		return err
	}
	return w.commit(&b, ix, idx.Sequence, s.anchor.GenesisSHA256, s.anchorSHA256, s.anchor.History)
}

// replayCancellation checks every committed index and every event for the
// original generation. A matching tip is insufficient to establish no effect.
func replayCancellation(history *os.File, s Snapshot, pos int, deadline time.Time) (string, error) {
	target := s.index.Live[pos]
	v := s.live[pos]
	if target.Adoption != nil || v.Intent.Kind != "create" || v.Intent.Epoch != 0 || v.Intent.PreviousEvent != "" || v.Intent.Bough != v.Key {
		return "", errors.New("invalid cancellation origin")
	}

	formation, err := readPayload(history, target.Formation, FormationLimit, s.anchor.History.Length)
	if err != nil {
		return "", err
	}
	f, key, err := DecodeFormation(formation)
	if err != nil || key != v.Key || f.Name != v.Formation.Name || f.OriginOperation != v.Intent.Observation || f.BaseCommit != v.Intent.ExpectedMain {
		return "", errors.New("original formation differs")
	}
	wall, err := readPayload(history, target.Wall, WallLimit, s.anchor.History.Length)
	if err != nil || digest(wall) != f.WallSHA256 {
		return "", errors.Join(errors.New("original wall unavailable"), err)
	}
	intent, err := readPayload(history, target.Intent, RecordLimit, s.anchor.History.Length)
	expected, ee := encode(v.Intent)
	if err != nil || ee != nil || !bytes.Equal(intent, expected) {
		return "", errors.Join(errors.New("original create intent differs"), err, ee)
	}
	var previousIndex, previousEvent, reserved, pendingEvent Span
	var sequence uint64
	seen := false
	err = scanFrames(history, s.anchor.History.Length, deadline, func(span Span, raw []byte) (bool, error) {
		if span.Offset == 8 {
			if span != s.index.Genesis {
				return false, errors.New("genesis frame changed")
			}
			return false, nil
		}

		if bytes.HasPrefix(raw, []byte(`{"base":`)) {
			var e Event
			if decode(raw, RecordLimit, &e) == nil && e.Schema == schema("event") && e.Bough == key {
				if pendingEvent != (Span{}) {
					return false, errors.New("multiple creation events before checkpoint")
				}
				pendingEvent = span
				if validateEventForIntent(v.Intent, e) != nil || e.Phase != "reserved" && e.Phase != "hold" {
					return false, errors.New("history contains possible creation initiation")
				}
				for _, p := range e.Proofs {
					if networkProof(p.Kind) {
						return false, errors.New("history carries a network obligation")
					}
				}
			}
		}
		if !bytes.HasPrefix(raw, []byte(`{"genesis":`)) {
			return false, nil
		}
		var idx Index
		if decode(raw, IndexLimit, &idx) != nil || idx.Schema != schema("index") {
			return false, nil
		}
		if idx.Sequence != sequence || idx.PreviousIndex != previousIndex.SHA256 || idx.Genesis != s.index.Genesis || idx.Live == nil || len(idx.Live) > MaxLive {
			return false, errors.New("broken cancellation checkpoint chronology")
		}
		if sequence == 0 && (len(idx.Live) != 0 || span.Offset != s.index.Genesis.Offset+s.index.Genesis.Length+8) {
			return false, errors.New("invalid initial checkpoint")
		}
		found := false
		for _, row := range idx.Live {
			if !strings.HasPrefix(row.Formation.SHA256, key.BoughID) {
				continue
			}
			if found || row.Formation != target.Formation || row.Wall != target.Wall || row.Intent != target.Intent || row.Adoption != nil {
				return false, errors.New("historical identity, intent or adoption conflict")
			}
			found = true
			if seen && row.Event == previousEvent {
				continue
			}
			if pendingEvent != row.Event {
				return false, errors.New("checkpoint omitted or substituted original event")
			}
			pendingEvent = Span{}
			data, e := readPayload(history, row.Event, RecordLimit, span.Offset-8)
			if e != nil {
				return false, e
			}
			var event Event
			if decode(data, RecordLimit, &event) != nil || validateEventForIntent(v.Intent, event) != nil || event.PreviousEvent != previousEvent.SHA256 {
				return false, errors.New("discontinuous reservation event chain")
			}
			switch {
			case !seen && event.Phase == "reserved":
				reserved = row.Event
			case seen && previousEvent == reserved && event.Phase == "hold":
				for _, p := range event.Proofs {
					if networkProof(p.Kind) {
						return false, errors.New("held creation carries a network duty")
					}
					if _, e = readPayload(history, p.Span, RecordLimit, row.Event.Offset-8); e != nil {
						return false, e
					}
				}
			default:
				return false, errors.New("creation already progressed beyond its reservation")
			}
			previousEvent = row.Event
		}
		if seen && !found {
			return false, errors.New("generation disappeared from its original chronology")
		}
		if pendingEvent != (Span{}) {
			return false, errors.New("uncommitted generation event in checkpoint history")
		}
		seen = seen || found
		previousIndex = span
		if sequence == math.MaxUint64 {
			return false, errors.New("history counter overflow")
		}
		sequence++
		return false, nil
	})
	if err != nil {
		return "", err
	}
	if !seen || pendingEvent != (Span{}) || previousEvent != target.Event || previousIndex != s.anchor.Index || sequence-1 != s.index.Sequence {
		return "", errors.New("unverified cancellation history")
	}

	return reserved.SHA256, nil
}

func (w *writer) verifyCancellation(s Snapshot, pos int, next Span, reservation, nativeSHA string, native []byte) error {
	source, ok := w.held.(NoCreateInitiationVerifier)
	if !ok {
		return errors.New("native no-initiation verifier required")
	}
	duties, ok := s.evidence.(NoCreateDutyVerifier)
	if !ok {
		return errors.New("independent create cancellation duty verifier required")
	}
	target := s.index.Live[pos]
	v := s.live[pos]
	if !isHex(reservation, 64) {
		return errors.New("cancellation history preflight required")
	}
	binding := CreateCancellation{Roots: w.roots, Intent: v.Intent, IntentSHA256: target.Intent.SHA256, GenesisSHA256: s.anchor.GenesisSHA256, ReservationSHA256: reservation, PreviousEventSHA256: target.Event.SHA256, PreviousIndexSHA256: s.anchor.Index.SHA256, NextIndexSHA256: next.SHA256, NativeSHA256: nativeSHA}
	payload := bytes.Clone(native)
	if digest(payload) != nativeSHA {
		return errors.New("no-initiation handle changed")
	}
	if err := source.VerifyNoCreateInitiation(binding, payload); err != nil {
		return err
	}
	if err := duties.VerifyNoCreateDuties(binding); err != nil {
		return err
	}
	return w.recheck()
}
