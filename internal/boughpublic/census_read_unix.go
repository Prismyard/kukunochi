//go:build linux || darwin

package boughpublic

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/sysport"
)

const censusMaxReads = 4096
const censusMaxBytes uint64 = 576 << 20

var censusChanged = errors.New("census source changed")
var censusUnsafe = errors.New("unsafe census source")

type censusDirectory struct {
	path string
	root *os.Root
	info os.FileInfo
}

type censusNamedRecord struct {
	directory *censusDirectory
	name      string
	info      os.FileInfo
}

type censusBudget struct {
	reads int
	bytes uint64
}

func (b *censusBudget) take(n uint64) error {
	if b.reads >= censusMaxReads || b.bytes > censusMaxBytes || n > censusMaxBytes-b.bytes {
		return &Fault{Code: "BOUND_EXCEEDED", Reason: "capture read budget"}
	}
	b.reads++
	b.bytes += n
	return nil
}

func censusFault(err error, role string) *Fault {
	var fault *Fault
	if errors.As(err, &fault) {
		return fault
	}
	code := "UNREADABLE"
	switch {
	case errors.Is(err, censusChanged), errors.Is(err, os.ErrNotExist), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		code = "INCOMPLETE"
	case errors.Is(err, censusUnsafe), errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR):
		code = "UNVERIFIED"
	}
	return &Fault{Code: code, Reason: role}
}

func censusAbsolute(p string) bool {
	return p != "/" && filepath.IsAbs(p) && filepath.Clean(p) == p && utf8.ValidString(p) && !strings.ContainsAny(p, "\x00\r\n")
}

func censusPrivate(info os.FileInfo, directory bool, mode os.FileMode) bool {
	if info == nil || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || info.Mode().Perm() != mode {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return false
	}
	if directory {
		return info.IsDir()
	}
	return info.Mode().IsRegular() && st.Nlink == 1 && info.Size() >= 0
}

func censusSameDirectory(a, b os.FileInfo) bool {
	if !censusPrivate(a, true, 0700) || !censusPrivate(b, true, 0700) || !os.SameFile(a, b) || a.Mode() != b.Mode() {
		return false
	}
	x, y := a.Sys().(*syscall.Stat_t), b.Sys().(*syscall.Stat_t)
	return x.Uid == y.Uid && x.Gid == y.Gid
}

func censusSameRecord(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Mode() != b.Mode() || a.Size() != b.Size() {
		return false
	}
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return xok && yok && x.Uid == y.Uid && x.Gid == y.Gid && x.Nlink == y.Nlink && sysport.Mtim(x) == sysport.Mtim(y) && sysport.Ctim(x) == sysport.Ctim(y)
}

func censusOpenDirectory(path string) (*censusDirectory, error) {
	if !censusAbsolute(path) {
		return nil, censusUnsafe
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for _, component := range strings.Split(path[1:], "/") {
		next, openErr := sysport.Openat(fd, component, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		closeErr := syscall.Close(fd)
		if openErr != nil || closeErr != nil {
			if openErr == nil {
				_ = syscall.Close(next)
			}
			return nil, errors.Join(openErr, closeErr)
		}
		fd = next
	}
	f := os.NewFile(uintptr(fd), path)
	info, statErr := f.Stat()
	if statErr != nil || !censusPrivate(info, true, 0700) {
		return nil, errors.Join(statErr, censusUnsafe, f.Close())
	}
	root, openErr := os.OpenRoot(path)
	closeErr := f.Close()
	if openErr != nil || closeErr != nil {
		if root != nil {
			closeErr = errors.Join(closeErr, root.Close())
		}
		return nil, errors.Join(openErr, closeErr)
	}
	opened, err := root.Stat(".")
	if err != nil || !censusSameDirectory(info, opened) {
		return nil, errors.Join(err, censusChanged, root.Close())
	}
	return &censusDirectory{path: path, root: root, info: info}, nil
}

func (d *censusDirectory) recheck() error {
	named, err := censusOpenDirectory(d.path)
	if err != nil {
		return err
	}
	opened, statErr := d.root.Stat(".")
	closeErr := named.root.Close()
	if statErr != nil || closeErr != nil {
		return errors.Join(statErr, closeErr)
	}
	if !censusSameDirectory(d.info, named.info) || !censusSameDirectory(named.info, opened) {
		return censusChanged
	}
	return nil
}

func (d *censusDirectory) openRecord(name string, mode os.FileMode) (*os.File, os.FileInfo, error) {
	if name == "" || filepath.Base(name) != name || strings.ContainsAny(name, "/\\\x00") {
		return nil, nil, censusUnsafe
	}
	before, err := d.root.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !censusPrivate(before, false, mode) {
		return nil, nil, censusUnsafe
	}
	f, err := d.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			err = censusChanged
		}
		return nil, nil, err
	}
	opened, err := f.Stat()
	if err != nil || !censusSameRecord(before, opened) || !censusPrivate(opened, false, mode) {
		return nil, nil, errors.Join(err, censusChanged, f.Close())
	}
	return f, opened, nil
}

func (d *censusDirectory) readRecord(name string, mode os.FileMode, limit int, budget *censusBudget) (raw []byte, record censusNamedRecord, err error) {
	f, info, err := d.openRecord(name, mode)
	if err != nil {
		return nil, record, err
	}
	defer func() {
		err = errors.Join(err, f.Close())
		if err != nil {
			raw = nil
		}
	}()
	if info.Size() > int64(limit) {
		return nil, record, &Fault{Code: "BOUND_EXCEEDED", Reason: "record length"}
	}
	if err = budget.take(uint64(info.Size())); err != nil {
		return nil, record, err
	}
	raw = make([]byte, int(info.Size())+1)
	n, readErr := f.ReadAt(raw, 0)
	if n != int(info.Size()) || readErr != nil && !errors.Is(readErr, io.EOF) {
		return nil, record, errors.Join(readErr, censusChanged)
	}
	opened, statErr := f.Stat()
	named, nameErr := d.root.Lstat(name)
	if statErr != nil || nameErr != nil || !censusSameRecord(info, opened) || !censusSameRecord(info, named) {
		return nil, record, errors.Join(statErr, nameErr, censusChanged)
	}
	return raw[:n], censusNamedRecord{directory: d, name: name, info: info}, nil
}

func censusStamp(info os.FileInfo) (Stamp, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Size() < 0 {
		return Stamp{}, censusUnsafe
	}
	nanos := func(t syscall.Timespec) (int64, bool) {
		const ceiling = int64(math.MaxInt64/1000000000 - 1)
		if t.Sec < -ceiling || t.Sec > ceiling || t.Nsec < 0 || t.Nsec >= 1000000000 {
			return 0, false
		}
		return t.Sec*1000000000 + t.Nsec, true
	}
	m, mok := nanos(sysport.Mtim(st))
	c, cok := nanos(sysport.Ctim(st))
	if !mok || !cok {
		return Stamp{}, censusUnsafe
	}
	return Stamp{CtimeNS: c, Device: uint64(st.Dev), Inode: st.Ino, Length: uint64(info.Size()), MtimeNS: m}, nil
}

func censusReadSpan(ctx context.Context, history *os.File, length uint64, span Span, limit int, budget *censusBudget) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !validSpan(span, uint64(limit)) || span.Offset > length || span.Length > length-span.Offset {
		return nil, censusUnsafe
	}
	if err := budget.take(span.Length); err != nil {
		return nil, err
	}
	var header [8]byte
	if _, err := history.ReadAt(header[:], int64(span.Offset-8)); err != nil {
		return nil, errors.Join(err, censusChanged)
	}
	if binary.BigEndian.Uint64(header[:]) != span.Length {
		return nil, censusUnsafe
	}
	raw := make([]byte, int(span.Length))
	if _, err := history.ReadAt(raw, int64(span.Offset)); err != nil {
		return nil, errors.Join(err, censusChanged)
	}
	if digest(raw) != span.SHA256 {
		return nil, censusUnsafe
	}
	return raw, nil
}

// ReadSnapshot captures a cooperating publisher's fixed checkpoint. It neither
// audits every old frame nor authenticates unsigned history against same-UID
// replacement or rollback of both custody roots.
func ReadSnapshot(ctx context.Context, roots Roots, evidence DutyVerifier) (snapshot Snapshot, fault *Fault) {
	if ctx == nil || !censusAbsolute(roots.Boughs) || !censusAbsolute(roots.State) || !isHex(roots.RepositorySHA256, 64) || overlap(roots.Boughs, roots.State) {
		return Snapshot{}, &Fault{Code: "UNVERIFIED", Reason: "invalid census roots"}
	}
	if err := ctx.Err(); err != nil {
		return Snapshot{}, censusFault(err, "capture cancelled")
	}
	var closers []io.Closer
	defer func() {
		for i := len(closers) - 1; i >= 0; i-- {
			if err := closers[i].Close(); err != nil {
				snapshot = Snapshot{}
				if fault == nil {
					fault = censusFault(err, "capture close")
				}
			}
		}
	}()
	var directories []*censusDirectory
	open := func(path string) (*censusDirectory, error) {
		d, err := censusOpenDirectory(path)
		if err == nil {
			for _, other := range directories {
				if os.SameFile(other.info, d.info) {
					return nil, errors.Join(censusUnsafe, d.root.Close())
				}
			}
		}
		if err == nil {
			closers = append(closers, d.root)
			directories = append(directories, d)
		}
		return d, err
	}
	boughs, err := open(roots.Boughs)
	if err != nil {
		return Snapshot{}, censusFault(err, "Bough root")
	}
	state, err := open(roots.State)
	if err != nil {
		return Snapshot{}, censusFault(err, "anchor root")
	}
	store, err := open(filepath.Join(roots.Boughs, "public-v1"))
	if err != nil {
		return Snapshot{}, censusFault(err, "public store")
	}
	ids, err := open(filepath.Join(store.path, "ids"))
	if err != nil {
		return Snapshot{}, censusFault(err, "identity bindings")
	}
	requests, err := open(filepath.Join(store.path, "requests"))
	if err != nil {
		return Snapshot{}, censusFault(err, "request bindings")
	}
	budget := &censusBudget{}
	var named []censusNamedRecord
	document := func(d *censusDirectory, name string, mode os.FileMode, limit int) ([]byte, error) {
		raw, record, err := d.readRecord(name, mode, limit, budget)
		if err == nil {
			named = append(named, record)
		}
		return raw, err
	}
	anchorRaw, err := document(state, "public-bough-anchor.v1.json", 0600, AnchorLimit)
	if err != nil {
		return Snapshot{}, censusFault(err, "anchor record")
	}
	var anchor Anchor
	if decode(anchorRaw, AnchorLimit, &anchor) != nil || anchor.Schema != schema("anchor") || anchor.RepositorySHA256 != roots.RepositorySHA256 || !isHex(anchor.GenesisSHA256, 64) {
		return Snapshot{}, censusFault(censusUnsafe, "anchor binding")
	}
	initRaw, err := document(state, "public-bough-init.v1.json", 0444, AnchorLimit)
	if err != nil {
		return Snapshot{}, censusFault(err, "initialization record")
	}
	if digest(initRaw) != anchor.GenesisSHA256 {
		return Snapshot{}, censusFault(censusUnsafe, "initialization digest")
	}
	history, historyInfo, err := store.openRecord("history", 0600)
	if err != nil {
		return Snapshot{}, censusFault(err, "retained history")
	}
	closers = append(closers, history)
	stamp, err := censusStamp(historyInfo)
	if err != nil || stamp != anchor.History {
		return Snapshot{}, censusFault(censusChanged, "history checkpoint changed")
	}
	if !validSpan(anchor.Index, IndexLimit) || anchor.Index.Offset > stamp.Length || anchor.Index.Length != stamp.Length-anchor.Index.Offset {
		return Snapshot{}, censusFault(censusUnsafe, "index is not the final frame")
	}
	read := func(span Span, limit int) ([]byte, error) {
		if span.Offset > anchor.Index.Offset-8 || span.Length > anchor.Index.Offset-8-span.Offset {
			return nil, censusUnsafe
		}
		return censusReadSpan(ctx, history, stamp.Length, span, limit, budget)
	}
	indexRaw, err := censusReadSpan(ctx, history, stamp.Length, anchor.Index, IndexLimit, budget)
	if err != nil {
		return Snapshot{}, censusFault(err, "index frame")
	}
	var index Index
	if decode(indexRaw, IndexLimit, &index) != nil || index.Schema != schema("index") || index.Sequence != anchor.Sequence || index.Live == nil || index.Sequence == 0 && index.PreviousIndex != "" || index.Sequence != 0 && (!isHex(index.PreviousIndex, 64) || index.PreviousIndex == anchor.Index.SHA256) {
		return Snapshot{}, censusFault(censusUnsafe, "index binding")
	}
	if len(index.Live) > MaxLive {
		return Snapshot{}, &Fault{Code: "BOUND_EXCEEDED", Reason: "nonterminal formation ceiling"}
	}
	genesisRaw, err := read(index.Genesis, AnchorLimit)
	if err != nil {
		return Snapshot{}, censusFault(err, "genesis frame")
	}
	var genesis Genesis
	if decode(genesisRaw, AnchorLimit, &genesis) != nil || validateGenesis(genesis) != nil || index.Genesis.Offset != 8 || index.Genesis.SHA256 != anchor.GenesisSHA256 || !bytes.Equal(initRaw, genesisRaw) || genesis.RepositorySHA256 != roots.RepositorySHA256 {
		return Snapshot{}, censusFault(censusUnsafe, "genesis association")
	}
	if index.Sequence == 0 && (len(index.Live) != 0 || anchor.Index.Offset != index.Genesis.Offset+index.Genesis.Length+8) {
		return Snapshot{}, censusFault(censusUnsafe, "nonempty initial history")
	}
	live := make([]Live, 0, len(index.Live))
	names, bookmarks := map[string]bool{}, map[string]bool{}
	previousID := ""
	for _, row := range index.Live {
		formationRaw, err := read(row.Formation, FormationLimit)
		if err != nil {
			return Snapshot{}, censusFault(err, "formation frame")
		}
		formation, key, err := DecodeFormation(formationRaw)
		if err != nil || formation.ProjectID != genesis.ProjectID || formation.Primary != genesis.Primary || formation.Bookmark != genesis.BoughPrefix+formation.Name || key.BoughID <= previousID || names[formation.Name] || bookmarks[formation.Bookmark] {
			return Snapshot{}, censusFault(censusUnsafe, "formation association or identity collision")
		}
		previousID, names[formation.Name], bookmarks[formation.Bookmark] = key.BoughID, true, true
		wallRaw, err := read(row.Wall, WallLimit)
		if err != nil {
			return Snapshot{}, censusFault(err, "wall frame")
		}
		wall, err := DecodeWall(wallRaw)
		if err != nil || row.Wall.SHA256 != formation.WallSHA256 || wall.Bough != formation.Name || !slices.Equal(wall.Scope, formation.Scope) {
			return Snapshot{}, censusFault(censusUnsafe, "wall association")
		}
		intentRaw, err := read(row.Intent, RecordLimit)
		if err != nil {
			return Snapshot{}, censusFault(err, "intent frame")
		}
		var intent Intent
		if decode(intentRaw, RecordLimit, &intent) != nil || validateIntent(intent) != nil || intent.Bough != key || intent.ProjectID != genesis.ProjectID {
			return Snapshot{}, censusFault(censusUnsafe, "intent association")
		}
		if intent.Kind == "create" && (intent.ExpectedMain != formation.BaseCommit || intent.Candidate != formation.BaseCommit || intent.Observation != formation.OriginOperation || intent.CheckedTree != "" && intent.CheckedTree != formation.BaseTree) {
			return Snapshot{}, censusFault(censusUnsafe, "creation origin association")
		}
		eventRaw, err := read(row.Event, RecordLimit)
		if err != nil {
			return Snapshot{}, censusFault(err, "lifecycle frame")
		}
		var event Event
		if decode(eventRaw, RecordLimit, &event) != nil || validateEvent(event) != nil || validateEventForIntent(intent, event) != nil || event.Bough != key || event.IntentSHA256 != row.Intent.SHA256 || event.Phase == "retired" || event.Phase == "create_cancelled" {
			return Snapshot{}, censusFault(censusUnsafe, "lifecycle association")
		}
		for _, proof := range event.Proofs {
			if networkProof(proof.Kind) && row.Adoption == nil || proof.Kind == "adoption" && (row.Adoption == nil || *row.Adoption != proof.Span) {
				return Snapshot{}, censusFault(censusUnsafe, "adoption proof association")
			}
			if _, err := read(proof.Span, RecordLimit); err != nil {
				return Snapshot{}, censusFault(err, "phase proof frame")
			}
		}
		if row.Adoption != nil {
			if event.Phase == "complete" && (!hasProof(event, "apply") || !hasProof(event, "release")) {
				return Snapshot{}, censusFault(censusUnsafe, "enrolled completion proof association")
			}
			if _, err := read(*row.Adoption, RecordLimit); err != nil {
				return Snapshot{}, censusFault(err, "adoption frame")
			}
		}
		bindingRaw, err := document(ids, key.BoughID+".json", 0444, RecordLimit)
		if err != nil {
			return Snapshot{}, censusFault(err, "identity binding record")
		}
		var binding Generation
		if decode(bindingRaw, RecordLimit, &binding) != nil || binding != key {
			return Snapshot{}, censusFault(censusUnsafe, "identity binding conflict")
		}
		handleRaw, err := document(requests, row.Intent.SHA256+".json", 0444, RecordLimit)
		if err != nil {
			return Snapshot{}, censusFault(err, "request handle")
		}
		if !bytes.Equal(handleRaw, intentRaw) {
			return Snapshot{}, censusFault(censusUnsafe, "request handle association")
		}
		live = append(live, Live{Key: key, Formation: formation, Wall: wall, Intent: intent, Event: event})
	}
	if !censusScopesDisjoint(live) {
		return Snapshot{}, censusFault(censusUnsafe, "overlapping live scope reservations")
	}
	if evidence == nil {
		return Snapshot{}, &Fault{Code: "UNVERIFIED", Reason: "duty checkpoint evidence required"}
	}
	if err := ctx.Err(); err != nil {
		return Snapshot{}, censusFault(err, "capture cancelled")
	}
	checkpoint, err := captureCheckpoint(roots, genesis, anchor, index, indexRaw)
	if err != nil {
		return Snapshot{}, censusFault(err, "canonical checkpoint binding")
	}
	if err := evidence.VerifyCheckpoint(checkpoint); err != nil {
		return Snapshot{}, &Fault{Code: "UNVERIFIED", Reason: "duty checkpoint evidence rejected"}
	}
	if err := ctx.Err(); err != nil {
		return Snapshot{}, censusFault(err, "capture cancelled")
	}
	for _, record := range named {
		info, err := record.directory.root.Lstat(record.name)
		if err != nil || !censusSameRecord(record.info, info) {
			return Snapshot{}, censusFault(censusChanged, "retained record changed during capture")
		}
	}
	finalHistory, statErr := history.Stat()
	namedHistory, nameErr := store.root.Lstat("history")
	if statErr != nil || nameErr != nil || !censusSameRecord(historyInfo, finalHistory) || !censusSameRecord(historyInfo, namedHistory) {
		return Snapshot{}, censusFault(censusChanged, "history changed during capture")
	}
	for _, child := range []struct {
		parent *censusDirectory
		name   string
		dir    *censusDirectory
	}{{boughs, "public-v1", store}, {store, "ids", ids}, {store, "requests", requests}} {
		info, err := child.parent.root.Lstat(child.name)
		if err != nil || !censusSameDirectory(info, child.dir.info) {
			return Snapshot{}, censusFault(censusChanged, "store directory changed during capture")
		}
	}
	for _, directory := range directories {
		if err := directory.recheck(); err != nil {
			return Snapshot{}, censusFault(err, "root changed during capture")
		}
	}
	return Snapshot{valid: true, anchorSHA256: digest(anchorRaw), anchor: anchor, index: index, genesis: genesis, live: live, evidence: evidence}, nil
}

type censusHistory struct {
	ctx        context.Context
	file       *os.File
	length     uint64
	frames     map[uint64]Span
	hashes     map[string]Span
	duplicates map[string]bool
	before     map[uint64]Span
	budget     censusBudget
}

func (h *censusHistory) read(span Span, limit int, before uint64) ([]byte, error) {
	if h.frames[span.Offset] != span || span.Offset > before || span.Length > before-span.Offset {
		return nil, censusUnsafe
	}
	return censusReadSpan(h.ctx, h.file, h.length, span, limit, &h.budget)
}

func (h *censusHistory) event(span Span, intent Intent, before uint64) (Event, []Attachment, error) {
	raw, err := h.read(span, RecordLimit, before)
	var event Event
	if err != nil || decode(raw, RecordLimit, &event) != nil || validateEventForIntent(intent, event) != nil {
		return Event{}, nil, errors.Join(censusUnsafe, err)
	}
	proofs := make([]Attachment, 0, len(event.Proofs))
	for _, p := range event.Proofs {
		raw, err := h.read(p.Span, RecordLimit, span.Offset-8)
		if err != nil {
			return Event{}, nil, err
		}
		proofs = append(proofs, Attachment{Kind: p.Kind, Bytes: raw})
	}
	return event, proofs, nil
}

func (h *censusHistory) live(row Row, genesis Genesis, before uint64) (Live, []Attachment, error) {
	raw, err := h.read(row.Formation, FormationLimit, before)
	f, key, decodeErr := DecodeFormation(raw)
	if err != nil || decodeErr != nil || f.ProjectID != genesis.ProjectID || f.Primary != genesis.Primary || f.Bookmark != genesis.BoughPrefix+f.Name {
		return Live{}, nil, errors.Join(censusUnsafe, err, decodeErr)
	}
	raw, err = h.read(row.Wall, WallLimit, before)
	w, decodeErr := DecodeWall(raw)
	if err != nil || decodeErr != nil || row.Wall.SHA256 != f.WallSHA256 || w.Bough != f.Name || !slices.Equal(w.Scope, f.Scope) {
		return Live{}, nil, errors.Join(censusUnsafe, err, decodeErr)
	}
	raw, err = h.read(row.Intent, RecordLimit, before)
	var intent Intent
	if err != nil || decode(raw, RecordLimit, &intent) != nil || validateIntent(intent) != nil || intent.Bough != key || intent.ProjectID != genesis.ProjectID {
		return Live{}, nil, errors.Join(censusUnsafe, err)
	}
	if intent.Kind == "create" && (intent.ExpectedMain != f.BaseCommit || intent.Candidate != f.BaseCommit || intent.Observation != f.OriginOperation || intent.CheckedTree != "" && intent.CheckedTree != f.BaseTree) {
		return Live{}, nil, censusUnsafe
	}
	event, proofs, err := h.event(row.Event, intent, before)
	if err != nil || event.Phase == "retired" || event.Phase == "create_cancelled" {
		return Live{}, nil, errors.Join(censusUnsafe, err)
	}
	if err = censusHistoryAdoption(h, row, event, before); err != nil {
		return Live{}, nil, err
	}
	return Live{Key: key, Formation: f, Wall: w, Intent: intent, Event: event}, proofs, nil
}

func censusHistoryAdoption(h *censusHistory, row Row, event Event, before uint64) error {
	for _, p := range event.Proofs {
		if networkProof(p.Kind) && row.Adoption == nil || p.Kind == "adoption" && (row.Adoption == nil || *row.Adoption != p.Span) {
			return censusUnsafe
		}
	}
	if row.Adoption != nil {
		if event.Phase == "complete" && (!hasProof(event, "apply") || !hasProof(event, "release")) {
			return censusUnsafe
		}
		_, err := h.read(*row.Adoption, RecordLimit, before)
		return err
	}
	return nil
}

func censusHistoryTransition(previous Live, origin Event, oldRow Row, eventSpan Span, event Event, proofs []Attachment) error {
	if event.PreviousEvent != oldRow.Event.SHA256 || event.Bough != previous.Key || event.IntentSHA256 != oldRow.Intent.SHA256 {
		return censusUnsafe
	}
	if event.Phase == "create_cancelled" && oldRow.Adoption != nil {
		return censusUnsafe
	}
	if previous.Event.Phase == "line_draining" && event.Phase == "line_draining" {
		additions := make([]Attachment, 0, len(proofs))
		for i, p := range event.Proofs {
			old := slices.IndexFunc(previous.Event.Proofs, func(q Proof) bool { return q.Kind == p.Kind })
			if old < 0 {
				additions = append(additions, proofs[i])
			} else if previous.Event.Proofs[old] != p {
				return censusUnsafe
			}
		}
		for _, p := range previous.Event.Proofs {
			if !slices.Contains(event.Proofs, p) {
				return censusUnsafe
			}
		}
		proofs = additions
	}
	if event.Phase == "retired" && oldRow.Adoption != nil {
		if origin.Phase != "line_draining" {
			return censusUnsafe
		}
		for _, kind := range []string{"retirement", "apply", "release", "drain"} {
			if !hasProof(origin, kind) {
				return censusUnsafe
			}
		}
	}
	if eventSpan.Offset <= oldRow.Event.Offset {
		return censusUnsafe
	}
	return validateUpdate(previous, origin.Phase, PhaseUpdate{Phase: event.Phase, Epoch: event.Epoch, Base: event.Base, Head: event.Head, Proofs: proofs})
}

// ReadRetainedOperation validates canonical custody and anchored chronology,
// not native receipt authority. Native/duty owners must still validate proof
// payloads before a recovery consumer treats the operation as accomplished.
func ReadRetainedOperation(ctx context.Context, roots Roots, snapshot Snapshot, key Generation, intentSHA256 string) (Live, Event, *Fault) {
	if ctx == nil || !snapshot.valid || snapshot.evidence == nil || !validateKey(key) || !isHex(intentSHA256, 64) {
		return Live{}, Event{}, &Fault{Code: "UNVERIFIED", Reason: "retained operation requires a complete capture and exact identity"}
	}
	if snapshot.anchor.Sequence >= censusMaxReads {
		return Live{}, Event{}, &Fault{Code: "INCOMPLETE", Reason: "retained checkpoint replay budget"}
	}
	var result Live
	var substantive Event
	err := func() (err error) {
		ids, err := censusOpenDirectory(filepath.Join(roots.Boughs, "public-v1", "ids"))
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, ids.root.Close()) }()
		requests, err := censusOpenDirectory(filepath.Join(roots.Boughs, "public-v1", "requests"))
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, requests.root.Close()) }()
		if os.SameFile(ids.info, requests.info) {
			return censusUnsafe
		}
		var budget censusBudget
		idRaw, idRecord, err := ids.readRecord(key.BoughID+".json", 0444, RecordLimit, &budget)
		var binding Generation
		if err != nil || decode(idRaw, RecordLimit, &binding) != nil || binding != key {
			return errors.Join(censusUnsafe, err)
		}
		requestRaw, requestRecord, err := requests.readRecord(intentSHA256+".json", 0444, RecordLimit, &budget)
		var requested Intent
		if err != nil || digest(requestRaw) != intentSHA256 || decode(requestRaw, RecordLimit, &requested) != nil || validateIntent(requested) != nil || requested.Bough != key || requested.ProjectID != snapshot.genesis.ProjectID {
			return errors.Join(censusUnsafe, err)
		}
		return withCapturedHistory(roots, snapshot, func(file *os.File) error {
			h := censusHistory{ctx: ctx, file: file, length: snapshot.anchor.History.Length, frames: map[uint64]Span{}, hashes: map[string]Span{}, duplicates: map[string]bool{}, before: map[uint64]Span{}, budget: budget}
			var previousFrame Span
			if err := scanFrames(file, h.length, time.Now().Add(5*time.Second), func(span Span, raw []byte) (bool, error) {
				if err := ctx.Err(); err != nil {
					return false, err
				}
				if _, exists := h.hashes[span.SHA256]; exists {
					h.duplicates[span.SHA256] = true
				}
				h.frames[span.Offset], h.hashes[span.SHA256], h.before[span.Offset] = span, span, previousFrame
				previousFrame = span
				return false, nil
			}); err != nil {
				return err
			}
			type historyCheckpoint struct {
				span  Span
				index Index
			}
			var chain []historyCheckpoint
			span, sequence := snapshot.anchor.Index, snapshot.anchor.Sequence
			for {
				raw, err := h.read(span, IndexLimit, h.length)
				var index Index
				if err != nil || decode(raw, IndexLimit, &index) != nil || index.Schema != schema("index") || index.Sequence != sequence || index.Genesis != snapshot.index.Genesis || index.Live == nil || len(index.Live) > MaxLive {
					return errors.Join(censusUnsafe, err)
				}
				chain = append(chain, historyCheckpoint{span, index})
				if sequence == 0 {
					if index.PreviousIndex != "" || len(index.Live) != 0 || span.Offset != index.Genesis.Offset+index.Genesis.Length+8 {
						return censusUnsafe
					}
					break
				}
				prior, ok := h.hashes[index.PreviousIndex]
				if !ok || h.duplicates[index.PreviousIndex] || prior.Offset >= span.Offset {
					return censusUnsafe
				}
				span, sequence = prior, sequence-1
			}
			slices.Reverse(chain)
			var oldRow Row
			var previous Live
			var origin Event
			seen, removed := false, false
			for _, checkpoint := range chain {
				var row Row
				found, lastID := false, ""
				for _, candidate := range checkpoint.index.Live {
					if !isHex(candidate.Formation.SHA256, 64) {
						return censusUnsafe
					}
					id := candidate.Formation.SHA256[:32]
					if id <= lastID {
						return censusUnsafe
					}
					lastID = id
					if id == key.BoughID {
						if candidate.Formation.SHA256 != key.FormationSHA256 || removed {
							return censusUnsafe
						}
						row, found = candidate, true
					}
				}
				if !found {
					if !seen || removed {
						continue
					}
					terminal := h.before[checkpoint.span.Offset]
					event, proofs, err := h.event(terminal, previous.Intent, checkpoint.span.Offset-8)
					if err != nil || event.Phase != "retired" && event.Phase != "create_cancelled" || censusHistoryTransition(previous, origin, oldRow, terminal, event, proofs) != nil || censusHistoryAdoption(&h, oldRow, event, terminal.Offset-8) != nil {
						return errors.Join(censusUnsafe, err)
					}
					previous.Event, origin, removed = event, event, true
					if event.IntentSHA256 == intentSHA256 {
						result, substantive = previous, event
					}
					continue
				}
				if seen && reflect.DeepEqual(row, oldRow) {
					continue
				}
				if row.Event != h.before[checkpoint.span.Offset] {
					return censusUnsafe
				}
				current, proofs, err := h.live(row, snapshot.genesis, checkpoint.span.Offset-8)
				if err != nil || current.Key != key || seen && (row.Formation != oldRow.Formation || row.Wall != oldRow.Wall || oldRow.Adoption != nil && (row.Adoption == nil || *row.Adoption != *oldRow.Adoption)) {
					return errors.Join(censusUnsafe, err)
				}
				if oldRow.Adoption == nil && row.Adoption != nil && !slices.Contains(current.Event.Proofs, Proof{Kind: "adoption", Span: *row.Adoption}) {
					return censusUnsafe
				}
				if !seen || current.Intent != previous.Intent {
					var prior *Live
					var previousSHA string
					if seen {
						prior, previousSHA = &previous, oldRow.Event.SHA256
					}
					reservation, err := makeReservation(current.Intent, snapshot.genesis, prior, previousSHA)
					reservation.IntentSHA256 = row.Intent.SHA256
					if err != nil || !reflect.DeepEqual(reservation, current.Event) || !reflect.DeepEqual(row.Adoption, oldRow.Adoption) {
						return errors.Join(censusUnsafe, err)
					}
				} else if err = censusHistoryTransition(previous, origin, oldRow, row.Event, current.Event, proofs); err != nil {
					return err
				}
				if current.Event.Phase == "hold" {
					if previous.Event.Phase == "hold" || previous.Event.Phase == "complete" || previous.Event.Base != current.Event.Base || previous.Event.Head != current.Event.Head || previous.Event.Epoch != current.Event.Epoch {
						return censusUnsafe
					}
					origin = previous.Event
				} else {
					origin = current.Event
				}
				previous, oldRow, seen = current, row, true
				if current.Event.IntentSHA256 == intentSHA256 {
					result, substantive = current, origin
				}
			}
			if result.Key != key || result.Intent != requested {
				return censusUnsafe
			}
			if result.Event.Phase != "complete" && result.Event.Phase != "retired" && result.Event.Phase != "create_cancelled" {
				if removed || !reflect.DeepEqual(result, previous) || !slices.ContainsFunc(snapshot.live, func(row Live) bool { return reflect.DeepEqual(row, result) }) {
					return censusUnsafe
				}
			}
			indexRaw, err := h.read(snapshot.anchor.Index, IndexLimit, h.length)
			if err != nil {
				return err
			}
			checkpoint, err := captureCheckpoint(roots, snapshot.genesis, snapshot.anchor, snapshot.index, indexRaw)
			if err != nil {
				return err
			}
			if err = snapshot.evidence.VerifyCheckpoint(checkpoint); err != nil {
				return &Fault{Code: "UNVERIFIED", Reason: "retained operation duty checkpoint rejected"}
			}
			for _, record := range []censusNamedRecord{idRecord, requestRecord} {
				info, err := record.directory.root.Lstat(record.name)
				if err != nil || !censusSameRecord(record.info, info) {
					return errors.Join(censusChanged, err)
				}
			}
			return errors.Join(ctx.Err(), ids.recheck(), requests.recheck())
		})
	}()
	if err != nil {
		var limit *Fault
		if errors.As(err, &limit) && limit.Code == "BOUND_EXCEEDED" {
			return Live{}, Event{}, &Fault{Code: "INCOMPLETE", Reason: "retained operation read budget"}
		}
		return Live{}, Event{}, censusFault(err, "retained operation chronology")
	}
	return result, substantive, nil
}
