package land

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
)

var ErrPublicBoughNative = errors.New("PUBLIC_BOUGH_NATIVE_HELD")

const publicBoughHistoryBytes = 64 << 20
const publicBoughHistoryFrames = 65536

// PublicBoughAttachments reads existing public custody. It never creates a
// directory, publishes a record, or treats storage integrity as duty authority.
type PublicBoughAttachments struct {
	roots  boughpublic.Roots
	duties boughpublic.DutyVerifier
}

func (a *PublicBoughAttachments) original(ctx context.Context, intentSHA256 string) (boughpublic.Live, error) {
	if a == nil || ctx == nil || !state.Hex(intentSHA256, 64) {
		return boughpublic.Live{}, ErrPublicBoughNative
	}
	raw, file, err := publicBoughReadFile(filepath.Join(a.roots.Boughs, "public-v1/requests", intentSHA256+".json"), 0444, boughpublic.RecordLimit)
	if err != nil {
		return boughpublic.Live{}, err
	}
	defer file.file.Close()
	var intent boughpublic.Intent
	if state.Digest(raw) != intentSHA256 || state.Decode(raw, &intent) != nil {
		return boughpublic.Live{}, ErrPublicBoughNative
	}
	snapshot, fault := boughpublic.ReadSnapshot(ctx, a.roots, a.duties)
	if fault != nil {
		return boughpublic.Live{}, fault
	}
	live, _, fault := boughpublic.ReadRetainedOperation(ctx, a.roots, snapshot, intent.Bough, intentSHA256)
	if fault != nil || live.Intent != intent {
		return boughpublic.Live{}, errors.Join(ErrPublicBoughNative, fault)
	}
	return live, file.recheck()
}

func NewPublicBoughAttachments(roots boughpublic.Roots, duties boughpublic.DutyVerifier) (*PublicBoughAttachments, error) {
	if duties == nil || !publicBoughPath(roots.Boughs) || !publicBoughPath(roots.State) || !state.Hex(roots.RepositorySHA256, 64) || roots.Boughs == roots.State || strings.HasPrefix(roots.Boughs, roots.State+"/") || strings.HasPrefix(roots.State, roots.Boughs+"/") {
		return nil, errors.Join(ErrPublicBoughNative, errors.New("exact public roots and independent duty owner required"))
	}
	return &PublicBoughAttachments{roots: roots, duties: duties}, nil
}

func publicBoughPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/"
}

type publicBoughFile struct {
	file *os.File
	info os.FileInfo
	path string
}

// Check all ancestors as well as the opened final identity. This is sampled
// same-account custody, not exclusion of an uncooperative same-UID writer.
func publicBoughOpen(path string, directory bool, mode os.FileMode) (*publicBoughFile, error) {
	if !publicBoughPath(path) {
		return nil, ErrPublicBoughNative
	}
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		info, err := os.Lstat(parent)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.Join(ErrPublicBoughNative, err)
		}
		if parent == "/" {
			break
		}
	}
	flags := os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if directory {
		flags |= syscall.O_DIRECTORY
	}
	file, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, errors.Join(ErrPublicBoughNative, err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm() != mode || directory != info.IsDir() || !directory && (!info.Mode().IsRegular() || stat.Nlink != 1) {
		_ = file.Close()
		return nil, errors.Join(ErrPublicBoughNative, errors.New("unsafe public custody entry"))
	}
	result := &publicBoughFile{file, info, path}
	if err := result.recheck(); err != nil {
		_ = file.Close()
		return nil, err
	}
	return result, nil
}

func (f *publicBoughFile) recheck() error {
	opened, err := f.file.Stat()
	named, namedErr := os.Lstat(f.path)
	if err != nil || namedErr != nil || named.Mode()&os.ModeSymlink != 0 || !os.SameFile(opened, named) || !publicBoughStableInfo(opened, f.info) {
		return errors.Join(ErrPublicBoughNative, errors.New("public custody identity changed"), err, namedErr)
	}
	for parent := filepath.Dir(f.path); ; parent = filepath.Dir(parent) {
		info, err := os.Lstat(parent)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.Join(ErrPublicBoughNative, err)
		}
		if parent == "/" {
			break
		}
	}
	return nil
}

func publicBoughCTime(info os.FileInfo) int64 {
	value := reflect.ValueOf(info.Sys())
	if value.Kind() != reflect.Pointer || value.IsNil() {
		return -1
	}
	value = value.Elem()
	for _, name := range []string{"Ctim", "Ctimespec"} {
		field := value.FieldByName(name)
		if field.IsValid() && field.Kind() == reflect.Struct {
			sec, nsec := field.FieldByName("Sec"), field.FieldByName("Nsec")
			if sec.IsValid() && nsec.IsValid() && sec.CanInt() && nsec.CanInt() {
				return sec.Int()*1e9 + nsec.Int()
			}
		}
	}
	return -1
}

func publicBoughStableInfo(left, right os.FileInfo) bool {
	l, lok := left.Sys().(*syscall.Stat_t)
	r, rok := right.Sys().(*syscall.Stat_t)
	return lok && rok && os.SameFile(left, right) && left.Mode() == right.Mode() && left.Size() == right.Size() && left.ModTime() == right.ModTime() && l.Uid == r.Uid && l.Nlink == r.Nlink && publicBoughCTime(left) >= 0 && publicBoughCTime(left) == publicBoughCTime(right)
}

func publicBoughReadFile(path string, mode os.FileMode, limit int) ([]byte, *publicBoughFile, error) {
	f, err := publicBoughOpen(path, false, mode)
	if err != nil {
		return nil, nil, err
	}
	if f.info.Size() < 1 || f.info.Size() > int64(limit) {
		_ = f.file.Close()
		return nil, nil, errors.Join(ErrPublicBoughNative, errors.New("public record byte budget exceeded"))
	}
	raw := make([]byte, f.info.Size())
	_, err = io.ReadFull(f.file, raw)
	if err = errors.Join(err, f.recheck()); err != nil {
		_ = f.file.Close()
		return nil, nil, err
	}
	return raw, f, nil
}

// Read retrieves a proof from an exact event in the original anchored intent
// chain, including an old completed operation after same-name reuse. Returned
// bytes are integrity evidence only; their native/D/T2 owner must interpret them.
func (a *PublicBoughAttachments) Read(ctx context.Context, key boughpublic.Generation, intentSHA256, eventPhase, kind string) (raw []byte, err error) {
	if a == nil || ctx == nil || eventPhase == "" || kind == "" || !state.Hex(intentSHA256, 64) {
		return nil, ErrPublicBoughNative
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	snapshot, fault := boughpublic.ReadSnapshot(ctx, a.roots, a.duties)
	if fault != nil {
		return nil, fault
	}
	live, _, fault := boughpublic.ReadRetainedOperation(ctx, a.roots, snapshot, key, intentSHA256)
	if fault != nil {
		return nil, fault
	}
	_, version := snapshot.Version()
	anchorRaw, anchorFile, err := publicBoughReadFile(filepath.Join(a.roots.State, "public-bough-anchor.v1.json"), 0600, boughpublic.AnchorLimit)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, anchorFile.file.Close()) }()
	var anchor boughpublic.Anchor
	if state.Decode(anchorRaw, &anchor) != nil || state.Digest(anchorRaw) != version || anchor.RepositorySHA256 != a.roots.RepositorySHA256 || anchor.History.Length > publicBoughHistoryBytes {
		return nil, errors.Join(ErrPublicBoughNative, errors.New("public anchor differs or history exceeds byte budget"))
	}
	directories := []*publicBoughFile{}
	for _, path := range []string{a.roots.Boughs, a.roots.State, filepath.Join(a.roots.Boughs, "public-v1")} {
		d, openErr := publicBoughOpen(path, true, 0700)
		if openErr != nil {
			return nil, openErr
		}
		directories = append(directories, d)
		defer func() { err = errors.Join(err, d.file.Close()) }()
	}
	history, err := publicBoughOpen(filepath.Join(a.roots.Boughs, "public-v1/history"), false, 0600)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, history.file.Close()) }()
	if !publicBoughStampMatches(history.info, anchor.History) {
		return nil, errors.Join(ErrPublicBoughNative, errors.New("history does not match the captured anchor"))
	}
	frames := map[string]boughpublic.Span{}
	for offset, count := uint64(0), 0; offset < anchor.History.Length; count++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if count >= publicBoughHistoryFrames || anchor.History.Length-offset < 8 {
			return nil, errors.Join(ErrPublicBoughNative, errors.New("history frame budget or framing failure"))
		}
		var header [8]byte
		if _, err := history.file.ReadAt(header[:], int64(offset)); err != nil {
			return nil, err
		}
		length := binary.BigEndian.Uint64(header[:])
		if length == 0 || length > boughpublic.IndexLimit || length > anchor.History.Length-offset-8 {
			return nil, ErrPublicBoughNative
		}
		payload := make([]byte, length)
		if _, err := history.file.ReadAt(payload, int64(offset+8)); err != nil {
			return nil, err
		}
		digest := state.Digest(payload)
		if _, exists := frames[digest]; exists {

			frames[digest] = boughpublic.Span{}
		} else {
			frames[digest] = boughpublic.Span{Offset: offset + 8, Length: length, SHA256: digest}
		}
		offset += 8 + length
	}
	event := live.Event
	seen := map[string]bool{}
	var selected *boughpublic.Proof
	for count := 0; ; count++ {
		encoded, encodeErr := state.Encode(event)
		digest := state.Digest(encoded)
		span, exists := frames[digest]
		if encodeErr != nil || !exists || span.Length == 0 || seen[digest] || count >= publicBoughHistoryFrames || event.Bough != key || event.IntentSHA256 != intentSHA256 {
			return nil, errors.Join(ErrPublicBoughNative, errors.New("original event chain is unavailable or ambiguous"))
		}
		seen[digest] = true
		if event.Phase == eventPhase {
			for _, proof := range event.Proofs {
				if proof.Kind == kind {
					if selected != nil && *selected != proof {
						return nil, errors.Join(ErrPublicBoughNative, errors.New("phase has multiple distinct attachment identities"))
					}
					value := proof
					selected = &value
				}
			}
		}
		if event.Phase == "reserved" {
			break
		}
		prior, ok := frames[event.PreviousEvent]
		if !ok || prior.Length == 0 || prior.Offset >= span.Offset || prior.Length > boughpublic.RecordLimit {
			return nil, ErrPublicBoughNative
		}
		previous, readErr := publicBoughReadSpan(history.file, prior, anchor.History.Length)
		var next boughpublic.Event
		if readErr != nil || state.Decode(previous, &next) != nil {
			return nil, errors.Join(ErrPublicBoughNative, readErr)
		}
		event = next
	}
	if selected == nil {
		return nil, errors.Join(ErrPublicBoughNative, errors.New("requested original phase attachment is absent"))
	}
	raw, err = publicBoughReadSpan(history.file, selected.Span, anchor.History.Length)
	if err != nil || len(raw) > boughpublic.RecordLimit {
		return nil, errors.Join(ErrPublicBoughNative, err)
	}
	for _, d := range directories {
		if err := d.recheck(); err != nil {
			return nil, err
		}
	}
	if err := errors.Join(history.recheck(), anchorFile.recheck()); err != nil {
		return nil, err
	}
	fresh, fault := boughpublic.ReadSnapshot(ctx, a.roots, a.duties)
	_, finalVersion := fresh.Version()
	if fault != nil || finalVersion != version {
		return nil, errors.Join(ErrPublicBoughNative, errors.New("public custody changed during attachment capture"), fault)
	}
	return append([]byte(nil), raw...), nil
}

func publicBoughReadSpan(file *os.File, span boughpublic.Span, end uint64) ([]byte, error) {
	if span.Offset < 8 || span.Length == 0 || span.Length > boughpublic.IndexLimit || span.Offset > end || span.Length > end-span.Offset || !state.Hex(span.SHA256, 64) {
		return nil, ErrPublicBoughNative
	}
	var header [8]byte
	if _, err := file.ReadAt(header[:], int64(span.Offset-8)); err != nil || binary.BigEndian.Uint64(header[:]) != span.Length {
		return nil, errors.Join(ErrPublicBoughNative, err)
	}
	raw := make([]byte, span.Length)
	if _, err := file.ReadAt(raw, int64(span.Offset)); err != nil || state.Digest(raw) != span.SHA256 {
		return nil, errors.Join(ErrPublicBoughNative, err)
	}
	return raw, nil
}

func publicBoughStampMatches(info os.FileInfo, stamp boughpublic.Stamp) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && uint64(stat.Dev) == stamp.Device && stat.Ino == stamp.Inode && uint64(info.Size()) == stamp.Length && info.ModTime().UnixNano() == stamp.MtimeNS && publicBoughCTime(info) == stamp.CtimeNS
}

// NativeRequest additionally applies the existing native owner's closed decoder
// and binds every effect identity to the original public fold, not its name.
func (a *PublicBoughAttachments) NativeRequest(ctx context.Context, key boughpublic.Generation, intentSHA256, phase string) ([]byte, error) {
	if phase != "primary" {
		return nil, errors.Join(ErrPublicBoughNative, errors.New("successor/T2 native request decoder is not supplied by the primary owner"))
	}
	raw, err := a.Read(ctx, key, intentSHA256, "primary_initiated", "native")
	if err != nil {
		return nil, err
	}
	native, err := receipt.DecodeNativeRequest(raw)
	if err != nil {
		return nil, err
	}
	snapshot, fault := boughpublic.ReadSnapshot(ctx, a.roots, a.duties)
	if fault != nil {
		return nil, fault
	}
	live, _, fault := boughpublic.ReadRetainedOperation(ctx, a.roots, snapshot, key, intentSHA256)
	if fault != nil || live.Intent.Kind != "fold" || native.PublicIntentSHA256 != intentSHA256 || native.Phase != phase || native.Primary != live.Formation.Primary || native.Expected != live.Intent.ExpectedMain || native.Candidate != live.Intent.Candidate || native.Tree != live.Intent.CheckedTree {
		return nil, errors.Join(ErrPublicBoughNative, errors.New("native request does not bind the exact original public fold"), fault)
	}
	canonical, _ := state.Encode(native)
	if !bytes.Equal(raw, canonical) {
		return nil, ErrPublicBoughNative
	}
	return raw, nil
}

func (a *PublicBoughAttachments) SuccessorRequest(ctx context.Context, key boughpublic.Generation, intentSHA256 string) ([]byte, error) {
	raw, err := a.Read(ctx, key, intentSHA256, "successor_initiated", "native")
	if err != nil {
		return nil, err
	}
	n, err := receipt.DecodeFoldSuccessorRequest(raw)
	if err != nil || n.IntentSHA256 != intentSHA256 || n.BoughID != key.BoughID || n.FormationSHA256 != key.FormationSHA256 {
		return nil, errors.Join(err, ErrPublicBoughNative)
	}
	return raw, nil
}
func (a *PublicBoughAttachments) SuccessorProof(ctx context.Context, key boughpublic.Generation, intentSHA256 string) ([]byte, error) {
	raw, err := a.Read(ctx, key, intentSHA256, "successor_proven", "native")
	if err != nil {
		return nil, err
	}
	p, err := receipt.DecodeFoldSuccessorProof(raw)
	if err != nil {
		return nil, err
	}
	request, err := a.SuccessorRequest(ctx, key, intentSHA256)
	if err != nil || p.RequestSHA256 != state.Digest(request) {
		return nil, errors.Join(err, ErrPublicBoughNative)
	}
	return raw, nil
}
