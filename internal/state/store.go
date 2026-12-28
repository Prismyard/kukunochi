// Package state publishes external guard evidence. Readers never create roots,
// locks, or recovery records. Admission for a Board reader is a separate policy;
// the private 0700 root does not grant a world-readable audience.
package state

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"

	"github.com/prismyard/kukunochi/internal/sysport"
)

type PublicationError struct {
	Name      string
	Published bool
	Err       error
}

// ErrRootIdentityChanged reports a failed descriptor/name identity fence.
var ErrRootIdentityChanged = errors.New("state root identity changed")

// ErrUnsupportedDirectoryFilesystem means child-directory identity semantics
// have not been admitted for this initialization protocol.
var ErrUnsupportedDirectoryFilesystem = errors.New("unsupported directory filesystem")

// PrivateRootError reports only the observed permission bits and whether the
// root is owned by the effective caller. It deliberately retains no path or
// owner identifier, so callers can attach a known role without exposing it.
type PrivateRootError struct {
	Mode         uint32
	OwnerKnown   bool
	OwnerMatches bool
	SpecialBits  bool
}

func (*PrivateRootError) Error() string {
	return "state writer requires caller-owned private root"
}

func privateRootRefusal(info os.FileInfo, callerUID uint32) *PrivateRootError {
	stat, known := info.Sys().(*syscall.Stat_t)
	known = known && stat != nil
	mode := uint32(info.Mode().Perm())
	if known && stat.Uid == callerUID && mode == 0700 {
		return nil
	}
	return &PrivateRootError{Mode: mode, OwnerKnown: known, OwnerMatches: known && stat.Uid == callerUID}
}

func (e *PublicationError) Error() string {
	return fmt.Sprintf("state publish %s (published=%t): %v", e.Name, e.Published, e.Err)
}
func (e *PublicationError) Unwrap() error { return e.Err }

type Store struct {
	path          string
	root          *os.Root
	identity      os.FileInfo
	syncDirectory func(*os.Root) error
	cardsPolicy   bool
}

func (s *Store) Path() string { return s.path }

// ReconcilePending removes only Store.Publish's exact private temporary names.
// The caller must hold the external ownership lock for this root, so no live
// publisher can still own one of these files. A single-link file has not
// published any effect; a two-link file is removed only when its immutable
// public sibling is present in the same root. Any other identity fails closed.
func ReconcilePending(path string) error {
	root, _, err := physical(path, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	names, readErr := directory.Readdirnames(-1)
	closeErr := directory.Close()
	if readErr != nil || closeErr != nil {
		return errors.Join(readErr, closeErr)
	}
	sort.Strings(names)
	changed := false
	for _, name := range names {
		if !publishPendingName(name) {
			continue
		}
		info, err := root.Lstat(name)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.Mode().IsRegular() || stat.Uid != uint32(os.Geteuid()) ||
			(stat.Nlink != 1 && stat.Nlink != 2) || (info.Mode().Perm() != 0o600 && info.Mode().Perm() != 0o444 && info.Mode().Perm() != 0o555) {
			return errors.New("pending state publication has an unsafe identity")
		}
		if stat.Nlink == 2 {
			linked := false
			for _, other := range names {
				if !validName(other) {
					continue
				}
				candidate, candidateErr := root.Lstat(other)
				if candidateErr != nil {
					return candidateErr
				}
				if os.SameFile(info, candidate) {
					linked = true
					break
				}
			}
			if !linked {
				return errors.New("pending state publication has no exact public sibling")
			}
		}
		if err = root.Remove(name); err != nil {
			return err
		}
		changed = true
	}
	if changed {
		return syncDirectory(root)
	}
	return nil
}

func publishPendingName(name string) bool {
	const prefix = ".pending."
	if len(name) != len(prefix)+32 || !strings.HasPrefix(name, prefix) {
		return false
	}
	_, err := hex.DecodeString(name[len(prefix):])
	return err == nil
}

// PublishContent permits immutable content-addressed reuse only. Ordinary
// decision publication still rejects EEXIST, even for equal bytes.
func (s *Store) PublishContent(name string, data []byte) error {
	return s.publishContentMode(name, data, 0444)
}

// PublishExecutableContent retains exact executable bytes with the same
// no-overwrite and directory-sync boundary as immutable evidence publication.
func (s *Store) PublishExecutableContent(name string, data []byte) error {
	return s.publishContentMode(name, data, 0555)
}

func (s *Store) publishContentMode(name string, data []byte, mode os.FileMode) error {
	err := s.publishMode(name, data, mode)
	if !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := s.Recheck(); err != nil {
		return err
	}
	before, err := s.root.Lstat(name)
	if err != nil {
		return err
	}
	if readErr := verifyBytesMode(s.path, name, data, mode); readErr != nil {
		return errors.New("existing content-addressed record is not exact immutable bytes")
	}
	if err = s.syncDirectory(s.root); err != nil {
		return &PublicationError{Name: name, Published: true, Err: err}
	}
	if err = s.Recheck(); err != nil {
		return &PublicationError{Name: name, Published: true, Err: err}
	}
	after, err := s.root.Lstat(name)
	if err != nil || !stableRecord(before, after) {
		return &PublicationError{Name: name, Published: true, Err: errors.New("retained content identity changed during directory sync")}
	}
	return nil
}

// OpenReadRoot creates no directories and follows no symlink ancestor.
func OpenReadRoot(path string) (*os.Root, os.FileInfo, error) { return physical(path, false) }

func (s *Store) Read(name string, max int64) ([]byte, error) {
	if err := s.Recheck(); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %v", ErrRootIdentityChanged, err)
		}
		return nil, err
	}
	raw, err := readModeAt(s.root, name, max, 0444)
	if checkErr := s.Recheck(); checkErr != nil {
		if errors.Is(checkErr, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %v", ErrRootIdentityChanged, checkErr)
		}
		return nil, checkErr
	}
	return raw, err
}

// ConfirmDurable makes an already-linked immutable record durable before a
// caller treats it as decision evidence. It is the recovery half of Publish:
// PublicationError.Published proves only that the link was observed, not that
// the containing directory reached stable storage. A successful return proves
// an exact, stable identity on both sides of a successful directory sync.
func (s *Store) ConfirmDurable(name string, data []byte) error {
	return s.ConfirmDurableRecords(map[string][]byte{name: data})
}

// ConfirmDurableRecords establishes one directory durability boundary for a
// closed set of already-linked records. This is also required on process
// reentry: a former publisher can die after unlinking its temporary name but
// before syncing the directory, leaving visible evidence with no residue.
func (s *Store) ConfirmDurableRecords(records map[string][]byte) error {
	if len(records) == 0 {
		return errors.New("no durable records to confirm")
	}
	if err := s.Recheck(); err != nil {
		return err
	}
	names := make([]string, 0, len(records))
	before := make(map[string]os.FileInfo, len(records))
	for name, data := range records {
		if !validName(name) || len(data) == 0 {
			return errors.New("unsafe durable confirmation")
		}
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		info, err := s.root.Lstat(name)
		readErr := verifyBytesMode(s.path, name, records[name], 0444)
		if err != nil || readErr != nil {
			return errors.Join(errors.New("retained durable record bytes differ"), err, readErr)
		}
		before[name] = info
	}
	if err := s.syncDirectory(s.root); err != nil {
		return &PublicationError{Name: strings.Join(names, ","), Published: true, Err: err}
	}
	if err := s.Recheck(); err != nil {
		return &PublicationError{Name: strings.Join(names, ","), Published: true, Err: err}
	}
	for _, name := range names {
		after, err := s.root.Lstat(name)
		readErr := verifyBytesMode(s.path, name, records[name], 0444)
		if err != nil || readErr != nil || !stableRecord(before[name], after) {
			return &PublicationError{Name: name, Published: true, Err: errors.Join(errors.New("retained durable record changed after directory sync"), err, readErr)}
		}
	}
	return nil
}
func (s *Store) List(prefix string) ([]string, error) {
	if strings.ContainsAny(prefix, "/\\\x00") {
		return nil, errors.New("invalid state prefix")
	}
	if err := s.Recheck(); err != nil {
		return nil, err
	}
	f, err := s.root.Open(".")
	if err != nil {
		return nil, err
	}
	names, err := f.Readdirnames(-1)
	ce := f.Close()
	if err != nil || ce != nil {
		return nil, errors.Join(err, ce)
	}
	selected := []string{}
	for _, name := range names {
		if strings.HasPrefix(name, prefix) {
			if !validName(name) {
				return nil, errors.New("invalid state evidence name")
			}
			selected = append(selected, name)
		}
	}
	sort.Strings(selected)
	return selected, s.Recheck()
}

func validName(name string) bool {
	return name != "" && name[0] != '.' && filepath.Base(name) == name && !strings.ContainsAny(name, "/\\\x00\r\n")
}
func Digest(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }

// physical opens each ancestor with O_NOFOLLOW. Only explicit publication may
// create a missing final component; it never repairs permissions or ancestry.
func physical(path string, create bool) (*os.Root, os.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, nil, errors.New("noncanonical state root")
	}
	fd, e := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, nil, e
	}
	parts := strings.Split(path[1:], "/")
	for i, p := range parts {
		next, err := sysport.Openat(fd, p, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if create && i == len(parts)-1 && errors.Is(err, syscall.ENOENT) {
			if me := sysport.Mkdirat(fd, p, 0700); me == nil {
				if se := syscall.Fsync(fd); se != nil {
					syscall.Close(fd)
					return nil, nil, se
				}
			} else if !errors.Is(me, syscall.EEXIST) {
				syscall.Close(fd)
				return nil, nil, me
			}
			next, err = sysport.Openat(fd, p, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		}
		syscall.Close(fd)
		if err != nil {
			return nil, nil, err
		}
		fd = next
	}
	f := os.NewFile(uintptr(fd), path)
	info, e := f.Stat()
	if e != nil {
		f.Close()
		return nil, nil, e
	}
	root, e := os.OpenRoot(path)
	if e == nil {
		opened, statErr := root.Stat(".")
		if statErr != nil || !os.SameFile(info, opened) {
			root.Close()
			root = nil
			e = errors.New("state root changed while retaining descriptor")
		}
	}
	ce := f.Close()
	if e != nil || ce != nil {
		if root != nil {
			root.Close()
		}
		return nil, nil, errors.Join(e, ce)
	}
	return root, info, nil
}

func nested(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+string(os.PathSeparator)) || strings.HasPrefix(b, a+string(os.PathSeparator))
}

func resolveExistingAncestor(path string) (string, error) {
	var suffix []string
	for {
		real, err := filepath.EvalSymlinks(path)
		if err == nil {
			for index := len(suffix) - 1; index >= 0; index-- {
				real = filepath.Join(real, suffix[index])
			}
			return real, nil
		}
		if !errors.Is(err, os.ErrNotExist) || path == "/" {
			return "", err
		}
		suffix = append(suffix, filepath.Base(path))
		path = filepath.Dir(path)
	}
}
func ValidateRoot(path string, forbidden []string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return errors.New("noncanonical state root")
	}
	for _, p := range forbidden {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || nested(path, p) {
			return errors.New("state root aliases or nests a protected root")
		}
		real, err := resolveExistingAncestor(p)
		if err != nil {
			return err
		}
		if nested(path, real) {
			return errors.New("state root aliases a protected root")
		}
	}
	return nil
}
func OpenWriter(path string, forbidden []string) (*Store, error) {
	return openWriter(path, forbidden, true)
}

// directoryPolicy admits creation only where directory link-count changes are
// known. Existing private children can be reused without making that assumption.
func directoryPolicy(fsType uint32) error {
	switch fsType {
	case 0x58465342, 0xef53, 0x01021994:
		return nil
	default:
		return ErrUnsupportedDirectoryFilesystem
	}
}

// OpenWriterWithChildren establishes intended private children before retaining
// the parent's publication identity. Child creation is descriptor-relative and
// requires a filesystem with known directory-link behavior; reuse only validates.
func OpenWriterWithChildren(path string, children, forbidden []string) (*Store, error) {
	return openWriterWithChildren(path, children, forbidden, directoryPolicy)
}

func openWriterWithChildren(path string, children, forbidden []string, classify func(uint32) error) (*Store, error) {
	if len(children) == 0 {
		return nil, errors.New("missing state child names")
	}
	names := make(map[string]bool, len(children))
	for _, child := range children {
		if !validName(child) || names[child] {
			return nil, errors.New("invalid state child name")
		}
		names[child] = true
	}
	s, err := OpenWriter(path, forbidden)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Store, error) { return nil, errors.Join(err, s.Close()) }
	if err := s.Recheck(); err != nil {
		return fail(err)
	}
	missing := false
	for _, child := range children {
		if _, err := s.root.Lstat(child); errors.Is(err, os.ErrNotExist) {
			missing = true
		} else if err != nil {
			return fail(err)
		}
	}
	created := uint64(0)
	if missing {
		f, err := s.root.Open(".")
		if err != nil {
			return fail(err)
		}
		var fs syscall.Statfs_t
		statErr := syscall.Fstatfs(int(f.Fd()), &fs)
		closeErr := f.Close()
		if err := errors.Join(statErr, closeErr); err != nil {
			return fail(err)
		}
		if err := classify(uint32(fs.Type)); err != nil {
			return fail(err)
		}
		for _, child := range children {
			if err := s.root.Mkdir(child, 0700); err == nil {
				created++
				if err := syncDirectory(s.root); err != nil {
					return fail(err)
				}
			} else if !errors.Is(err, os.ErrExist) {
				return fail(err)
			}
		}
	}
	opened, err := s.root.Stat(".")
	if err != nil {
		return fail(err)
	}
	oldStat, oldOK := s.identity.Sys().(*syscall.Stat_t)
	newStat, newOK := opened.Sys().(*syscall.Stat_t)
	if !oldOK || !newOK || !os.SameFile(s.identity, opened) || s.identity.Mode() != opened.Mode() ||
		oldStat.Uid != newStat.Uid || oldStat.Gid != newStat.Gid ||
		!sysport.DirLinksGrewBy(uint64(oldStat.Nlink), uint64(newStat.Nlink), uint64(created)) {
		return fail(ErrRootIdentityChanged)
	}
	s.identity = opened
	if err := s.Recheck(); err != nil {
		return fail(err)
	}

	for _, child := range children {
		childStore, err := OpenExistingWriter(filepath.Join(path, child), forbidden)
		if err != nil {
			return fail(err)
		}
		anchored, err := s.root.OpenRoot(child)
		if err != nil {
			childStore.Close()
			return fail(err)
		}
		childInfo, statErr := anchored.Stat(".")
		closeErr := anchored.Close()
		if statErr == nil && !sameOwnerMode(childInfo, childStore.identity) {
			statErr = ErrRootIdentityChanged
		}
		checkErr := childStore.Recheck()
		childCloseErr := childStore.Close()
		if err := errors.Join(statErr, closeErr, checkErr, childCloseErr, s.Recheck()); err != nil {
			return fail(err)
		}
	}
	return s, nil
}

// OpenExistingWriter provides the same descriptor-bound private store as
// OpenWriter, but never creates a missing root or parent. It is for consumers
// that must treat disappearance of previously allocated custody as a hold.
func OpenExistingWriter(path string, forbidden []string) (*Store, error) {
	return openWriter(path, forbidden, false)
}

func openWriter(path string, forbidden []string, create bool) (*Store, error) {
	if e := ValidateRoot(path, forbidden); e != nil {
		return nil, e
	}
	root, info, e := physical(path, create)
	if e != nil {
		return nil, e
	}
	if refusal := privateRootRefusal(info, uint32(os.Geteuid())); refusal != nil {
		root.Close()
		return nil, refusal
	}
	return &Store{path: path, root: root, identity: info, syncDirectory: syncDirectory}, nil
}

// cardsRootRefusal permits only a caller-owned cards root that cannot be
// modified by group or other users. It never changes the root's permissions.
func cardsRootRefusal(info os.FileInfo, callerUID uint32) *PrivateRootError {
	stat, known := info.Sys().(*syscall.Stat_t)
	known = known && stat != nil
	mode := uint32(info.Mode().Perm())
	special := info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0
	if known && stat.Uid == callerUID && mode&0022 == 0 && !special {
		return nil
	}
	return &PrivateRootError{Mode: mode, OwnerKnown: known, OwnerMatches: known && stat.Uid == callerUID, SpecialBits: special}
}

// OpenCardsWriter applies the cards-specific ownership policy. Unlike the
// private state writer, a caller-owned root can remain group/other readable,
// but it must not be group/other writable. The observed mode is never changed.
func OpenCardsWriter(path string, forbidden []string) (*Store, error) {
	if err := ValidateRoot(path, forbidden); err != nil {
		return nil, err
	}
	root, info, err := physical(path, true)
	if err != nil {
		return nil, err
	}
	if refusal := cardsRootRefusal(info, uint32(os.Geteuid())); refusal != nil {
		root.Close()
		return nil, refusal
	}
	return &Store{path: path, root: root, identity: info, syncDirectory: syncDirectory, cardsPolicy: true}, nil
}
func (s *Store) Close() error { return s.root.Close() }
func (s *Store) Recheck() error {
	root, named, e := physical(s.path, false)
	if e != nil {
		return e
	}
	root.Close()
	opened, e := s.root.Stat(".")
	if e != nil || !sameOwnerMode(s.identity, named) || !sameOwnerMode(named, opened) {
		return ErrRootIdentityChanged
	}
	if s.cardsPolicy {
		if cardsRootRefusal(named, uint32(os.Geteuid())) != nil {
			return ErrRootIdentityChanged
		}
	} else if named.Mode().Perm() != 0700 {
		return ErrRootIdentityChanged
	}
	return nil
}
func syncDirectory(root *os.Root) error {
	f, e := root.Open(".")
	if e != nil {
		return e
	}
	return errors.Join(f.Sync(), f.Close())
}

func sameOwnerMode(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Mode() != b.Mode() {
		return false
	}
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return xok && yok && x.Uid == y.Uid && x.Gid == y.Gid && sysport.SameLinks(a.IsDir(), uint64(x.Nlink), uint64(y.Nlink))
}
func stableRecord(a, b os.FileInfo) bool {
	if !sameOwnerMode(a, b) || a.Size() != b.Size() {
		return false
	}
	x := a.Sys().(*syscall.Stat_t)
	y := b.Sys().(*syscall.Stat_t)
	return sysport.Mtim(x) == sysport.Mtim(y) && sysport.Ctim(x) == sysport.Ctim(y)
}
func (s *Store) Publish(name string, data []byte) error {
	return s.publishMode(name, data, 0444)
}

// PublishPrivate retains sensitive bytes in a caller-owned private store. It
// never replaces an existing name. Owner-write mode is not immutability or
// protection against another process running as the same UID.
func (s *Store) PublishPrivate(name string, data []byte) error {
	if s.cardsPolicy {
		return errors.New("private records require a private state store")
	}
	return s.publishMode(name, data, 0600)
}

func (s *Store) publishMode(name string, data []byte, mode os.FileMode) error {
	if !validName(name) {
		return errors.New("unsafe state record name")
	}
	if e := s.Recheck(); e != nil {
		return e
	}
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return e
	}
	tmp := ".pending." + hex.EncodeToString(nonce[:])
	f, e := s.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return &PublicationError{Name: name, Err: e}
	}
	defer f.Close()
	published := false
	fail := func(e error) error {
		if tmp != "" {
			if named, se := s.root.Lstat(tmp); se == nil {
				if opened, fe := f.Stat(); fe == nil && os.SameFile(named, opened) {
					e = errors.Join(e, s.root.Remove(tmp))
				}
			}
		}
		return &PublicationError{name, published, e}
	}
	n, e := f.Write(data)
	if e == nil && n != len(data) {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = f.Chmod(mode)
	}
	if e == nil {
		e = f.Sync()
	}
	if e != nil {
		return fail(e)
	}
	if e = s.Recheck(); e != nil {
		return fail(e)
	}
	before, e := f.Stat()
	named, ne := s.root.Lstat(tmp)
	if e != nil || ne != nil || !os.SameFile(before, named) {
		return fail(errors.New("pending identity changed"))
	}
	if e = s.root.Link(tmp, name); e != nil {
		return fail(e)
	}
	published = true
	linked, e := s.root.Lstat(name)
	if e != nil || !os.SameFile(before, linked) {
		return fail(errors.New("publication identity changed"))
	}
	if e = s.root.Remove(tmp); e != nil {
		return fail(e)
	}
	tmp = ""
	if e = s.syncDirectory(s.root); e != nil {
		return fail(e)
	}
	if e = s.Recheck(); e != nil {
		return fail(e)
	}
	if e = verifyBytesMode(s.path, name, data, mode); e != nil {
		return fail(errors.New("published bytes changed"))
	}
	return nil
}

func Read(path, name string, max int64) ([]byte, error) {
	return readMode(path, name, max, 0444)
}

// ReadPrivate reads a stable caller-owned 0600 file only from an existing,
// caller-owned 0700 state root, without following symlinks.
func ReadPrivate(path, name string, max int64) ([]byte, error) {
	store, err := OpenExistingWriter(path, nil)
	if err != nil {
		return nil, err
	}
	defer store.Close()
	if err := store.Recheck(); err != nil {
		return nil, err
	}
	raw, err := readModeAt(store.root, name, max, 0600)
	if err != nil {
		return nil, err
	}
	if err := store.Recheck(); err != nil {
		return nil, err
	}
	return raw, nil
}

// ReadExecutable verifies retained executable custody without executing it.
func ReadExecutable(path, name string, max int64) ([]byte, error) {
	return readMode(path, name, max, 0555)
}

type executableDigestKey struct {
	path, name string
	dev, ino   uint64
	mode       os.FileMode
	size       int64
	mtim, ctim syscall.Timespec
	uid        uint32
	nlink      uint64
}

var executableDigestCache struct {
	mu      sync.Mutex
	entries map[executableDigestKey]string
}

// DigestExecutable verifies retained executable custody and streams its SHA-256
// digest without allocating the full binary on the heap.
func DigestExecutable(path, name string, max int64) (string, error) {
	if !validName(name) || max < 1 {
		return "", errors.New("unsafe read")
	}
	root, _, e := physical(path, false)
	if e != nil {
		return "", e
	}
	defer root.Close()
	before, e := root.Lstat(name)
	if e != nil {
		return "", e
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || before.Mode().Perm() != 0555 || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || before.Size() > max {
		return "", errors.New("unsafe immutable record")
	}
	f, e := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		if errors.Is(e, os.ErrNotExist) {
			return "", fmt.Errorf("record changed on open: %v", e)
		}
		return "", e
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !stableRecord(before, opened) {
		return "", errors.New("record changed on open")
	}
	var key executableDigestKey
	cacheable := before.Size() >= 1<<20
	if cacheable {
		key = executableDigestKey{
			path:  path,
			name:  name,
			dev:   uint64(st.Dev),
			ino:   st.Ino,
			mode:  before.Mode(),
			size:  before.Size(),
			mtim:  sysport.Mtim(st),
			ctim:  sysport.Ctim(st),
			uid:   st.Uid,
			nlink: uint64(st.Nlink),
		}
		executableDigestCache.mu.Lock()
		cached, hit := executableDigestCache.entries[key]
		executableDigestCache.mu.Unlock()
		if hit {
			after, ae := f.Stat()
			named, ne := root.Lstat(name)
			if ae == nil && ne == nil && stableRecord(opened, after) && stableRecord(after, named) {
				return cached, nil
			}
		}
	}
	hasher := sha256.New()
	n, e := io.Copy(hasher, io.LimitReader(f, max+1))
	if e != nil {
		return "", e
	}
	after, ae := f.Stat()
	named, ne := root.Lstat(name)
	if ae != nil || ne != nil || !stableRecord(opened, after) || !stableRecord(after, named) || after.Size() != n || n > max {
		return "", errors.New("record changed while reading")
	}
	digest := hex.EncodeToString(hasher.Sum(nil))
	if cacheable {
		executableDigestCache.mu.Lock()
		if executableDigestCache.entries == nil {
			executableDigestCache.entries = make(map[executableDigestKey]string)
		} else if len(executableDigestCache.entries) >= 64 {
			clear(executableDigestCache.entries)
		}
		executableDigestCache.entries[key] = digest
		executableDigestCache.mu.Unlock()
	}
	return digest, nil
}

func verifyBytesMode(path, name string, expected []byte, mode os.FileMode) error {
	max := int64(len(expected)) + 1
	if !validName(name) || max < 1 {
		return errors.New("unsafe read")
	}
	root, _, e := physical(path, false)
	if e != nil {
		return e
	}
	defer root.Close()
	return verifyModeAt(root, name, max, mode, func(r io.Reader) (int64, error) {
		var buf [64 << 10]byte
		var total int64
		for {
			n, err := r.Read(buf[:])
			if n > 0 {
				if total+int64(n) > int64(len(expected)) || !bytes.Equal(buf[:n], expected[total:total+int64(n)]) {
					return total + int64(n), errors.New("published bytes differ")
				}
				total += int64(n)
			}
			if err == io.EOF {
				if total != int64(len(expected)) {
					return total, errors.New("published length differs")
				}
				return total, nil
			}
			if err != nil {
				return total, err
			}
		}
	})
}

func readMode(path, name string, max int64, mode os.FileMode) ([]byte, error) {
	if !validName(name) || max < 1 {
		return nil, errors.New("unsafe read")
	}
	root, _, e := physical(path, false)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	return readModeAt(root, name, max, mode)
}

func readModeAt(root *os.Root, name string, max int64, mode os.FileMode) ([]byte, error) {
	var raw []byte
	err := verifyModeAt(root, name, max, mode, func(r io.Reader) (int64, error) {
		var readErr error
		raw, readErr = io.ReadAll(r)
		return int64(len(raw)), readErr
	})
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func verifyModeAt(root *os.Root, name string, max int64, mode os.FileMode, consume func(io.Reader) (int64, error)) error {
	if !validName(name) || max < 1 {
		return errors.New("unsafe read")
	}
	before, e := root.Lstat(name)
	if e != nil {
		return e
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || before.Mode().Perm() != mode || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || before.Size() > max {
		return errors.New("unsafe immutable record")
	}
	f, e := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {

		if errors.Is(e, os.ErrNotExist) {
			return fmt.Errorf("record changed on open: %v", e)
		}
		return e
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !stableRecord(before, opened) {
		return errors.New("record changed on open")
	}
	n, e := consume(io.LimitReader(f, max+1))
	if e != nil {
		return e
	}
	after, ae := f.Stat()
	named, ne := root.Lstat(name)
	if ae != nil || ne != nil || !stableRecord(opened, after) || !stableRecord(after, named) || after.Size() != n || n > max {
		return errors.New("immutable record changed")
	}
	return nil
}
