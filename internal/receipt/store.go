package receipt

import (
	"bytes"
	"context"
	"crypto/rand"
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
	"time"

	"github.com/prismyard/kukunochi/internal/generationlock"
	"github.com/prismyard/kukunochi/internal/sysport"
)

var (
	ErrStore       = errors.New("receipt generation store refused")
	ErrLockHeld    = errors.New("another trunk generation transaction holds the lock")
	ErrLockMissing = errors.New("receipt operation lacks the held generation lock")
)

// PublicationError never means that an already linked receipt was undone.
// Published is true once the no-overwrite final link succeeded, even if a
// subsequent cleanup, identity check, or directory sync failed.
type PublicationError struct {
	Name      string
	Published bool
	Err       error
}

func (e *PublicationError) Error() string {
	return fmt.Sprintf("%v: publish %s (published=%t): %v", ErrStore, e.Name, e.Published, e.Err)
}

func (e *PublicationError) Unwrap() error { return e.Err }

func (e *PublicationError) Is(target error) bool { return target == ErrStore }

type storeIdentity struct {
	dev, ino uint64
	mode     uint32
	nlink    uint64
	uid      uint32
}

func identityOf(info os.FileInfo) (storeIdentity, bool) {
	if info == nil {
		return storeIdentity{}, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return storeIdentity{}, false
	}
	return storeIdentity{uint64(stat.Dev), stat.Ino, uint32(stat.Mode), sysport.IdentityNlink(info.IsDir(), uint64(stat.Nlink)), stat.Uid}, true
}

// Store owns the real root descriptor, not its pathname. The cooperative flock
// is shared with the zsh guard. Identity checks are sampled checks, not exclusion
// of an uncooperative same-account writer or an atomic repository transaction.
type Store struct {
	mu                   sync.Mutex
	path                 string
	root                 *os.Root
	rootIdentity         storeIdentity
	lock                 *os.File
	lockIdentity         storeIdentity
	lockBorrowed         bool
	generation           uint64
	closed               bool
	existingOnly         bool
	existingLockIdentity storeIdentity
	// ObserveAcquisition is optional display metadata, called only after the
	// kernel flock and identity checks succeed. Its cleanup runs while held,
	// including on failure, and never replaces the actual unlock/close.
	ObserveAcquisition func(context.Context) (func() error, error)
	observationRelease func() error
	// Narrow filesystem failure seam; production always uses syncStoreDirectory.
	syncDirectory func(*os.Root) error
}

// GenerationLease is a sampled capability for an already-held acquisition.
// It never acquires recursively, and cannot survive release/reacquisition.
type GenerationLease struct {
	store        *Store
	generation   uint64
	existing     *generationlock.Lease
	existingRoot string
}

func (s *Store) HeldLease() (*GenerationLease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.recheckLocked(); err != nil {
		return nil, err
	}
	return &GenerationLease{store: s, generation: s.generation}, nil
}

// BoundTo reports association with a specific Store. Call Recheck to verify
// the acquisition is still held.
func (l *GenerationLease) BoundTo(s *Store) bool {
	return l != nil && s != nil && l.store == s && l.existing == nil && l.existingRoot == ""
}

func (l *GenerationLease) existingOnly() bool {
	return l != nil && l.store == nil && l.generation == 0 && l.existing != nil && l.existingRoot != ""
}

// BoundToRoot reports association with the exact canonical path used at
// acquisition. Call Recheck to verify the acquisition and path are still valid.
func (l *GenerationLease) BoundToRoot(path string) bool {
	if l == nil || path == "" {
		return false
	}
	if l.BoundTo(l.store) {
		return l.store.path == path
	}
	return l.existingOnly() && l.existingRoot == path
}

func (l *GenerationLease) Recheck() error {
	if l.existingOnly() {
		return l.existing.Recheck()
	}
	if l == nil || !l.BoundTo(l.store) {
		return ErrLockMissing
	}
	s := l.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.generation != l.generation {
		return ErrLockMissing
	}
	return s.recheckLocked()
}

// OpenStore creates a missing final directory and retains the caller-owned
// root with mode 0700, as ensure_receipt_root does. Every path component is
// opened without following symlinks; lexical aliases and filesystem aliases
// through symlink ancestry refuse.
func OpenStore(path string) (*Store, error) {
	return openStore(path, true)
}

// OpenExistingStore never initializes or repairs receipt custody. Its original
// lock identity remains pinned across every acquisition for this lifetime.
func OpenExistingStore(path string) (*Store, error) { return openStore(path, false) }

func openStore(path string, create bool) (*Store, error) {
	info, err := physicalStoreDirectory(path, create)
	if err != nil {
		return nil, err
	}
	if !create && info.Mode() != os.ModeDir|0700 {
		return nil, fmt.Errorf("%w: existing receipt root must have exact private directory mode", ErrStore)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, fmt.Errorf("%w: open root: %v", ErrStore, err)
	}
	opened, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("%w: retain root: %v", ErrStore, err)
	}
	openedInfo, statErr := opened.Stat()
	identity, ok := identityOf(openedInfo)
	if statErr != nil || !ok || !os.SameFile(info, openedInfo) || identity.uid != uint32(os.Geteuid()) {
		_ = opened.Close()
		_ = root.Close()
		return nil, fmt.Errorf("%w: root changed while opening or has another owner", ErrStore)
	}
	if !create && openedInfo.Mode() != os.ModeDir|0700 {
		_ = opened.Close()
		_ = root.Close()
		return nil, ErrStore
	}
	if create {
		if err := opened.Chmod(0o700); err != nil {
			_ = opened.Close()
			_ = root.Close()
			return nil, fmt.Errorf("%w: root permissions: %v", ErrStore, err)
		}
	}
	openedInfo, statErr = opened.Stat()
	identity, ok = identityOf(openedInfo)
	closeErr := opened.Close()
	if statErr != nil || closeErr != nil || !ok {
		_ = root.Close()
		return nil, fmt.Errorf("%w: root identity unavailable", ErrStore)
	}
	s := &Store{path: path, root: root, rootIdentity: identity, syncDirectory: syncStoreDirectory, existingOnly: !create}
	if err := s.checkRootLocked(); err != nil {
		_ = root.Close()
		return nil, err
	}
	if !create {
		lock, _, lockInfo, err := generationlock.AcquireFile(root, false)
		if err != nil {
			_ = root.Close()
			return nil, fmt.Errorf("%w: existing lock: %w", ErrStore, err)
		}
		lockIdentity, ok := identityOf(lockInfo)
		if !ok {
			_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
			_ = lock.Close()
			_ = root.Close()
			return nil, ErrStore
		}
		s.lock, s.lockIdentity, s.existingLockIdentity, s.lockBorrowed = lock, lockIdentity, lockIdentity, false
		err = errors.Join(s.recheckLocked(), s.releaseLocked())
		if err != nil {
			_ = root.Close()
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) Root() string { return s.path }

// Acquire is deliberately nonblocking, matching flock -n in the retained
// guard. A context does not introduce an implicit wait or retry policy.
func (s *Store) Acquire(ctx context.Context) (func() error, error) {
	return s.AcquireWithin(ctx, 0)
}

// AcquireWithin optionally waits on another holder of this generation lock.
// Use a dedicated Store for a bounded wait. The same Store cannot be acquired
// recursively and its other methods serialize with acquisition.
func (s *Store) AcquireWithin(ctx context.Context, bound time.Duration) (func() error, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.closed {
		return nil, ErrStore
	}
	if s.lock != nil {
		return nil, ErrLockHeld
	}
	if err := s.checkRootLocked(); err != nil {
		return nil, err
	}
	lock, created, info, err := generationlock.AcquireFileWithin(ctx, s.root, !s.existingOnly, bound)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, generationlock.ErrHeld) {
			return nil, ErrLockHeld
		}
		return nil, fmt.Errorf("%w: %v", ErrStore, err)
	}
	identity, ok := identityOf(info)
	if !ok || !info.Mode().IsRegular() || identity.nlink != 1 || identity.uid != uint32(os.Geteuid()) {
		_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
		_ = lock.Close()
		return nil, fmt.Errorf("%w: generation lock must be an unaliased regular file owned by uid %d", ErrStore, os.Geteuid())
	}
	if s.existingOnly && identity != s.existingLockIdentity {
		_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
		_ = lock.Close()
		return nil, fmt.Errorf("%w: original existing lock identity changed", ErrStore)
	}
	s.lock, s.lockIdentity, s.lockBorrowed = lock, identity, false
	if err := s.recheckLocked(); err != nil {
		_ = s.releaseLocked()
		return nil, err
	}
	if created {
		if err := lock.Sync(); err != nil {
			_ = s.releaseLocked()
			return nil, fmt.Errorf("%w: sync lock: %v", ErrStore, err)
		}
		if err := s.syncDirectory(s.root); err != nil {
			_ = s.releaseLocked()
			return nil, fmt.Errorf("%w: sync lock directory: %v", ErrStore, err)
		}
	}
	if err := ctx.Err(); err != nil {
		_ = s.releaseLocked()
		return nil, err
	}
	if err := s.recheckLocked(); err != nil {
		_ = s.releaseLocked()
		return nil, err
	}
	s.generation++
	if s.ObserveAcquisition != nil {
		cleanup, observeErr := s.ObserveAcquisition(ctx)
		s.observationRelease = cleanup
		if observeErr == nil {
			observeErr = ctx.Err()
		}
		if observeErr == nil {
			observeErr = s.recheckLocked()
		}
		if observeErr != nil {
			return nil, errors.Join(observeErr, s.releaseLocked())
		}
	}
	generation := s.generation
	var once sync.Once
	var releaseErr error
	return func() error {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.generation == generation {
				releaseErr = s.releaseLocked()
			}
		})
		return releaseErr
	}, nil
}

func (s *Store) releaseLocked() error {
	if s.lock == nil {
		return nil
	}
	lock := s.lock
	borrowed := s.lockBorrowed
	var observationErr error
	if s.observationRelease != nil {
		cleanup := s.observationRelease
		s.observationRelease = nil
		observationErr = cleanup()
	}
	s.lock, s.lockIdentity, s.lockBorrowed = nil, storeIdentity{}, false
	var unlockErr error
	if !borrowed {

		unlockErr = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	}
	return errors.Join(observationErr, unlockErr, lock.Close())
}

// HeldFile returns a borrowed descriptor for a child that must retain the
// generation lease through exec. The store must stay open and locked until
// the child is started; callers must not close or unlock this borrowed file.
func (s *Store) HeldFile() (*os.File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.lock == nil {
		return nil, ErrStore
	}
	if err := s.recheckLocked(); err != nil {
		return nil, err
	}
	s.lockBorrowed = true
	return s.lock, nil
}

// ConfirmContainedChildExit clears the borrowed-child latch for the currently
// held lock descriptor after a PID-namespace-contained child has exited and
// been reaped, allowing releaseLocked() to issue LOCK_UN before Close() so an
// unrelated sibling goroutine's concurrent fork/exec cannot transiently keep
// the flock held. Uncontained callers and error/timeout paths never call this.
func (s *Store) ConfirmContainedChildExit(file *os.File) {
	if s == nil || file == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed && s.lock == file {
		s.lockBorrowed = false
	}
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return errors.Join(s.releaseLocked(), s.root.Close())
}

func (s *Store) Recheck() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recheckLocked()
}

func (s *Store) checkRootLocked() error {
	if s.closed || s.root == nil {
		return ErrStore
	}
	named, err := physicalStoreDirectory(s.path, false)
	opened, openErr := s.root.Stat(".")
	namedIdentity, namedOK := identityOf(named)
	openedIdentity, openedOK := identityOf(opened)
	if err != nil || openErr != nil || !namedOK || !openedOK || namedIdentity != s.rootIdentity || openedIdentity != s.rootIdentity {
		return fmt.Errorf("%w: receipt root identity changed during this transaction", ErrStore)
	}
	return nil
}

func (s *Store) recheckLocked() error {
	if err := s.checkRootLocked(); err != nil {
		return err
	}
	if s.lock == nil {
		return ErrLockMissing
	}
	named, err := s.root.Lstat(".generation.lock")
	opened, openErr := s.lock.Stat()
	namedIdentity, namedOK := identityOf(named)
	openedIdentity, openedOK := identityOf(opened)
	if err != nil || openErr != nil || !namedOK || !openedOK || !named.Mode().IsRegular() || namedIdentity != s.lockIdentity || openedIdentity != s.lockIdentity {
		return fmt.Errorf("%w: receipt generation lock path or held descriptor identity changed", ErrStore)
	}
	return nil
}

// Publish keeps data byte-identical. JSON/schema policy belongs to the caller.
// Only direct intent/terminal names are accepted; no receipt replaces another.
func (s *Store) Publish(name string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !storeEvidenceName(name) {
		return fmt.Errorf("%w: invalid direct receipt filename", ErrStore)
	}
	if err := s.recheckLocked(); err != nil {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return fmt.Errorf("%w: receipt temporary name: %v", ErrStore, err)
	}
	temporary := ".pending." + hex.EncodeToString(nonce[:])
	file, err := s.root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return &PublicationError{Name: name, Err: err}
	}
	defer file.Close()
	published := false
	fail := func(cause error) error {

		if temporary != "" {
			if sameStoreFile(s.root, temporary, file) {
				cause = errors.Join(cause, s.root.Remove(temporary))
			}
		}
		return &PublicationError{Name: name, Published: published, Err: cause}
	}
	written, err := file.Write(data)
	if err == nil && written != len(data) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = file.Chmod(0o444)
	}
	if err == nil {
		err = file.Sync()
	}
	if err != nil {
		return fail(err)
	}
	if !sameStoreFile(s.root, temporary, file) {
		return fail(errors.New("temporary receipt identity changed"))
	}
	if err := s.recheckLocked(); err != nil {
		return fail(err)
	}
	if err := s.root.Link(temporary, name); err != nil {
		return fail(err)
	}
	published = true
	if !sameStoreFile(s.root, name, file) || !sameStoreFile(s.root, temporary, file) {
		return fail(errors.New("published receipt identity changed"))
	}
	if err := s.root.Remove(temporary); err != nil {
		return fail(err)
	}
	temporary = ""
	info, err := file.Stat()
	identity, ok := identityOf(info)
	if err != nil || !ok || identity.nlink != 1 || identity.uid != uint32(os.Geteuid()) || info.Mode().Perm() != 0o444 || info.Size() != int64(len(data)) {
		return fail(errors.New("published receipt metadata changed"))
	}
	if err := s.recheckLocked(); err != nil {
		return fail(err)
	}
	if err := s.syncDirectory(s.root); err != nil {
		return fail(err)
	}
	if err := s.recheckLocked(); err != nil {
		return fail(err)
	}
	finalInfo, finalErr := file.Stat()
	namedInfo, namedErr := s.root.Lstat(name)
	if finalErr != nil || namedErr != nil || !stableRecordSample(info, finalInfo) || !stableRecordSample(finalInfo, namedInfo) {
		return fail(errors.New("published receipt no longer has its sampled identity and metadata"))
	}
	if err := file.Close(); err != nil {
		return fail(err)
	}
	return nil
}

func storeEvidenceName(name string) bool {
	return name != "" && filepath.Base(name) == name && !strings.ContainsAny(name, "/\\\x00\r\n") && EvidenceName(name)
}

func sameStoreFile(root *os.Root, name string, file *os.File) bool {
	named, err := root.Lstat(name)
	opened, openErr := file.Stat()
	return err == nil && openErr == nil && named.Mode().IsRegular() && opened.Mode().IsRegular() && os.SameFile(named, opened)
}

// ReadRecord samples one exact evidence name through the held descriptor, with
// the same no-follow and stability checks as Snapshot. Initial absence retains
// os.ErrNotExist; an observed replacement or unsafe entry never means absence.
// The generation lock and root identity are checked on both sides of the read.
func (s *Store) ReadRecord(name string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.recheckLocked(); err != nil {
		return nil, err
	}
	if !storeEvidenceName(name) {
		return nil, fmt.Errorf("%w: %s", ErrReceiptRecordUnsafe, name)
	}
	raw, err := s.readStoreRecord(name)
	if checkErr := s.recheckLocked(); checkErr != nil {
		return nil, checkErr
	}
	return raw, err
}

// Snapshot reads every recognized evidence suffix through the held descriptor.
// The existing family validators retain JSON acceptance policy. Two inventories
// and per-file pathname/descriptor samples detect observed concurrent changes;
// this does not claim an atomic filesystem snapshot.
func (s *Store) Snapshot() (RootSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	snapshot := RootSnapshot{Root: s.path, State: PairHold, fullRoot: true}
	fail := func(err error) (RootSnapshot, error) {
		snapshot.scanErr = err
		return snapshot, err
	}
	if err := s.recheckLocked(); err != nil {
		return fail(err)
	}
	names, err := storeEvidenceNames(s.root)
	if err != nil {
		return fail(err)
	}
	for _, name := range names {
		raw, err := s.readStoreRecord(name)
		if err != nil {

			if errors.Is(err, os.ErrNotExist) {
				err = fmt.Errorf("%w: %s", ErrReceiptRecordUnsafe, name)
			}
			return fail(err)
		}
		snapshot.Records = append(snapshot.Records, RootRecord{Name: name, Raw: raw})
	}
	after, err := storeEvidenceNames(s.root)
	if err != nil || !equalStoreNames(names, after) {
		return fail(fmt.Errorf("%w: receipt inventory changed while sampling", ErrStore))
	}
	if err := s.recheckLocked(); err != nil {
		return fail(err)
	}
	if len(snapshot.Records) == 0 {
		snapshot.State = PairNoLocalEvidence
	}
	return snapshot, nil
}

// ConfirmDurableRecords closes publication uncertainty for already-linked
// receipt evidence. The caller must hold the generation lease. A successful
// return proves every named record kept its exact immutable identity and bytes
// across a successful receipt-root directory sync. Visibility alone is not
// sufficient because Publish marks PublicationError.Published before fsync.
func (s *Store) ConfirmDurableRecords(records map[string][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(records) == 0 {
		return fmt.Errorf("%w: no receipt records to confirm", ErrStore)
	}
	if err := s.recheckLocked(); err != nil {
		return err
	}
	names := make([]string, 0, len(records))
	before := make(map[string]os.FileInfo, len(records))
	for name, want := range records {
		if !storeEvidenceName(name) || len(want) == 0 {
			return fmt.Errorf("%w: invalid durable receipt confirmation", ErrStore)
		}
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		info, err := s.root.Lstat(name)
		raw, readErr := s.readStoreRecord(name)
		if err != nil || readErr != nil || !bytes.Equal(raw, records[name]) {
			return fmt.Errorf("%w: durable receipt %s differs: %v", ErrStore, name, errors.Join(err, readErr))
		}
		before[name] = info
	}
	if err := s.syncDirectory(s.root); err != nil {
		return fmt.Errorf("%w: durable receipt directory sync: %v", ErrStore, err)
	}
	if err := s.recheckLocked(); err != nil {
		return err
	}
	for _, name := range names {
		after, err := s.root.Lstat(name)
		raw, readErr := s.readStoreRecord(name)
		if err != nil || readErr != nil || !stableRecordSample(before[name], after) || !bytes.Equal(raw, records[name]) {
			return fmt.Errorf("%w: durable receipt %s changed across directory sync: %v", ErrStore, name, errors.Join(err, readErr))
		}
	}
	return nil
}

func (s *Store) readStoreRecord(name string) ([]byte, error) {
	before, err := s.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err != nil || !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrReceiptRecordUnsafe, name)
	}
	file, err := s.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrReceiptRecordUnsafe, name, err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !stableRecordSample(before, opened) || !localEvidenceSingleLink(name, opened) {
		return nil, fmt.Errorf("%w: %s changed while opening", ErrReceiptRecordUnsafe, name)
	}
	raw, err := io.ReadAll(file)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrReceiptRootUnreadable, name, err)
	}
	after, statErr := file.Stat()
	named, namedErr := s.root.Lstat(name)
	if statErr != nil || namedErr != nil || int64(len(raw)) != opened.Size() || !stableRecordSample(opened, after) || !stableRecordSample(after, named) {
		return nil, fmt.Errorf("%w: %s changed or short-read while sampling", ErrReceiptRecordUnsafe, name)
	}
	return raw, nil
}

func storeEvidenceNames(root *os.Root) ([]string, error) {
	directory, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	all, err := directory.Readdirnames(-1)
	closeErr := directory.Close()
	if err != nil || closeErr != nil {
		return nil, errors.Join(err, closeErr)
	}
	names := []string{}
	for _, name := range all {
		if EvidenceName(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, nil
}

func equalStoreNames(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func syncStoreDirectory(root *os.Root) error {
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}

func physicalStoreDirectory(path string, create bool) (os.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || strings.ContainsRune(path, 0) {
		return nil, fmt.Errorf("%w: root is not a canonical absolute directory", ErrStore)
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open root ancestry: %v", ErrStore, err)
	}
	components := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for index, component := range components {
		next, openErr := sysport.Openat(fd, component, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if create && index == len(components)-1 && errors.Is(openErr, syscall.ENOENT) {
			makeErr := sysport.Mkdirat(fd, component, 0o700)
			if makeErr == nil || errors.Is(makeErr, syscall.EEXIST) {
				next, openErr = sysport.Openat(fd, component, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			} else {
				openErr = makeErr
			}
		}
		_ = syscall.Close(fd)
		if openErr != nil {
			return nil, fmt.Errorf("%w: physical root ancestry: %v", ErrStore, openErr)
		}
		fd = next
	}
	directory := os.NewFile(uintptr(fd), path)
	if directory == nil {
		_ = syscall.Close(fd)
		return nil, ErrStore
	}
	info, statErr := directory.Stat()
	closeErr := directory.Close()
	if statErr != nil || closeErr != nil || !info.IsDir() {
		return nil, fmt.Errorf("%w: physical directory observation: %v", ErrStore, errors.Join(statErr, closeErr))
	}
	return info, nil
}
