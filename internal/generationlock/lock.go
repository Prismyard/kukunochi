// Package generationlock owns the existing cooperative flock mechanism.
// Existing-only consumers never create, chmod, truncate or delete a lock.
package generationlock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

var ErrHeld = errors.New("generation lock held")

// RepositoryWait bounds how long a writer that has no queue of its own (a
// bough admission) waits for the repository-wide lease another cooperating
// writer holds. RepositoryPoll is how often a waiter tries again, bounded or
// not. A holder keeps the lease for one effect and its proof, never for a
// check suite.
const (
	RepositoryWait = 2 * time.Minute
	RepositoryPoll = 50 * time.Millisecond
)

// AcquireFile is the common open/validate/flock operation. Creation is reserved
// for the original owner; a participant passes false.
func AcquireFile(root *os.Root, create bool) (*os.File, bool, os.FileInfo, error) {
	return AcquireFileWithin(context.Background(), root, create, 0)
}

// AcquireFileWithin polls only on contention and only on the original file.
// As with AcquireFile the caller must recheck both the held and named identities.
func AcquireFileWithin(ctx context.Context, root *os.Root, create bool, bound time.Duration) (*os.File, bool, os.FileInfo, error) {
	return acquireFile(ctx, root, create, syscall.LOCK_EX, bound)
}

func acquireFile(ctx context.Context, root *os.Root, create bool, mode int, bound time.Duration) (*os.File, bool, os.FileInfo, error) {
	if ctx == nil || bound < 0 {
		return nil, false, nil, errors.New("generation lock requires a context and nonnegative wait")
	}
	if err := ctx.Err(); err != nil {
		return nil, false, nil, err
	}
	var f *os.File
	var err error
	created := false
	if create {
		f, err = root.OpenFile(".generation.lock", os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
		created = err == nil
	}
	if !create || errors.Is(err, os.ErrExist) {
		f, err = root.OpenFile(".generation.lock", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	}
	if err != nil {
		return nil, false, nil, fmt.Errorf("generation lock cannot be opened safely without truncation or symlink following: %v", err)
	}
	fail := func(err error) (*os.File, bool, os.FileInfo, error) { _ = f.Close(); return nil, false, nil, err }
	if created {
		if err := f.Chmod(0600); err != nil {
			return fail(fmt.Errorf("generation lock permissions: %v", err))
		}
	}
	info, err := f.Stat()
	if err != nil || !safe(info) {
		return fail(fmt.Errorf("generation lock must be an unaliased regular file owned by uid %d", os.Geteuid()))
	}
	if err := flockWithin(ctx, f, mode, bound); err != nil {
		return fail(err)
	}

	return f, created, info, nil
}

// The bound applies only to lock acquisition. It never becomes a deadline
// on checks or on a protected effect after admission.
func flockWithin(ctx context.Context, file *os.File, mode int, bound time.Duration) error {
	deadline := time.Now().Add(bound)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if bound > 0 && !time.Now().Before(deadline) {
			return ErrHeld
		}
		err := syscall.Flock(int(file.Fd()), mode|syscall.LOCK_NB)
		if err == nil {
			if bound > 0 && !time.Now().Before(deadline) {
				return ErrHeld
			}
			return ctx.Err()
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			return fmt.Errorf("flock: %v", err)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return ErrHeld
		}
		timer := time.NewTimer(min(remaining, RepositoryPoll))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// SafeMode reports whether mode is lawful for an existing .generation.lock:
// regular file, no setuid/setgid/sticky bits, and no group/other write bits.
// Newly created generation locks still use strict 0600.
func SafeMode(mode os.FileMode) bool {
	return mode.IsRegular() &&
		mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0 &&
		mode.Perm()&0022 == 0
}

// Safe reports whether info describes a lawful existing .generation.lock:
// regular file with SafeMode, single link, owned by the current EUID, and
// non-negative size (preserving existing lock bytes and mode without mutation).
func Safe(info os.FileInfo) bool {
	if info == nil || !SafeMode(info.Mode()) || info.Size() < 0 {
		return false
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	return ok && s.Nlink == 1 && s.Uid == uint32(os.Geteuid())
}

func safe(info os.FileInfo) bool {
	return Safe(info)
}

type Lease struct {
	mu                 sync.Mutex
	root               *os.Root
	path               string
	rootInfo, lockInfo os.FileInfo
	file               *os.File
	exclusive          bool
	once               sync.Once
	closed             bool
	closeErr           error
}

func AcquireExisting(path string) (*Lease, error) {
	return acquire(path, false, syscall.LOCK_EX)
}

// AcquireExistingShared takes an existing lock as a reader. Readers hold it
// together, and none holds it beside a writer: every other acquisition here
// is a writer's and excludes them all, as they exclude it. It is for a reader
// that must not read through a writer's sequence and has no reason to make
// other readers wait. Held by a writer it returns ErrHeld.
func AcquireExistingShared(path string) (*Lease, error) {
	return acquire(path, false, syscall.LOCK_SH)
}

// AcquireExistingWithin waits a bounded time for an existing lock that another
// cooperating writer holds. The lock itself stays non-blocking: each attempt is
// the complete AcquireExisting, and a waiter holds nothing between attempts.
// Only contention is retried; any other refusal returns at once. A spent bound
// returns ErrHeld, a finished context its own error. contended, when set, runs
// once, at the first attempt that finds the lock held.
func AcquireExistingWithin(ctx context.Context, path string, bound, poll time.Duration, contended func()) (*Lease, error) {
	if ctx == nil || bound < 0 || poll <= 0 {
		return nil, errors.New("generation lease wait requires a context, a bound and a poll interval")
	}
	deadline := time.Now().Add(bound)
	for first := true; ; first = false {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		lease, err := AcquireExisting(path)
		if err == nil {
			return lease, nil
		}
		if !errors.Is(err, ErrHeld) {
			return nil, err
		}
		if first && contended != nil {
			contended()
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, fmt.Errorf("%w after waiting %s", ErrHeld, bound)
		}
		timer := time.NewTimer(min(poll, remaining))
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// AcquireOrCreate acquires an exclusive generation lease under an existing root
// directory, creating only a missing safe .generation.lock with mode 0600 or
// acquiring an existing safe lock without changing its bytes, mode, or identity.
func AcquireOrCreate(path string) (*Lease, error) {
	return acquire(path, true, syscall.LOCK_EX)
}

func acquire(path string, create bool, mode int) (*Lease, error) {
	root, info, err := state.OpenReadRoot(path)
	if err != nil {
		return nil, err
	}
	f, _, fi, err := acquireFile(context.Background(), root, create, mode, 0)
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	l := &Lease{root: root, path: path, exclusive: mode == syscall.LOCK_EX, rootInfo: info, lockInfo: fi, file: f}
	if err := l.Recheck(); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}

func same(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Mode() != b.Mode() {
		return false
	}
	x, ok := a.Sys().(*syscall.Stat_t)
	y, other := b.Sys().(*syscall.Stat_t)
	return ok && other && x.Uid == y.Uid && sysport.SameLinks(a.IsDir(), uint64(x.Nlink), uint64(y.Nlink))
}

func (l *Lease) Recheck() error {
	if l == nil {
		return errors.New("generation lease unavailable")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return errors.New("generation lease unavailable")
	}
	r, info, err := state.OpenReadRoot(l.path)
	if err != nil {
		return err
	}
	_ = r.Close()
	named, ne := l.root.Lstat(".generation.lock")
	opened, oe := l.file.Stat()
	if ne != nil || oe != nil || !same(info, l.rootInfo) || !safe(named) || !same(named, l.lockInfo) || !same(opened, l.lockInfo) {
		return errors.New("generation lock path or held descriptor identity changed")
	}
	return nil
}

func (l *Lease) Close() error {
	if l == nil {
		return nil
	}
	l.once.Do(func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.closed = true
		l.closeErr = errors.Join(syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN), l.file.Close(), l.root.Close())
	})
	return l.closeErr
}

// ExclusiveFile borrows the actual lock descriptor for a mutating child.
// The owner must retain the lease until the child has exited. Neither a
// shared reader nor a different receipt root can lend this capability.
func (l *Lease) ExclusiveFile(root string) (*os.File, error) {
	if l == nil || !l.exclusive || l.path != root {
		return nil, errors.New("exclusive generation lease required for this root")
	}
	if err := l.Recheck(); err != nil {
		return nil, err
	}
	return l.file, nil
}
