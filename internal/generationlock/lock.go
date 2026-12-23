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

const (
	RepositoryWait = 2 * time.Minute
	RepositoryPoll = 50 * time.Millisecond
)

func AcquireFile(root *os.Root, create bool) (*os.File, bool, os.FileInfo, error) {
	return acquireFile(root, create, syscall.LOCK_EX)
}

func acquireFile(root *os.Root, create bool, mode int) (*os.File, bool, os.FileInfo, error) {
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
	if err := syscall.Flock(int(f.Fd()), mode|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return fail(ErrHeld)
		}
		return fail(fmt.Errorf("flock: %v", err))
	}

	return f, created, info, nil
}

func SafeMode(mode os.FileMode) bool {
	return mode.IsRegular() &&
		mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0 &&
		mode.Perm()&0022 == 0
}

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

func AcquireExistingShared(path string) (*Lease, error) {
	return acquire(path, false, syscall.LOCK_SH)
}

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

func AcquireOrCreate(path string) (*Lease, error) {
	return acquire(path, true, syscall.LOCK_EX)
}

func acquire(path string, create bool, mode int) (*Lease, error) {
	root, info, err := state.OpenReadRoot(path)
	if err != nil {
		return nil, err
	}
	f, _, fi, err := acquireFile(root, create, mode)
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

func (l *Lease) ExclusiveFile(root string) (*os.File, error) {
	if l == nil || !l.exclusive || l.path != root {
		return nil, errors.New("exclusive generation lease required for this root")
	}
	if err := l.Recheck(); err != nil {
		return nil, err
	}
	return l.file, nil
}
