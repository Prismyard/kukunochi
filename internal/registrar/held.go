package registrar

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// HeldLease borrows one existing registrar acquisition. It cannot acquire or
// release the lock, and remains invalid after its owning release runs.
type HeldLease struct{ lease *creationLease }

// AcquireHeld keeps release ownership with the caller while exposing a sampled
// capability and the borrowed descriptor for children that inherit the lock.
func AcquireHeld(ctx context.Context, lockRoot, repository, workspaceRoot string) (func(), *HeldLease, error) {
	if !abs(lockRoot) || !abs(repository) || !abs(workspaceRoot) || !disjoint(lockRoot, repository) || !disjoint(lockRoot, workspaceRoot) {
		return nil, nil, errors.New("registrar lock roots are invalid or overlap")
	}
	l, err := lock(ctx, Config{LockRoot: lockRoot, Repository: repository, WorkspaceRoot: workspaceRoot})
	if err != nil {
		return nil, nil, err
	}
	held := &HeldLease{lease: l}
	if err := held.Recheck(); err != nil {
		l.Close()
		return nil, nil, err
	}
	return l.Close, held, nil
}

// File is borrowed. A consumer must never close it or unlock its flock.
func (h *HeldLease) File() *os.File {
	if h == nil || h.lease == nil {
		return nil
	}
	return h.lease.file
}

func (h *HeldLease) BoundToRoot(path string) bool {
	return h != nil && h.lease != nil && h.lease.store != nil && path != "" && h.lease.store.Path() == path
}

func (h *HeldLease) Recheck() error {
	if h == nil || h.lease == nil || h.lease.file == nil {
		return errors.New("registrar acquisition unavailable")
	}
	l := h.lease
	if err := l.store.Recheck(); err != nil {
		return err
	}
	opened, err := l.file.Stat()
	if err != nil {
		return err
	}
	named, err := os.Lstat(filepath.Join(l.store.Path(), ".room-create.lock"))
	if err != nil {
		return err
	}
	for _, info := range []os.FileInfo{opened, named} {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !os.SameFile(l.identity, info) || info.Mode() != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
			return errors.New("registrar lock identity changed")
		}
	}
	return l.store.Recheck()
}
