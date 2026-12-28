package generationlock

import (
	"errors"
	"os"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/state"
)

// ChildAllocation permits one named private child directory while retaining the
// actual held lock. A directory's link count is not a portable child census.
type ChildAllocation struct {
	lease   *Lease
	name    string
	limit   int
	before  map[string]os.FileInfo
	created os.FileInfo
}

func allocationIdentity(a, b os.FileInfo, directoryLinks bool) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Mode() != b.Mode() {
		return false
	}
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return xok && yok && x.Uid == y.Uid && x.Gid == y.Gid && (directoryLinks || x.Nlink == y.Nlink)
}

func childEntries(root *os.Root, limit int) (map[string]os.FileInfo, error) {
	f, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	names, readErr := f.Readdirnames(limit + 1)
	closeErr := f.Close()
	if readErr != nil || closeErr != nil || len(names) > limit {
		return nil, errors.Join(errors.New("child allocation census unavailable or oversized"), readErr, closeErr)
	}
	rows := map[string]os.FileInfo{}
	for _, name := range names {
		info, err := root.Lstat(name)
		if err != nil {
			return nil, err
		}
		rows[name] = info
	}
	return rows, nil
}

func (l *Lease) allocationIdentityLocked(directoryLinks bool) error {
	if l.closed {
		return errors.New("generation lease unavailable")
	}
	r, named, err := state.OpenReadRoot(l.path)
	if err != nil {
		return err
	}
	r.Close()
	openedRoot, rootErr := l.root.Stat(".")
	lock, lockErr := l.root.Lstat(".generation.lock")
	openedLock, fdErr := l.file.Stat()
	if rootErr != nil || lockErr != nil || fdErr != nil ||
		!allocationIdentity(l.rootInfo, named, directoryLinks) || !allocationIdentity(l.rootInfo, openedRoot, directoryLinks) ||
		!safe(lock) || !allocationIdentity(l.lockInfo, lock, false) || !allocationIdentity(l.lockInfo, openedLock, false) {
		return errors.New("child allocation root or actual held lock identity changed")
	}
	return nil
}

// BeginChildAllocation samples through the lease's own root descriptor. It
// never creates a child, changes the lease, or grants a repository effect.
func (l *Lease) BeginChildAllocation(name string, maxEntries int) (*ChildAllocation, error) {
	if l == nil || name == "" || name == "." || name == ".." || name == ".generation.lock" || len(name) > 255 || strings.ContainsAny(name, "/\\\x00\r\n") || maxEntries < 1 || maxEntries > 4096 {
		return nil, errors.New("invalid bounded child allocation")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.allocationIdentityLocked(false); err != nil {
		return nil, err
	}
	before, err := childEntries(l.root, maxEntries)
	if err != nil {
		return nil, err
	}
	if len(before) >= maxEntries {
		return nil, errors.New("child allocation census has no room for another entry")
	}
	if before[name] != nil {
		return nil, errors.New("child allocation requires an absent name")
	}
	if err = l.allocationIdentityLocked(false); err != nil {
		return nil, err
	}
	return &ChildAllocation{lease: l, name: name, limit: maxEntries, before: before}, nil
}

// Recheck binds the complete before/after parent census to the actual held
// descriptor, not a separately sampled lock path. Legacy Lease.Recheck retains
// its original stricter directory-metadata contract.
func (a *ChildAllocation) Recheck() error {
	if a == nil || a.lease == nil {
		return errors.New("child allocation unavailable")
	}
	l := a.lease
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.allocationIdentityLocked(true); err != nil {
		return err
	}
	after, err := childEntries(l.root, a.limit)
	if err != nil {
		return err
	}
	if len(after) != len(a.before)+1 {
		return errors.New("child allocation changed another directory entry")
	}
	for name, before := range a.before {
		if !allocationIdentity(before, after[name], false) {
			return errors.New("child allocation changed a preexisting entry")
		}
	}
	child := after[a.name]
	if child == nil || !child.IsDir() || child.Mode().Perm() != 0700 || child.Mode()&os.ModeSymlink != 0 {
		return errors.New("child allocation is not the named private directory")
	}
	owner, ok := child.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || a.created != nil && !allocationIdentity(a.created, child, true) {
		return errors.New("allocated child identity or owner changed")
	}
	if err = l.allocationIdentityLocked(true); err != nil {
		return err
	}
	a.created = child
	return nil
}
