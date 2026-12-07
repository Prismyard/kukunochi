package switchgate

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

func openPhysicalDirectory(path string) (*os.File, error) {
	if !cleanAbsolute(path) {
		return nil, errors.New("physical absolute directory required")
	}
	current, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		fd, openErr := syscall.Openat(int(current.Fd()), part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		closeErr := current.Close()
		if openErr != nil || closeErr != nil {
			if openErr == nil {
				_ = syscall.Close(fd)
			}
			return nil, errors.Join(openErr, closeErr)
		}
		current = os.NewFile(uintptr(fd), part)
	}
	return current, nil
}

func repositoryDirectory(root *os.File) (*os.File, error) {
	name := ".git"
	info, err := namedStat(root, ".jj")
	if err == nil {
		if !info.IsDir() {
			return nil, errors.New("JJ control directory is not physical")
		}
		jjFD, err := syscall.Openat(int(root.Fd()), ".jj", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		jj := os.NewFile(uintptr(jjFD), ".jj")
		fd, openErr := syscall.Openat(int(jj.Fd()), "repo", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		closeErr := jj.Close()
		if openErr != nil || closeErr != nil {
			if openErr == nil {
				_ = syscall.Close(fd)
			}
			return nil, errors.Join(openErr, closeErr)
		}
		return os.NewFile(uintptr(fd), ".jj/repo"), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	fd, err := syscall.Openat(int(root.Fd()), name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

type repositoryLease struct {
	mu                       sync.Mutex
	rootPath                 string
	root, repository         *os.File
	rootInfo, repositoryInfo os.FileInfo
	released                 bool
}

func HoldRepository(ctx context.Context, root string) (Held, error) {
	if ctx == nil {
		return nil, refused("STONES_REPOSITORY_BUSY", "context is required", "retry with a bounded context")
	}
	dir, err := openPhysicalDirectory(root)
	if err != nil {
		return nil, refused("STONES_SWITCH_CHANGED", "repository root is not physical", "verify the repository path")
	}
	repo, err := repositoryDirectory(dir)
	if err != nil {
		_ = dir.Close()
		return nil, refused("STONES_SWITCH_CHANGED", "repository directory is unavailable", "verify the repository path")
	}
	rootInfo, rootErr := dir.Stat()
	repoInfo, repoErr := repo.Stat()
	if rootErr != nil || repoErr != nil {
		_ = repo.Close()
		_ = dir.Close()
		return nil, refused("STONES_SWITCH_CHANGED", "repository identity is unavailable", "verify the repository path")
	}
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		if err := wait.Err(); err != nil {
			_ = repo.Close()
			_ = dir.Close()
			return nil, refused("STONES_REPOSITORY_BUSY", err.Error(), "retry after the current repository operation finishes")
		}
		err := syscall.Flock(int(repo.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			_ = repo.Close()
			_ = dir.Close()
			return nil, refused("STONES_REPOSITORY_BUSY", "repository flock failed", "verify the repository filesystem")
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-wait.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	lease := &repositoryLease{rootPath: root, root: dir, repository: repo, rootInfo: rootInfo, repositoryInfo: repoInfo}
	if err := lease.recheckRoot(); err != nil {
		_ = lease.Release()
		return nil, err
	}
	return lease, nil
}

func (l *repositoryLease) recheckRoot() error {
	fail := func() error {
		return refused("STONES_SWITCH_CHANGED", "repository directory identity changed", "restart admission without moving a ref")
	}
	if l.released {
		return fail()
	}
	root, err := openPhysicalDirectory(l.rootPath)
	if err != nil {
		return fail()
	}
	defer root.Close()
	namedRoot, rootErr := root.Stat()
	retainedRoot, heldRootErr := l.root.Stat()
	repo, repoErr := repositoryDirectory(root)
	if rootErr != nil || heldRootErr != nil || repoErr != nil {
		return fail()
	}
	defer repo.Close()
	namedRepo, namedErr := repo.Stat()
	retainedRepo, heldErr := l.repository.Stat()
	if namedErr != nil || heldErr != nil || !os.SameFile(l.rootInfo, namedRoot) ||
		!os.SameFile(l.rootInfo, retainedRoot) || !os.SameFile(l.repositoryInfo, namedRepo) ||
		!os.SameFile(l.repositoryInfo, retainedRepo) {
		return fail()
	}
	return nil
}

func (l *repositoryLease) Recheck(ctx context.Context, prior Decision, request Request) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.recheckRoot(); err != nil {
		return err
	}
	if ctx == nil || ctx.Err() != nil || request.Profile.facts().RepositoryRoot != l.rootPath ||
		request.Profile.configuration.Digest() != prior.Bind.SettingsSHA256 {
		return refused("STONES_SWITCH_CHANGED", "profile or context differs from admission", "restart admission without moving a ref")
	}
	return refused("STONES_ROUTE_UNSUPPORTED", "production route admission is not present in this cut", "use a build with the complete admission adapter")
}
func (l *repositoryLease) Release() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		return nil
	}
	l.released = true
	unlockErr := syscall.Flock(int(l.repository.Fd()), syscall.LOCK_UN)
	return errors.Join(unlockErr, l.repository.Close(), l.root.Close())
}

