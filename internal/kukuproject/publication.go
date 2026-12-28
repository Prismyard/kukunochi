package kukuproject

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/state"
)

const stagingDirectory = ".jj/kuku-project-publication"

func pendingName(name string) bool {
	const prefix = ".kuku.toml-"
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".tmp") || len(name) != len(prefix)+32+4 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".tmp"))
	return err == nil
}

func privateStaging(root *os.Root) (*os.Root, *os.File, error) {
	if err := root.Mkdir(stagingDirectory, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, nil, err
	}
	info, err := root.Lstat(stagingDirectory)
	if err != nil {
		return nil, nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm() != 0700 || stat.Uid != uint32(os.Geteuid()) {
		return nil, nil, errors.New("project publication staging requires a caller-owned private directory")
	}
	stage, err := root.OpenRoot(stagingDirectory)
	if err != nil {
		return nil, nil, err
	}
	lock, err := stage.OpenFile("lock", os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
	if err == nil {
		var opened os.FileInfo
		opened, err = lock.Stat()
		if err == nil {
			st, known := opened.Sys().(*syscall.Stat_t)
			if !known || !opened.Mode().IsRegular() || opened.Mode().Perm() != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
				err = errors.New("unsafe project publication lock")
			}
		}
	}
	if err == nil {
		deadline := time.Now().Add(time.Second)
		for {
			err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
			if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
				break
			}
			if !time.Now().Before(deadline) {
				err = errors.New("project config publication is busy; wait for the other init/import to finish and retry; do not remove its lock or staging files")
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if err != nil {
		if lock != nil {
			_ = lock.Close()
		}
		_ = stage.Close()
		return nil, nil, err
	}
	return stage, lock, nil
}

func reconcileAt(root, stage *os.Root) error {
	for _, directory := range []*os.Root{root, stage} {
		changed := false
		f, err := directory.Open(".")
		if err != nil {
			return err
		}
		names, err := f.Readdirnames(-1)
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
		for _, name := range names {
			if !pendingName(name) {
				continue
			}
			info, err := directory.Lstat(name)
			if err != nil {
				return err
			}
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || stat.Uid != uint32(os.Geteuid()) || stat.Nlink < 1 || stat.Nlink > 2 {
				return errors.New("pending project config has an unsafe identity; bytes retained")
			}

			if directory == root || stat.Nlink == 2 {
				published, err := root.Lstat(Name)
				if err != nil || !os.SameFile(info, published) {
					return errors.New("unowned legacy or linked project config temporary; preserve it outside the workspace before retrying")
				}
			}
			opened, err := directory.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				return err
			}
			identity, statErr := opened.Stat()
			named, namedErr := directory.Lstat(name)
			if statErr != nil || namedErr != nil || !sameConfigFile(info, identity) || !sameConfigFile(identity, named) {
				_ = opened.Close()
				return errors.New("pending project config identity changed; bytes retained")
			}
			err = errors.Join(directory.Remove(name), opened.Close())
			if err != nil {
				return err
			}
			changed = true
		}
		if !changed {
			continue
		}
		dir, err := directory.Open(".")
		if err != nil {
			return err
		}
		if err = errors.Join(dir.Sync(), dir.Close()); err != nil {
			return err
		}
	}
	return nil
}

// ReconcilePending recovers owned publication files without deleting arbitrary
// workspace names. New temporaries live under .jj and cannot become commits.
func ReconcilePending(repo string) (err error) {
	root, _, err := state.OpenReadRoot(filepath.Clean(repo))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()

	pending := false
	for _, name := range []string{".", stagingDirectory} {
		dir, openErr := root.Open(name)
		if errors.Is(openErr, os.ErrNotExist) && name == stagingDirectory {
			continue
		}
		if openErr != nil {
			return openErr
		}
		names, readErr := dir.Readdirnames(-1)
		if readErr = errors.Join(readErr, dir.Close()); readErr != nil {
			return readErr
		}
		for _, entry := range names {
			pending = pending || pendingName(entry)
		}
	}
	if !pending {
		return nil
	}
	stage, lock, err := privateStaging(root)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Close(), stage.Close()) }()
	return reconcileAt(root, stage)
}
