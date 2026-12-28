package kukuleaf

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

type removalEntry struct {
	name string
	info os.FileInfo
}

func sameEntry(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Size() != b.Size() || a.Mode() != b.Mode() || !a.ModTime().Equal(b.ModTime()) {
		return false
	}
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return xok && yok && x.Uid == y.Uid && x.Gid == y.Gid && x.Nlink == y.Nlink && sysport.Ctim(x) == sysport.Ctim(y) && sysport.Mtim(x) == sysport.Mtim(y)
}

// A killed removal may leave any subset of the original tracked files. The
// remaining set must still match those exact blobs; extras never join the plan.
func remainingPayload(before observation) (files, directories []removalEntry, err error) {
	root, info, err := state.OpenReadRoot(before.Root)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	identity, err := identify(info)
	if err != nil || identity != before.Identity {
		return nil, nil, errors.New("retirement root identity changed")
	}
	allowedDirectories := map[string]bool{}
	for name, tracked := range before.Tracked {
		if name == "." || name == ".." || filepath.IsAbs(name) || filepath.Clean(name) != name || strings.HasPrefix(name, "../") || name == ".jj" || strings.HasPrefix(name, ".jj/") || !state.Hex(tracked.Blob, 40) || tracked.Mode != "100644" && tracked.Mode != "100755" && tracked.Mode != "120000" {
			return nil, nil, errors.New("retirement tracked manifest contains an unsupported path or mode")
		}
		for parent := filepath.Dir(name); parent != "."; parent = filepath.Dir(parent) {
			allowedDirectories[parent] = true
		}
	}
	err = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if name == "." {
			return nil
		}
		info, err := root.Lstat(name)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || uint64(stat.Dev) != before.Identity.Device {
			return errors.New("retirement refuses a filesystem crossing")
		}
		if name == ".jj" {
			identity, err := identify(info)
			if err != nil || identity != before.ControlIdentity {
				return errors.New("retirement control-directory identity changed")
			}
			return fs.SkipDir
		}
		if info.IsDir() {
			if len(before.Patterns) == 0 || !allowedDirectories[name] {
				return fmt.Errorf("unexpected remaining directory %s", name)
			}
			directories = append(directories, removalEntry{name: name, info: info})
			return nil
		}
		tracked, exists := before.Tracked[name]
		if len(before.Patterns) == 0 || !exists {
			return fmt.Errorf("untracked or ignored remaining payload %s", name)
		}
		var blob string
		if tracked.Mode == "120000" {
			if info.Mode()&os.ModeSymlink == 0 {
				return fmt.Errorf("remaining symlink type mismatch %s", name)
			}
			target, err := root.Readlink(name)
			if err != nil {
				return err
			}
			hash := sha1.New()
			fmt.Fprintf(hash, "blob %d\x00%s", len(target), target)
			blob = hex.EncodeToString(hash.Sum(nil))
		} else {
			if !info.Mode().IsRegular() || (info.Mode().Perm()&0111 != 0) != (tracked.Mode == "100755") {
				return fmt.Errorf("remaining regular-file mode mismatch %s", name)
			}
			file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				return err
			}
			opened, err := file.Stat()
			if err != nil || !sameEntry(info, opened) {
				file.Close()
				return errors.New("remaining file changed before hashing")
			}
			hash := sha1.New()
			fmt.Fprintf(hash, "blob %d\x00", info.Size())
			n, readErr := io.Copy(hash, file)
			after, statErr := file.Stat()
			closeErr := file.Close()
			if readErr != nil || statErr != nil || closeErr != nil || n != info.Size() || !sameEntry(info, after) {
				return errors.New("remaining file changed during hashing")
			}
			blob = hex.EncodeToString(hash.Sum(nil))
		}
		after, err := root.Lstat(name)
		if err != nil || !sameEntry(info, after) || blob != tracked.Blob {
			return fmt.Errorf("remaining tracked bytes changed at %s", name)
		}
		files = append(files, removalEntry{name: name, info: info})
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })
	sort.Slice(directories, func(i, j int) bool { return directories[i].name > directories[j].name })
	return files, directories, nil
}

func retireFolder(ctx context.Context, bound *kukulocal.Binding, before observation) (processObservation, error) {
	return retireFolderAcknowledged(ctx, bound, before, nil)
}

func retireFolderAcknowledged(ctx context.Context, bound *kukulocal.Binding, before observation, acks []processAcknowledgment) (processObservation, error) {
	if _, err := os.Lstat(before.Root); errors.Is(err, os.ErrNotExist) {
		processes, err := observeAcknowledgedProcesses(ctx, before.Root, acks)
		if err != nil || len(processes.Leases) != 0 {
			return processes, errors.Join(err, fmt.Errorf("%s observed %d leases", observerScope, len(processes.Leases)))
		}
		return processes, nil
	} else if err != nil {
		return processObservation{}, err
	}
	files, directories, err := remainingPayload(before)
	if err != nil {
		return processObservation{}, err
	}
	locator := filepath.Join(before.Root, ".jj", "repo")
	if _, err := os.Lstat(locator); err == nil {
		if err := bindLeafStore(before.Root, bound.Configuration.View().Roots.Repository); err != nil {
			return processObservation{}, err
		}
	} else if !errors.Is(err, os.ErrNotExist) || len(files) != 0 {
		return processObservation{}, errors.New("shared-store locator is missing before payload removal completed")
	}
	if err := bound.Recheck(ctx); err != nil {
		return processObservation{}, err
	}
	processes, err := observeAcknowledgedProcesses(ctx, before.Root, acks)
	if err != nil || len(processes.Leases) != 0 {
		return processes, errors.Join(err, fmt.Errorf("%s observed %d leases", observerScope, len(processes.Leases)))
	}
	root, info, err := state.OpenReadRoot(before.Root)
	if err != nil {
		return processes, err
	}
	identity, err := identify(info)
	if err != nil || identity != before.Identity {
		root.Close()
		return processes, errors.New("retirement root identity changed after process observation")
	}
	for _, entry := range files {
		if err := recheckAcknowledgments(acks); err != nil {
			root.Close()
			return processes, err
		}
		if err := ctx.Err(); err != nil {
			root.Close()
			return processes, err
		}
		current, err := root.Lstat(entry.name)
		if err != nil || !sameEntry(entry.info, current) {
			root.Close()
			return processes, errors.New("tracked payload changed after process observation; remaining folder retained")
		}
		if err := root.Remove(entry.name); err != nil {
			root.Close()
			return processes, err
		}
	}
	for _, directory := range directories {
		if err := recheckAcknowledgments(acks); err != nil {
			root.Close()
			return processes, err
		}
		current, err := root.Lstat(directory.name)
		if err != nil || !os.SameFile(directory.info, current) || !current.IsDir() {
			root.Close()
			return processes, errors.New("tracked directory identity changed during removal")
		}
		if err := root.Remove(directory.name); err != nil {
			root.Close()
			return processes, err
		}
	}
	if err := root.Close(); err != nil {
		return processes, err
	}
	processes, err = observeAcknowledgedProcesses(ctx, before.Root, acks)
	if err != nil {
		return processes, err
	}
	root, info, err = state.OpenReadRoot(before.Root)
	if err != nil {
		return processes, err
	}
	identity, err = identify(info)
	if err != nil || identity != before.Identity {
		root.Close()
		return processes, errors.New("leaf root changed before control removal")
	}
	if err := removeControl(root, ".jj", before); err != nil {
		root.Close()
		return processes, err
	}
	if err := syncRoot(root); err != nil {
		root.Close()
		return processes, err
	}
	if err := root.Close(); err != nil {
		return processes, err
	}
	parent, _, err := state.OpenReadRoot(filepath.Dir(before.Root))
	if err != nil {
		return processes, err
	}
	defer parent.Close()
	name := filepath.Base(before.Root)
	current, err := parent.Lstat(name)
	if err != nil {
		return processes, err
	}
	identity, err = identify(current)
	if err != nil || identity != before.Identity {
		return processes, errors.New("leaf root changed before its final removal")
	}
	processes, err = observeAcknowledgedProcesses(ctx, before.Root, acks)
	if err != nil {
		return processes, err
	}
	if err := parent.Remove(name); err != nil {
		return processes, err
	}
	return processes, syncRoot(parent)
}

func removeControl(root *os.Root, name string, before observation) error {
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(stat.Dev) != before.Identity.Device || stat.Uid != uint32(os.Geteuid()) || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("retirement refuses changed, foreign or cross-filesystem control metadata")
	}
	if name == ".jj" {
		identity, err := identify(info)
		if err != nil || identity != before.ControlIdentity {
			return errors.New("leaf control root changed before removal")
		}
	}
	if info.IsDir() {
		directory, err := root.Open(name)
		if err != nil {
			return err
		}
		entries, readErr := directory.ReadDir(65537)
		closeErr := directory.Close()
		if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(entries) > 65536 {
			return errors.New("control-metadata enumeration is incomplete")
		}
		for _, entry := range entries {
			if err := removeControl(root, filepath.Join(name, entry.Name()), before); err != nil {
				return err
			}
		}
	} else if !info.Mode().IsRegular() {
		return errors.New("special control metadata retained")
	}
	return root.Remove(name)
}
