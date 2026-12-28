package bundle

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/readwork"
	"github.com/prismyard/kukunochi/internal/sysport"
)

func safeLink(name, target string) bool {
	if target == "" || len(target) > MaxPathBytes || strings.ContainsRune(target, 0) || path.IsAbs(target) {
		return false
	}
	joined := path.Clean(path.Join(path.Dir(name), target))
	return joined != ".." && !strings.HasPrefix(joined, "../")
}

// Extract requires a new empty receiver root. Archive entries are ordinary
// payloads even for symlinks; the canonical manifest determines their type.
// Every file is rehashed before links are created, then the entire received tree
// is independently enumerated and rehashed again.
func Extract(ctx context.Context, input io.Reader, directory string, canonical []byte) error {
	if err := ExtractForRunner(ctx, input, directory, canonical); err != nil {
		return err
	}
	return VerifyTree(ctx, directory, canonical)
}

// ExtractForRunner checks and hashes every archive member into a new receiver
// root. It defers the full-tree and content-policy verification to the runner,
// which must call VerifyTree before executing any check or using received files.
func ExtractForRunner(ctx context.Context, input io.Reader, directory string, canonical []byte) error {
	m, err := DecodeManifest(canonical)
	if err != nil {
		return err
	}
	if err := os.Mkdir(directory, 0700); err != nil {
		return fmt.Errorf("%w: receiver root must be new: %v", ErrBundle, err)
	}
	r, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer r.Close()
	return extractRunnerArchive(ctx, input, r, m)
}

// ExtractForRunnerRoot is the retained-root variant for the private seed
// publisher. The caller owns the empty root and keeps its custody across
// extraction and full-tree verification. This function never closes it.
func ExtractForRunnerRoot(ctx context.Context, input io.Reader, r *os.Root, canonical []byte) error {
	m, err := DecodeManifest(canonical)
	if err != nil {
		return err
	}
	if r == nil {
		return fmt.Errorf("%w: receiver root unavailable", ErrBundle)
	}
	directory, err := r.Open(".")
	if err != nil {
		return err
	}
	names, readErr := directory.Readdirnames(1)
	closeErr := directory.Close()
	if len(names) != 0 || readErr != io.EOF || closeErr != nil {
		if readErr == io.EOF {
			readErr = nil
		}
		return errors.Join(fmt.Errorf("%w: retained receiver root must be empty", ErrBundle), readErr, closeErr)
	}
	return extractRunnerArchive(ctx, input, r, m)
}

func extractRunnerArchive(ctx context.Context, input io.Reader, r *os.Root, m Manifest) error {
	t := tar.NewReader(input)
	type link struct{ name, target string }
	links := []link{}
	madeDirs := map[string]bool{".": true}
	var copyBuf [32 << 10]byte
	for _, row := range m.Entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := t.Next()
		if err != nil {
			return fmt.Errorf("%w: missing archive member %q", ErrBundle, row.Path)
		}
		mode := int64(0644)
		if row.Mode == "100755" {
			mode = 0755
		}
		if row.Mode == "120000" {
			mode = 0777
		}
		if h.Name != row.Path || h.Typeflag != tar.TypeReg || h.Size != row.Bytes || h.Mode != mode || h.Linkname != "" || len(h.PAXRecords) > 1 || h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" {
			return fmt.Errorf("%w: archive member differs %q", ErrBundle, row.Path)
		}
		for key := range h.PAXRecords {
			if key != "path" {
				return fmt.Errorf("%w: unsupported archive extension", ErrBundle)
			}
		}
		dir := path.Dir(row.Path)
		if !madeDirs[dir] {
			if err := r.MkdirAll(dir, 0755); err != nil {
				return err
			}
			for d := dir; d != "." && !madeDirs[d]; d = path.Dir(d) {
				madeDirs[d] = true
			}
		}
		sum := sha256.New()
		if row.Mode == "120000" {
			if row.Bytes > MaxPathBytes {
				return fmt.Errorf("%w: oversized symlink", ErrBundle)
			}
			var payload bytes.Buffer
			if _, err := io.CopyBuffer(io.MultiWriter(sum, &payload), t, copyBuf[:]); err != nil {
				return err
			}
			if !safeLink(row.Path, payload.String()) {
				return fmt.Errorf("%w: symlink escapes receiver %q", ErrBundle, row.Path)
			}
			links = append(links, link{row.Path, payload.String()})
		} else {
			file, err := r.OpenFile(row.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, os.FileMode(mode))
			if err != nil {
				return err
			}
			n, copyErr := io.CopyBuffer(io.MultiWriter(sum, file), t, copyBuf[:])
			chmodErr := file.Chmod(os.FileMode(mode))
			closeErr := file.Close()
			if copyErr != nil || n != row.Bytes || chmodErr != nil || closeErr != nil {
				return fmt.Errorf("%w: archive write %q", ErrBundle, row.Path)
			}
		}
		if hex.EncodeToString(sum.Sum(nil)) != row.SHA256 {
			return fmt.Errorf("%w: archive digest mismatch %q", ErrBundle, row.Path)
		}
	}
	if _, err := t.Next(); err != io.EOF {
		return fmt.Errorf("%w: extra archive member", ErrBundle)
	}
	for _, l := range links {
		if err := r.Symlink(l.target, l.name); err != nil {
			return err
		}
	}
	return nil
}

// VerifyTree is the receiver's load-bearing full-tree comparison. It refuses
// missing and extra paths, type/mode changes, links escaping the tree, and every
// digest/length discrepancy. A module-only export cannot satisfy it.
func VerifyTree(ctx context.Context, directory string, canonical []byte) error {
	m, err := DecodeManifest(canonical)
	if err != nil {
		return err
	}
	r, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer r.Close()
	return verifyTreeRoot(ctx, r, m, false)
}

// VerifyTreeRoot checks canonical manifest contents through a retained root.
// The caller must exclude cooperative writers and recheck the root's named
// binding when that name is part of its authority.
func VerifyTreeRoot(ctx context.Context, r *os.Root, canonical []byte) error {
	if r == nil {
		return fmt.Errorf("%w: receiver root unavailable", ErrBundle)
	}
	m, err := DecodeManifest(canonical)
	if err != nil {
		return err
	}
	return verifyTreeRoot(ctx, r, m, true)
}

func verifyTreeRoot(ctx context.Context, r *os.Root, m Manifest, retained bool) error {
	var actual []string
	var generations map[string]os.FileInfo
	var err error
	if retained {
		generations, err = scanRetainedTree(ctx, r, m)
	} else {
		actual, err = scanReceivedTree(ctx, r, m)
	}
	if err != nil {
		return err
	}
	var total int64
	err = readwork.Each(ctx, readwork.MaxWorkers, len(m.Entries), func(ctx context.Context, i int) (int64, error) {
		row := m.Entries[i]
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if !retained && actual[i] != row.Path {
			return 0, fmt.Errorf("%w: received path set differs", ErrBundle)
		}
		info, err := r.Lstat(row.Path)
		if err != nil {
			return 0, err
		}
		if retained && !sameTreeGeneration(generations[row.Path], info) {
			return 0, fmt.Errorf("%w: retained entry changed %q", ErrBundle, row.Path)
		}
		sum := sha256.New()
		var size int64
		if row.Mode == "120000" {
			if info.Mode()&os.ModeSymlink == 0 {
				return 0, fmt.Errorf("%w: symlink type differs %q", ErrBundle, row.Path)
			}
			target, err := r.Readlink(row.Path)
			if err != nil {
				return 0, err
			}
			if !safeLink(row.Path, target) {
				return 0, fmt.Errorf("%w: unsafe symlink %q", ErrBundle, row.Path)
			}

			resolved, resolveErr := r.OpenFile(row.Path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
			if resolveErr != nil && !errors.Is(resolveErr, os.ErrNotExist) {
				return 0, fmt.Errorf("%w: symlink resolution refused %q: %v", ErrBundle, row.Path, resolveErr)
			}
			if resolved != nil {
				if err := resolved.Close(); err != nil {
					return 0, err
				}
			}
			size, err = validateContent(ctx, row, io.TeeReader(strings.NewReader(target), sum))
			if err != nil {
				return 0, err
			}
		} else {
			mode := os.FileMode(0644)
			if row.Mode == "100755" {
				mode = 0755
			}
			if !info.Mode().IsRegular() || info.Mode().Perm() != mode {
				return 0, fmt.Errorf("%w: received mode differs %q", ErrBundle, row.Path)
			}
			file, err := r.OpenFile(row.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				return 0, err
			}
			opened, statErr := file.Stat()
			if statErr != nil || !opened.Mode().IsRegular() || opened.Mode().Perm() != mode || (retained && !sameTreeGeneration(info, opened)) {
				_ = file.Close()
				return 0, fmt.Errorf("%w: received file type changed", ErrBundle)
			}
			size, err = validateContent(ctx, row, io.TeeReader(io.LimitReader(file, row.Bytes+1), sum))
			if retained {
				after, statErr := file.Stat()
				if statErr != nil || !sameTreeGeneration(opened, after) {
					err = errors.Join(err, statErr, fmt.Errorf("%w: retained file changed %q", ErrBundle, row.Path))
				}
			}
			closeErr := file.Close()
			if err != nil {
				return 0, err
			}
			if closeErr != nil {
				return 0, closeErr
			}
		}
		if size != row.Bytes || hex.EncodeToString(sum.Sum(nil)) != row.SHA256 {
			return 0, fmt.Errorf("%w: received content differs %q", ErrBundle, row.Path)
		}
		return size, nil
	}, func(_ int, size int64) error {
		total += size
		return nil
	})
	if err != nil {
		return err
	}
	if total != m.Bytes {
		return fmt.Errorf("%w: received byte total", ErrBundle)
	}
	for name, expected := range generations {
		if err := ctx.Err(); err != nil {
			return err
		}
		current, err := r.Lstat(name)
		if err != nil || !sameTreeGeneration(expected, current) {
			return errors.Join(err, fmt.Errorf("%w: retained tree changed at %q", ErrBundle, name))
		}
	}
	return nil
}

func scanReceivedTree(ctx context.Context, r *os.Root, m Manifest) ([]string, error) {
	actual := []string{}
	dirs := map[string]bool{".": true}
	for _, row := range m.Entries {
		for d := path.Dir(row.Path); d != "."; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	err := fs.WalkDir(r.FS(), ".", func(name string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			if !dirs[name] {
				return fmt.Errorf("%w: unexpected directory %q", ErrBundle, name)
			}
			return nil
		}
		actual = append(actual, name)
		if len(actual) > m.Paths {
			return fmt.Errorf("%w: extra received path", ErrBundle)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(actual)
	if len(actual) != len(m.Entries) {
		return nil, fmt.Errorf("%w: received path count", ErrBundle)
	}
	return actual, nil
}

const retainedDirectoryBatch = 64

func scanRetainedTree(ctx context.Context, root *os.Root, manifest Manifest) (map[string]os.FileInfo, error) {

	expected := make(map[string]bool, manifest.Paths)
	for _, row := range manifest.Entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		expected[row.Path] = false
		for dir := path.Dir(row.Path); dir != "." && !expected[dir]; dir = path.Dir(dir) {
			expected[dir] = true
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	info, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	device := uint64(info.Sys().(*syscall.Stat_t).Dev)
	if err := checkRetainedEntry(".", info, device); err != nil {
		return nil, err
	}
	generations := map[string]os.FileInfo{".": info}
	directories := []string{"."}
	for len(directories) != 0 {
		name := directories[len(directories)-1]
		directories = directories[:len(directories)-1]
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		directory, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
		if err != nil {
			return nil, err
		}
		err = readRetainedChildren(ctx, root, directory, name, device, expected, generations, &directories)
		if err := errors.Join(err, directory.Close()); err != nil {
			return nil, err
		}
	}
	if len(expected) != 0 {
		return nil, fmt.Errorf("%w: retained tree is missing manifest entries", ErrBundle)
	}
	return generations, nil
}

func readRetainedChildren(ctx context.Context, root *os.Root, directory *os.File, name string, device uint64, expected map[string]bool, generations map[string]os.FileInfo, directories *[]string) error {
	opened, err := directory.Stat()
	if err != nil || !sameTreeGeneration(generations[name], opened) {
		return errors.Join(err, fmt.Errorf("%w: retained directory changed %q", ErrBundle, name))
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		children, readErr := directory.Readdirnames(retainedDirectoryBatch)
		for _, child := range children {
			if err := ctx.Err(); err != nil {
				return err
			}
			childPath := path.Join(name, child)
			wantDir, allowed := expected[childPath]
			if !allowed {
				return fmt.Errorf("%w: unexpected retained entry %q", ErrBundle, childPath)
			}
			info, err := root.Lstat(childPath)
			if err != nil {
				return err
			}
			if info.IsDir() != wantDir {
				return fmt.Errorf("%w: unexpected retained entry type %q", ErrBundle, childPath)
			}
			if err := checkRetainedEntry(childPath, info, device); err != nil {
				return err
			}
			delete(expected, childPath)
			generations[childPath] = info
			if wantDir {
				*directories = append(*directories, childPath)
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return ctx.Err()
			}
			return readErr
		}
	}
}

func checkRetainedEntry(name string, info os.FileInfo, device uint64) error {
	st := info.Sys().(*syscall.Stat_t)
	if uint64(st.Dev) != device || st.Uid != uint32(os.Geteuid()) ||
		(!info.IsDir() && st.Nlink != 1) || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 ||
		(info.IsDir() && info.Mode().Perm()&0022 != 0) {
		return fmt.Errorf("%w: unsafe retained entry %q", ErrBundle, name)
	}
	return nil
}

func sameTreeGeneration(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Mode() != b.Mode() || a.Size() != b.Size() {
		return false
	}
	x := a.Sys().(*syscall.Stat_t)
	y := b.Sys().(*syscall.Stat_t)
	return x.Uid == y.Uid && x.Gid == y.Gid && x.Nlink == y.Nlink && sysport.Mtim(x) == sysport.Mtim(y) && sysport.Ctim(x) == sysport.Ctim(y)
}
