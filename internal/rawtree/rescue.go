package rawtree

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unicode"

	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/sysport"
)

// RescueTarget is the selected state in an immutable commit. Absent must be
// checked explicitly: an empty tracked file can also have zero bytes of Data.
type RescueTarget struct {
	Absent     bool
	Executable bool
	Data       []byte
}

const rescueFileLimit = 64 << 20

// Do not include workspace names, object IDs or contents in diagnostics.
var errRescueTree = errors.New("single-file rescue tree check refused")

// RescueIncluded checks immutable selection and ignore policy for one literal
// regular-file path. It does not consult a workspace, index or live ignore
// file. The caller separately supplies its trusted sparse/scope admission.
func RescueIncluded(ctx context.Context, gitDir, commit, expectedTree, path string) error {
	_, err := RescueExpected(ctx, gitDir, commit, expectedTree, path)
	return err
}

// RescueExpected provides the selection without a checkout. A prospective
// registration must refuse a no-op before creating any workspace.
func RescueExpected(ctx context.Context, gitDir, commit, expectedTree, path string) (RescueTarget, error) {
	return rescueTarget(ctx, Options{GitDir: gitDir, Commit: commit}, expectedTree, path)
}

// CheckRescue requires a full checkout matching the literal commit/tree pair
// except for one present regular file. The caller must hold its generation
// lock, verify the selected inode and capture independently on both sides,
// exclude writers and run Check after any repair. Like Check this is an
// observation, not an atomic filesystem snapshot.
func CheckRescue(ctx context.Context, options Options, expectedTree, path string) (RescueTarget, error) {
	if !rescueRoot(options.Workspace) || options.SparsePaths != nil &&
		(len(options.SparsePaths) != 1 || options.SparsePaths[0] != ".") {
		return RescueTarget{}, errRescueTree
	}
	return rescueTarget(ctx, options, expectedTree, path)
}

func rescueRoot(root string) bool {
	if !filepath.IsAbs(root) || root == "/" || filepath.Clean(root) != root {
		return false
	}
	for d := root; d != "/"; d = filepath.Dir(d) {
		st, err := os.Lstat(d)
		if err != nil || !st.IsDir() {
			return false
		}
	}
	return true
}

func rescueTarget(ctx context.Context, options Options, expectedTree, path string) (target RescueTarget, resultErr error) {
	if ctx == nil || ctx.Err() != nil || !fullCommit(options.Commit) || !fullCommit(expectedTree) ||
		!fs.ValidPath(path) || path == "." || len(path) > 4095 || strings.TrimSpace(path) != path ||
		strings.Contains(path, "\\") || strings.IndexFunc(path, unicode.IsControl) >= 0 || !rescueRoot(options.GitDir) {
		return RescueTarget{}, errRescueTree
	}
	for part := range strings.SplitSeq(path, "/") {
		if len(part) > 255 || strings.EqualFold(part, ".git") || strings.EqualFold(part, ".jj") {
			return RescueTarget{}, errRescueTree
		}
	}
	excluded := map[string]bool{}
	for _, root := range options.ExcludeRoots {
		if root != ".git" && root != ".jj" {
			return RescueTarget{}, errRescueTree
		}
		excluded[root] = true
	}

	store, err := gitobject.Open(options.GitDir)
	if err != nil {
		return RescueTarget{}, errRescueTree
	}
	defer func() {
		if err := store.Close(); err != nil || ctx.Err() != nil {
			target, resultErr = RescueTarget{}, errRescueTree
		}
	}()
	commit, err := store.Commit(ctx, options.Commit)
	if err != nil || commit.Tree != expectedTree {
		return RescueTarget{}, errRescueTree
	}
	reader := gitReader{options: options}
	entries, dirs, err := reader.treeWithStore(ctx, store, map[string]bool{".git": true, ".jj": true})
	if err != nil || dirs[path] || !rescueAllowed(ctx, store, entries, path) {
		return RescueTarget{}, errRescueTree
	}
	entry, tracked := entries[path]
	if tracked {
		if entry.mode != "100644" && entry.mode != "100755" {
			return RescueTarget{}, errRescueTree
		}
		object, err := store.Read(ctx, entry.id)
		if err != nil || object.Kind != "blob" || len(object.Data) > rescueFileLimit {
			return RescueTarget{}, errRescueTree
		}
		target = RescueTarget{Executable: entry.mode == "100755", Data: object.Data}
	} else {

		if parent := filepath.Dir(path); parent != "." && !dirs[parent] {
			return RescueTarget{}, errRescueTree
		}
		if !rescueMissing(ctx, store, expectedTree, path) {
			return RescueTarget{}, errRescueTree
		}
		target.Absent = true
	}
	if options.Workspace != "" {
		if !tracked {

			entries[path] = treeEntry{}
		}
		if !reader.rescueInventory(ctx, store, entries, dirs, excluded, path) {
			return RescueTarget{}, errRescueTree
		}
	}
	return target, nil
}

// Entries has validated the whole tree but flattens away empty subtrees.
// A raw directory entry with no children must never count as absence.
func rescueMissing(ctx context.Context, store *gitobject.Store, tree, path string) bool {
	for {
		part, tail, more := strings.Cut(path, "/")
		object, err := store.Read(ctx, tree)
		if err != nil || object.Kind != "tree" {
			return false
		}
		child := ""
		for b := object.Data; len(b) > 0; {
			header, rest, ok := bytes.Cut(b, []byte{0})
			mode, name, split := bytes.Cut(header, []byte{' '})
			if !ok || !split || len(rest) < 20 {
				return false
			}
			if string(name) == part {
				if !more || string(mode) != "40000" {
					return false
				}
				child = hex.EncodeToString(rest[:20])
				break
			}
			b = rest[20:]
		}
		if !more {
			return true
		}
		if child == "" {
			return false
		}
		tree, path = child, tail
	}
}

// This is the single-file case of matchIgnoreRules. The selected leaf is
// necessarily a regular file and every ancestor is a directory. In particular
// the last component must never be classified by looking at the live path.
func rescueAllowed(ctx context.Context, store *gitobject.Store, entries map[string]treeEntry, path string) bool {
	var paths []string
	for name, e := range entries {
		if filepath.Base(name) != ".gitignore" {
			continue
		}
		if e.mode != "100644" && e.mode != "100755" {
			return false
		}
		blob, err := store.Read(ctx, e.id)
		if err != nil || blob.Kind != "blob" || bytes.IndexByte(blob.Data, 0) >= 0 {
			return false
		}
		paths = append(paths, name)
	}
	sort.Strings(paths)
	rules, err := loadIgnoreRules(ctx, store, entries, paths)
	if err != nil {
		return false
	}
	parts := strings.Split(path, "/")
	for i := range parts {
		prefix := strings.Join(parts[:i+1], "/")
		ignored := false
		for _, rule := range rules {
			if !strings.HasPrefix(prefix, rule.directory) || rule.directoryOnly && i == len(parts)-1 {
				continue
			}
			name := parts[i]
			if rule.anchored {
				name = strings.TrimPrefix(prefix, rule.directory)
			}
			if ignoreGlob(rule.pattern, name) {
				ignored = !rule.negative
			}
		}
		if ignored || ctx.Err() != nil {
			return false
		}
	}
	return true
}

func (reader gitReader) rescueInventory(ctx context.Context, store *gitobject.Store, entries map[string]treeEntry, dirs, excluded map[string]bool, path string) bool {
	root := reader.options.Workspace
	before, err := os.Lstat(root)
	if err != nil || !before.IsDir() {
		return false
	}

	dir, err := openDirectory(root)
	if err != nil {
		return false
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil || !sameDirectory(before, info) {
		return false
	}
	o := observation{workspace: root, root: dir, rootInfo: info, tracked: entries, directories: dirs, lstat: os.Lstat}
	jobs, extras, seen, err := o.inventory(entries, dirs, excluded, reader.options.AllowTrackedIgnoreExtras, false)
	if err != nil || len(seen) != len(entries) {
		return false
	}
	blobs := newBlobReader(ctx, store)
	var selected os.FileInfo
	for _, job := range jobs {
		if ctx.Err() != nil {
			return false
		}
		if job.path == path {
			if selected != nil || !job.info.Mode().IsRegular() ||
				job.info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 ||
				job.info.Size() < 0 || job.info.Size() > rescueFileLimit {
				return false
			}
			selected = job.info
			continue
		}
		full := filepath.Join(root, job.path)
		if job.entry.mode == "120000" {
			_, err = compareSymlink(full, job.path, job.entry, job.info, blobs)
		} else {
			_, err = compareRegular(full, job.path, job.entry, job.info, blobs)
		}
		if err != nil {
			return false
		}
	}
	if selected == nil || len(extras) != 0 && o.assertExtrasWithStore(ctx, store, entries, extras) != nil {
		return false
	}
	fresh, err := os.Lstat(filepath.Join(root, path))
	if err != nil || !rescueSameEntry(selected, fresh) {
		return false
	}
	after, err := os.Lstat(root)
	return err == nil && sameDirectory(before, after)
}

func rescueSameEntry(a, b os.FileInfo) bool {
	x, ok := a.Sys().(*syscall.Stat_t)
	y, valid := b.Sys().(*syscall.Stat_t)
	return ok && valid && os.SameFile(a, b) && a.Size() == b.Size() && a.Mode() == b.Mode() &&
		x.Uid == uint32(os.Geteuid()) && x.Uid == y.Uid && x.Gid == y.Gid && x.Nlink == 1 && y.Nlink == 1 &&
		sysport.Ctim(x) == sysport.Ctim(y) && sysport.Mtim(x) == sysport.Mtim(y)
}
