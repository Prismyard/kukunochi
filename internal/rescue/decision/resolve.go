// Package decision binds one literal rescue selection to the admitted Git tree.
// It does not inspect the working file or authorize writes to the checkout.
package decision

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/rescue/capture"
)

// View comes from the caller's held backend observation. The caller selects
// the physical comparison base and owns root custody and generation rechecks.
type View struct {
	RepoID, Generation, Operation, Base, ExpectedTree, Checkout, GitDir string
}

var (
	errView = errors.New("unavailable rescue comparison")
	errPath = errors.New("invalid rescue path")
	errTree = errors.New("unverified rescue tree")
	errKind = errors.New("rescue requires a regular file or an absent leaf")
)

// Resolve verifies the immutable comparison before deriving ExpectedAbsent.
// A missing checkout file cannot establish absence. Capture separately requires
// a present regular file under the same checkout and the same held authority.
func Resolve(ctx context.Context, v View, path string) (capture.Binding, error) {
	if ctx == nil {
		return capture.Binding{}, errView
	}
	if err := ctx.Err(); err != nil {
		return capture.Binding{}, err
	}
	if !literal(v.RepoID, 1024) || !literal(v.Generation, 1024) || !literal(v.Operation, 1024) ||
		!objectID(v.Base) || !objectID(v.ExpectedTree) ||
		!directory(v.Checkout, true) || !directory(v.GitDir, false) || v.Checkout == v.GitDir {
		return capture.Binding{}, errView
	}
	if !literal(path, 4095) || !fs.ValidPath(path) || path == "." || strings.Contains(path, "\\") {
		return capture.Binding{}, errPath
	}
	for part := range strings.SplitSeq(path, "/") {
		if len(part) > 255 || reserved(part) {
			return capture.Binding{}, errPath
		}
	}

	target := filepath.Join(v.Checkout, path)
	if target == v.GitDir || strings.HasPrefix(target, v.GitDir+"/") || strings.HasPrefix(v.GitDir, target+"/") {
		return capture.Binding{}, errPath
	}
	store, err := gitobject.Open(v.GitDir)
	if err != nil {
		return capture.Binding{}, errTree
	}
	absent, err := classify(ctx, store, v, path)
	if closeErr := store.Close(); closeErr != nil {
		return capture.Binding{}, errTree
	}
	if cancel := ctx.Err(); cancel != nil {
		return capture.Binding{}, cancel
	}
	if err != nil {
		return capture.Binding{}, err
	}
	return capture.Binding{
		RepoID: v.RepoID, Generation: v.Generation, Operation: v.Operation,
		Base: v.Base, ExpectedTree: v.ExpectedTree, Path: path, ExpectedAbsent: absent,
	}, nil
}

func literal(s string, limit int) bool {
	return s != "" && len(s) <= limit && utf8.ValidString(s) &&
		strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}

func objectID(s string) bool {
	return len(s) == 40 && strings.Trim(s, "0123456789abcdef") == ""
}

func reserved(s string) bool {
	return strings.EqualFold(s, ".git") || strings.EqualFold(s, ".jj")
}

// Reject aliases before opening the object store. These observations do not
// replace the caller's lease over the two roots.
func directory(root string, checkout bool) bool {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return false
	}
	var current string
	for part := range strings.SplitSeq(root[1:], "/") {
		if checkout && reserved(part) {
			return false
		}
		current += "/" + part
		info, err := os.Lstat(current)
		if err != nil || !info.IsDir() {
			return false
		}
	}
	return true
}

func classify(ctx context.Context, store *gitobject.Store, v View, path string) (bool, error) {
	commit, err := store.Commit(ctx, v.Base)
	if err != nil || commit.Tree != v.ExpectedTree {
		return false, errTree
	}

	rows, err := store.Entries(ctx, commit.Tree)
	if err != nil {
		return false, errTree
	}
	for _, row := range rows {
		if row.Path != path {
			continue
		}
		if row.Kind != "blob" || (row.Mode != "100644" && row.Mode != "100755") {
			return false, errKind
		}
		blob, err := store.Read(ctx, row.ID)
		if err != nil || blob.Kind != "blob" {
			return false, errTree
		}
		return false, nil
	}
	return missingLeaf(ctx, store, commit.Tree, path)
}

// Entries validates the entire tree but flattens away directories, including
// empty ones. Re-read the same hash-verified rows along the literal path.
// Only the last component may be missing. No prefix or pathspec lookup.
func missingLeaf(ctx context.Context, store *gitobject.Store, tree, path string) (bool, error) {
	for {
		part, tail, more := strings.Cut(path, "/")
		obj, err := store.Read(ctx, tree)
		if err != nil || obj.Kind != "tree" {
			return false, errTree
		}
		var child string
		for data := obj.Data; len(data) > 0; {
			header, rest, ok := bytes.Cut(data, []byte{0})
			mode, name, split := bytes.Cut(header, []byte{' '})
			if !ok || !split || len(rest) < 20 {
				return false, errTree
			}
			if string(name) == part {
				if !more || string(mode) != "40000" {
					return false, errKind
				}
				child = hex.EncodeToString(rest[:20])
				break
			}
			data = rest[20:]
		}
		if !more {
			return true, nil
		}
		if child == "" {
			return false, errKind
		}
		tree, path = child, tail
	}
}
