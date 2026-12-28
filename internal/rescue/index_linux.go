package rescue

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/state"
)

// Only the ordinary full, stage-zero SHA-1 v2 client index is admitted.
// Never ask Git to refresh it. The comparison is to every path in the
// committed tree, never to the stat cache. No assume-unchanged, skip-worktree,
// sparse, split, conflict stages, fsmonitor or unknown extension.
func indexMatches(raw []byte, entries []gitobject.Entry, tree string) bool {
	if len(raw) < 12+sha1.Size || string(raw[:4]) != "DIRC" {
		return false
	}
	n := len(raw) - sha1.Size
	sum := sha1.Sum(raw[:n])
	be := binary.BigEndian
	if !bytes.Equal(sum[:], raw[n:]) || be.Uint32(raw[4:]) != 2 || int(be.Uint32(raw[8:])) != len(entries) {
		return false
	}
	rest := raw[12:n]
	for _, entry := range entries {
		size := (62 + len(entry.Path) + 1 + 7) &^ 7
		if len(rest) < size || entry.Kind != "blob" || len(entry.Path) >= 4095 ||
			int(be.Uint16(rest[60:])) != len(entry.Path) || string(rest[62:62+len(entry.Path)]) != entry.Path ||
			strconv.FormatUint(uint64(be.Uint32(rest[24:])), 8) != entry.Mode || hex.EncodeToString(rest[40:60]) != entry.ID {
			return false
		}
		for _, b := range rest[62+len(entry.Path) : size] {
			if b != 0 {
				return false
			}
		}
		rest = rest[size:]
	}
	if len(rest) == 0 {
		return true
	}

	if len(rest) < 8 || string(rest[:4]) != "TREE" || int(be.Uint32(rest[4:])) != len(rest)-8 {
		return false
	}
	head, body, ok := bytes.Cut(rest[8:], []byte{'\n'})
	left, right, space := strings.Cut(string(head), " ")
	sub, e := strconv.ParseUint(right, 10, 32)
	return ok && space && left == "\x00"+strconv.Itoa(len(entries)) && e == nil && strconv.FormatUint(sub, 10) == right &&
		len(body) >= 20 && hex.EncodeToString(body[:20]) == tree && (sub == 0) == (len(body) == 20)
}

func gitControl(root *os.Root, name string, limit int64) ([]byte, error) {
	f, e := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() > limit || info.Mode().Perm()&0022 != 0 {
		return nil, errRecovery
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok || s.Uid != uint32(os.Geteuid()) || s.Nlink != 1 {
		return nil, errRecovery
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	current, e2 := root.Lstat(name)
	if e != nil || e2 != nil || !os.SameFile(info, current) || info.Size() != int64(len(raw)) || !current.ModTime().Equal(info.ModTime()) ||
		current.Sys().(*syscall.Stat_t).Ctim != s.Ctim {
		return nil, errRecovery
	}
	return raw, nil
}

var branchHead = regexp.MustCompile(`^ref: refs/heads/([A-Za-z0-9][A-Za-z0-9_-]{0,127})\n$`)

func cleanIndex(ctx context.Context, c Context) (string, error) {
	v := c.View
	if v.GitDir != filepath.Join(v.Checkout, ".git") {
		return "", errRecovery
	}
	if _, err := os.Lstat(filepath.Join(v.Checkout, ".jj")); !errors.Is(err, os.ErrNotExist) {
		return "", errRecovery
	}
	root, _, e := state.OpenReadRoot(v.GitDir)
	if e != nil {
		return "", errRecovery
	}
	defer root.Close()
	for _, name := range []string{"index.lock", "HEAD.lock", "AUTO_MERGE", "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "REBASE_HEAD", "BISECT_START", "rebase-apply", "rebase-merge", "sequencer", "info/sparse-checkout", "commondir", "worktrees", "packed-refs.lock", "shallow", "objects/info/alternates"} {
		if _, e := root.Lstat(name); !errors.Is(e, os.ErrNotExist) {
			return "", errRecovery
		}
	}
	head, e := gitControl(root, "HEAD", 512)
	if e != nil {
		return "", errRecovery
	}
	if b := branchHead.FindSubmatch(head); b != nil {
		for _, name := range []string{"refs", "refs/heads"} {
			fi, e := root.Lstat(name)
			if e != nil || !fi.IsDir() {
				return "", errRecovery
			}
		}
		ref := "refs/heads/" + string(b[1])
		if _, e := root.Lstat(ref + ".lock"); !errors.Is(e, os.ErrNotExist) {
			return "", errRecovery
		}
		value, e := gitControl(root, ref, 64)
		if e != nil || string(value) != v.Base+"\n" {
			return "", errRecovery
		}
	} else if string(head) != v.Base+"\n" {
		return "", errRecovery
	}
	idx, e := gitControl(root, "index", 64<<20)
	if e != nil {
		return "", errRecovery
	}
	db, e := gitobject.Open(v.GitDir)
	if e != nil {
		return "", errRecovery
	}
	entries, e := db.Entries(ctx, v.ExpectedTree)
	if db.Close() != nil || e != nil || !indexMatches(idx, entries, v.ExpectedTree) {
		return "", errRecovery
	}
	return state.Digest(append(head, idx...)), nil
}
