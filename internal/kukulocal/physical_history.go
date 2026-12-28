package kukulocal

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/prismyard/kukunochi/internal/profile"
	"github.com/prismyard/kukunochi/internal/state"
)

// The physical Git probe alone cannot see a raw update-ref round trip
// between two samples. Bind the files-backend log too, without running
// reflog formatting, parsing identities or retaining messages. This assumes
// cooperative custody of the repository. It is not a lock on raw writers.
var errPhysicalHistory = errors.New("physical primary history unavailable or changed")

type GitHistory struct {
	Digest, PreviousDigest, From, To string
	repeated                         bool
}

func ReadGitHistory(repository, primary string) (h GitHistory, err error) {
	if _, e := profile.ProtectedReference(primary); e != nil || !filepath.IsAbs(repository) || filepath.Clean(repository) != repository {
		return h, errPhysicalHistory
	}
	path := filepath.Join(repository, ".git", "logs", "refs", "heads", primary)
	parent, name := filepath.Dir(path), filepath.Base(path)
	root, dir, e := state.OpenReadRoot(parent)
	if e != nil {
		return h, errors.Join(errPhysicalHistory, e)
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	const limit = 8 << 20
	info, e := root.Lstat(name)
	if e != nil || !info.Mode().IsRegular() || info.Size() < 83 || info.Size() > limit {
		return h, errPhysicalHistory
	}
	same := func(i os.FileInfo, e error) bool {
		if e != nil || !i.Mode().IsRegular() || !os.SameFile(i, info) || i.Size() != info.Size() || !i.ModTime().Equal(info.ModTime()) {
			return false
		}
		st, ok := i.Sys().(*syscall.Stat_t)
		return ok && st.Nlink == 1
	}
	f, e := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return h, errors.Join(errPhysicalHistory, e)
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if !same(f.Stat()) {
		return h, errPhysicalHistory
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) != info.Size() || !same(f.Stat()) || !same(root.Lstat(name)) || b[len(b)-1] != '\n' {
		return h, errPhysicalHistory
	}
	again, after, e := state.OpenReadRoot(parent)
	if e != nil {
		return h, errors.Join(errPhysicalHistory, e)
	}
	defer func() { err = errors.Join(err, again.Close()) }()
	if !os.SameFile(dir, after) || !same(again.Lstat(name)) {
		return h, errPhysicalHistory
	}
	last := bytes.LastIndexByte(b[:len(b)-1], '\n') + 1
	if len(b)-last < 83 {
		return h, errPhysicalHistory
	}
	h.From, h.To = string(b[last:last+40]), string(b[last+41:last+81])
	prev := ""
	for row := range bytes.Lines(b) {
		if len(row) < 83 || row[40] != ' ' || row[81] != ' ' {
			return GitHistory{}, errPhysicalHistory
		}
		from, to := string(row[:40]), string(row[41:81])
		if !state.Hex(from, 40) || !state.Hex(to, 40) || prev != "" && prev != from {
			return GitHistory{}, errPhysicalHistory
		}
		if from == h.To {
			h.repeated = true
		}
		prev = to
	}
	h.Digest = state.Digest(b)
	h.PreviousDigest = state.Digest(b[:last])
	return h, nil
}

// Older local receipts name no starting log digest. Require a unique
// destination and the exact final edge. This cannot prove the entire
// unrecorded prefix or exclude pruning before the retained history.
func CheckSettledGitEdge(repository, primary, from, to string) error {
	h, err := ReadGitHistory(repository, primary)
	if err != nil || h.From != from || h.To != to || h.repeated {
		return errors.Join(errPhysicalHistory, err)
	}
	return nil
}
