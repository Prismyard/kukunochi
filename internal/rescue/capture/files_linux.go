package capture

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/sysport"
)

const (
	maxBytes   = 64 << 20
	maxReceipt = 64 << 10
)

var (
	leafName = regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$")
	refused  = errors.New("invalid capture binding or evidence")
	drift    = errors.New("file or directory changed during observation")
)

func digest(p []byte) string { return fmt.Sprintf("%x", sha256.Sum256(p)) }

func hexID(s string, n int) bool {
	if len(s) != n || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func literal(s string, limit int) bool {
	return s != "" && len(s) <= limit && utf8.ValidString(s) && strings.TrimSpace(s) == s &&
		strings.IndexFunc(s, unicode.IsControl) < 0
}

func (b Binding) valid() bool {
	n := len(b.Base)
	if !literal(b.RepoID, 1024) || !literal(b.Operation, 1024) || !literal(b.Generation, 1024) ||
		(n != 40 && n != 64) || !hexID(b.Base, n) || !hexID(b.ExpectedTree, n) ||
		!literal(b.Path, 4095) || !filepath.IsLocal(b.Path) || strings.Contains(b.Path, "\\") {
		return false
	}
	for _, c := range strings.Split(b.Path, "/") {
		if c == "" || c == "." || c == ".." || len(c) > 255 || reserved(c) {
			return false
		}
	}
	return true
}

func reserved(name string) bool {
	return strings.EqualFold(name, ".git") || strings.EqualFold(name, ".jj")
}

// Linux UAPI linux/fs.h FS_CASEFOLD_FL. FS_IOC_GETFLAGS supplies a
// 32-bit flags word in a native int buffer, so also check the upper half
// on 64-bit big-endian targets. This is local evidence on held directories.
// A filesystem might omit a volume-wide lookup policy from these flags.
func requireCaseSensitive(flags int, err error) error {
	if err != nil {
		return fmt.Errorf("directory lookup flags unavailable: %w", err)
	}
	const casefold uint64 = 0x40000000
	if uint64(uint(flags))&(casefold|casefold<<32) != 0 {
		return errors.New("case-insensitive directory refused")
	}
	return nil
}

func openDir(parent int, name string, private bool) (int, error) {
	if parent == sysport.CurrentDir {
		if !filepath.IsAbs(name) || filepath.Clean(name) != name || name == "/" {
			return -1, refused
		}
		for _, component := range strings.Split(name, "/") {
			if reserved(component) {
				return -1, refused
			}
		}
	}
	fd, err := sysport.OpenDirNoLinks(parent, name)
	if err != nil {
		return -1, err
	}
	if err = requireCaseSensitive(sysport.DirectoryFlags(fd)); err != nil {
		sysport.Close(fd)
		return -1, err
	}
	if private {
		var s sysport.FileStat
		if sysport.Fstat(fd, &s) != nil || s.Uid != uint32(os.Geteuid()) || s.Mode&07777 != 0700 || !plain(fd) {
			sysport.Close(fd)
			return -1, refused
		}
	}
	return fd, nil
}

func plain(fd int) bool {
	count, err := sysport.AttributeListSize(fd)
	return err == nil && count == 0
}

func sameDir(a, b int) bool {
	var x, y sysport.FileStat
	return sysport.Fstat(a, &x) == nil && sysport.Fstat(b, &y) == nil && x.Dev == y.Dev && x.Ino == y.Ino
}

func stillRoot(fd int, name string, private bool) error {
	again, err := openDir(sysport.CurrentDir, name, private)
	if err != nil {
		return err
	}
	defer sysport.Close(again)
	if !sameDir(fd, again) {
		return drift
	}
	return nil
}

// O_PATH first: a FIFO or device is never opened for I/O. Reopen only the
// held regular inode via procfs, then compare it to a fresh no-link lookup.
func lookup(dir int, path string, limit int64) (int, sysport.FileStat, error) {
	var s sysport.FileStat
	fd, err := sysport.OpenPathBeneath(dir, path)
	if err != nil {
		return -1, s, err
	}
	if sysport.Fstat(fd, &s) != nil || !sysport.IsRegular(s) || s.Mode&07000 != 0 ||
		s.Nlink != 1 || s.Uid != uint32(os.Geteuid()) || s.Size < 0 || s.Size > limit {
		sysport.Close(fd)
		return -1, s, refused
	}
	return fd, s, nil
}

func matches(a, b sysport.FileStat) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Uid == b.Uid && a.Gid == b.Gid &&
		a.Mode == b.Mode && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

func sample(dir int, path string, limit int64) ([]byte, sysport.FileStat, error) {
	held, s, err := lookup(dir, path, limit)
	if err != nil {
		return nil, s, err
	}
	defer sysport.Close(held)
	fd, err := sysport.ReopenHeldNoAtime(held)
	if err != nil {
		return nil, s, err
	}
	f := os.NewFile(uintptr(fd), "capture input")
	defer f.Close()
	if !plain(fd) {
		return nil, s, refused
	}
	raw := make([]byte, int(s.Size)+1)
	n, err := io.ReadFull(f, raw)
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		err = nil
	}
	raw = raw[:n]
	if err != nil {
		return nil, s, err
	}
	fresh, after, err := lookup(dir, path, limit)
	if err != nil {
		return nil, s, err
	}
	defer sysport.Close(fresh)
	if int64(len(raw)) != s.Size || !matches(s, after) || !plain(fd) {
		return nil, s, drift
	}
	return raw, s, nil
}

// The publication functions are per-call test seams. No process-wide hooks.
type barriers struct {
	write  func(*os.File, []byte) (int, error)
	sync   func(int) error
	rename func(int, string, int, string, uint) error
}

func normal() barriers {
	return barriers{write: (*os.File).Write, sync: sysport.Fsync, rename: sysport.Renameat2}
}

func (b barriers) put(dir int, path string, data []byte, mode uint32, proof *stageProof) error {
	if mode != 0400 && mode != 0600 {
		return refused
	}
	parts := strings.Split(path, "/")

	if proof == nil && len(parts) != 1 {
		return refused
	}
	parent, index := dir, 0
	for _, name := range parts[:len(parts)-1] {
		if err := sysport.Mkdirat(parent, name, 0700); err != nil {
			return err
		}
		child, err := openDir(parent, name, true)
		if err != nil {

			return errors.Join(ErrStageUncertain, err)
		}

		index = proof.keep(index, name, child, nil)
		if err := b.sync(parent); err != nil {
			return err
		}
		if err := confirmDir(parent, name, child); err != nil {
			return err
		}
		parent = child
	}
	fd, err := sysport.CreateExclusiveAt(parent, parts[len(parts)-1], mode)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "capture output")
	n, err := b.write(f, data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = sysport.Fchmod(fd, mode)
	}
	if err == nil && !plain(fd) {
		err = refused
	}
	if err == nil {
		err = b.sync(fd)
	}

	if proof != nil {
		if keep := proof.keepFile(index, parts[len(parts)-1], fd, data, n); keep != nil {
			err = errors.Join(err, ErrStageUncertain, keep)
		}
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return b.sync(parent)
}

// Recheck the source before and after a capture publication. Cleanup depends
// only on the retained stage and its contents, so source drift cannot strand
// a verified private copy. Export has no additional source check.
func (b barriers) publish(root string, dir int, name string, prepare func(int, *stageProof) error, checkStage func(int) error, checkSource func() error) (err error) {
	if err := requireAbsent(dir, name); err != nil {
		return err
	}
	tmp := ".pending-" + rand.Text()
	if err := sysport.Mkdirat(dir, tmp, 0700); err != nil {
		return err
	}
	stage, err := openDir(dir, tmp, true)
	if err != nil {
		return fmt.Errorf("%w (%s): %w", ErrStageUncertain, tmp, err)
	}
	proof := stageProof{{parent: -1, name: tmp, fd: stage}}
	defer func() { proof.close() }()
	var prepared, renamed bool
	defer func() {
		if err == nil || renamed {
			return
		}
		if errors.Is(err, ErrStageUncertain) {

			err = fmt.Errorf("%w (%s)", err, tmp)
			return
		}
		var verify func(int) error
		if prepared {
			verify = checkStage
		}
		if cleanup := proof.discard(root, dir, verify, b.sync); cleanup != nil {
			err = fmt.Errorf("%w (%s): %w: %w", ErrStageUncertain, tmp, err, cleanup)
		}
	}()
	if err = prepare(stage, &proof); err != nil {
		return err
	}
	prepared = true
	inspect := func(fd int) error {
		if err := checkStage(fd); err != nil || checkSource == nil {
			return err
		}
		return checkSource()
	}

	if err = inspect(stage); err != nil {
		return err
	}
	if err = stillRoot(dir, root, true); err != nil {
		return err
	}
	if err = confirmDir(dir, tmp, stage); err != nil {
		return err
	}
	if err = b.rename(dir, tmp, dir, name, sysport.RenameNoReplace); err != nil {
		return err
	}
	renamed = true

	if err = b.sync(dir); err == nil {
		var published int
		published, err = openDir(dir, name, true)
		if err == nil {
			if !sameDir(stage, published) {
				err = drift
			} else {
				err = inspect(published)
			}
			sysport.Close(published)
		}
	}
	if err == nil {
		err = confirmDir(dir, name, stage)
	}
	if err == nil {
		err = stillRoot(dir, root, true)
	}
	if err != nil {
		return fmt.Errorf("%w (%s): %w", ErrPublished, name, err)
	}
	return nil
}

// All cooperating operations use the same retained directory lock. The
// store is provisioned by the caller. Verification never creates a lockfile.
func openStore(path string, write bool) (int, error) {
	dir, err := openDir(sysport.CurrentDir, path, true)
	if err != nil {
		return -1, err
	}
	if err = sysport.TryFlock(dir, write); err == nil {
		err = stillRoot(dir, path, true)
	}
	if err != nil {
		sysport.Close(dir)
		return -1, err
	}
	return dir, nil
}

func confirmDir(parent int, name string, held int) error {
	named, err := openDir(parent, name, true)
	if err != nil {
		return err
	}
	defer sysport.Close(named)
	if !sameDir(named, held) {
		return drift
	}
	return nil
}

// Read one more name than expected. Opening "." gives an independent
// directory offset, so successive checks never inherit a previous EOF.
func exactNames(dir int, names ...string) error {
	fd, err := sysport.OpenDirCursor(dir)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "capture directory")
	defer file.Close()
	entries, err := file.Readdirnames(len(names) + 1)
	if err != nil && !(err == io.EOF && len(names) == 0) {
		return err
	}
	if len(entries) != len(names) {
		return refused
	}
	for _, item := range entries {
		if !slices.Contains(names, item) {
			return refused
		}
	}
	return nil
}

func requireAbsent(parent int, name string) error {
	err := sysport.CheckEntryNoFollow(parent, name)
	if errors.Is(err, sysport.ENOENT) {
		return nil
	}
	if err == nil {
		return sysport.EEXIST
	}
	return err
}
