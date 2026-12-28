package switchgate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

// O_PATH permits a descriptor-relative lstat without opening a FIFO or device.
// The value is per system: see sysport.OpenPathOnly.
const pathOnly = sysport.OpenPathOnly

type ownedReader struct {
	stat    func(*os.File, string) (os.FileInfo, error)
	open    func(*os.File, string) (*os.File, error)
	pause   func()
	observe func(os.FileInfo)
}

func namedStat(dir *os.File, name string) (os.FileInfo, error) {
	fd, err := sysport.Openat(int(dir.Fd()), name, pathOnly|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {

		if errors.Is(err, syscall.ELOOP) {
			return nil, invalid("CUSTODY_TYPE")
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	info, statErr := f.Stat()
	return info, errors.Join(statErr, f.Close())
}
func openedFile(dir *os.File, name string) (*os.File, error) {
	fd, err := sysport.Openat(int(dir.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// ReadOwned reads one basename through a retained directory. Ownership is
// explicit, so root locks and user-owned receipts use the same closed reader.
func ReadOwned(dir *os.File, name string, max int64, wantUID uint32) ([]byte, error) {
	reader := standardOwnedReader()
	return reader.read(dir, name, max, wantUID)
}
func standardOwnedReader() ownedReader {
	return ownedReader{stat: namedStat, open: openedFile, pause: func() { time.Sleep(10 * time.Millisecond) }}
}
func (r ownedReader) read(dir *os.File, name string, max int64, uid uint32) ([]byte, error) {
	if dir == nil || name == "" || filepath.Base(name) != name || name == "." || name == ".." || strings.ContainsAny(name, "\x00/") {
		return nil, invalid("CUSTODY_DIR")
	}
	if max < 1 || max == math.MaxInt64 {
		return nil, invalid("SIZE")
	}
	held, err := dir.Stat()
	if err != nil || !held.IsDir() {
		return nil, invalid("CUSTODY_DIR")
	}
	hadChanged := false
	for attempt := 0; attempt < 4; attempt++ {
		raw, changed, err := r.once(dir, name, max, uid)
		after, dirErr := dir.Stat()
		if dirErr != nil || !os.SameFile(held, after) {
			return nil, invalid("CUSTODY_CHANGED")
		}
		if !changed {
			if hadChanged && errors.Is(err, os.ErrNotExist) {
				return nil, invalid("CUSTODY_CHANGED")
			}
			return raw, err
		}
		hadChanged = true
		if attempt < 3 {
			r.pause()
		}
	}
	return nil, invalid("CUSTODY_CHANGED")
}
func (r ownedReader) once(dir *os.File, name string, max int64, uid uint32) (raw []byte, changed bool, err error) {
	before, err := r.stat(dir, name)
	if err != nil {
		return nil, false, err
	}
	if err := ownedFile(before, max, uid); err != nil {
		return nil, false, err
	}
	f, err := r.open(dir, name)
	if err != nil {
		return nil, true, err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			raw, changed, err = nil, false, invalid("CUSTODY_CHANGED")
		}
	}()
	opened, err := f.Stat()
	if err != nil || !sameSnapshot(before, opened) {
		return nil, true, invalid("CUSTODY_CHANGED")
	}
	if err := ownedFile(opened, max, uid); err != nil {
		return nil, false, err
	}
	raw, err = io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, false, err
	}
	after, statErr := f.Stat()
	named, namedErr := r.stat(dir, name)
	if statErr != nil || namedErr != nil || !sameSnapshot(opened, after) || !sameSnapshot(after, named) ||
		after.Size() != int64(len(raw)) {
		return nil, true, invalid("CUSTODY_CHANGED")
	}
	if int64(len(raw)) > max {
		return nil, false, invalid("SIZE")
	}
	if r.observe != nil {
		r.observe(after)
	}
	return raw, false, nil
}
func ownedFile(info os.FileInfo, max int64, uid uint32) error {
	if info == nil || !info.Mode().IsRegular() {
		return invalid("CUSTODY_TYPE")
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return invalid("CUSTODY_TYPE")
	}
	if s.Uid != uid {
		return invalid("CUSTODY_OWNER")
	}
	if s.Mode&07777 != 0444 {
		return invalid("CUSTODY_MODE")
	}
	if s.Nlink != 1 {
		return invalid("CUSTODY_LINKS")
	}
	if info.Size() < 1 || info.Size() > max {
		return invalid("SIZE")
	}
	return nil
}
func sameSnapshot(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return false
	}
	x, ok := a.Sys().(*syscall.Stat_t)
	y, other := b.Sys().(*syscall.Stat_t)
	return ok && other && x.Dev == y.Dev && x.Ino == y.Ino && x.Mode == y.Mode && x.Uid == y.Uid &&
		x.Gid == y.Gid && x.Nlink == y.Nlink && x.Size == y.Size && sysport.Mtim(x) == sysport.Mtim(y) && sysport.Ctim(x) == sysport.Ctim(y)
}

// openRootOwned walks every ancestor without following links. It creates none.
func openRootOwned(path string, searchable bool) (*os.File, error) {
	if path != "/" && !cleanAbsolute(path) {
		return nil, invalid("CUSTODY_DIR")
	}
	current, err := os.Open("/")
	if err != nil {
		return nil, invalid("CUSTODY_DIR")
	}
	parts := []string{}
	if path != "/" {
		parts = strings.Split(strings.TrimPrefix(path, "/"), "/")
	}
	for _, part := range parts {
		fd, openErr := sysport.Openat(int(current.Fd()), part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		closeErr := current.Close()
		if openErr != nil || closeErr != nil {
			if openErr == nil {
				_ = syscall.Close(fd)
			}
			return nil, invalidCause("CUSTODY_DIR", errors.Join(openErr, closeErr))
		}
		current = os.NewFile(uintptr(fd), part)
		info, statErr := current.Stat()
		if statErr != nil {
			_ = current.Close()
			return nil, invalid("CUSTODY_DIR")
		}
		s, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || s.Uid != 0 || s.Mode&0022 != 0 {
			_ = current.Close()
			return nil, invalid("CUSTODY_DIR")
		}
	}
	info, err := current.Stat()
	var rootStat *syscall.Stat_t
	if err == nil {
		rootStat, _ = info.Sys().(*syscall.Stat_t)
	}
	if err != nil || rootStat == nil || !info.IsDir() || rootStat.Uid != 0 || rootStat.Mode&0022 != 0 || searchable && info.Mode().Perm()&0001 == 0 {
		_ = current.Close()
		return nil, invalid("CUSTODY_DIR")
	}
	return current, nil
}

func checkToolCustody(tool Tool) error {
	return toolCustody(tool, 0, openRootOwned)
}

func toolCustody(tool Tool, uid uint32, openDir func(string, bool) (*os.File, error)) error {
	dir, err := openDir(filepath.Dir(tool.Path), false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return err
		}
		return invalid("PIN_CUSTODY")
	}
	defer dir.Close()
	info, err := namedStat(dir, filepath.Base(tool.Path))
	if err != nil {
		return err
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || s.Uid != uid || s.Mode&0022 != 0 || s.Nlink != 1 {
		return invalid("PIN_CUSTODY")
	}
	return nil
}

// ReadLock is the sole public lock decoder. There is no production path override.
func ReadLock() (lock Lock, digest string, err error) {
	r := lockReader{statPath: os.Lstat, openDir: openRootOwned, owned: standardOwnedReader(), checkTool: checkToolCustody}
	return r.read(sysport.PhysicalSystemPath("/etc/kukunochi/stones.json"), 0)
}

// lockReader is a private disposable-fixture seam, not a production selector.
type lockReader struct {
	statPath  func(string) (os.FileInfo, error)
	openDir   func(string, bool) (*os.File, error)
	owned     ownedReader
	checkTool func(Tool) error
}

func (r lockReader) read(path string, uid uint32) (lock Lock, digest string, err error) {
	initial, statErr := r.statPath(path)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return lock, "", statErr
		}
		return lock, "", invalid("CUSTODY_DIR")
	}
	parent := filepath.Dir(path)
	parentInitial, parentErr := r.statPath(parent)
	if parentErr != nil || !parentInitial.IsDir() {
		return lock, "", invalid("CUSTODY_DIR")
	}
	dir, err := r.openDir(parent, true)
	if err != nil {
		return lock, "", invalid("CUSTODY_DIR")
	}
	defer func() {
		if closeErr := dir.Close(); closeErr != nil {
			lock, digest, err = Lock{}, "", invalid("CUSTODY_CHANGED")
		}
	}()
	heldParent, heldErr := dir.Stat()
	if heldErr != nil || !os.SameFile(parentInitial, heldParent) {
		return lock, "", invalid("CUSTODY_DIR")
	}
	name := filepath.Base(path)
	initialNamed, namedErr := r.owned.stat(dir, name)
	if namedErr != nil || !sameSnapshot(initial, initialNamed) {
		return lock, "", invalid("CUSTODY_CHANGED")
	}
	reader := r.owned
	var bound os.FileInfo
	reader.observe = func(info os.FileInfo) { bound = info }
	raw, err := reader.read(dir, name, MaxLockBytes, uid)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return lock, "", invalid("CUSTODY_CHANGED")
		}
		return lock, "", err
	}
	lock, digest, err = decodeLock(raw)
	if err != nil {
		return Lock{}, "", err
	}
	for _, pin := range []struct {
		tool     *Tool
		provider bool
	}{{&lock.HelperTool, false}, {lock.ProviderTool, true}, {lock.BrokerTool, false}, {lock.Tailnet.Tool, false}} {
		if pin.tool == nil {
			continue
		}
		if err := r.checkTool(*pin.tool); err != nil {

			if pin.provider && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return Lock{}, "", invalid("PIN_CUSTODY")
		}
	}
	finalParent, parentErr := r.statPath(parent)
	retainedParent, heldErr := dir.Stat()
	if parentErr != nil || heldErr != nil || !os.SameFile(parentInitial, finalParent) || !os.SameFile(parentInitial, retainedParent) ||
		!parentCustody(finalParent, uid) || !parentCustody(retainedParent, uid) {
		return Lock{}, "", invalid("CUSTODY_DIR")
	}
	finalNamed, namedErr := r.owned.stat(dir, name)
	finalAbsolute, absoluteErr := r.statPath(path)
	if namedErr != nil || absoluteErr != nil || !sameSnapshot(bound, finalNamed) || !sameSnapshot(bound, finalAbsolute) {
		return Lock{}, "", invalid("CUSTODY_CHANGED")
	}
	return lock, digest, nil
}

func parentCustody(info os.FileInfo, uid uint32) bool {
	if info == nil || !info.IsDir() {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uid && stat.Mode&0022 == 0 && stat.Mode&0001 != 0
}

// routeFiles is private so a public caller cannot relocate the switch,
// substitute a pin result or supply its own machine trust root.
type routeFiles struct {
	varRoot  string
	uid, gid uint32
	open     func(string, bool) (*os.File, error)
	lock     func() (Lock, string, error)
}

// ReadLock checks tool custody. Admission also needs the current digest of
// the named provider bytes. Stream from a retained descriptor, never exec.
func (r routeFiles) providerPin(ctx context.Context, tool Tool) (pin PinResult) {
	bad := PinResult{State: "CUSTODY"}
	dir, err := r.open(filepath.Dir(tool.Path), false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return PinResult{State: "ENOENT"}
		}
		return bad
	}
	defer func() {
		if dir.Close() != nil {
			pin = bad
		}
	}()
	name := filepath.Base(tool.Path)
	before, err := namedStat(dir, name)
	if errors.Is(err, os.ErrNotExist) {
		return PinResult{State: "ENOENT"}
	}
	if err != nil || !before.Mode().IsRegular() || before.Size() == 0 {
		return bad
	}
	s, ok := before.Sys().(*syscall.Stat_t)
	if !ok || s.Uid != r.uid || s.Mode&0022 != 0 || s.Nlink != 1 {
		return bad
	}
	f, err := openedFile(dir, name)
	if err != nil {
		return bad
	}
	defer func() {
		if f.Close() != nil {
			pin = bad
		}
	}()
	opened, err := f.Stat()
	if err != nil || !sameSnapshot(before, opened) {
		return bad
	}
	h := sha256.New()
	for remaining := before.Size(); remaining > 0; {
		if ctx.Err() != nil {
			return bad
		}
		n, err := io.CopyN(h, f, min(remaining, 1<<20))
		if err != nil {
			return bad
		}
		remaining -= n
	}
	after, statErr := f.Stat()
	named, nameErr := namedStat(dir, name)
	absolute, pathErr := os.Lstat(tool.Path)
	if statErr != nil || nameErr != nil || pathErr != nil || !sameSnapshot(before, after) ||
		!sameSnapshot(before, named) || !sameSnapshot(before, absolute) {
		return bad
	}
	if hex.EncodeToString(h.Sum(nil)) != tool.SHA256 {
		return PinResult{State: "DIGEST"}
	}
	return PinResult{State: "OK"}
}

const networkRecordLimit = 4 << 10

type networkCompletion struct {
	Schema       string `json:"schema"`
	Generation   uint64 `json:"generation"`
	SwitchSHA256 string `json:"switch_sha256"`
}

type networkIntent struct {
	Schema                   string `json:"schema"`
	Scope                    string `json:"scope" enum:"machine|project"`
	RepositoryIdentitySHA256 string `json:"repository_identity_sha256"`
	Class                    string `json:"class" enum:"stop|narrow|abandon|uninstall"`
	BaseGeneration           uint64 `json:"base_generation"`
	BaseSHA256               string `json:"base_sha256"`
	Nonce                    string `json:"nonce"`
}

// Pin the held and named directory around the whole read. A replacement
// during the nested intent lookup cannot substitute a different generation.
func (r routeFiles) withRecords(path, fault string, read func(*os.File) error) (err error) {
	dir, err := r.open(path, true)
	if err != nil {
		return invalid(fault)
	}
	defer func() {
		if dir.Close() != nil {
			err = invalid(fault)
		}
	}()
	info, err := dir.Stat()
	if err != nil || !parentCustody(info, r.uid) || info.Mode() != os.ModeDir|0755 {
		return invalid(fault)
	}
	if err := read(dir); err != nil {
		return err
	}
	again, err := r.open(path, true)
	if err != nil {
		return invalid(fault)
	}
	named, nameErr := again.Stat()
	held, heldErr := dir.Stat()
	if again.Close() != nil || nameErr != nil || heldErr != nil || !sameSnapshot(info, named) || !sameSnapshot(info, held) {
		return invalid(fault)
	}
	return nil
}

// Both fresh route admission and network initiation require the exact
// generation completion followed by the applicable disable barriers. A
// recorded HOLD follows the independently verified finish path instead.
func (r routeFiles) checkBarriers(generation uint64, digest, project string) error {
	const fault = "GENERATION_COMPLETION_INVALID"
	path := filepath.Join(r.varRoot, "stones-switch")
	return r.withRecords(path, fault, func(dir *os.File) error {
		name := fmt.Sprintf("%020d-%s.durable", generation, digest)
		raw, err := ReadOwned(dir, name, networkRecordLimit, r.uid)
		if errors.Is(err, os.ErrNotExist) {
			return refused("STONES_GENERATION_INCOMPLETE", "missing switch completion", "finish the current machine switch generation")
		}

		want, encodeErr := state.Encode(networkCompletion{
			Schema: "kukunochi.stones-generation-complete.v1", Generation: generation, SwitchSHA256: digest,
		})
		if err != nil || encodeErr != nil || !bytes.Equal(raw, want) {
			return invalid(fault)
		}

		return r.withRecords(filepath.Join(path, "disable-intents"), "INTENT_INVALID", func(intents *os.File) error {
			if project != "" {
				if err := r.checkIntent(intents, project); err != nil {
					return err
				}
			}
			return r.checkIntent(intents, "")
		})
	})
}

func (r routeFiles) checkIntent(dir *os.File, project string) error {
	name, scope, reason := "machine.json", "machine", "MACHINE_INTENT"
	if project != "" {
		name, scope, reason = "project."+project+".json", "project", "PROJECT_INTENT"
	}
	raw, err := ReadOwned(dir, name, networkRecordLimit, r.uid)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var intent networkIntent
	if err != nil || state.Decode(raw, &intent) != nil ||
		intent.Schema != "kukunochi.stones-disable-intent.v1" || intent.Scope != scope || intent.RepositoryIdentitySHA256 != project ||
		intent.BaseGeneration == 0 || !state.Hex(intent.BaseSHA256, 64) || !state.Hex(intent.Nonce, 32) ||
		scope == "machine" && intent.Class == "abandon" || scope == "project" && intent.Class == "uninstall" {
		return invalid("INTENT_INVALID")
	}
	encoded, err := state.Encode(intent)
	if err != nil || !bytes.Equal(raw, encoded) {
		return invalid("INTENT_INVALID")
	}
	return refused("STONES_DISABLE_PENDING", reason, "wait for the pending switch change to complete")
}
