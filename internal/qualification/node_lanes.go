package qualification

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/state"
)

// NodeLane holds one process-wide node slot and a shared lock on the exact
// legacy exclusive lock. The caller keeps its separately opened, initially
// unlocked lock FD alive and must not reuse its open description concurrently.
// This protects cooperating runners; it cannot keep a child alive or kill a
// surviving child after the owner dies. The supervisor must fence descendants.
type NodeLane struct {
	mu         sync.Mutex
	global     *os.File
	globalPath string
	globalInfo os.FileInfo
	parent     *os.Root
	parentInfo os.FileInfo
	pool       *os.Root
	poolPath   string
	poolInfo   os.FileInfo
	manifest   []byte
	slot       *os.File
	slotName   string
	slotInfo   os.FileInfo
	closed     bool
}

type laneIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}
type laneManifest struct {
	Schema string         `json:"schema"`
	Count  int            `json:"count"`
	Global laneIdentity   `json:"global"`
	Pool   laneIdentity   `json:"pool"`
	Slots  []laneIdentity `json:"slots"`
}

const maxNodeLanes = 64
const laneManifestName = "manifest.json"

func laneIdentityOf(st os.FileInfo) (laneIdentity, error) {
	v, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return laneIdentity{}, errors.New("node lane identity unavailable")
	}
	return laneIdentity{uint64(v.Dev), v.Ino}, nil
}
func laneSafeFile(st os.FileInfo, mode os.FileMode) error {
	v, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || v.Uid != uint32(os.Geteuid()) || v.Nlink != 1 || st.Mode().Perm() != mode || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errors.New("node lane file has unsafe owner, mode, type or links")
	}
	return nil
}
func laneSafeGlobal(st os.FileInfo) error {
	v, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || v.Uid != uint32(os.Geteuid()) || v.Nlink != 1 || st.Mode().Perm()&0022 != 0 || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errors.New("node global lock has unsafe owner, mode, type or links")
	}
	return nil
}
func laneSafeDir(st os.FileInfo) error {
	v, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.IsDir() || v.Uid != uint32(os.Geteuid()) || st.Mode().Perm() != 0700 || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errors.New("node lane pool must be a caller-owned private directory")
	}
	return nil
}
func laneName(i int) string { return fmt.Sprintf("lane-%03d.lock", i) }
func syncLaneDir(root *os.Root) error {
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
func laneStable(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Mode() != b.Mode() {
		return false
	}
	x, ok1 := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	return ok1 && ok2 && x.Uid == y.Uid && x.Gid == y.Gid && (a.IsDir() || x.Nlink == y.Nlink)
}
func flockLane(ctx context.Context, f *os.File, how int) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.EINTR) {
			return err
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// laneFlockState verifies the actual open description using Linux fdinfo. It
// does not acquire or convert the lock and fails closed if procfs is absent.
func laneFlockState(f *os.File, mode string) error {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", f.Fd()))
	if err != nil || len(raw) > 1<<20 {
		return errors.New("node lane fdinfo unavailable")
	}
	var rows [][]string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "lock:") {
			rows = append(rows, strings.Fields(line))
		}
	}
	if mode == "NONE" {
		if len(rows) != 0 {
			return errors.New("node global descriptor is already locked")
		}
		return nil
	}
	if len(rows) != 1 || len(rows[0]) != 9 || rows[0][2] != "FLOCK" || rows[0][3] != "ADVISORY" || rows[0][4] != mode || rows[0][7] != "0" || rows[0][8] != "EOF" {
		return errors.New("node lane flock ownership unavailable")
	}
	parts := strings.Split(rows[0][6], ":")
	if len(parts) != 3 {
		return errors.New("node lane fdinfo device malformed")
	}
	major, e1 := strconv.ParseUint(parts[0], 16, 64)
	minor, e2 := strconv.ParseUint(parts[1], 16, 64)
	ino, e3 := strconv.ParseUint(parts[2], 10, 64)
	st, e4 := f.Stat()
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
		return errors.New("node lane fdinfo identity unavailable")
	}
	v, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("node lane file identity unavailable")
	}

	dev := uint64(v.Dev)
	wantMajor := (dev >> 8 & 0xfff) | (dev >> 32 & ^uint64(0xfff))
	wantMinor := (dev & 0xff) | (dev >> 12 & ^uint64(0xff))
	if major != wantMajor || minor != wantMinor || ino != v.Ino {
		return errors.New("node lane fdinfo names another file")
	}
	return nil
}

func (n *NodeLane) checkGlobal() error {
	named, err := n.parent.Lstat(filepath.Base(n.globalPath))
	if err != nil {
		return err
	}
	held, err := n.global.Stat()
	if err != nil {
		return err
	}
	if laneSafeGlobal(named) != nil || laneSafeGlobal(held) != nil || !laneStable(n.globalInfo, named) || !laneStable(named, held) {
		return errors.New("node global lock identity changed")
	}
	parent, info, err := state.OpenReadRoot(filepath.Dir(n.globalPath))
	if err != nil {
		return err
	}
	defer parent.Close()
	if !laneStable(n.parentInfo, info) {
		return errors.New("node global lock parent changed")
	}
	return nil
}
func (n *NodeLane) openPool() error {
	pool, info, err := state.OpenReadRoot(n.poolPath)
	if err != nil {
		return err
	}
	if err = laneSafeDir(info); err != nil {
		pool.Close()
		return err
	}
	named, err := n.parent.Lstat(filepath.Base(n.poolPath))
	if err != nil || !laneStable(info, named) {
		pool.Close()
		return errors.New("node lane pool identity changed")
	}
	n.pool, n.poolInfo = pool, info
	return nil
}
func (n *NodeLane) createPool(count int) error {
	name := filepath.Base(n.poolPath)
	if err := n.parent.Mkdir(name, 0700); err != nil {
		return err
	}
	if err := syncLaneDir(n.parent); err != nil {
		return err
	}
	if err := n.openPool(); err != nil {
		return err
	}
	m := laneManifest{Schema: "bifrost.qualification-node-lanes.v1", Count: count, Slots: make([]laneIdentity, 0, count)}
	var err error
	if m.Global, err = laneIdentityOf(n.globalInfo); err != nil {
		return err
	}
	if m.Pool, err = laneIdentityOf(n.poolInfo); err != nil {
		return err
	}
	for i := 0; i < count; i++ {
		name := laneName(i)
		f, e := n.pool.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
		if e != nil {
			return e
		}
		st, e := f.Stat()
		if e == nil {
			e = laneSafeFile(st, 0600)
		}
		if e == nil {
			var id laneIdentity
			id, e = laneIdentityOf(st)
			m.Slots = append(m.Slots, id)
		}
		if e == nil {
			e = f.Sync()
		}
		e = errors.Join(e, f.Close())
		if e != nil {
			return e
		}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	f, err := n.pool.OpenFile(laneManifestName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	written, err := f.Write(raw)
	if err == nil && written != len(raw) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
	}
	if err == nil {
		err = f.Chmod(0444)
	}
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	if err = syncLaneDir(n.pool); err != nil {
		return err
	}
	return syncLaneDir(n.parent)
}
func (n *NodeLane) readManifest(count int) (laneManifest, error) {
	var m laneManifest
	before, err := n.pool.Lstat(laneManifestName)
	if err != nil {
		return m, err
	}
	if err = laneSafeFile(before, 0444); err != nil {
		return m, err
	}
	if before.Size() <= 0 || before.Size() > 64<<10 {
		return m, errors.New("node lane manifest size")
	}
	f, err := n.pool.OpenFile(laneManifestName, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return m, err
	}
	opened, err := f.Stat()
	if err == nil && !laneStable(before, opened) {
		err = errors.New("node lane manifest changed during open")
	}
	var raw []byte
	if err == nil {
		raw, err = io.ReadAll(io.LimitReader(f, 64<<10+1))
	}
	if err == nil {
		var after os.FileInfo
		after, err = f.Stat()
		if err == nil && (!laneStable(opened, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime())) {
			err = errors.New("node lane manifest changed during read")
		}
	}
	if err == nil {
		var named os.FileInfo
		named, err = n.pool.Lstat(laneManifestName)
		if err == nil && (!laneStable(opened, named) || before.Size() != named.Size() || !before.ModTime().Equal(named.ModTime())) {
			err = errors.New("node lane manifest path changed during read")
		}
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return m, err
	}
	if len(raw) > 64<<10 {
		return m, errors.New("node lane manifest exceeds limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&m); err != nil {
		return m, err
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return m, errors.New("node lane manifest trailing data")
	}
	canonical, err := json.Marshal(m)
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) {
		return m, errors.New("node lane manifest not canonical")
	}
	global, _ := laneIdentityOf(n.globalInfo)
	pool, _ := laneIdentityOf(n.poolInfo)
	if m.Schema != "bifrost.qualification-node-lanes.v1" || m.Count != count || len(m.Slots) != count || m.Global != global || m.Pool != pool {
		return m, errors.New("node lane pool identity or count differs")
	}
	dir, err := n.pool.Open(".")
	if err != nil {
		return m, err
	}
	names, e := dir.Readdirnames(count + 2)
	if e == io.EOF {
		e = nil
	}
	err = errors.Join(e, dir.Close())
	if err != nil {
		return m, err
	}
	sort.Strings(names)
	want := []string{laneManifestName}
	for i := 0; i < count; i++ {
		want = append(want, laneName(i))
	}
	sort.Strings(want)
	if len(names) != len(want) {
		return m, errors.New("node lane pool contains missing or extra names")
	}
	for i := range want {
		if names[i] != want[i] {
			return m, errors.New("node lane pool contains missing or extra names")
		}
	}
	for i, id := range m.Slots {
		st, e := n.pool.Lstat(laneName(i))
		if e != nil {
			return m, e
		}
		actual, e := laneIdentityOf(st)
		if e != nil || laneSafeFile(st, 0600) != nil || actual != id || st.Size() != 0 {
			return m, errors.New("node lane slot identity differs")
		}
	}
	if n.manifest != nil && !bytes.Equal(n.manifest, raw) {
		return m, errors.New("node lane manifest changed")
	}
	if n.manifest == nil {
		n.manifest = append([]byte(nil), raw...)
	}
	return m, nil
}

// AcquireNodeLane reserves one of count node-wide slots. The legacy lock FD is
// borrowed, must be independently opened for this call, and stays caller-owned.
// Count changes or a partial preexisting pool refuse; they are never reset.
func AcquireNodeLane(ctx context.Context, lock *os.File, lockPath string, count int) (*NodeLane, error) {
	return AcquireNodeLaneLimit(ctx, lock, lockPath, count, count)
}

// AcquireNodeLaneLimit validates the entire fixed-size pool on every sample.
// A smaller active budget borrows only its leading slots. Never reinitialize
// the pool, replace a slot, or take a spare when the active slots are busy.
func AcquireNodeLaneLimit(ctx context.Context, lock *os.File, lockPath string, count, active int) (_ *NodeLane, err error) {
	if ctx == nil || lock == nil || active < 1 || active > count || count < 1 || count > maxNodeLanes || !filepath.IsAbs(lockPath) || filepath.Clean(lockPath) != lockPath || lockPath == "/" {
		return nil, errors.New("invalid node lane request")
	}
	parent, pi, err := state.OpenReadRoot(filepath.Dir(lockPath))
	if err != nil {
		return nil, err
	}
	n := &NodeLane{global: lock, globalPath: lockPath, parent: parent, parentInfo: pi, poolPath: lockPath + ".lanes"}
	keep := false
	heldGlobal := false
	defer func() {
		if !keep {
			if n.slot != nil {
				syscall.Flock(int(n.slot.Fd()), syscall.LOCK_UN)
				n.slot.Close()
			}
			if n.pool != nil {
				n.pool.Close()
			}
			if heldGlobal {
				syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
			}
			parent.Close()
		}
	}()
	pv, ok := pi.Sys().(*syscall.Stat_t)
	if !ok || !pi.IsDir() || pv.Uid != uint32(os.Geteuid()) || pi.Mode().Perm()&0022 != 0 || pi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return nil, errors.New("node global lock parent is unsafe")
	}
	if n.globalInfo, err = lock.Stat(); err != nil {
		return nil, err
	}
	if err = laneSafeGlobal(n.globalInfo); err != nil {
		return nil, err
	}
	if err = n.checkGlobal(); err != nil {
		return nil, err
	}
	if err = laneFlockState(lock, "NONE"); err != nil {
		return nil, err
	}
	for {
		if err = flockLane(ctx, lock, syscall.LOCK_SH); err != nil {
			return nil, err
		}
		heldGlobal = true
		if err = n.checkGlobal(); err != nil {
			return nil, err
		}
		err = n.openPool()
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
			return nil, err
		}
		heldGlobal = false

		err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(25 * time.Millisecond):
				continue
			}
		}
		if err != nil {
			return nil, err
		}
		heldGlobal = true
		if err = n.checkGlobal(); err != nil {
			return nil, err
		}
		err = n.openPool()
		if errors.Is(err, os.ErrNotExist) {
			err = n.createPool(count)
		}
		if err != nil {
			return nil, err
		}
		if _, err = n.readManifest(count); err != nil {
			return nil, err
		}
		if err = n.pool.Close(); err != nil {
			return nil, err
		}
		n.pool = nil
		if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
			return nil, err
		}
		heldGlobal = false
	}
	m, err := n.readManifest(count)
	if err != nil {
		return nil, err
	}
	for {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		for i := 0; i < active; i++ {
			name := laneName(i)
			before, e := n.pool.Lstat(name)
			if e != nil {
				return nil, e
			}
			id, e := laneIdentityOf(before)
			if e != nil || laneSafeFile(before, 0600) != nil || id != m.Slots[i] {
				return nil, errors.New("node lane slot replaced")
			}
			f, e := n.pool.OpenFile(name, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if e != nil {
				return nil, e
			}
			opened, e := f.Stat()
			if e != nil || !laneStable(before, opened) {
				f.Close()
				return nil, errors.New("node lane slot changed while opening")
			}
			e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
			if e == nil {
				n.slot, n.slotName, n.slotInfo = f, name, opened
				if err = n.Recheck(); err != nil {
					return nil, err
				}
				keep = true
				return n, nil
			}
			f.Close()
			if !errors.Is(e, syscall.EWOULDBLOCK) && !errors.Is(e, syscall.EAGAIN) && !errors.Is(e, syscall.EINTR) {
				return nil, e
			}
		}
		if err = n.checkGlobal(); err != nil {
			return nil, err
		}
		if err = laneFlockState(lock, "READ"); err != nil {
			return nil, err
		}
		if _, err = n.readManifest(count); err != nil {
			return nil, err
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func (n *NodeLane) Recheck() error {
	if n == nil {
		return errors.New("node lane is not held")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed || n.slot == nil {
		return errors.New("node lane is not held")
	}
	if err := n.checkGlobal(); err != nil {
		return err
	}
	if err := laneFlockState(n.global, "READ"); err != nil {
		return err
	}
	pool, info, err := state.OpenReadRoot(n.poolPath)
	if err != nil {
		return err
	}
	pool.Close()
	if !laneStable(n.poolInfo, info) || laneSafeDir(info) != nil {
		return errors.New("node lane pool changed")
	}
	named, err := n.pool.Lstat(n.slotName)
	if err != nil {
		return err
	}
	opened, err := n.slot.Stat()
	if err != nil {
		return err
	}
	if !laneStable(n.slotInfo, named) || !laneStable(named, opened) || laneSafeFile(named, 0600) != nil {
		return errors.New("node lane slot changed")
	}
	if err = laneFlockState(n.slot, "WRITE"); err != nil {
		return err
	}
	var m laneManifest
	if err = json.Unmarshal(n.manifest, &m); err != nil {
		return err
	}
	old := append([]byte(nil), n.manifest...)
	if _, err = n.readManifest(m.Count); err != nil {
		return err
	}
	if !bytes.Equal(old, n.manifest) {
		return errors.New("node lane manifest changed")
	}
	return nil
}
func (n *NodeLane) Close() error {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil
	}
	n.closed = true
	var errs []error
	if n.slot != nil {
		errs = append(errs, syscall.Flock(int(n.slot.Fd()), syscall.LOCK_UN), n.slot.Close())
	}
	if n.pool != nil {
		errs = append(errs, n.pool.Close())
	}
	errs = append(errs, syscall.Flock(int(n.global.Fd()), syscall.LOCK_UN), n.parent.Close())
	return errors.Join(errs...)
}
