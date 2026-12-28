package qualification

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

// Local observation budgets apply before reading record contents. A full
// directory or cancelled census never yields a partial quiet observation.
const (
	busyEntryLimit = 32768
	busyByteLimit  = 128 << 20
)

type busyDirectory struct {
	root  *os.Root
	info  os.FileInfo
	names []string
	pins  map[string]os.FileInfo
}

func stableBusyDir(a, b os.FileInfo) bool {
	if a == nil || b == nil || a.Mode() != os.ModeDir|0700 || b.Mode() != a.Mode() || !os.SameFile(a, b) {
		return false
	}
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return xok && yok && x.Uid == uint32(os.Geteuid()) && x.Uid == y.Uid && x.Gid == y.Gid && sysport.Mtim(x) == sysport.Mtim(y) && sysport.Ctim(x) == sysport.Ctim(y)
}

func busyPin(ctx context.Context, root *os.Root, limit int64) (*busyDirectory, error) {
	info, err := root.Stat(".")
	if err != nil || !stableBusyDir(info, info) {
		return nil, ErrStore
	}
	dir := &busyDirectory{root: root, info: info, pins: make(map[string]os.FileInfo)}
	f, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	remaining := int64(busyByteLimit)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		names, err := f.Readdirnames(128)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(names) == 0 || len(names) > busyEntryLimit-len(dir.names) {
			return nil, ErrLimit
		}
		for _, name := range names {
			pin, err := root.Lstat(name)
			if err != nil {
				return nil, err
			}
			if _, exists := dir.pins[name]; exists {
				return nil, ErrRecord
			}
			if strings.HasSuffix(name, ".lock") {
				if !existingQueueLock(pin) {
					return nil, ErrStore
				}
			} else if !requestIdentity(pin, pin) {
				return nil, ErrStore
			}
			if pin.Size() < 0 || pin.Size() > limit || pin.Size() > remaining {
				return nil, ErrLimit
			}
			remaining -= pin.Size()
			dir.pins[name] = pin
			dir.names = append(dir.names, name)
		}
	}
	slices.Sort(dir.names)
	return dir, nil
}

func (d *busyDirectory) verify(ctx context.Context) error {
	for _, name := range d.names {
		if err := ctx.Err(); err != nil {
			return err
		}
		before := d.pins[name]
		after, err := d.root.Lstat(name)
		if err != nil || !(requestIdentity(before, after) || sameExistingQueueLock(before, after)) {
			return ErrStore
		}
	}
	now, err := d.root.Stat(".")
	if err != nil || !stableBusyDir(d.info, now) {
		return ErrStore
	}
	return ctx.Err()
}

// AcquireObservedQueue takes a single nonblocking exclusive flock on an
// existing queue. Caller holds the generation fence and defers Queue.Close.
// Only actual flock contention is reported as EWOULDBLOCK.
func AcquireObservedQueue(ctx context.Context, dir string) (*Queue, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	q, err := openQueueFiles(dir)
	if err != nil {
		return nil, observationError(err)
	}
	q.observedCtx = ctx
	if err = q.checkCustody(); err != nil {
		return nil, observationError(errors.Join(err, q.Close()))
	}
	if err = syscall.Flock(int(q.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		check := q.checkCustody()
		closeErr := q.Close()
		if check != nil || closeErr != nil {
			return nil, ErrStore
		}
		return nil, err
	}
	q.held = true
	err = q.busyCustody()
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, observationError(errors.Join(err, q.Close()))
	}
	return q, nil
}

// Do not classify unrelated filesystem EAGAIN as an occupied lock.
func observationError(err error) error {
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return fmt.Errorf("%w: %v", ErrStore, err)
	}
	return err
}

func (q *Queue) busyCustody() error {
	if !q.held || q.existingRoot == nil || q.observedRoot == nil || q.observedCtx == nil || q.checkCustody() != nil {
		return ErrRecord
	}
	info, err := q.existingRoot.Stat(".")
	if err != nil || !stableBusyDir(q.observedRoot, info) {
		return ErrStore
	}
	if err := laneFlockState(q.lock, "WRITE"); err != nil {
		return err
	}
	return q.observedCtx.Err()
}

// ObservedRevision preserves the exact canonical bytes covered by a disposition.
type ObservedRevision struct {
	QueueEntry
	Raw []byte
}

// ObserveBusy returns complete revision histories in queue sequence order.
// The latest row alone cannot show whether a HOLD was actually reconciled.
func (q *Queue) ObserveBusy(ctx context.Context) ([][]ObservedRevision, error) {
	if q.observation != nil || q.busyCustody() != nil {
		return nil, ErrRecord
	}
	d, err := busyPin(ctx, q.existingRoot, 64<<10)
	if err != nil {
		return nil, observationError(err)
	}
	if !sameExistingQueueLock(q.info, d.pins[".queue.lock"]) {
		return nil, ErrRecord
	}
	names := make([]string, 0, len(d.names))
	for _, name := range d.names {
		if name == ".queue.lock" {
			continue
		}
		if !strings.HasPrefix(name, "train-") || len(name) != len("train-")+32+len("-00000000.json") {
			return nil, ErrRecord
		}
		names = append(names, name)
	}
	histories := make(map[string][]ObservedRevision)
	rows, err := reduceQueueEntries(names, func(name string) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := q.observedCtx.Err(); err != nil {
			return nil, err
		}
		pin := d.pins[name]
		if pin.Size() < 1 {
			return nil, ErrRecord
		}
		raw, err := state.Read(q.existingRoot.Name(), name, pin.Size())
		if err != nil || int64(len(raw)) != pin.Size() {
			return nil, ErrStore
		}
		return raw, nil
	}, func(e QueueEntry, raw []byte) error {
		for _, head := range e.Heads {
			if !recordHex(head, 40) {
				return ErrRecord
			}
		}
		if e.PredecessorSHA256 != nil && !recordHex(*e.PredecessorSHA256, 64) {
			return ErrRecord
		}
		histories[e.ID] = append(histories[e.ID], ObservedRevision{e, raw})
		return nil
	})
	if err != nil {
		return nil, observationError(err)
	}
	if err = d.verify(ctx); err != nil {
		return nil, err
	}
	if err = q.busyCustody(); err != nil {
		return nil, observationError(err)
	}
	q.observation = d
	result := make([][]ObservedRevision, 0, len(rows))
	for _, row := range rows {
		result = append(result, histories[row.ID])
	}
	return result, nil
}

// VerifyObserved checks both the observed inventory and the continuously
// held queue lock. Call before Close, while the generation fence is held.
func (q *Queue) VerifyObserved() error {
	if err := q.busyCustody(); err != nil {
		return err
	}

	if q.observation == nil {
		return nil
	}
	if err := q.observation.verify(q.observedCtx); err != nil {
		return err
	}
	return q.busyCustody()
}

// Existing-only path walk. Missing components may be skipped only for
// optional roots. A symlink, unsafe mode or other error remains unknown.
func busyRoot(path string) (*os.Root, os.FileInfo, error) {
	root, info, err := state.OpenReadRoot(path)
	if err != nil {
		return nil, nil, observationError(err)
	}
	if !stableBusyDir(info, info) {
		root.Close()
		return nil, nil, ErrStore
	}
	return root, info, nil
}
