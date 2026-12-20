package qualification

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

type QueueEntry struct {
	Schema              string   `json:"schema"`
	Authority           bool     `json:"authority"`
	ID                  string   `json:"id"`
	Sequence            int      `json:"sequence"`
	Revision            int      `json:"revision"`
	Heads               []string `json:"heads"`
	Room                string   `json:"room"`
	CallerRoot          string   `json:"caller_root"`
	PlanSHA256          string   `json:"plan_sha256"`
	QualificationSHA256 string   `json:"qualification_sha256"`
	PredecessorSHA256   *string  `json:"predecessor_sha256"`
	State               string   `json:"state"`
	Reason              string   `json:"reason"`
}

type Queue struct {
	store        *state.Store
	lock         *os.File
	info         os.FileInfo
	held         bool
	existingRoot *os.Root
	observedRoot os.FileInfo
	observedCtx  context.Context
	observation  *busyDirectory
}

func OpenQueue(root string, forbidden []string) (*Queue, error) {
	store, err := state.OpenWriter(root, forbidden)
	if err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(root, ".queue.lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		store.Close()
		return nil, err
	}
	info, err := lock.Stat()
	if err != nil || !info.Mode().IsRegular() {
		lock.Close()
		store.Close()
		return nil, ErrRecord
	}
	return &Queue{store: store, lock: lock, info: info}, nil
}

func OpenExistingQueue(root string, forbidden []string) (*Queue, error) {
	store, err := state.OpenExistingWriter(root, forbidden)
	if err != nil {
		return nil, err
	}
	q, err := openQueueFiles(root)
	if err != nil {
		store.Close()
		return nil, err
	}
	q.store = store
	q.observedRoot = nil
	if err := q.checkCustody(); err != nil {
		q.Close()
		return nil, err
	}
	return q, nil
}

func openQueueFiles(root string) (*Queue, error) {
	dir, rootInfo, err := state.OpenReadRoot(root)
	if err != nil {
		return nil, err
	}
	if !stableBusyDir(rootInfo, rootInfo) {
		dir.Close()
		return nil, ErrRecord
	}
	named, err := dir.Lstat(".queue.lock")
	if err != nil || !existingQueueLock(named) {
		dir.Close()
		return nil, errors.Join(ErrRecord, err)
	}
	lock, err := dir.OpenFile(".queue.lock", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		dir.Close()
		return nil, err
	}
	info, err := lock.Stat()
	if err != nil || !sameExistingQueueLock(named, info) {
		lock.Close()
		dir.Close()
		return nil, errors.Join(ErrRecord, err)
	}
	return &Queue{lock: lock, info: info, existingRoot: dir, observedRoot: rootInfo}, nil
}

func existingQueueLock(info os.FileInfo) bool {
	if info == nil || info.Mode() != 0600 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && st.Nlink == 1
}

func sameExistingQueueLock(before, after os.FileInfo) bool {
	if !existingQueueLock(before) || !existingQueueLock(after) || !os.SameFile(before, after) {
		return false
	}
	a, b := before.Sys().(*syscall.Stat_t), after.Sys().(*syscall.Stat_t)
	return a.Gid == b.Gid && a.Size == b.Size && sysport.Mtim(a) == sysport.Mtim(b) && sysport.Ctim(a) == sysport.Ctim(b)
}
func (q *Queue) Close() error {
	var unlock, root error
	if q.held {
		unlock = syscall.Flock(int(q.lock.Fd()), syscall.LOCK_UN)
	}
	if q.existingRoot != nil {
		root = q.existingRoot.Close()
	}
	if q.store == nil {
		q.held = false
		return errors.Join(unlock, root, q.lock.Close())
	}
	return errors.Join(root, q.lock.Close(), q.store.Close())
}
func (q *Queue) Acquire(ctx context.Context) error {
	if q.store == nil {
		return ErrRecord
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := syscall.Flock(int(q.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
	q.held = true
	return q.recheck()
}
func (q *Queue) Release() error {
	if !q.held {
		return ErrRecord
	}
	q.held = false
	return syscall.Flock(int(q.lock.Fd()), syscall.LOCK_UN)
}
func (q *Queue) recheck() error {
	if q.store == nil {
		return ErrRecord
	}
	if !q.held {
		return errors.New("train queue lock is not held")
	}
	return q.checkCustody()
}

func (q *Queue) checkCustody() error {
	if q.existingRoot != nil {
		namedRoot, err := os.Lstat(q.existingRoot.Name())
		root, rootErr := q.existingRoot.Stat(".")
		named, nameErr := q.existingRoot.Lstat(".queue.lock")
		held, heldErr := q.lock.Stat()
		if err != nil || rootErr != nil || nameErr != nil || heldErr != nil ||
			root.Mode() != os.ModeDir|0700 || !os.SameFile(namedRoot, root) ||
			!sameExistingQueueLock(q.info, named) || !sameExistingQueueLock(q.info, held) {
			return ErrRecord
		}
		if q.store == nil {
			current, info, err := state.OpenReadRoot(q.existingRoot.Name())
			if err != nil {
				return err
			}
			if current.Close() != nil || !stableBusyDir(q.observedRoot, info) {
				return ErrStore
			}
			return nil
		}
		return q.store.Recheck()
	}
	named, err := os.Lstat(filepath.Join(q.store.Path(), ".queue.lock"))
	if err != nil || !os.SameFile(named, q.info) {
		return ErrRecord
	}
	return q.store.Recheck()
}
func (q *Queue) Entries() ([]QueueEntry, error) {
	if err := q.recheck(); err != nil {
		return nil, err
	}
	names, err := q.store.List("train-")
	if err != nil {
		return nil, err
	}
	return reduceQueueEntries(names, func(name string) ([]byte, error) {
		return q.store.Read(name, 64<<10)
	}, nil)
}

func reduceQueueEntries(names []string, read func(string) ([]byte, error), extra func(QueueEntry, []byte) error) ([]QueueEntry, error) {
	latest := map[string]QueueEntry{}
	for _, name := range names {
		raw, err := read(name)
		if err != nil {
			return nil, err
		}
		var e QueueEntry
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if d.Decode(&e) != nil {
			return nil, ErrRecord
		}
		encoded, err := json.Marshal(e)
		if err != nil || !bytes.Equal(raw, append(encoded, '\n')) || e.Schema != "bifrost.guard-train-queue.v1" || e.Authority || !recordHex(e.ID, 32) || e.Sequence < 1 || e.Revision < 1 || len(e.Heads) < 1 || len(e.Heads) > jj.MaxTrainHeads || !oneOf(e.State, "QUALIFYING", "QUALIFIED", "LANDED", "RED", "REFUSED", "REQUEUED", "HOLD") || !recordHex(e.PlanSHA256, 64) || e.QualificationSHA256 != "" && !recordHex(e.QualificationSHA256, 64) || e.QualificationSHA256 == "" && e.State != "QUALIFYING" && e.State != "REQUEUED" || !filepath.IsAbs(e.CallerRoot) || name != queueName(e) {
			return nil, ErrRecord
		}
		if extra != nil {
			if err := extra(e, raw); err != nil {
				return nil, err
			}
		}
		if old, ok := latest[e.ID]; ok {
			if e.Sequence != old.Sequence || e.Revision != old.Revision+1 {
				return nil, ErrRecord
			}
		} else if e.Revision != 1 {
			return nil, ErrRecord
		}
		latest[e.ID] = e
	}
	rows := []QueueEntry{}
	seen := map[int]bool{}
	for _, e := range latest {
		if seen[e.Sequence] {
			return nil, ErrRecord
		}
		seen[e.Sequence] = true
		rows = append(rows, e)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Sequence < rows[j].Sequence })
	return rows, nil
}
func queueName(e QueueEntry) string { return fmt.Sprintf("train-%s-%08d.json", e.ID, e.Revision) }

func (q *Queue) History(id string) ([][]byte, error) {
	if !recordHex(id, 32) {
		return nil, ErrRecord
	}
	if _, err := q.Entries(); err != nil {
		return nil, err
	}
	names, err := q.store.List("train-" + id + "-")
	if err != nil {
		return nil, err
	}
	history := make([][]byte, 0, len(names))
	for i, name := range names {
		if name != fmt.Sprintf("train-%s-%08d.json", id, i+1) {
			return nil, ErrRecord
		}
		raw, err := q.store.Read(name, 64<<10)
		if err != nil {
			return nil, err
		}
		history = append(history, raw)
	}
	return history, q.recheck()
}
func (q *Queue) Append(e QueueEntry) error {
	if err := q.recheck(); err != nil {
		return err
	}
	e.Schema = "bifrost.guard-train-queue.v1"
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return q.store.Publish(queueName(e), append(raw, '\n'))
}

func (q *Queue) RequeueSuffix(sequence int, reason string) error {
	rows, err := q.Entries()
	if err != nil {
		return err
	}
	for _, e := range rows {
		if e.State == "HOLD" {
			return errors.New("HOLD: a train has uncertain landing effects; no suffix may be skipped or replayed")
		}
	}
	for _, e := range rows {
		if e.Sequence < sequence || e.State == "LANDED" {
			continue
		}
		e.Revision++
		e.State = "REQUEUED"
		e.Reason = strings.ToValidUTF8(reason, "?")
		if len(e.Reason) > 512 {
			e.Reason = e.Reason[:512]
		}
		if err := q.Append(e); err != nil {
			return err
		}
	}
	return nil
}

func ReadQueueHistory(ctx context.Context, path string) (map[string][]QueueEntry, error) {
	root, _, err := state.OpenReadRoot(path)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	pins, err := busyPin(ctx, root, 64<<10)
	if err != nil {
		return nil, err
	}
	if !existingQueueLock(pins.pins[".queue.lock"]) {
		return nil, ErrStore
	}
	names := make([]string, 0, len(pins.names))
	for _, name := range pins.names {
		if name != ".queue.lock" {
			names = append(names, name)
		}
	}
	history := make(map[string][]QueueEntry)
	_, err = reduceQueueEntries(names, func(name string) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return state.Read(path, name, 64<<10)
	}, func(row QueueEntry, _ []byte) error {
		history[row.ID] = append(history[row.ID], row)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := pins.verify(ctx); err != nil {
		return nil, err
	}
	current, err := os.Lstat(path)
	if err != nil || !stableBusyDir(pins.info, current) {
		return nil, ErrStore
	}
	return history, nil
}

