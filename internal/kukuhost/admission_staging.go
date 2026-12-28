package kukuhost

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

const (
	admissionStagePrefix = ".kuku-stones-"
	admissionLeaseSuffix = ".lease"
	admissionOwnerName   = ".kuku-stones-owner"
	admissionLeaseSchema = "kuku.stones.admission-stage.v1"
	maxStageRootEntries  = 1024
	maxStageLeaseBytes   = 1024
	maxStageEntries      = 1 << 20
	// maxStageRootScan is the most root entries recovery examines: the entry
	// bound plus one stage's two entries, the most that admissions which
	// checked the bound only before creating could leave behind.
	maxStageRootScan    = maxStageRootEntries + 2
	maxStageDebtRecords = 16
)

// stageDebtReason is the stable code of one cleanup debt: why the payload of
// an older, authenticated stage cannot be reclaimed by this user. The set is
// closed, and each code means exactly this:
//   - payload-entry-unopenable: opening a listed child directory, restoring
//     its access or reopening it for reading failed with EACCES, EPERM or
//     EBUSY;
//   - payload-foreign-directory: a listed child directory of the payload,
//     held through a no-follow O_PATH descriptor whose fstat proves it the
//     listed entry, is not owned by the effective UID; it is classified so
//     only there (openAdmissionChild), before any chmod, and is never
//     chmodded or read;
//   - payload-depth-bound: the payload nests deeper than cleanup descends;
//   - payload-entry-bound: the payload holds more than maxStageEntries
//     entries;
//   - payload-device-change: a child directory is on another device;
//   - payload-unlink-refused: unlinking a non-directory, or removing an
//     emptied child directory, failed with EACCES, EPERM or EBUSY.
type stageDebtReason string

const (
	stageDebtEntryUnopenable  stageDebtReason = "payload-entry-unopenable"
	stageDebtForeignDirectory stageDebtReason = "payload-foreign-directory"
	stageDebtDepthBound       stageDebtReason = "payload-depth-bound"
	stageDebtEntryBound       stageDebtReason = "payload-entry-bound"
	stageDebtDeviceChange     stageDebtReason = "payload-device-change"
	stageDebtUnlinkRefused    stageDebtReason = "payload-unlink-refused"
)

// admissionStageDebt is one cleanup debt: the canonical stage name and the
// reason code only, never an error text, a path or any content.
type admissionStageDebt struct {
	stage  string
	reason stageDebtReason
}

// admissionStageDebts is the bounded debt record of one recovery pass: the
// first maxStageDebtRecords debts in root listing order, and the total count.
type admissionStageDebts struct {
	records []admissionStageDebt
	total   int
}

func (d *admissionStageDebts) add(stage string, reason stageDebtReason) {
	d.total++
	if len(d.records) < maxStageDebtRecords {
		d.records = append(d.records, admissionStageDebt{stage: stage, reason: reason})
	}
}

// stagePayloadError marks a cleanup failure that shows a stage's payload
// cannot be reclaimed by this user, and nothing else. It is one of the
// structural refusals of removeAdmissionContents (a foreign-owned child
// directory, classified only once held and proven the listed entry, nesting
// beyond the depth bound, more entries than the entry bound, a child on
// another device), or a system call on a payload entry that failed with
// EACCES, EPERM or EBUSY (see payloadAccessRefused). Every other failure is a
// plain error: any other errno, an entry that is not the listed or verified
// one when opened or reopened, and a failed stat, read, procfs check, close or
// sync. It reads as the failure it wraps.
type stagePayloadError struct {
	reason stageDebtReason
	err    error
}

func (e *stagePayloadError) Error() string { return e.err.Error() }
func (e *stagePayloadError) Unwrap() error { return e.err }

// payloadFailure returns err when it is a payload failure itself, and nil for
// any other error, including a payload failure joined with a descriptor
// failure.
func payloadFailure(err error) *stagePayloadError {
	payload, _ := err.(*stagePayloadError)
	return payload
}

// payloadAccessRefused decides whether err, returned by a system call on a
// payload entry, shows that this user cannot reclaim that entry: it does only
// for the bare errno EACCES, EPERM or EBUSY. Any other errno (ENOENT, ELOOP,
// ENOTDIR, ENOTEMPTY, EMFILE, ENFILE, ENOMEM, EIO, EROFS and so on), an errno
// wrapped in or joined with another error, and any other error do not.
func payloadAccessRefused(err error) bool {
	errno, ok := err.(syscall.Errno)
	return ok && (errno == syscall.EACCES || errno == syscall.EPERM || errno == syscall.EBUSY)
}

// The lease has exactly two links: a sibling of the scratch directory and a
// reserved name inside that directory. Recovery retains both until all payload
// is removed, requiring the same original inode under both names. An old
// sidecar plus a reused directory inode cannot authorize recursive cleanup.
// Both links are made durable before any candidate bytes are staged. Names
// alone, including pre-protocol stages, grant no cleanup authority. Without
// that dual-link proof only two paths remove anything, and never payload: the
// creating call's rollback of what it itself created, identified by the
// descriptors it still holds (see admissionCreation.rollback), and the
// metadata-only leftover rule (see reclaimLeftover). Each removes only an
// empty directory and the sidecar itself, plus, in the rollback, the inner
// link that same call made.
// This private namespace is for cooperating host tools; an adversarial
// process running as the host UID is not a security boundary.
type admissionStageRecord struct {
	Schema      string `json:"schema"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	RootDev     uint64 `json:"root_dev"`
	RootIno     uint64 `json:"root_ino"`
	StageDev    uint64 `json:"stage_dev"`
	StageIno    uint64 `json:"stage_ino"`
	LeaseDev    uint64 `json:"lease_dev"`
	LeaseIno    uint64 `json:"lease_ino"`
}

type admissionStageRoot struct {
	path     string
	root     *os.Root
	dir      *os.File
	identity os.FileInfo
}

type admissionStaging struct {
	parent   *admissionStageRoot
	name     string
	dir      *os.File
	identity os.FileInfo
	lease    *os.File
	leaseID  os.FileInfo
	record   admissionStageRecord
	debt     admissionStageDebts
}

// cleanupDebt returns the cleanup debt that the recovery run just before this
// stage was created left behind: at most maxStageDebtRecords records, in root
// listing order, and the total count. This package never prints it.
func (a *admissionStaging) cleanupDebt() ([]admissionStageDebt, int) {
	return append([]admissionStageDebt(nil), a.debt.records...), a.debt.total
}

// Test hooks, all nil in production. admissionStageCreateHook runs at a named
// creation step ("create directory" once recovery's final recount is done,
// just before the cancellation check and the root identity recheck that
// precede the stage directory's creation, "create lease" just before the
// exclusive lease create, "write lease" just before the record is written,
// "recheck created stage" just before the final recheck, after the owner
// link) and may fail that step.
// admissionLeftoverHook runs after a leftover passed inspection and just
// before its rechecked removal. admissionRecoverySyncHook is a pure failure
// injection point: syncAdmission consults it with the stage name and the
// operation immediately before each sync of a removal, and an error it
// returns stands for that sync's failure. Those syncs are, for a leftover,
// "sync root after removing leftover directory" and "sync root after
// unlinking leftover lease"; for a stage that passed the dual-link proof,
// removed by recovery or by its own admission's close alike, `sync directory
// "<entry>"` once the entries listed in a payload directory are gone ("." is
// the stage directory itself, which still holds its owner link), "sync root
// after removing directory" and "sync root after unlinking lease". The
// creation rollback's syncs do not consult it.
var (
	admissionStageCreateHook  func(step, name string) error
	admissionLeftoverHook     func(name string)
	admissionRecoverySyncHook func(stage, op string) error
)

// stageOpError names the stage entry and the operation that failed.
func stageOpError(stage, op string, err error) error {
	return fmt.Errorf("stage %s: %s: %w", stage, op, err)
}

func openAdmissionStageRoot(path string) (*admissionStageRoot, error) {
	root, info, err := state.OpenReadRoot(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || !ownedInfo(info, false) || info.Mode() != os.ModeDir|0700 {
		return nil, errors.Join(errors.New("private owned admission stage root required"), root.Close())
	}
	dir, err := root.Open(".")
	if err != nil {
		return nil, errors.Join(err, root.Close())
	}
	return &admissionStageRoot{path: path, root: root, dir: dir, identity: info}, nil
}

func (p *admissionStageRoot) recheck() error {
	root, named, err := state.OpenReadRoot(p.path)
	if err != nil {
		return err
	}
	opened, statErr := p.dir.Stat()
	if statErr != nil || !sameAdmissionDirectory(p.identity, named) || !sameAdmissionDirectory(p.identity, opened) {
		err = state.ErrRootIdentityChanged
	}
	return errors.Join(err, statErr, root.Close())
}

func (p *admissionStageRoot) lock(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := syscall.Flock(int(p.dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			if err := p.recheck(); err != nil {
				return errors.Join(err, p.unlock())
			}
			return nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return err
		}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (p *admissionStageRoot) unlock() error {
	return syscall.Flock(int(p.dir.Fd()), syscall.LOCK_UN)
}

func (p *admissionStageRoot) close() error { return errors.Join(p.dir.Close(), p.root.Close()) }

func runAdmissionStageCreateHook(step, name string) error {
	if admissionStageCreateHook == nil {
		return nil
	}
	return admissionStageCreateHook(step, name)
}

func newAdmissionStaging(ctx context.Context, path, fingerprint string) (attempt *admissionStaging, err error) {
	p, err := openAdmissionStageRoot(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			if attempt != nil {
				err = errors.Join(err, attempt.lease.Close(), attempt.dir.Close())
				attempt = nil
			}
			err = errors.Join(err, p.close())
		}
	}()
	if err := p.lock(ctx); err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, p.unlock()) }()
	debt, err := p.reclaim(ctx)

	recordCleanupDebt(ctx, debt.records, debt.total)
	if err != nil {
		return nil, fmt.Errorf("recover admission staging: %w", err)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	name := admissionStagePrefix + hex.EncodeToString(nonce[:])
	fail := func(op string, err error) error { return stageOpError(name, op, err) }

	if err := runAdmissionStageCreateHook("create directory", name); err != nil {
		return nil, fail("create directory", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fail("create directory", fmt.Errorf("interrupted before creation: %w", err))
	}
	if err := p.recheck(); err != nil {
		return nil, fail("recheck root before creating directory", err)
	}
	if err := p.root.Mkdir(name, 0700); err != nil {
		return nil, fail("create directory", err)
	}

	created := &admissionCreation{parent: p, name: name}
	defer func() {
		if err != nil {
			attempt = nil
			if !created.collided {
				err = errors.Join(err, created.rollback())
			}
			if closeErr := created.close(); closeErr != nil {
				err = errors.Join(err, stageOpError(name, "close created descriptors", closeErr))
			}
		}
	}()
	dir, err := p.root.OpenFile(name, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fail("open created directory", err)
	}
	created.dir = dir
	info, err := dir.Stat()
	if err != nil {
		return nil, fail("stat created directory", err)
	}
	leaseName := name + admissionLeaseSuffix
	if err := runAdmissionStageCreateHook("create lease", name); err != nil {
		return nil, fail("create lease", err)
	}
	writer, err := p.root.OpenFile(leaseName, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {

		created.collided = errors.Is(err, os.ErrExist)
		return nil, fail("create lease", err)
	}
	created.writer = writer
	createdLease, err := writer.Stat()
	if err != nil {
		return nil, fail("stat created lease", err)
	}
	rootStat, dirStat, leaseStat := p.identity.Sys().(*syscall.Stat_t), info.Sys().(*syscall.Stat_t), createdLease.Sys().(*syscall.Stat_t)
	record := admissionStageRecord{Schema: admissionLeaseSchema, Name: name, Fingerprint: fingerprint,
		RootDev: uint64(rootStat.Dev), RootIno: rootStat.Ino, StageDev: uint64(dirStat.Dev), StageIno: dirStat.Ino,
		LeaseDev: uint64(leaseStat.Dev), LeaseIno: leaseStat.Ino}
	raw, err := json.Marshal(record)
	if err == nil {
		err = runAdmissionStageCreateHook("write lease", name)
	}
	if err == nil {
		_, err = writer.Write(raw)
	}
	if err == nil {
		err = writer.Chmod(0400)
	}
	if err == nil {
		err = writer.Sync()
	}
	if err != nil {
		return nil, fail("write lease", err)
	}
	if err := p.root.Link(leaseName, name+"/"+admissionOwnerName); err != nil {
		return nil, fail("link owner", err)
	}
	created.linked = true
	if err := dir.Sync(); err != nil {
		return nil, fail("sync created directory", err)
	}

	lease, err := p.root.OpenFile(leaseName, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fail("open lease for inheritance", err)
	}
	created.lease = lease
	if err := errors.Join(syscall.Flock(int(lease.Fd()), syscall.LOCK_EX|syscall.LOCK_NB), p.dir.Sync(), p.recheck()); err != nil {
		return nil, fail("lock lease and sync root", err)
	}
	leaseInfo, err := lease.Stat()
	if err != nil {
		return nil, fail("stat inheritable lease", err)
	}
	if !os.SameFile(createdLease, leaseInfo) {
		return nil, fail("verify inheritable lease", errors.New("reopened admission lease is not the created file"))
	}

	created.writer = nil
	if err := writer.Close(); err != nil {
		return nil, fail("close lease writer", err)
	}
	attempt = &admissionStaging{parent: p, name: name, dir: dir, identity: info, lease: lease, leaseID: leaseInfo, record: record, debt: debt}
	if err := runAdmissionStageCreateHook("recheck created stage", name); err != nil {
		return nil, fail("recheck created stage", err)
	}
	if err := attempt.recheck(); err != nil {
		return nil, fail("recheck created stage", err)
	}
	return attempt, nil
}

// admissionCreation records what one newAdmissionStaging call positively
// created, with the descriptors that identify it.
type admissionCreation struct {
	parent   *admissionStageRoot
	name     string
	dir      *os.File
	writer   *os.File
	lease    *os.File
	linked   bool
	collided bool
}

// rollback runs under the namespace lock, before any descriptor closes. It
// removes only what this call positively created, newest first, each only
// while its name still is the descriptor this call holds: the inner owner
// link, then the directory (AT_REMOVEDIR refuses it unless empty), then the
// lease name, syncing the root after each root removal. It stops at the first
// refusal, so a remainder with a complete record still meets the dual-link
// proof or the leftover rule. A directory this call holds no descriptor for
// is left in place.
func (c *admissionCreation) rollback() error {
	fail := func(op string, err error) error { return fmt.Errorf("rollback %w", stageOpError(c.name, op, err)) }
	held := c.writer
	if held == nil {
		held = c.lease
	}
	var leaseID os.FileInfo
	if held != nil {
		info, err := held.Stat()
		if err != nil {
			return fail("stat created lease", err)
		}
		leaseID = info
	}
	if c.linked && leaseID != nil {
		owner, err := statAdmissionAt(c.dir, admissionOwnerName)
		if err != nil {
			return fail("inspect owner link", err)
		}
		if !os.SameFile(leaseID, owner) {
			return fail("verify owner link", errors.New("owner link is not the created lease"))
		}
		if err := sysport.Unlinkat(int(c.dir.Fd()), admissionOwnerName); err != nil {
			return fail("unlink owner link", err)
		}
	}
	if c.dir == nil {
		return nil
	}
	opened, err := c.dir.Stat()
	if err != nil {
		return fail("stat created directory", err)
	}
	named, err := c.parent.root.Lstat(c.name)
	if err != nil {
		return fail("inspect created directory", err)
	}
	if !opened.IsDir() || !named.IsDir() || !os.SameFile(opened, named) {
		return fail("verify created directory", errors.New("name no longer is the created directory"))
	}
	if err := removeAdmissionDirectoryAt(c.parent.dir, c.name); err != nil {
		return fail("remove created directory", err)
	}
	if err := c.parent.dir.Sync(); err != nil {
		return fail("sync root after removing created directory", err)
	}
	if leaseID == nil {
		return nil
	}
	leaseName := c.name + admissionLeaseSuffix
	namedLease, err := c.parent.root.Lstat(leaseName)
	if err != nil {
		return fail("inspect created lease", err)
	}
	if !namedLease.Mode().IsRegular() || !os.SameFile(leaseID, namedLease) {
		return fail("verify created lease", errors.New("lease name no longer is the created lease"))
	}
	if err := sysport.Unlinkat(int(c.parent.dir.Fd()), leaseName); err != nil {
		return fail("unlink created lease", err)
	}
	if err := c.parent.dir.Sync(); err != nil {
		return fail("sync root after unlinking created lease", err)
	}
	return nil
}

func (c *admissionCreation) close() error {
	var err error
	for _, file := range []*os.File{c.writer, c.lease, c.dir} {
		if file != nil {
			err = errors.Join(err, file.Close())
		}
	}
	return err
}

func validAdmissionStageName(name string) bool {
	if !strings.HasPrefix(name, admissionStagePrefix) || len(name) != len(admissionStagePrefix)+32 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(name, admissionStagePrefix))
	return err == nil && strings.ToLower(name) == name
}

// reclaim runs under the namespace lock. It lists at most maxStageRootScan
// entries plus one, so an overfull root is detected rather than truncated,
// and refuses one that holds more. It examines every listed entry, then
// counts what remains and refuses unless two entries for the new stage still
// fit the entry bound. Cleanup debt is no refusal, but a stage in debt keeps
// its entries, which count against that bound. The debt is returned in root
// listing order.
func (p *admissionStageRoot) reclaim(ctx context.Context) (debt admissionStageDebts, err error) {
	entries, err := p.listRoot()
	if err != nil {
		return debt, fmt.Errorf("reclaim stage root: list entries: %w", err)
	}
	if len(entries) > maxStageRootScan {
		return debt, fmt.Errorf("reclaim stage root: check entry bound: more than %d entries; recovery examines at most %d", maxStageRootScan, maxStageRootScan)
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return debt, fmt.Errorf("reclaim stage root: interrupted before entry %q: %w", entry, err)
		}
		if err := p.reclaimEntry(entry, &debt); err != nil {
			return debt, fmt.Errorf("reclaim %w", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return debt, fmt.Errorf("reclaim stage root: interrupted before counting remaining entries: %w", err)
	}
	remaining, err := p.listRoot()
	if err != nil {
		return debt, fmt.Errorf("reclaim stage root: count remaining entries: %w", err)
	}
	if len(remaining)+2 > maxStageRootEntries {
		count := strconv.Itoa(len(remaining))
		if len(remaining) > maxStageRootScan {
			count = "more than " + strconv.Itoa(maxStageRootScan)
		}
		first := ""
		if len(debt.records) > 0 {
			first = " (first " + debt.records[0].stage + ")"
		}
		return debt, fmt.Errorf("reclaim stage root: check entry bound: %s entries remain after recovery, stages in cleanup debt: %d%s; a new stage needs 2 free entries under the bound of %d",
			count, debt.total, first, maxStageRootEntries)
	}
	return debt, nil
}

// listRoot reads at most maxStageRootScan+1 names through a fresh open
// description of the root.
func (p *admissionStageRoot) listRoot() ([]string, error) {
	listing, err := p.root.Open(".")
	if err != nil {
		return nil, err
	}
	names, readErr := listing.Readdirnames(maxStageRootScan + 1)
	if errors.Is(readErr, io.EOF) {
		readErr = nil
	}
	if err := errors.Join(readErr, listing.Close()); err != nil {
		return nil, err
	}
	return names, nil
}

// reclaimEntry examines one root entry. Any error names the stage and the
// operation, and refuses the admission that is recovering the namespace. The
// one failure that does not refuse is cleanup debt, added to debt: an older
// stage this call authenticated whose payload could not be reclaimed (see
// payloadDebt).
func (p *admissionStageRoot) reclaimEntry(name string, debt *admissionStageDebts) error {
	if stage, ok := strings.CutSuffix(name, admissionLeaseSuffix); ok && validAdmissionStageName(stage) {

		_, err := p.root.Lstat(stage)
		if errors.Is(err, os.ErrNotExist) {
			return p.reclaimLeftover(stage)
		}
		if err != nil {
			return stageOpError(stage, "inspect directory", err)
		}
		return nil
	}
	if !validAdmissionStageName(name) {
		return nil
	}
	stage, err := p.openOwned(name)
	if err != nil {
		return stageOpError(name, "inspect cleanup custody", err)
	}
	if stage == nil {
		return p.reclaimLeftover(name)
	}
	reason, removeErr := stage.payloadDebt(stage.remove())
	if err := errors.Join(stage.dir.Close(), stage.lease.Close()); err != nil {
		removeErr = errors.Join(removeErr, stageOpError(name, "close descriptors", err))
	}
	if removeErr == nil && reason != "" {
		debt.add(name, reason)
	}
	return removeErr
}

// payloadDebt settles the removal of an older stage that reclaim itself has
// authenticated through openOwned. A failure is cleanup debt, returned as its
// reason code with a nil error, only when it is a payload failure itself
// (stagePayloadError: the payload cannot be reclaimed by this user) and the
// root and the stage still recheck afterwards: the same root, the same
// directory and lease under their names, the lease with both its links, and
// the inner owner link. The stage and every proof are then left exactly as
// they are. Any other failure, and a payload failure whose recheck fails, is
// returned as the refusal it is.
func (a *admissionStaging) payloadDebt(removeErr error) (stageDebtReason, error) {
	payload := payloadFailure(removeErr)
	if payload == nil {
		return "", removeErr
	}
	if err := a.recheck(); err != nil {
		return "", errors.Join(stageOpError(a.name, "recheck after payload failure", err), removeErr)
	}
	return payload.reason, nil
}

func safeStageDirectory(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode() == os.ModeDir|0700 && stat.Uid == uint32(os.Geteuid()) && stat.Gid == uint32(os.Getegid())
}

func sameAdmissionDirectory(a, b os.FileInfo) bool {
	x, xOK := a.Sys().(*syscall.Stat_t)
	y, yOK := b.Sys().(*syscall.Stat_t)
	return xOK && yOK && os.SameFile(a, b) && a.Mode() == os.ModeDir|0700 && a.Mode() == b.Mode() &&
		x.Uid == uint32(os.Geteuid()) && x.Uid == y.Uid && x.Gid == y.Gid
}

func sameLeaseInfo(a, b os.FileInfo) bool {
	x, xOK := a.Sys().(*syscall.Stat_t)
	y, yOK := b.Sys().(*syscall.Stat_t)
	return xOK && yOK && x.Dev == y.Dev && x.Ino == y.Ino && x.Mode == y.Mode && x.Uid == y.Uid &&
		x.Gid == y.Gid && x.Nlink == y.Nlink && x.Size == y.Size && sysport.Mtim(x) == sysport.Mtim(y) && sysport.Ctim(x) == sysport.Ctim(y)
}

func readAdmissionLease(lease *os.File) ([]byte, error) {
	return io.ReadAll(io.NewSectionReader(lease, 0, maxStageLeaseBytes+1))
}

// canonicalLeaseRecord accepts only a record byte-equal to its own canonical
// re-marshalling, of this schema, naming this stage, this root and the lease
// file's own device and inode. The stage directory's identity is the caller's
// to check.
func (p *admissionStageRoot) canonicalLeaseRecord(name string, raw []byte, lease *syscall.Stat_t) (admissionStageRecord, bool) {
	var record admissionStageRecord
	if json.Unmarshal(raw, &record) != nil {
		return record, false
	}
	canonical, err := json.Marshal(record)
	rootStat, ok := p.identity.Sys().(*syscall.Stat_t)
	return record, err == nil && ok && bytes.Equal(raw, canonical) && record.Schema == admissionLeaseSchema &&
		record.Name == name && len(record.Fingerprint) == 64 && lowerHex(record.Fingerprint) &&
		record.RootDev == uint64(rootStat.Dev) && record.RootIno == rootStat.Ino &&
		record.LeaseDev == uint64(lease.Dev) && record.LeaseIno == lease.Ino
}

// A nil result means no authority, including a live lease. Failures to inspect
// the namespace itself are custody errors, never evidence of abandonment.
func (p *admissionStageRoot) openOwned(name string) (_ *admissionStaging, err error) {
	info, err := p.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !safeStageDirectory(info) {
		return nil, err
	}
	dir, err := p.root.OpenFile(name, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) || errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			err = errors.Join(err, dir.Close())
		}
	}()
	opened, err := dir.Stat()
	if err != nil || !safeStageDirectory(opened) || !os.SameFile(info, opened) {
		return nil, err
	}
	namedLease, err := p.root.Lstat(name + admissionLeaseSuffix)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !namedLease.Mode().IsRegular() {
		return nil, nil
	}
	lease, err := p.root.OpenFile(name+admissionLeaseSuffix, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ELOOP) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if !keep {
			err = errors.Join(err, lease.Close())
		}
	}()
	leaseInfo, err := lease.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := leaseInfo.Sys().(*syscall.Stat_t)
	if !ok || !sameLeaseInfo(namedLease, leaseInfo) || !stageLease(leaseInfo, 2) {
		return nil, nil
	}
	if err := syscall.Flock(int(lease.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); errors.Is(err, syscall.EWOULDBLOCK) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	raw, err := readAdmissionLease(lease)
	if err != nil {
		return nil, err
	}
	record, ok := p.canonicalLeaseRecord(name, raw, stat)
	dirStat := opened.Sys().(*syscall.Stat_t)
	if !ok || record.StageDev != uint64(dirStat.Dev) || record.StageIno != dirStat.Ino {
		return nil, nil
	}
	stage := &admissionStaging{parent: p, name: name, dir: dir, identity: opened, lease: lease, leaseID: leaseInfo, record: record}
	if matched, err := stage.ownerMatches(); err != nil || !matched {
		return nil, err
	}
	if err := stage.recheck(); err != nil {
		return nil, err
	}
	keep = true
	return stage, nil
}

func lowerHex(value string) bool {
	_, err := hex.DecodeString(value)
	return err == nil && strings.ToLower(value) == value
}

// Leftover rule: the one metadata-only recovery without the inner link.
// Creation and removal hold the namespace lock, so what reclaim (also under
// it) sees is abandoned; a crash or failure between their steps can leave an
// empty stage directory beside a one-link lease (R2) or a lone lease (R3).
// Such a leftover is removed only when ALL of this holds: the lease name is a
// regular file owned by this UID and group, mode 0400, with exactly one link,
// and a non-blocking exclusive flock on it succeeds; its content is a complete
// canonical record (byte-equal to its own re-marshalling) of this schema whose
// name is this stage, whose root device and inode are this root's, and whose
// lease device and inode are the lease file's own; and EITHER (R2) the stage
// directory is safe (owned, 0700), is the device and inode the record names,
// and is empty, OR (R3) the stage directory does not exist. Every step uses
// retained descriptors and no-follow lookups relative to the locked root.
// Immediately before each removal the root identity, the lease (same
// descriptor, same name, same bytes, one link) and the directory (same
// identity, still empty, or still absent) are rechecked. R2 removes the
// directory with AT_REMOVEDIR and syncs the root; then the lease name is
// unlinked and the root synced. Any drift, or a failed removal or sync, is a
// refusal error naming the stage and operation, never authority. Everything
// else stays preserved: a directory with no lease (W1); an empty, partial,
// writable or noncanonical lease (W2); a non-empty directory; wrong modes or
// owners; symlinks; mismatched names or inodes; a locked lease. No payload is
// deleted here.
func (p *admissionStageRoot) reclaimLeftover(name string) (err error) {
	leftover, err := p.inspectLeftover(name)
	if err != nil || leftover == nil {
		return err
	}
	defer func() { err = errors.Join(err, leftover.close()) }()
	if admissionLeftoverHook != nil {
		admissionLeftoverHook(name)
	}
	return leftover.remove()
}

type admissionLeftover struct {
	parent  *admissionStageRoot
	name    string
	lease   *os.File
	leaseID os.FileInfo
	raw     []byte
	dir     *os.File
	dirID   os.FileInfo
}

// stageLease is the only lease shape recovery considers: a regular file of
// mode 0400 owned by the effective UID and GID, with exactly links links and
// a size within the lease bound. A foreign-owned file never has it.
func stageLease(info os.FileInfo, links uint64) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode() == 0400 && ownedInfo(info, false) && stat.Gid == uint32(os.Getegid()) &&
		uint64(stat.Nlink) == links && info.Size() >= 1 && info.Size() <= maxStageLeaseBytes
}

// leftoverLease is the only lease shape the leftover rule considers.
func leftoverLease(info os.FileInfo) bool { return stageLease(info, 1) }

// inspectLeftover returns nil, with nothing held, unless the leftover rule
// holds for this stage name.
func (p *admissionStageRoot) inspectLeftover(name string) (_ *admissionLeftover, err error) {
	leftover := &admissionLeftover{parent: p, name: name}
	keep := false
	defer func() {
		if !keep {
			err = errors.Join(err, leftover.close())
		}
	}()
	leaseName := name + admissionLeaseSuffix
	named, err := p.root.Lstat(leaseName)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, stageOpError(name, "inspect leftover lease", err)
	}
	if !leftoverLease(named) {
		return nil, nil
	}
	leftover.lease, err = openAdmissionAt(p.dir, leaseName, os.O_RDONLY|syscall.O_NONBLOCK)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ELOOP) {
		return nil, nil
	}
	if err != nil {
		return nil, stageOpError(name, "open leftover lease", err)
	}
	if leftover.leaseID, err = leftover.lease.Stat(); err != nil {
		return nil, stageOpError(name, "stat leftover lease", err)
	}
	if !leftoverLease(leftover.leaseID) || !sameLeaseInfo(named, leftover.leaseID) {
		return nil, nil
	}
	if err := syscall.Flock(int(leftover.lease.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); errors.Is(err, syscall.EWOULDBLOCK) {
		return nil, nil
	} else if err != nil {
		return nil, stageOpError(name, "lock leftover lease", err)
	}
	if leftover.raw, err = readAdmissionLease(leftover.lease); err != nil {
		return nil, stageOpError(name, "read leftover lease", err)
	}
	record, ok := p.canonicalLeaseRecord(name, leftover.raw, leftover.leaseID.Sys().(*syscall.Stat_t))
	if !ok {
		return nil, nil
	}
	info, err := p.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		keep = true
		return leftover, nil
	}
	if err != nil {
		return nil, stageOpError(name, "inspect leftover directory", err)
	}
	if !safeStageDirectory(info) {
		return nil, nil
	}
	leftover.dir, err = openAdmissionAt(p.dir, name, os.O_RDONLY|syscall.O_DIRECTORY)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
		return nil, nil
	}
	if err != nil {
		return nil, stageOpError(name, "open leftover directory", err)
	}
	if leftover.dirID, err = leftover.dir.Stat(); err != nil {
		return nil, stageOpError(name, "stat leftover directory", err)
	}
	stat, ok := leftover.dirID.Sys().(*syscall.Stat_t)
	if !ok || !sameAdmissionDirectory(info, leftover.dirID) || uint64(stat.Dev) != record.StageDev || stat.Ino != record.StageIno {
		return nil, nil
	}
	empty, err := emptyAdmissionDirectory(leftover.dir)
	if err != nil {
		return nil, stageOpError(name, "read leftover directory", err)
	}
	if !empty {
		return nil, nil
	}
	keep = true
	return leftover, nil
}

// recheck proves, immediately before a removal, that nothing drifted since
// inspection: the root identity, the lease under the same descriptor and
// name with the same bytes and one link, and the recorded directory, which
// must still be the same empty directory or, if dirPresent is false, absent.
func (l *admissionLeftover) recheck(dirPresent bool) error {
	if err := l.parent.recheck(); err != nil {
		return err
	}
	opened, err := l.lease.Stat()
	if err != nil || !sameLeaseInfo(l.leaseID, opened) {
		return errors.Join(errors.New("leftover lease changed"), err)
	}
	named, err := l.parent.root.Lstat(l.name + admissionLeaseSuffix)
	if err != nil || !sameLeaseInfo(l.leaseID, named) {
		return errors.Join(errors.New("leftover lease name changed"), err)
	}
	raw, err := readAdmissionLease(l.lease)
	if err != nil || !bytes.Equal(raw, l.raw) {
		return errors.Join(errors.New("leftover lease record changed"), err)
	}
	namedDir, err := l.parent.root.Lstat(l.name)
	if !dirPresent {
		if !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("leftover directory name is present"), err)
		}
		return nil
	}
	if err != nil || !sameAdmissionDirectory(l.dirID, namedDir) {
		return errors.Join(errors.New("leftover directory name changed"), err)
	}
	openedDir, err := l.dir.Stat()
	if err != nil || !sameAdmissionDirectory(l.dirID, openedDir) {
		return errors.Join(errors.New("retained leftover directory changed"), err)
	}
	empty, err := emptyAdmissionDirectory(l.dir)
	if err != nil || !empty {
		return errors.Join(errors.New("leftover directory is no longer empty"), err)
	}
	return nil
}

func (l *admissionLeftover) remove() error {
	fail := func(op string, err error) error { return stageOpError(l.name, op, err) }
	if l.dir != nil {
		if err := l.recheck(true); err != nil {
			return fail("recheck leftover before removing its empty directory", err)
		}
		if err := removeAdmissionDirectoryAt(l.parent.dir, l.name); err != nil {
			return fail("remove empty leftover directory", err)
		}
		if err := syncAdmission(l.parent.dir, l.name, "sync root after removing leftover directory"); err != nil {
			return fail("sync root after removing leftover directory", err)
		}
	}
	if err := l.recheck(false); err != nil {
		return fail("recheck leftover before unlinking its lease", err)
	}
	if err := sysport.Unlinkat(int(l.parent.dir.Fd()), l.name+admissionLeaseSuffix); err != nil {
		return fail("unlink leftover lease", err)
	}
	if err := syncAdmission(l.parent.dir, l.name, "sync root after unlinking leftover lease"); err != nil {
		return fail("sync root after unlinking leftover lease", err)
	}
	return nil
}

// syncAdmission makes one step of a removal durable by syncing dir.
// admissionRecoverySyncHook, nil in production, may fail it first.
func syncAdmission(dir *os.File, stage, op string) error {
	if admissionRecoverySyncHook != nil {
		if err := admissionRecoverySyncHook(stage, op); err != nil {
			return err
		}
	}
	return dir.Sync()
}

func (l *admissionLeftover) close() error {
	var err error
	for _, file := range []*os.File{l.dir, l.lease} {
		if file != nil {
			err = errors.Join(err, file.Close())
		}
	}
	if err != nil {
		return stageOpError(l.name, "close leftover descriptors", err)
	}
	return nil
}

// openAdmissionAt opens a name relative to a retained directory descriptor,
// never following a final symlink.
func openAdmissionAt(dir *os.File, name string, flags int) (*os.File, error) {
	fd, err := sysport.Openat(int(dir.Fd()), name, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// statAdmissionAt is a no-follow lstat relative to a retained directory
// descriptor: O_PATH with O_NOFOLLOW opens a final symlink itself.
func statAdmissionAt(dir *os.File, name string) (os.FileInfo, error) {
	file, err := openAdmissionAt(dir, name, admissionOPath)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	return info, errors.Join(err, file.Close())
}

// emptyAdmissionDirectory reads a fresh description of the retained directory.
func emptyAdmissionDirectory(dir *os.File) (bool, error) {
	listing, err := openAdmissionAt(dir, ".", os.O_RDONLY|syscall.O_DIRECTORY)
	if err != nil {
		return false, err
	}
	names, readErr := listing.Readdirnames(1)
	if errors.Is(readErr, io.EOF) {
		readErr = nil
	}
	if err := errors.Join(readErr, listing.Close()); err != nil {
		return false, err
	}
	return len(names) == 0, nil
}

func (a *admissionStaging) recheck() error {
	if err := a.parent.recheck(); err != nil {
		return err
	}
	named, err := a.parent.root.Lstat(a.name)
	if err != nil || !safeStageDirectory(named) || !sameAdmissionDirectory(a.identity, named) {
		return errors.Join(errors.New("admission stage identity changed"), err)
	}
	openedDir, err := a.dir.Stat()
	if err != nil || !sameAdmissionDirectory(a.identity, openedDir) {
		return errors.Join(errors.New("retained admission directory changed"), err)
	}
	namedLease, err := a.parent.root.Lstat(a.name + admissionLeaseSuffix)
	if err != nil || !sameLeaseInfo(a.leaseID, namedLease) {
		return errors.Join(errors.New("admission stage lease changed"), err)
	}
	opened, err := a.lease.Stat()
	if err != nil || !sameLeaseInfo(a.leaseID, opened) {
		return errors.Join(errors.New("retained admission lease changed"), err)
	}
	if matched, err := a.ownerMatches(); err != nil || !matched {
		return errors.Join(errors.New("inner admission owner link changed"), err)
	}
	return nil
}

func (a *admissionStaging) ownerMatches() (bool, error) {
	fd, err := sysport.Openat(int(a.dir.Fd()), admissionOwnerName, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ELOOP) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	owner := os.NewFile(uintptr(fd), admissionOwnerName)
	info, statErr := owner.Stat()
	matched := statErr == nil && sameLeaseInfo(a.leaseID, info)
	return matched, errors.Join(statErr, owner.Close())
}

// remove runs only after the dual-link custody proof. Every error names the
// stage and the operation that failed.
func (a *admissionStaging) remove() error {
	fail := func(op string, err error) error { return stageOpError(a.name, op, err) }
	if err := a.recheck(); err != nil {
		return fail("recheck before removing contents", err)
	}
	remaining := maxStageEntries
	if err := removeAdmissionContents(a.name, ".", a.dir, a.record.StageDev, 0, &remaining); err != nil {
		return err
	}
	if err := a.recheck(); err != nil {
		return fail("recheck before unlinking owner link", err)
	}
	if err := sysport.Unlinkat(int(a.dir.Fd()), admissionOwnerName); err != nil {
		return fail("unlink owner link", err)
	}

	if err := removeAdmissionDirectoryAt(a.parent.dir, a.name); err != nil {
		return fail("remove directory", err)
	}
	if err := syncAdmission(a.parent.dir, a.name, "sync root after removing directory"); err != nil {
		return fail("sync root after removing directory", err)
	}

	retained, err := a.lease.Stat()
	if err != nil {
		return fail("stat retained lease", err)
	}
	stat, ok := retained.Sys().(*syscall.Stat_t)
	if !ok || !os.SameFile(a.leaseID, retained) || retained.Mode() != 0400 ||
		stat.Uid != uint32(os.Geteuid()) || stat.Gid != uint32(os.Getegid()) || stat.Nlink != 1 {
		return fail("verify retained lease", errors.New("remaining admission lease identity changed"))
	}
	named, err := a.parent.root.Lstat(a.name + admissionLeaseSuffix)
	if err != nil || !sameLeaseInfo(retained, named) {
		return fail("verify lease name", errors.Join(errors.New("remaining admission lease name changed"), err))
	}
	if err := a.parent.root.Remove(a.name + admissionLeaseSuffix); err != nil {
		return fail("unlink lease", err)
	}
	if err := syncAdmission(a.parent.dir, a.name, "sync root after unlinking lease"); err != nil {
		return fail("sync root after unlinking lease", err)
	}
	return nil
}

func (a *admissionStaging) close() (err error) {

	fail := func(op string, err error) error {
		if err == nil {
			return nil
		}
		return stageOpError(a.name, op, err)
	}
	err = fail("close receiver lease", a.lease.Close())
	defer func() {
		err = errors.Join(err, fail("close descriptors", errors.Join(a.dir.Close(), a.parent.close())))
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if lockErr := a.parent.lock(ctx); lockErr != nil {
		return errors.Join(err, fail("lock namespace for cleanup", lockErr))
	}
	defer func() { err = errors.Join(err, fail("unlock namespace", a.parent.unlock())) }()
	owned, openErr := a.parent.openOwned(a.name)
	if openErr != nil {
		return errors.Join(err, fail("inspect cleanup custody", openErr))
	}
	if owned == nil {
		return errors.Join(err, fail("inspect cleanup custody", errors.New("admission stage lacks exclusive cleanup custody")))
	}
	defer func() {
		err = errors.Join(err, fail("close custody descriptors", errors.Join(owned.dir.Close(), owned.lease.Close())))
	}()
	if !os.SameFile(a.identity, owned.identity) || !sameLeaseInfo(a.leaseID, owned.leaseID) {
		return errors.Join(err, fail("verify cleanup custody", errors.New("admission stage replaced before cleanup")))
	}
	return errors.Join(err, owned.remove())
}

const (
	admissionOPath = 0x200000
	procSuperMagic = 0x9fa0
)

// Check tools can leave unreadable or read-only directories. This runs only
// for a stage that passed the full dual-link custody proof, whose own
// directory is proven 0700. A listed child directory is first checked against
// the depth bound, then opened O_PATH and no-follow (openAdmissionChild), and
// fstat of that retained descriptor must prove it the listed entry, the same
// file; a mismatch, or a non-directory, is a plain refusal. Only then is it
// classified, from that fstat and before any chmod: one not owned by the
// effective UID is a foreign directory, one on another device a device
// change. The listing alone classifies nothing. Only a directory owned by the
// effective UID on the stage device is made 0700 and reopened for reading,
// both through its /proc/self/fd magic link, which names exactly that inode;
// no pathname that could be replaced is chmodded or opened, and the reopened
// descriptor must be the same file. A foreign directory is never chmodded,
// read or entered: its O_PATH descriptor allows none of that. Every
// non-directory, owned or foreign, a symlink included, is only unlinked by
// name through its retained parent descriptor: no link is followed and no
// target changes. A mount of the same device is not detected. Each directory
// is synced once its listed entries are gone (the stage directory keeps its
// owner link), after admissionRecoverySyncHook is consulted. Every error
// names the stage and the operation, and stops cleanup.
//
// Only a failure that shows the payload cannot be reclaimed by this user is a
// payload failure (stagePayloadError, cleanup debt in an older stage): the
// structural refusals, a foreign-owned child directory (classified as above),
// nesting deeper than 256, more than maxStageEntries entries and a child on
// another device; and a system call on a payload entry (the open of a child,
// its chmod and its reopen through /proc/self/fd, the unlink of a
// non-directory, the removal of an emptied child directory) that failed with
// an errno payloadAccessRefused accepts: EACCES, EPERM or EBUSY. Everything
// else is a plain error that refuses: any other errno, a child that is not
// the listed entry when opened or not the verified directory when reopened,
// and a failed stat, read, procfs check, close or sync.
func removeAdmissionContents(stage, name string, dir *os.File, device uint64, depth int, remaining *int) error {
	fail := func(op, entry string, err error) error {
		return stageOpError(stage, fmt.Sprintf("%s %q", op, entry), err)
	}
	payload := func(reason stageDebtReason, op, entry string, err error) error {
		return &stagePayloadError{reason: reason, err: fail(op, entry, err)}
	}

	denied := func(reason stageDebtReason, op, entry string, err error) error {
		if payloadAccessRefused(err) {
			return payload(reason, op, entry, err)
		}
		return fail(op, entry, err)
	}
	info, err := dir.Stat()
	if err != nil {
		return fail("stat directory", name, err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || !ownedInfo(info, false) || uint64(stat.Dev) != device {
		return fail("verify directory", name, errors.New("owned same-device admission directory required for cleanup"))
	}
	entries, err := dir.Readdir(*remaining + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return fail("read directory", name, err)
	}
	if len(entries) > *remaining {
		return payload(stageDebtEntryBound, "read directory", name, errors.New("admission stage exceeds its cleanup entry bound"))
	}
	*remaining -= len(entries)
	for _, entry := range entries {
		if depth == 0 && entry.Name() == admissionOwnerName {
			continue
		}
		if !entry.IsDir() {
			if err := sysport.Unlinkat(int(dir.Fd()), entry.Name()); err != nil {
				return denied(stageDebtUnlinkRefused, "unlink", entry.Name(), err)
			}
			continue
		}
		if depth >= 256 {
			return payload(stageDebtDepthBound, "descend into child", entry.Name(), errors.New("admission stage exceeds its cleanup depth bound"))
		}
		child, err := openAdmissionChild(stage, dir, entry, device)
		if err != nil {
			return err
		}
		err = removeAdmissionContents(stage, entry.Name(), child, device, depth+1, remaining)
		if closeErr := child.Close(); closeErr != nil {
			err = errors.Join(err, fail("close child", entry.Name(), closeErr))
		}
		if err != nil {
			return err
		}
		if err := removeAdmissionDirectoryAt(dir, entry.Name()); err != nil {
			return denied(stageDebtUnlinkRefused, "remove directory", entry.Name(), err)
		}
	}
	if err := syncAdmission(dir, stage, fmt.Sprintf("sync directory %q", name)); err != nil {
		return fail("sync directory", name, err)
	}
	return nil
}

// openAdmissionChild restores access to one listed child directory and opens
// it for reading, as removeAdmissionContents describes. It is the one place a
// foreign directory is classified: only once the child is held through a
// no-follow O_PATH descriptor whose fstat proves it the listed entry (a
// mismatch, or a non-directory, is a plain refusal), and before any chmod, so
// a foreign directory is never chmodded or read. A foreign child, a child on
// another device, and an open, chmod or reopen that failed with EACCES, EPERM
// or EBUSY are payload failures. Any other errno, a child that is not the
// listed entry or, reopened, not the verified directory, a failed fstat, a
// missing procfs and a failed close are not.
func openAdmissionChild(stage string, parent *os.File, entry os.FileInfo, device uint64) (child *os.File, err error) {
	fail := func(op string, err error) error {
		return stageOpError(stage, fmt.Sprintf("%s %q", op, entry.Name()), err)
	}
	payload := func(reason stageDebtReason, op string, err error) error {
		return &stagePayloadError{reason: reason, err: fail(op, err)}
	}

	denied := func(op string, err error) error {
		if payloadAccessRefused(err) {
			return payload(stageDebtEntryUnopenable, op, err)
		}
		return fail(op, err)
	}
	held, err := openAdmissionAt(parent, entry.Name(), admissionOPath|syscall.O_DIRECTORY)
	if err != nil {
		return nil, denied("open child", err)
	}
	defer func() {
		if closeErr := held.Close(); closeErr != nil {
			err = errors.Join(err, fail("close child path descriptor", closeErr))
			if child != nil {
				err = errors.Join(err, child.Close())
				child = nil
			}
		}
	}()
	info, err := held.Stat()
	if err != nil {
		return nil, fail("stat child", err)
	}
	if !os.SameFile(entry, info) {
		return nil, fail("verify child", errors.New("admission child directory changed before cleanup"))
	}
	required := errors.New("owned same-device admission directory required for cleanup")
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() {
		return nil, fail("verify child", required)
	}
	if !ownedInfo(info, false) {
		return nil, payload(stageDebtForeignDirectory, "verify child", required)
	}
	if uint64(stat.Dev) != device {
		return nil, payload(stageDebtDeviceChange, "verify child", required)
	}
	magic, err := procSelfFD(held)
	if err != nil {
		return nil, fail("restore access to child", err)
	}
	if err := syscall.Chmod(magic, 0700); err != nil {
		return nil, denied("restore access to child", err)
	}
	fd, err := syscall.Open(magic, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, denied("reopen child", err)
	}
	child = os.NewFile(uintptr(fd), entry.Name())
	opened, err := child.Stat()
	if err != nil {
		return nil, errors.Join(fail("verify reopened child", err), child.Close())
	}
	if !opened.IsDir() || !os.SameFile(info, opened) {
		mismatch := errors.New("reopened admission child is not the verified directory")
		return nil, errors.Join(fail("verify reopened child", mismatch), child.Close())
	}
	return child, nil
}

// procSelfFD names the inode behind a descriptor through procfs. The magic
// link resolves to the open file itself, not by a pathname lookup, so it
// cannot be redirected by a rename or symlink.
func procSelfFD(file *os.File) (string, error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs("/proc/self/fd", &fs); err != nil {
		return "", fmt.Errorf("procfs required at /proc: %w", err)
	}
	if fs.Type != procSuperMagic {
		return "", errors.New("procfs required at /proc")
	}
	return "/proc/self/fd/" + strconv.Itoa(int(file.Fd())), nil
}

func removeAdmissionDirectoryAt(parent *os.File, name string) error {
	path, err := procSelfFD(parent)
	if err != nil {
		return err
	}

	return syscall.Rmdir(path + "/" + name)
}
