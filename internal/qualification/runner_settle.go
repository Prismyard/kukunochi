package qualification

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/state"
)

type runnerRequestLock struct {
	path     string
	root     *os.Root
	rootInfo os.FileInfo
	file     *os.File
	info     os.FileInfo
	sha      string
}

func requestIdentity(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Mode() != 0444 || b.Mode() != 0444 || a.Size() != b.Size() || !a.ModTime().Equal(b.ModTime()) {
		return false
	}
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return xok && yok && x.Uid == uint32(os.Geteuid()) && y.Uid == x.Uid && y.Gid == x.Gid && x.Nlink == 1 && y.Nlink == 1 && x.Ctim == y.Ctim
}

func lockRunnerRequest(path, sha string) (*runnerRequestLock, error) {
	root, rootInfo, err := openArtifactDirectory(path)
	if err != nil {
		return nil, err
	}
	l := &runnerRequestLock{path: path, root: root, rootInfo: rootInfo, sha: sha}
	fail := func() (*runnerRequestLock, error) {
		_ = l.Close()
		return nil, leaseError("request lock identity or contention")
	}
	l.info, err = root.Lstat(leaseName("request", sha))
	if err != nil || !requestIdentity(l.info, l.info) {
		return fail()
	}
	l.file, err = root.OpenFile(leaseName("request", sha), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fail()
	}
	if err = syscall.Flock(int(l.file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fail()
	}
	if err = l.Recheck(); err != nil {
		return fail()
	}
	return l, nil
}

func (l *runnerRequestLock) Recheck() error {
	if l == nil || l.root == nil || l.file == nil {
		return leaseError("request lock unavailable")
	}
	root, info, err := openArtifactDirectory(l.path)
	if err != nil {
		return err
	}
	_ = root.Close()
	openedRoot, rootErr := l.root.Stat(".")
	opened, fileErr := l.file.Stat()
	named, nameErr := l.root.Lstat(leaseName("request", l.sha))
	if rootErr != nil || fileErr != nil || nameErr != nil || !os.SameFile(l.rootInfo, info) || !os.SameFile(l.rootInfo, openedRoot) || !requestIdentity(l.info, opened) || !requestIdentity(opened, named) {
		return leaseError("request lock identity changed")
	}
	if err := laneFlockState(l.file, "WRITE"); err != nil {
		return err
	}
	raw, err := io.ReadAll(io.NewSectionReader(l.file, 0, MaxBytes+1))
	if err != nil || len(raw) > MaxBytes || runnerDigest(raw) != l.sha {
		return leaseError("locked request digest")
	}
	return nil
}

func (l *runnerRequestLock) Close() error {
	if l == nil {
		return nil
	}
	var errs []error
	if l.file != nil {
		errs = append(errs, l.file.Close())
		l.file = nil
	}
	if l.root != nil {
		errs = append(errs, l.root.Close())
		l.root = nil
	}
	return errors.Join(errs...)
}

const OrphanSettlement = "settle-orphan-lease"

func validOrphanSettlement(e RunnerLeaseCleanup) bool {
	return e.SettledBy == OrphanSettlement && e.NodeAuthenticated && e.UnitLoadState == "not-found" && e.UnitActiveState == "inactive" && e.ReceivedAbsent &&
		!e.MkdirAttempted && !e.ReceivedCreated && !e.RunAttempted && !e.UnitStopped && !e.ReceivedRemoved
}

func SettleOrphanRunnerLease(directory, requestSHA, intentSHA, host string, node NodeBinding, receivedRoot string, observe func(RunnerLeaseIntent) (RunnerLeaseCleanup, error)) (RunnerLeaseRef, error) {
	if !runnerHex(requestSHA, 64) || !runnerHex(intentSHA, 64) || observe == nil {
		return RunnerLeaseRef{}, leaseError("settlement arguments")
	}
	s, err := state.OpenExistingWriter(directory, nil)
	if err != nil {
		return RunnerLeaseRef{}, err
	}
	defer s.Close()
	lock, err := lockRunnerRequest(directory, requestSHA)
	if err != nil {
		return RunnerLeaseRef{}, err
	}
	defer lock.Close()
	joined, err := ReadRunnerLease(directory, requestSHA)
	if err != nil {
		return RunnerLeaseRef{}, err
	}
	if joined.Terminal != nil || joined.Ref.IntentSHA256 != intentSHA || joined.Request.Daily != nil || joined.Request.LaneUnit ||
		joined.Intent.Host != host || joined.Intent.Node != node || joined.Intent.ReceivedPath != filepath.Join(receivedRoot, joined.Intent.LeaseID) ||
		joined.Intent.UnitID != RunnerUnitID(joined.Intent.LeaseID, false) {
		return RunnerLeaseRef{}, leaseError("settlement requires exact open ordinary local lease")
	}

	names, err := s.List("evidence-")
	if err != nil {
		return RunnerLeaseRef{}, err
	}
	for _, name := range names {
		sha := strings.TrimSuffix(strings.TrimPrefix(name, "evidence-"), ".json")
		raw, readErr := s.Read(name, MaxBytes)
		var e RunnerLeaseCleanup
		if readErr != nil || !runnerHex(sha, 64) || name != leaseName("evidence", sha) || runnerDigest(raw) != sha || decodeLease(raw, &e) != nil {
			return RunnerLeaseRef{}, leaseError("unvalidated cleanup evidence")
		}
		if e.RequestSHA256 == requestSHA {
			return RunnerLeaseRef{}, leaseError("interrupted cleanup evidence already exists")
		}
	}
	w := &RunnerLeaseWriter{store: s, lease: joined, requestLock: lock}
	var evidence RunnerLeaseCleanup
	for range 2 {
		if err = w.Recheck(); err != nil {
			return RunnerLeaseRef{}, err
		}
		evidence, err = observe(joined.Intent)
		if err != nil {
			return RunnerLeaseRef{}, err
		}
		if !validOrphanSettlement(evidence) {
			return RunnerLeaseRef{}, leaseError("orphan is not authenticated and absent")
		}
	}
	return w.Finish("CANCELLED", evidence)
}

