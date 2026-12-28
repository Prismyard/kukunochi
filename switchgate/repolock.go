package switchgate

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

// openPhysicalDirectory follows no link in the repository path and creates none.
func openPhysicalDirectory(path string) (*os.File, error) {
	if !cleanAbsolute(path) {
		return nil, errors.New("physical absolute directory required")
	}
	current, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		fd, openErr := sysport.Openat(int(current.Fd()), part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		closeErr := current.Close()
		if openErr != nil || closeErr != nil {
			if openErr == nil {
				_ = syscall.Close(fd)
			}
			return nil, errors.Join(openErr, closeErr)
		}
		current = os.NewFile(uintptr(fd), part)
	}
	return current, nil
}

func repositoryDirectory(root *os.File) (*os.File, error) {
	name := ".git"
	info, err := namedStat(root, ".jj")
	if err == nil {
		if !info.IsDir() {
			return nil, errors.New("JJ control directory is not physical")
		}
		jjFD, err := sysport.Openat(int(root.Fd()), ".jj", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		jj := os.NewFile(uintptr(jjFD), ".jj")
		fd, openErr := sysport.Openat(int(jj.Fd()), "repo", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		closeErr := jj.Close()
		if openErr != nil || closeErr != nil {
			if openErr == nil {
				_ = syscall.Close(fd)
			}
			return nil, errors.Join(openErr, closeErr)
		}
		return os.NewFile(uintptr(fd), ".jj/repo"), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	fd, err := sysport.Openat(int(root.Fd()), name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

type repositoryLease struct {
	mu                       sync.Mutex
	rootPath                 string
	root, repository         *os.File
	rootInfo, repositoryInfo os.FileInfo
	released                 bool
	route                    *routeAdmission
}

// HoldRepository takes the innermost cooperative repository flock. It creates
// no lock file. It never by itself admits a route.
func HoldRepository(ctx context.Context, root string) (Held, error) {
	if ctx == nil {
		return nil, refused("STONES_REPOSITORY_BUSY", "context is required", "retry with a bounded context")
	}
	dir, err := openPhysicalDirectory(root)
	if err != nil {
		return nil, refused("STONES_SWITCH_CHANGED", "repository root is not physical", "verify the repository path")
	}
	repo, err := repositoryDirectory(dir)
	if err != nil {
		_ = dir.Close()
		return nil, refused("STONES_SWITCH_CHANGED", "repository directory is unavailable", "verify the repository path")
	}
	rootInfo, rootErr := dir.Stat()
	repoInfo, repoErr := repo.Stat()
	if rootErr != nil || repoErr != nil {
		_ = repo.Close()
		_ = dir.Close()
		return nil, refused("STONES_SWITCH_CHANGED", "repository identity is unavailable", "verify the repository path")
	}
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		if err := wait.Err(); err != nil {
			_ = repo.Close()
			_ = dir.Close()
			return nil, &Refusal{Code: "STONES_REPOSITORY_BUSY", Reason: err.Error(), Fix: "retry after the current repository operation finishes", cause: err}
		}
		err := syscall.Flock(int(repo.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if err == syscall.EINTR {
			continue
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			_ = repo.Close()
			_ = dir.Close()
			return nil, refused("STONES_REPOSITORY_BUSY", "repository flock failed", "verify the repository filesystem")
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-wait.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	lease := &repositoryLease{rootPath: root, root: dir, repository: repo, rootInfo: rootInfo, repositoryInfo: repoInfo}
	if err := lease.recheckRoot(); err != nil {
		_ = lease.Release()
		return nil, err
	}
	return lease, nil
}

func (l *repositoryLease) recheckRoot() error {
	fail := func() error {
		return refused("STONES_SWITCH_CHANGED", "repository directory identity changed", "restart admission without moving a ref")
	}
	if l.released {
		return fail()
	}
	root, err := openPhysicalDirectory(l.rootPath)
	if err != nil {
		return fail()
	}
	defer root.Close()
	namedRoot, rootErr := root.Stat()
	retainedRoot, heldRootErr := l.root.Stat()
	repo, repoErr := repositoryDirectory(root)
	if rootErr != nil || heldRootErr != nil || repoErr != nil {
		return fail()
	}
	defer repo.Close()
	namedRepo, namedErr := repo.Stat()
	retainedRepo, heldErr := l.repository.Stat()
	if namedErr != nil || heldErr != nil || !os.SameFile(l.rootInfo, namedRoot) ||
		!os.SameFile(l.rootInfo, retainedRoot) || !os.SameFile(l.repositoryInfo, namedRepo) ||
		!os.SameFile(l.repositoryInfo, retainedRepo) {
		return fail()
	}
	return nil
}

// Recheck reopens the exact sources under the same locks. A raw repository
// flock, a modified prior decision or a switched request cannot gain admission.
func (l *repositoryLease) Recheck(ctx context.Context, prior Decision, request Request) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.route
	if a == nil {
		return refused("STONES_ROUTE_UNSUPPORTED", "a repository lock alone has no route binding", "admit the exact route first")
	}
	if ctx != nil && ctx.Err() != nil {
		a.valid = false
		return errors.Join(changed("request context no longer active"), ctx.Err())
	}
	if !a.valid || l.released || ctx == nil || a.request != request || a.prior != decisionDigest(prior) {
		a.valid = false
		return changed("request or decision differs from admission")
	}
	a.valid = false
	fresh, err := a.evaluate(ctx, l)
	if err != nil {
		return &Refusal{Code: "STONES_SWITCH_CHANGED", Reason: "route evidence changed or became unavailable",
			Fix: "restart admission without moving a ref", cause: err}
	}

	if request.Operation == "" && a.prior != decisionDigest(fresh) {
		return changed("route binding or line verdict changed")
	}
	a.valid = true
	return nil
}

func (l *repositoryLease) Release() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		return nil
	}
	l.released = true
	unlockErr := syscall.Flock(int(l.repository.Fd()), syscall.LOCK_UN)
	err := errors.Join(unlockErr, l.repository.Close(), l.root.Close())
	if l.route != nil {
		l.route.valid = false
		err = errors.Join(err, l.route.machine.guard.Close())
	}
	return err
}

// The machine lock is outermost. The shared Linux OFD lock is attached to
// this descriptor, not to all file descriptors opened by the same process.
// Closing this descriptor (only after the repository lock) releases it.
const (
	commitGuardName = "stones-switch.commit-guard"
	ofdSetLK        = 37
)

type machineLease struct {
	routeFiles
	guard        *os.File
	info, parent os.FileInfo
}

func invalidGuard() error {
	return refused("STONES_COMMIT_GUARD_INVALID", "machine guard custody or identity changed", switchSetupUnavailable)
}

func guardBusy(cause error) error {
	return &Refusal{Code: "STONES_COMMIT_GUARD_BUSY", Reason: "machine guard acquisition interrupted or timed out",
		Fix: "retry after the current machine operation finishes", cause: cause}
}

// The permanent guard is empty. The owner needs the write bit to take EX.
// Both kinds of reader open it read-only and lock the same byte.
func (r routeFiles) guardShape(info os.FileInfo) bool {
	if info == nil || !info.Mode().IsRegular() || info.Size() != 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == r.uid && st.Gid == r.gid && st.Mode&07777 == 0644 && st.Nlink == 1
}

// Require the held description, the permanent name and its parent to
// agree with the original no-follow walk, including after a blocking wait.
func (m *machineLease) recheck() error {
	dir, err := m.open(m.varRoot, true)
	if err != nil {
		return invalidGuard()
	}
	parent, parentErr := dir.Stat()
	named, nameErr := namedStat(dir, commitGuardName)
	held, statErr := m.guard.Stat()
	if dir.Close() != nil || parentErr != nil || !parentCustody(parent, m.uid) || !os.SameFile(m.parent, parent) ||
		nameErr != nil || statErr != nil || !m.guardShape(held) || !sameSnapshot(m.info, held) || !sameSnapshot(held, named) {
		return invalidGuard()
	}
	return nil
}

// holdMachine owns only the physical lock. New work must additionally check
// completion and disable records. A recorded finish retains its own binding.
func (r routeFiles) holdMachine(ctx context.Context) (*machineLease, error) {
	if ctx == nil {
		return nil, invalidGuard()
	}
	wait, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := wait.Err(); err != nil {
		return nil, guardBusy(err)
	}
	dir, err := r.open(r.varRoot, true)
	if err != nil {
		return nil, invalidGuard()
	}
	parent, err := dir.Stat()
	if err != nil || !parentCustody(parent, r.uid) {
		_ = dir.Close()
		return nil, invalidGuard()
	}
	info, err := namedStat(dir, commitGuardName)
	if err != nil || !r.guardShape(info) {
		_ = dir.Close()
		return nil, invalidGuard()
	}
	f, err := openedFile(dir, commitGuardName)
	if dir.Close() != nil || err != nil {
		if f != nil {
			_ = f.Close()
		}
		return nil, invalidGuard()
	}
	m := &machineLease{routeFiles: r, guard: f, info: info, parent: parent}
	if err = m.recheck(); err == nil {
		err = m.acquire(wait)
	}
	if err == nil {
		err = m.recheck()
	}
	if err == nil && wait.Err() != nil {
		err = guardBusy(wait.Err())
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return m, nil
}

func (m *machineLease) acquire(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return guardBusy(err)
		}
		region := syscall.Flock_t{Type: syscall.F_RDLCK, Whence: 0, Start: 0, Len: 1}
		switch syscall.FcntlFlock(m.guard.Fd(), ofdSetLK, &region) {
		case nil:
			return nil
		case syscall.EINTR:
			continue
		case syscall.EACCES, syscall.EAGAIN:
			select {
			case <-ctx.Done():
				return guardBusy(ctx.Err())
			case <-time.After(10 * time.Millisecond):
			}
		default:
			return invalidGuard()
		}
	}
}

type routeAdmission struct {
	machine *machineLease
	request Request
	read    RouteReader
	prior   string
	valid   bool
}

func decisionDigest(d Decision) string {
	raw, err := state.Encode(d)
	if err != nil {
		return ""
	}
	return state.Digest(raw)
}

func changed(reason string) error {
	return refused("STONES_SWITCH_CHANGED", reason, "restart admission without moving a ref")
}

// Admit opens only a fresh, projected Stones route. The caller selects a
// provider before entering this gate. Never hold this local lease over TURN,
// peer replies or any network wait. Recheck just before the bounded local
// effect and release on every exit. A committed HOLD needs the finish path.
func Admit(ctx context.Context, req Request, read RouteReader) (Decision, Held, error) {
	if req.Operation != "" {
		return Decision{}, nil, refused("STONES_FINISH_PHASE", "finish requires the recorded claim path", "use the exact decision binding")
	}
	return machineFiles().admit(ctx, req, read)
}

func machineFiles() routeFiles {
	return routeFiles{varRoot: "/var/lib/kukunochi", open: openRootOwned, lock: ReadLock}
}

func (r routeFiles) admit(ctx context.Context, req Request, read RouteReader) (Decision, Held, error) {
	if req.Route == RouteReplica && req.Effect == EffectProtectedMove && req.Replica == (ReplicaIntent{}) {
		return Decision{}, nil, claimMismatch()
	}
	l, err := r.openRoute(ctx, req, read)
	if err != nil {
		return Decision{}, nil, err
	}
	d, err := l.route.evaluate(ctx, l)
	if err != nil {
		return Decision{}, nil, errors.Join(err, l.Release())
	}
	l.route.prior = decisionDigest(d)
	if l.route.prior == "" {
		return Decision{}, nil, errors.Join(changed("decision cannot be bound"), l.Release())
	}
	l.route.valid = true
	return d, l, nil
}

func (r routeFiles) openRoute(ctx context.Context, req Request, read RouteReader) (*repositoryLease, error) {
	if ctx == nil {
		return nil, changed("active context required")
	}
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(changed("active context required"), err)
	}
	if read == nil || req.Route != RouteContent && req.Route != RouteReplica ||
		(req.Effect != EffectProtectedMove && !req.replicaRead()) || !validLineID(req.Line) || req.Hold != "" {
		return nil, refused("STONES_ROUTE_UNSUPPORTED", "Stones route or verifier missing", "use a supported route with a local verifier")
	}
	p := req.Profile
	mode := p.configuration.NetworkRequest()
	if mode == "off" {
		return nil, refused("STONES_OFF", "profile does not request Stones", "use the local route")
	}
	if mode != "nats" && mode != "auto" || p.configuration.View().Mode() != settings.LandingProjected {
		return nil, refused("STONES_ROUTE_UNSUPPORTED", "profile does not select a projected Stones route", "use a matching projected profile")
	}
	if p.reference.Path == "" || p.reference.SHA256 != p.configuration.Digest() {
		return nil, refused("STONES_PROFILE_SOURCE_INVALID", "immutable profile reference required", "load the exact referenced settings")
	}
	if req.Operation != "" || req.Claim != (DecisionFacts{}) {
		if err := checkClaimRequest(req); err != nil {
			return nil, err
		}
	}
	if err := checkReplicaIntent(req); err != nil {
		return nil, err
	}

	if _, _, err := r.lock(); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, refused("STONES_SWITCH_OFF", "SWITCH_ABSENT", switchSetupUnavailable)
		}
		return nil, err
	}
	m, err := r.holdMachine(ctx)
	if err != nil {
		return nil, err
	}
	h, err := HoldRepository(ctx, p.facts().RepositoryRoot)
	if err != nil {
		return nil, errors.Join(err, m.guard.Close())
	}
	l := h.(*repositoryLease)
	l.route = &routeAdmission{machine: m, request: req, read: read}
	return l, nil
}

// The same local profile, switch, guard inode, project identity and barriers
// must bracket the reader and the authenticated wake check. Always obtain the
// project from the physical switch before allowing any project-state reads.
func (a *routeAdmission) physical(ctx context.Context, l *repositoryLease, starting bool) (Inputs, error) {
	if ctx.Err() != nil || l.recheckRoot() != nil {
		return Inputs{}, errors.Join(changed("repository or context changed"), ctx.Err())
	}
	if err := a.machine.recheck(); err != nil {
		return Inputs{}, err
	}
	p := a.request.Profile
	fresh, err := settings.Load(p.reference)
	if err != nil || fresh != p.configuration {
		return Inputs{}, changed("immutable profile changed or became unreadable")
	}
	lock, digest, err := a.machine.lock()
	if err != nil {
		return Inputs{}, changed("switch became unreadable")
	}
	id, err := CaptureIdentity(l.rootPath)
	if err != nil {
		return Inputs{}, invalid("REPOSITORY_REPLACED")
	}
	if pin := fresh.View().RepositoryIdentity; pin != nil {
		raw, err := state.Encode(pin)
		if err != nil || state.Digest(raw) != id.SHA256 {
			return Inputs{}, invalid("REPOSITORY_REPLACED")
		}
	}
	in := Inputs{Settings: p.facts(), RequestMode: "nats", LockStat: StatResult{State: "OK"},
		Lock: &lock, LockSHA256: digest, Identity: &id}
	row, fault := matchingRow(in, &lock)
	if fault != "" {
		return Inputs{}, invalid(fault)
	}
	if row == nil || row.State != "admitted" || row.OwnerUID != uint32(os.Geteuid()) {
		return Inputs{}, refused("STONES_SWITCH_OFF", "PROJECT_NOT_ADMITTED", switchSetupUnavailable)
	}
	if starting {
		if err := a.machine.checkBarriers(lock.Generation, digest, id.SHA256); err != nil {
			return Inputs{}, err
		}
	}
	if err := a.machine.recheck(); err != nil {
		return Inputs{}, err
	}
	in.Row = row
	return in, nil
}

func (a *routeAdmission) evaluate(ctx context.Context, l *repositoryLease) (Decision, error) {
	in, err := a.physical(ctx, l, a.request.Operation == "")
	if err != nil {
		return Decision{}, err
	}

	physical := a.request
	if physical.replicaRead() && physical.Claim == (DecisionFacts{}) {
		visible, err := ReadDecision(*in.Row, physical.Line)
		if err != nil {
			return Decision{}, err
		}
		if visible != nil {
			physical.Claim = *visible
		}
	} else if err := checkPhysicalClaim(*in.Row, physical); err != nil {
		return Decision{}, err
	}
	facts, err := a.read(ctx, a.request, *in.Row)
	if err != nil {
		return Decision{}, err
	}
	in.Chain, in.PointerSHA256, in.Enrollment, in.Census = facts.Chain, facts.PointerSHA256, facts.Enrollment, facts.Census
	in.Decisions, in.Wakes, in.Build = facts.Decisions, facts.Wakes, facts.Build
	in.ProviderPin = PinResult{State: "ENOENT"}
	if (in.Lock.Enabled == "on" || a.request.Operation != "") && in.Lock.ProviderTool != nil {
		in.ProviderPin = a.machine.providerPin(ctx, *in.Lock.ProviderTool)
	}
	var d Decision
	if a.request.Operation != "" {
		d, err = resolveRecorded(in, a.request)
	} else {
		d, err = resolveRoute(in, physical)
		if err == nil && !a.request.replicaRead() {
			err = a.checkWake(ctx, d.Bind, facts)
		}
	}
	if err != nil {
		return Decision{}, err
	}
	if intent := a.request.Replica; intent != (ReplicaIntent{}) {
		if facts.VerifyReplica == nil {
			return Decision{}, claimMismatch()
		}
		if err := facts.VerifyReplica(ctx, a.request, intent); err != nil {
			return Decision{}, errors.Join(claimMismatch(), err)
		}
	}
	if in.Lock.ProviderTool == nil || a.machine.providerPin(ctx, *in.Lock.ProviderTool).State != "OK" {
		return Decision{}, changed("provider pin changed during admission")
	}
	last, err := a.physical(ctx, l, a.request.Operation == "")
	if err != nil {
		return Decision{}, err
	}
	if last.LockSHA256 != in.LockSHA256 || *last.Identity != *in.Identity || ctx.Err() != nil {
		return Decision{}, errors.Join(changed("switch, repository or context changed during admission"), ctx.Err())
	}
	if err := checkPhysicalClaim(*last.Row, physical); err != nil {
		return Decision{}, err
	}
	return d, nil
}

func (a *routeAdmission) checkWake(ctx context.Context, binding Binding, facts RouteFacts) error {
	if facts.CurrentWake == nil {
		return wakeRefusal("UNKNOWN")
	}
	wake, err := facts.CurrentWake(ctx, a.request, binding)
	if err != nil || wake.LineID != a.request.Line || wake.SwitchGeneration != binding.SwitchGeneration {
		return errors.Join(wakeRefusal("UNKNOWN"), err)
	}

	if wake.State != "CURRENT" && !(a.request.catchUp() && wake.State == "OUT_OF_SYNC") {
		return wakeRefusal(wake.State)
	}
	return nil
}
