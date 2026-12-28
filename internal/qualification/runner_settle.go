package qualification

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

// The immutable request inode is the cooperative sender/settler exclusion.
// Settlement holds an exclusive lock. Census and disposition readers also
// briefly probe exclusive access. None of these opens reserves a replay.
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
	return xok && yok && x.Uid == uint32(os.Geteuid()) && y.Uid == x.Uid && y.Gid == x.Gid && x.Nlink == 1 && y.Nlink == 1 && sysport.Ctim(x) == sysport.Ctim(y)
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

// False historical cleanup flags mean "not asserted by the settler", not "never happened".
func validOrphanSettlement(e RunnerLeaseCleanup) bool {
	return e.SettledBy == OrphanSettlement && e.NodeAuthenticated && e.UnitLoadState == "not-found" && e.UnitActiveState == "inactive" && e.ReceivedAbsent &&
		!e.MkdirAttempted && !e.ReceivedCreated && !e.RunAttempted && !e.UnitStopped && !e.ReceivedRemoved
}

// SettleOrphanRunnerLease closes only an existing ordinary local lease. The
// trusted caller holds the node/reprofile fences and supplies fresh physical
// path and authenticated unit observations. Both samples must prove absence;
// no historical transport effect is inferred from the interrupted prefix.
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

// External runner-lease disposition sidecars.
//
// This surface decodes and strictly validates immutable external disposition
// records stored in a sibling root outside trunk-guard, runner-leases, nightly,
// guard-switch, and trunk-generations. Validation leaves the files untouched
// but briefly contends for each request flock. It cannot change H1 status,
// retention apply eligibility, original cleanup bytes, open liveness, capacity,
// acquisition, or live crossings.
const (
	RunnerLeaseDispositionSchema   = "bifrost.guard-runner-lease-disposition.v1"
	RunnerLeaseDispositionDir      = "runner-lease-dispositions"
	RunnerLeaseDispositionVersion  = "v1"
	RunnerLeaseDispositionMaxBytes = 64 << 10

	RunnerLeaseNamespaceOrdinary = "runner-leases"
	RunnerLeaseNamespaceNightly  = "nightly/runner-leases"

	RunnerLeaseAnchorClosedRetained = "CLOSED_RETAINED"
	RunnerLeaseAnchorOpenIntent     = "OPEN_INTENT"
	RunnerLeaseAnchorRequestOnly    = "REQUEST_ONLY"

	RunnerLeaseDispositionClosedRetainedAdjudicated = "CLOSED_RETAINED_ADJUDICATED"
	RunnerLeaseDispositionOpenRequiresLiveCheck     = "OPEN_REQUIRES_LIVE_CHECK"

	RunnerLeaseLivenessClosedRetained = "CLOSED_RETAINED"
	RunnerLeaseLivenessOpenUnverified = "OPEN_UNVERIFIED"

	RunnerLeaseApprovalKeeper = "KEEPER"
	RunnerLeaseApprovalHouse  = "HOUSE"

	maxRunnerLeaseDispositionFiles = 4096
	maxRunnerLeaseDispositionTotal = 16 << 20
)

var ErrRunnerLeaseDisposition = errors.New("qualification runner lease disposition refused")

func dispositionError(detail string) error {
	return fmt.Errorf("%w: %s", ErrRunnerLeaseDisposition, detail)
}

// RunnerLeaseDispositionKey uniquely identifies one runner lease across the
// two fixed guard namespaces (ordinary runner-leases and nightly/runner-leases).
type RunnerLeaseDispositionKey struct {
	Namespace     string
	RequestSHA256 string
}

// RunnerLeaseDispositionAnchor pins the exact original immutable bytes and
// identity of the target runner lease. Any drift, later intent/terminal, or
// conflicting evidence voids the disposition.
type RunnerLeaseDispositionAnchor struct {
	Kind               string `json:"kind"`
	RequestSHA256      string `json:"request_sha256"`
	IntentSHA256       string `json:"intent_sha256,omitempty"`
	TerminalSHA256     string `json:"terminal_sha256,omitempty"`
	EvidenceSHA256     string `json:"evidence_sha256,omitempty"`
	Outcome            string `json:"outcome,omitempty"`
	Cleanup            string `json:"cleanup,omitempty"`
	LeaseID            string `json:"lease_id,omitempty"`
	UnitID             string `json:"unit_id,omitempty"`
	ReceivedPath       string `json:"received_path,omitempty"`
	ReceivedSHA256     string `json:"received_sha256,omitempty"`
	CargoCleanupSHA256 string `json:"cargo_cleanup_sha256,omitempty"`
}

// RunnerLeaseDispositionApproval binds the recorded governance decision for
// this external disposition without elevating the sidecar itself into live
// crossing authority.
type RunnerLeaseDispositionApproval struct {
	Class      string `json:"class"`
	Actor      string `json:"actor"`
	Reference  string `json:"reference"`
	ApprovedAt string `json:"approved_at"`
}

// RunnerLeaseDispositionCustody explicitly preserves original lease bytes,
// closed cleanup=RETAINED status, open liveness status, and retention APPLY HOLD.
type RunnerLeaseDispositionCustody struct {
	OriginalBytesPinned      bool   `json:"original_bytes_pinned"`
	OriginalCleanup          string `json:"original_cleanup"`
	LivenessState            string `json:"liveness_state"`
	RetentionApplyHold       bool   `json:"retention_apply_hold"`
	RequiresFreshObservation bool   `json:"requires_fresh_observation"`
}

// RunnerLeaseDisposition is an immutable, non-authoritative external sidecar
// binding one runner lease in ordinary or nightly custody to its exact original
// state anchor and approval provenance.
type RunnerLeaseDisposition struct {
	Schema        string                         `json:"schema"`
	Authority     bool                           `json:"authority"`
	Namespace     string                         `json:"namespace"`
	RequestSHA256 string                         `json:"request_sha256"`
	Disposition   string                         `json:"disposition"`
	Original      RunnerLeaseDispositionAnchor   `json:"original"`
	Custody       RunnerLeaseDispositionCustody  `json:"custody"`
	Approval      RunnerLeaseDispositionApproval `json:"approval"`
	ObservedAt    string                         `json:"observed_at"`
}

// RunnerLeaseDispositionInput supplies the guard state root and sibling
// disposition root to ValidateRunnerLeaseDispositions. When Files is nil, the
// validator reads and custody-checks DispositionRoot directly; when Files is
// non-nil, the caller supplies custody-sampled raw file bytes keyed by basename.
// Now bounds every disposition in this batch. An empty batch needs no clock.
type RunnerLeaseDispositionInput struct {
	Now             time.Time
	StateRoot       string
	DispositionRoot string
	Files           map[string][]byte
}

// RunnerLeaseDispositionValidation is the read-only result of validating all
// external runner-lease dispositions. In this decoder/custody-only cut,
// ChangesH1Status and ChangesRetentionApply are always false.
type RunnerLeaseDispositionValidation struct {
	Validated                  map[RunnerLeaseDispositionKey]RunnerLeaseDisposition
	ClosedRetainedCount        int
	OpenRequiresLiveCheckCount int
	ChangesH1Status            bool
	ChangesRetentionApply      bool
	subjects                   map[RunnerLeaseDispositionKey]RunnerLeaseSubject
}

// RunnerLeaseDispositionRoot constructs the versioned sibling disposition root
// beneath a shared state base directory (strictly outside trunk-guard,
// runner-leases, nightly, guard-switch, and trunk-generations).
func RunnerLeaseDispositionRoot(stateBase string) string {
	return filepath.Join(stateBase, RunnerLeaseDispositionDir, RunnerLeaseDispositionVersion)
}

// RunnerLeaseDispositionName returns the exact canonical filename for one
// disposition sidecar bound to its namespace and request digest.
func RunnerLeaseDispositionName(namespace, requestSHA string) (string, error) {
	if !runnerHex(requestSHA, 64) {
		return "", dispositionError("invalid request digest")
	}
	switch namespace {
	case RunnerLeaseNamespaceOrdinary:
		return "ordinary-" + requestSHA + ".json", nil
	case RunnerLeaseNamespaceNightly:
		return "nightly-" + requestSHA + ".json", nil
	default:
		return "", dispositionError("unknown runner lease namespace")
	}
}

func checkNoSymlinkPath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || strings.IndexByte(path, 0) >= 0 {
		return dispositionError("path must be a clean absolute path")
	}
	parts := strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator))
	cur := string(filepath.Separator)
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return dispositionError("path contains invalid component")
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return dispositionError("path custody unreadable")
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return dispositionError("symlink component refused")
		}
	}
	return nil
}

func pathsOverlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+string(filepath.Separator)) || strings.HasPrefix(b, a+string(filepath.Separator))
}

// ValidateRunnerLeaseDispositionRoot verifies that dispositionRoot is a clean,
// symlink-free absolute path strictly outside stateRoot, trunk-guard,
// runner-leases, nightly, guard-switch, and trunk-generations.
func ValidateRunnerLeaseDispositionRoot(dispositionRoot, stateRoot string) error {
	if err := checkNoSymlinkPath(stateRoot); err != nil {
		return err
	}
	if err := checkNoSymlinkPath(dispositionRoot); err != nil {
		return err
	}
	for _, part := range strings.Split(strings.TrimPrefix(dispositionRoot, string(filepath.Separator)), string(filepath.Separator)) {
		if oneOf(part, "trunk-guard", "runner-leases", "nightly", "guard-switch", "trunk-generations") {
			return dispositionError("disposition root must stay outside guard and lease namespaces")
		}
	}
	stateBase := filepath.Dir(stateRoot)
	for _, forbidden := range []string{
		stateRoot,
		filepath.Join(stateBase, "trunk-guard"),
		filepath.Join(stateBase, "runner-leases"),
		filepath.Join(stateBase, "nightly"),
		filepath.Join(stateBase, "guard-switch"),
		filepath.Join(stateBase, "trunk-generations"),
	} {
		if pathsOverlap(dispositionRoot, forbidden) {
			return dispositionError("disposition root overlaps forbidden state subtree")
		}
	}
	return nil
}

func parseCanonicalUTC(value string) (time.Time, error) {
	if value == "" || strings.HasSuffix(value, "+00:00") || !strings.HasSuffix(value, "Z") {
		return time.Time{}, dispositionError("timestamp must be canonical UTC RFC3339Nano")
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.IsZero() || parsed.Year() < 1 || parsed.UTC().Format(time.RFC3339Nano) != value {
		return time.Time{}, dispositionError("timestamp is not canonical UTC RFC3339Nano")
	}
	return parsed.UTC(), nil
}

func validDispositionReference(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

func validLeaseID(id string) bool {
	manifest, nonce, ok := strings.Cut(id, "-")
	return ok && runnerHex(manifest, 64) && runnerHex(nonce, 32)
}

// DecodeRunnerLeaseDisposition decodes and strictly validates one canonical
// external runner-lease disposition JSON document.
func DecodeRunnerLeaseDisposition(raw []byte) (RunnerLeaseDisposition, error) {
	var d RunnerLeaseDisposition
	if len(raw) == 0 || len(raw) > RunnerLeaseDispositionMaxBytes {
		return d, dispositionError("disposition byte length out of bounds")
	}
	if err := state.Decode(raw, &d); err != nil {
		return RunnerLeaseDisposition{}, dispositionError("invalid disposition JSON")
	}
	canonical, err := state.Encode(d)
	if err != nil || !bytes.Equal(raw, canonical) {
		return RunnerLeaseDisposition{}, dispositionError("disposition JSON is not canonical")
	}
	if d.Schema != RunnerLeaseDispositionSchema || d.Authority {
		return RunnerLeaseDisposition{}, dispositionError("invalid schema or authority")
	}
	if !oneOf(d.Namespace, RunnerLeaseNamespaceOrdinary, RunnerLeaseNamespaceNightly) {
		return RunnerLeaseDisposition{}, dispositionError("invalid namespace")
	}
	if !runnerHex(d.RequestSHA256, 64) || d.Original.RequestSHA256 != d.RequestSHA256 {
		return RunnerLeaseDisposition{}, dispositionError("request digest mismatch")
	}
	observed, err := parseCanonicalUTC(d.ObservedAt)
	if err != nil {
		return RunnerLeaseDisposition{}, err
	}
	if !oneOf(d.Approval.Class, RunnerLeaseApprovalKeeper, RunnerLeaseApprovalHouse) ||
		!recordName(d.Approval.Actor) || !validDispositionReference(d.Approval.Actor) ||
		!validDispositionReference(d.Approval.Reference) {
		return RunnerLeaseDisposition{}, dispositionError("invalid approval binding")
	}
	approved, err := parseCanonicalUTC(d.Approval.ApprovedAt)
	if err != nil {
		return RunnerLeaseDisposition{}, err
	}

	if approved.After(observed) {
		return RunnerLeaseDisposition{}, dispositionError("approval follows disposition observation")
	}
	if !d.Custody.OriginalBytesPinned || !d.Custody.RetentionApplyHold {
		return RunnerLeaseDisposition{}, dispositionError("custody must pin original bytes and keep retention apply hold")
	}
	if h := d.Original.ReceivedSHA256; h != "" && (!runnerHex(h, 64) || h == strings.Repeat("0", 64) || d.Original.Kind == RunnerLeaseAnchorRequestOnly) {
		return RunnerLeaseDisposition{}, dispositionError("invalid retained path pin")
	}
	if d.Original.CargoCleanupSHA256 != "" && !runnerHex(d.Original.CargoCleanupSHA256, 64) {
		return RunnerLeaseDisposition{}, dispositionError("invalid cargo cleanup digest")
	}
	validLeaseBinding := func() bool {
		return validLeaseID(d.Original.LeaseID) &&
			validRunnerUnitID(d.Original.UnitID, d.Original.LeaseID) &&
			filepath.IsAbs(d.Original.ReceivedPath) &&
			filepath.Clean(d.Original.ReceivedPath) == d.Original.ReceivedPath &&
			len(d.Original.ReceivedPath) <= maxRunnerLeasePathBytes &&
			filepath.Base(d.Original.ReceivedPath) == d.Original.LeaseID
	}
	switch d.Original.Kind {
	case RunnerLeaseAnchorClosedRetained:
		if d.Disposition != RunnerLeaseDispositionClosedRetainedAdjudicated ||
			d.Custody.OriginalCleanup != "RETAINED" ||
			d.Custody.LivenessState != RunnerLeaseLivenessClosedRetained ||
			d.Custody.RequiresFreshObservation ||
			!runnerHex(d.Original.IntentSHA256, 64) ||
			!runnerHex(d.Original.TerminalSHA256, 64) ||
			!runnerHex(d.Original.EvidenceSHA256, 64) ||
			!oneOf(d.Original.Outcome, "FAILED", "CANCELLED") ||
			d.Original.Cleanup != "RETAINED" ||
			!validLeaseBinding() {
			return RunnerLeaseDisposition{}, dispositionError("invalid CLOSED_RETAINED disposition anchor")
		}
	case RunnerLeaseAnchorOpenIntent:
		if d.Disposition != RunnerLeaseDispositionOpenRequiresLiveCheck ||
			d.Custody.OriginalCleanup != "" ||
			d.Custody.LivenessState != RunnerLeaseLivenessOpenUnverified ||
			!d.Custody.RequiresFreshObservation ||
			!runnerHex(d.Original.IntentSHA256, 64) ||
			d.Original.TerminalSHA256 != "" || d.Original.EvidenceSHA256 != "" ||
			d.Original.Outcome != "" || d.Original.Cleanup != "" ||
			!validLeaseBinding() {
			return RunnerLeaseDisposition{}, dispositionError("invalid OPEN_INTENT disposition anchor")
		}
	case RunnerLeaseAnchorRequestOnly:
		if d.Disposition != RunnerLeaseDispositionOpenRequiresLiveCheck ||
			d.Custody.OriginalCleanup != "" ||
			d.Custody.LivenessState != RunnerLeaseLivenessOpenUnverified ||
			!d.Custody.RequiresFreshObservation ||
			d.Original.IntentSHA256 != "" || d.Original.TerminalSHA256 != "" ||
			d.Original.EvidenceSHA256 != "" || d.Original.Outcome != "" ||
			d.Original.Cleanup != "" || d.Original.LeaseID != "" ||
			d.Original.UnitID != "" || d.Original.ReceivedPath != "" ||
			d.Original.CargoCleanupSHA256 != "" {
			return RunnerLeaseDisposition{}, dispositionError("invalid REQUEST_ONLY disposition anchor")
		}
	default:
		return RunnerLeaseDisposition{}, dispositionError("unknown original anchor kind")
	}
	return d, nil
}

// ReadRunnerLeaseDispositions reads all immutable sidecar records beneath an
// optional sibling dispositionRoot under strict directory and file custody. A
// missing dispositionRoot returns an empty map and nil error.
func ReadRunnerLeaseDispositions(dispositionRoot, stateRoot string) (map[string][]byte, error) {
	if err := ValidateRunnerLeaseDispositionRoot(dispositionRoot, stateRoot); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(dispositionRoot); errors.Is(err, os.ErrNotExist) {
		return map[string][]byte{}, nil
	}
	root, identity, err := openArtifactDirectory(dispositionRoot)
	if err != nil {
		return nil, dispositionError("disposition root custody refused")
	}
	defer root.Close()
	entries, err := os.ReadDir(dispositionRoot)
	if err != nil {
		return nil, dispositionError("disposition root unreadable")
	}
	if len(entries) > maxRunnerLeaseDispositionFiles {
		return nil, dispositionError("disposition file count limit exceeded")
	}
	files := make(map[string][]byte, len(entries))
	var total int64
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".json") {
			return nil, dispositionError("unexpected non-json entry in disposition root")
		}
		info, err := root.Lstat(name)
		if err != nil || !requestIdentity(info, info) || info.Size() <= 0 || info.Size() > RunnerLeaseDispositionMaxBytes {
			return nil, dispositionError("unsafe disposition file custody")
		}
		total += info.Size()
		if total > maxRunnerLeaseDispositionTotal {
			return nil, dispositionError("disposition byte limit exceeded")
		}
		raw, err := state.Read(dispositionRoot, name, RunnerLeaseDispositionMaxBytes)
		if err != nil || int64(len(raw)) != info.Size() {
			return nil, dispositionError("disposition file read failed")
		}
		after, err := root.Lstat(name)
		if err != nil || !requestIdentity(info, after) {
			return nil, dispositionError("disposition file changed during read")
		}
		files[name] = raw
	}
	if err := checkArtifactDirectory(dispositionRoot, root, identity); err != nil {
		return nil, dispositionError("disposition root changed during read")
	}
	return files, nil
}

// Like the busy census, probe LOCK_EX|LOCK_NB so either kind of holder
// prevents adjudication. This can briefly deny a sender or settler its lock.
// Release immediately. A successful probe says nothing about future liveness.
func probePinnedRequestFlock(root *os.Root, name string) (bool, error) {
	pin, err := root.Lstat(name)
	if err != nil || !requestIdentity(pin, pin) {
		return false, dispositionError("request inode custody refused")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false, dispositionError("request open refused")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !requestIdentity(pin, st) {
		return false, dispositionError("request identity changed before flock probe")
	}
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return true, nil
	}
	if err != nil {
		return false, dispositionError("request flock probe failed")
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		return false, dispositionError("request flock release failed")
	}
	return false, nil
}

// ValidateRunnerLeaseDispositions uses a brief exclusive request probe for
// external runner-lease disposition sidecars across both ordinary and nightly
// lease namespaces. Any malformed record, custody violation, live flock,
// conflict, anchor drift, or later intent/terminal/evidence voids all
// dispositions and returns an error.
func ValidateRunnerLeaseDispositions(ctx context.Context, input RunnerLeaseDispositionInput) (RunnerLeaseDispositionValidation, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return RunnerLeaseDispositionValidation{}, err
	}
	if err := ValidateRunnerLeaseDispositionRoot(input.DispositionRoot, input.StateRoot); err != nil {
		return RunnerLeaseDispositionValidation{}, err
	}
	files := input.Files
	fromDisk := files == nil
	if fromDisk {
		var err error
		files, err = ReadRunnerLeaseDispositions(input.DispositionRoot, input.StateRoot)
		if err != nil {
			return RunnerLeaseDispositionValidation{}, err
		}
	}
	if len(files) == 0 {
		return RunnerLeaseDispositionValidation{Validated: map[RunnerLeaseDispositionKey]RunnerLeaseDisposition{}}, nil
	}

	if len(files) > maxRunnerLeaseDispositionFiles {
		return RunnerLeaseDispositionValidation{}, dispositionError("disposition file count limit exceeded")
	}
	remaining := maxRunnerLeaseDispositionTotal
	for _, raw := range files {
		if len(raw) > remaining {
			return RunnerLeaseDispositionValidation{}, dispositionError("disposition byte limit exceeded")
		}
		remaining -= len(raw)
	}
	if input.Now.IsZero() || input.Now.UTC().Year() < 1 || input.Now.UTC().Year() > 9999 {
		return RunnerLeaseDispositionValidation{}, dispositionError("missing or invalid decision clock")
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)

	byNamespace := map[string][]RunnerLeaseDisposition{}
	seen := make(map[RunnerLeaseDispositionKey]bool, len(files))
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return RunnerLeaseDispositionValidation{}, err
		}
		d, err := DecodeRunnerLeaseDisposition(files[name])
		if err != nil {
			return RunnerLeaseDispositionValidation{}, err
		}
		observed, err := parseCanonicalUTC(d.ObservedAt)
		if err != nil || observed.After(input.Now) {
			return RunnerLeaseDispositionValidation{}, dispositionError("disposition observation exceeds decision clock")
		}
		wantName, err := RunnerLeaseDispositionName(d.Namespace, d.RequestSHA256)
		if err != nil || name != wantName {
			return RunnerLeaseDispositionValidation{}, dispositionError("disposition filename does not match identity")
		}
		key := RunnerLeaseDispositionKey{Namespace: d.Namespace, RequestSHA256: d.RequestSHA256}
		if seen[key] {
			return RunnerLeaseDispositionValidation{}, dispositionError("conflicting duplicate disposition target")
		}
		seen[key] = true
		byNamespace[d.Namespace] = append(byNamespace[d.Namespace], d)
	}

	out := RunnerLeaseDispositionValidation{
		Validated: make(map[RunnerLeaseDispositionKey]RunnerLeaseDisposition, len(files)),
		subjects:  make(map[RunnerLeaseDispositionKey]RunnerLeaseSubject, len(files)),
	}
	for _, ns := range []string{RunnerLeaseNamespaceOrdinary, RunnerLeaseNamespaceNightly} {
		records := byNamespace[ns]
		if len(records) == 0 {
			continue
		}
		if err := ctx.Err(); err != nil {
			return RunnerLeaseDispositionValidation{}, err
		}
		leaseDir := filepath.Join(input.StateRoot, ns)
		root, identity, err := openArtifactDirectory(leaseDir)
		if err != nil {
			return RunnerLeaseDispositionValidation{}, dispositionError("target lease directory unavailable")
		}
		evidenceByRequest, err := scanLeaseEvidenceByRequest(ctx, leaseDir, root)
		if err != nil {
			_ = root.Close()
			return RunnerLeaseDispositionValidation{}, err
		}
		for _, d := range records {
			if err := ctx.Err(); err != nil {
				_ = root.Close()
				return RunnerLeaseDispositionValidation{}, err
			}
			var subject RunnerLeaseSubject
			if err := validateOneRunnerLeaseDisposition(leaseDir, root, d, evidenceByRequest[d.RequestSHA256], &subject); err != nil {
				_ = root.Close()
				return RunnerLeaseDispositionValidation{}, err
			}
			key := RunnerLeaseDispositionKey{Namespace: d.Namespace, RequestSHA256: d.RequestSHA256}
			out.Validated[key] = d
			if d.Original.Kind != RunnerLeaseAnchorRequestOnly {
				out.subjects[key] = subject
			}
			if d.Original.Kind == RunnerLeaseAnchorClosedRetained {
				out.ClosedRetainedCount++
			} else {
				out.OpenRequiresLiveCheckCount++
			}
		}
		recheckErr := checkArtifactDirectory(leaseDir, root, identity)
		closeErr := root.Close()
		if recheckErr != nil || closeErr != nil {
			return RunnerLeaseDispositionValidation{}, dispositionError("target lease directory changed during validation")
		}
	}

	if fromDisk {
		recheck, err := ReadRunnerLeaseDispositions(input.DispositionRoot, input.StateRoot)
		if err != nil || len(recheck) != len(files) {
			return RunnerLeaseDispositionValidation{}, dispositionError("disposition root changed during validation")
		}
		for name, raw := range files {
			if !bytes.Equal(recheck[name], raw) {
				return RunnerLeaseDispositionValidation{}, dispositionError("disposition bytes changed during validation")
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return RunnerLeaseDispositionValidation{}, err
	}
	return out, nil
}

func scanLeaseEvidenceByRequest(ctx context.Context, leaseDir string, root *os.Root) (map[string][]string, error) {
	entries, err := os.ReadDir(leaseDir)
	if err != nil {
		return nil, dispositionError("target lease directory unreadable")
	}
	byRequest := map[string][]string{}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := entry.Name()
		if !strings.HasPrefix(name, "evidence-") {
			continue
		}
		sha := strings.TrimSuffix(strings.TrimPrefix(name, "evidence-"), ".json")
		if !strings.HasSuffix(name, ".json") || !runnerHex(sha, 64) || name != leaseName("evidence", sha) {
			return nil, dispositionError("malformed evidence filename in target lease directory")
		}
		info, err := root.Lstat(name)
		if err != nil || !requestIdentity(info, info) {
			return nil, dispositionError("unsafe evidence custody in target lease directory")
		}
		raw, err := state.Read(leaseDir, name, MaxBytes)
		var e RunnerLeaseCleanup
		if err != nil || runnerDigest(raw) != sha || decodeLease(raw, &e) != nil || !runnerHex(e.RequestSHA256, 64) {
			return nil, dispositionError("corrupt evidence record in target lease directory")
		}
		byRequest[e.RequestSHA256] = append(byRequest[e.RequestSHA256], sha)
	}
	return byRequest, nil
}

func validateOneRunnerLeaseDisposition(leaseDir string, root *os.Root, d RunnerLeaseDisposition, evidenceSHAs []string, subject *RunnerLeaseSubject) error {
	reqName := leaseName("request", d.RequestSHA256)
	held, err := probePinnedRequestFlock(root, reqName)
	if err != nil {
		return err
	}
	if held {
		return dispositionError("target runner lease request flock is currently held")
	}
	readFile := func(name string) ([]byte, error) {
		return state.Read(leaseDir, name, MaxBytes)
	}
	reqRaw, err := readFile(reqName)
	if err != nil || runnerDigest(reqRaw) != d.RequestSHA256 {
		return dispositionError("target request missing or digest drifted")
	}
	req, err := DecodeRunnerRequest(reqRaw)
	if err != nil || validateBusyRequest(req) != nil {
		return dispositionError("target request record invalid")
	}
	mustBeAbsent := func(name string) error {
		_, err := root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return dispositionError("unexpected later lease artifact present: " + name)
	}
	cargoName := leaseName("cargo-cleanup", d.RequestSHA256)
	checkJoined := func(joined RunnerLease) error {
		*subject = RunnerLeaseSubject{
			Key:      RunnerLeaseDispositionKey{Namespace: d.Namespace, RequestSHA256: d.RequestSHA256},
			Original: d.Original, Approval: d.Approval, ObservedAt: d.ObservedAt,
			Host: joined.Intent.Host, Node: joined.Intent.Node, LaneUnit: joined.Request.LaneUnit,
		}
		if joined.Request.Daily != nil {
			subject.DailyRunID = joined.Request.Daily.RunID
		}

		approved, err := parseCanonicalUTC(d.Approval.ApprovedAt)
		created, createdErr := parseCanonicalUTC(joined.Intent.CreatedAt)
		if err != nil || createdErr != nil || created.After(approved) {
			return dispositionError("intent outside disposition chronology")
		}
		if joined.Terminal != nil {
			finished, err := parseCanonicalUTC(joined.Terminal.FinishedAt)
			if err != nil || finished.Before(created) || finished.After(approved) {
				return dispositionError("terminal outside disposition chronology")
			}
		}
		if d.Original.CargoCleanupSHA256 == "" {
			return mustBeAbsent(cargoName)
		}
		raw, err := readFile(cargoName)
		if err != nil || runnerDigest(raw) != d.Original.CargoCleanupSHA256 {
			return dispositionError("target cargo cleanup missing or digest drifted")
		}
		if err := validateBusyCargo(raw, joined); err != nil {
			return dispositionError("target cargo cleanup invalid")
		}
		return nil
	}

	switch d.Original.Kind {
	case RunnerLeaseAnchorRequestOnly:

		for _, kind := range []string{"intent", "terminal", "cargo-cleanup"} {
			if err := mustBeAbsent(leaseName(kind, d.RequestSHA256)); err != nil {
				return err
			}
		}
		if len(evidenceSHAs) != 0 {
			return dispositionError("unexpected cleanup evidence exists for REQUEST_ONLY lease")
		}
		return nil

	case RunnerLeaseAnchorOpenIntent:
		if err := mustBeAbsent(leaseName("terminal", d.RequestSHA256)); err != nil {
			return err
		}
		if len(evidenceSHAs) != 0 {
			return dispositionError("interrupted or later cleanup evidence voids OPEN_INTENT disposition")
		}
		joined, err := readRunnerLeaseRecords(leaseDir, d.RequestSHA256, readFile, func(map[string][]byte) error { return nil })
		if err != nil {
			return dispositionError("target open lease invalid")
		}
		if joined.Terminal != nil || joined.Ref.IntentSHA256 != d.Original.IntentSHA256 ||
			joined.Intent.LeaseID != d.Original.LeaseID || joined.Intent.UnitID != d.Original.UnitID ||
			joined.Intent.ReceivedPath != d.Original.ReceivedPath {
			return dispositionError("target open lease anchor drifted")
		}
		return checkJoined(joined)

	case RunnerLeaseAnchorClosedRetained:
		joined, err := readRunnerLeaseRecords(leaseDir, d.RequestSHA256, readFile, func(map[string][]byte) error { return nil })
		if err != nil || joined.Terminal == nil || joined.Evidence == nil {
			return dispositionError("target closed lease invalid or incomplete")
		}
		if joined.Terminal.Cleanup != "RETAINED" || joined.Terminal.Outcome != d.Original.Outcome ||
			joined.Ref.IntentSHA256 != d.Original.IntentSHA256 ||
			joined.Ref.TerminalSHA256 != d.Original.TerminalSHA256 ||
			joined.Terminal.Evidence.SHA256 != d.Original.EvidenceSHA256 ||
			joined.Intent.LeaseID != d.Original.LeaseID || joined.Intent.UnitID != d.Original.UnitID ||
			joined.Intent.ReceivedPath != d.Original.ReceivedPath {
			return dispositionError("target closed lease anchor drifted")
		}
		if len(evidenceSHAs) != 1 || evidenceSHAs[0] != d.Original.EvidenceSHA256 {
			return dispositionError("conflicting cleanup evidence for CLOSED_RETAINED lease")
		}
		return checkJoined(joined)

	default:
		return dispositionError("unsupported original anchor kind")
	}
}

// RunnerLeaseSubject binds the exact lease and approval sampled by custody
// validation. The request and intent digests cover the full daily controller
// binding, plan, check, node and unit even for a single-check lane send.
type RunnerLeaseSubject struct {
	Key        RunnerLeaseDispositionKey
	Original   RunnerLeaseDispositionAnchor
	Approval   RunnerLeaseDispositionApproval
	ObservedAt string
	Host       string
	Node       NodeBinding
	LaneUnit   bool
	DailyRunID string
}

// RunnerLeaseDecision binds one sample to the digest of the full canonical
// observer request (including nonce, phase and both journal identities).
// A caller must supply a fresh request and bracket the sample under the
// generation, queue and node fences. Time bounds do not make a nonce unique.
type RunnerLeaseDecision struct {
	Phase, RequestSHA256 string
	StartedAt            time.Time
}

// RunnerLeaseObservation is supplied by the trusted sampler for this decision.
// It must authenticate the node, approval and exact received path separately.
// The external disposition cannot provide any of these observations.
type RunnerLeaseObservation struct {
	Decision                                        RunnerLeaseDecision
	Subject                                         RunnerLeaseSubject
	SampledAt                                       time.Time
	ApprovalVerified, NodeAuthenticated, FencesHeld bool
	UnitLoadState, UnitActiveState                  string
	ProcessAbsent                                   bool
	ReceivedState                                   string
	ReceivedSHA256                                  string
}

// MatchesReceived requires explicit signed custody of an open retained tree.
// A missing digest on an open anchor can only mean physical absence.
func (f RunnerLeaseObservation) MatchesReceived() bool {
	r := f.Subject.Original
	if r.ReceivedSHA256 != f.ReceivedSHA256 {
		return false
	}
	if r.ReceivedSHA256 != "" {
		return f.ReceivedState == "RETAINED" && runnerHex(f.ReceivedSHA256, 64) && f.ReceivedSHA256 != strings.Repeat("0", 64)
	}
	return r.Kind == RunnerLeaseAnchorOpenIntent && f.ReceivedState == "ABSENT" ||
		r.Kind == RunnerLeaseAnchorClosedRetained && f.ReceivedState == "RETAINED"
}

// RunnerLeaseProjection describes the runner portion alone. Remaining retains
// census order, including side locks and unadjudicated leases. No holder is
// removed from the input, no terminal is published and retention stays held.
type RunnerLeaseProjection struct {
	Total     int
	Remaining []string
	Quiescent []RunnerLeaseDispositionKey
}

// ProjectRunnerLeases is the dormant shared LIVE and STARTED path. It always
// samples the normal census and actual sibling files. No caller-supplied Files
// map can authorize a status projection. A failed join voids the whole sample.
// It is never called by the installed observation or recovery routes.
func ProjectRunnerLeases(ctx context.Context, root string, decision RunnerLeaseDecision, now time.Time, facts []RunnerLeaseObservation) (RunnerLeaseProjection, error) {
	var none RunnerLeaseProjection
	if ctx == nil || !oneOf(decision.Phase, "LIVE", "STARTED") || !runnerHex(decision.RequestSHA256, 64) ||
		decision.RequestSHA256 == strings.Repeat("0", 64) || decision.StartedAt.IsZero() ||
		decision.StartedAt.After(now) || len(facts) > maxRunnerLeaseDispositionFiles {
		return none, dispositionError("invalid decision envelope")
	}
	total, active, err := ObserveRunnerLeases(ctx, root)
	if err != nil {
		return none, err
	}
	in := RunnerLeaseDispositionInput{StateRoot: root, DispositionRoot: RunnerLeaseDispositionRoot(filepath.Dir(root)), Now: now}
	v, err := ValidateRunnerLeaseDispositions(ctx, in)
	if err != nil {
		return none, err
	}
	projection, err := v.project(total, active, decision, now, facts)
	if err != nil {
		return none, err
	}

	end, err := ValidateRunnerLeaseDispositions(ctx, in)
	if err != nil {
		return none, err
	}
	if len(v.Validated) != len(end.Validated) {
		return none, dispositionError("disposition set changed")
	}
	for key, d := range v.Validated {
		if end.Validated[key] != d || end.subjects[key] != v.subjects[key] {
			return none, dispositionError("disposition or subject changed")
		}
	}
	n, last, err := ObserveRunnerLeases(ctx, root)
	if err != nil {
		return none, err
	}
	if n != total || !slices.Equal(active, last) {
		return none, dispositionError("runner census changed")
	}
	return projection, nil
}

// Pure decision rule. Never subtract by request digest alone. In particular a
// REQUEST_ONLY lease has no intent, hence no subject against which to verify
// the unit and received path. It stays active even with an approved sidecar.
func (v RunnerLeaseDispositionValidation) project(total int, active []string, decision RunnerLeaseDecision, now time.Time, facts []RunnerLeaseObservation) (RunnerLeaseProjection, error) {
	var none RunnerLeaseProjection
	seen := make(map[string]RunnerLeaseDispositionKey, len(facts))
	for _, f := range facts {
		key := f.Subject.Key
		id := key.Namespace + "/" + key.RequestSHA256
		subject, ok := v.subjects[key]
		_, duplicate := seen[id]
		if !ok || duplicate || subject != f.Subject || f.Decision != decision ||
			(subject.DailyRunID != "") != (key.Namespace == RunnerLeaseNamespaceNightly) {
			return none, dispositionError("unmatched runner observation")
		}
		observed, err := parseCanonicalUTC(subject.ObservedAt)
		if err != nil || f.SampledAt.Before(observed) || f.SampledAt.Before(decision.StartedAt) || f.SampledAt.After(now) ||
			!f.ApprovalVerified || !f.NodeAuthenticated || !f.FencesHeld {
			return none, dispositionError("unverified or stale runner observation")
		}
		if !terminalUnit(f.UnitLoadState, f.UnitActiveState) || !f.ProcessAbsent {
			return none, dispositionError("runner quiescence unproven")
		}
		switch subject.Original.Kind {
		case RunnerLeaseAnchorOpenIntent:
			if f.UnitLoadState != "not-found" || !f.MatchesReceived() {
				return none, dispositionError("open runner absence unproven")
			}
		case RunnerLeaseAnchorClosedRetained:
			if !f.MatchesReceived() {
				return none, dispositionError("retained runner custody unproven")
			}
		default:
			return none, dispositionError("runner has no joined intent")
		}
		seen[id] = key
	}
	out := RunnerLeaseProjection{Total: total}
	for _, id := range active {
		if key, ok := seen[id]; ok {
			out.Quiescent = append(out.Quiescent, key)
			delete(seen, id)
		} else {
			out.Remaining = append(out.Remaining, id)
		}
	}
	if len(seen) != 0 {
		return none, dispositionError("observed runner absent from census")
	}
	return out, nil
}

// Subjects returns the exact observed subjects in stable order. There is no
// subject for REQUEST_ONLY. The returned values have no reference to the
// validator's private map, even if its diagnostic fields were later modified.
func (v RunnerLeaseDispositionValidation) Subjects() []RunnerLeaseSubject {
	subjects := make([]RunnerLeaseSubject, 0, len(v.subjects))
	for _, subject := range v.subjects {
		subjects = append(subjects, subject)
	}
	slices.SortFunc(subjects, func(a, b RunnerLeaseSubject) int {
		if n := strings.Compare(a.Key.Namespace, b.Key.Namespace); n != 0 {
			return n
		}
		return strings.Compare(a.Key.RequestSHA256, b.Key.RequestSHA256)
	})
	return subjects
}
