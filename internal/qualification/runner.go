package qualification

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/plan"
	"github.com/prismyard/kukunochi/internal/state"
)

const (
	RunnerRequestSchema    = "bifrost.guard-qualification-runner-request.v1"
	RunnerResultSchema     = "bifrost.guard-qualification-runner-result.v1"
	RunnerResultSchemaV2   = "bifrost.guard-qualification-runner-result.v2"
	MaxRunnerResponseBytes = plan.RunnerReplyBudgetBytes
)

var ErrTransport = errors.New("QUALIFY_TRANSPORT_STOP")

// RunnerReplyEnvelopeReserveBytes is the selector's reserve for a runner
// reply outside its check rows. It is defined once, beside the selector's
// other budgets. TestRunnerReplyEnvelopeReserveAtValidatedMaxima encodes both
// versions at the validated field maxima, including six-byte JSON escapes and
// the lease-reference path budget, and holds them under the reserve.
const RunnerReplyEnvelopeReserveBytes = plan.RunnerReplyEnvelopeReserveBytes

// WorstCaseRunnerReplyBytes is the largest reply one request can draw: the
// envelope reserve and, for every check, its result row from the reply
// encoder itself with the fixed-width fields at their maxima, the check's own
// id and argv, and a full output cap in base64. It depends only on the checks
// and the Profile's output cap, never on the machine or the run.
func WorstCaseRunnerReplyBytes(checks []plan.RequiredCheck, outputCapBytes int) (int64, error) {
	if outputCapBytes < 0 || outputCapBytes > 262144 {
		return 0, fmt.Errorf("%w: output cap is outside its byte budget", ErrTransport)
	}
	failure := "UNCLASSIFIED"
	const stamp = "2006-01-02T15:04:05Z"
	encodedOutput := 4 * ((int64(outputCapBytes) + 2) / 3)
	total := int64(RunnerReplyEnvelopeReserveBytes)
	for _, check := range checks {
		row, err := json.Marshal(RunnerCheckResult{ID: check.ID, SHA256: check.SHA256, Argv: check.Argv, RC: 255, Output: []byte{}, FailureClass: &failure, StartedAt: stamp, FinishedAt: stamp})
		if err != nil {
			return 0, err
		}
		if int64(len(row)) > math.MaxInt64-total-encodedOutput-1 {
			return math.MaxInt64, nil
		}
		total += int64(len(row)) + encodedOutput + 1
	}
	return total, nil
}

// admitRunnerReply is the per-request bound. One request draws one reply, and
// the reply is read under MaxRunnerResponseBytes; a request whose worst-case
// reply cannot fit is refused before any byte is sent or any check runs. A
// lane unit carries one check and always fits.
func admitRunnerReply(checks []plan.RequiredCheck, outputCapBytes int) error {
	needed, err := WorstCaseRunnerReplyBytes(checks, outputCapBytes)
	if err != nil {
		return fmt.Errorf("%w: reply bound: %v", ErrTransport, err)
	}
	if needed > MaxRunnerResponseBytes {
		return fmt.Errorf("%w: a request of %d checks needs %d bytes of reply in the worst case; the budget is %d bytes; fix: run the selection as a train under lanes, or split it", ErrTransport, len(checks), needed, MaxRunnerResponseBytes)
	}
	return nil
}

// WallProfile and WallCheck keep bough qualification within this package's
// public boundary while retaining the exact canonical plan types.
type WallProfile = plan.Profile
type WallCheck = plan.RequiredCheck

func CanonicalWallProfile(p WallProfile) (WallProfile, error) { return plan.CanonicalProfile(p) }
func WallProfileDigest(p WallProfile) (string, error)         { return plan.ProfileDigest(p) }

// SelectWallChecks preserves the union of all pinned wall sets and required
// path classes. An unknown set refuses. A wall runs as one request, so a union
// whose worst-case reply does not fit the reply bound refuses too; nothing is
// ever dropped to make it fit.
func SelectWallChecks(p WallProfile, wallSets [][]string, paths []string) ([]WallCheck, error) {
	p, err := plan.CanonicalProfile(p)
	if err != nil || p.Qualification == nil {
		return nil, errors.New("wall qualification profile unavailable")
	}
	required, err := plan.RequiredPathClasses(p, paths)
	if err != nil {
		return nil, err
	}
	wanted, pinned := map[string]bool{}, map[string]string{}
	for _, sets := range wallSets {
		for _, name := range sets {
			wanted[name] = true
		}
	}
	for _, path := range paths {
		matched := false
		for _, class := range p.Classes {
			match := false
			for _, exact := range class.Paths {
				match = match || path == exact
			}
			for _, prefix := range class.Prefixes {
				match = match || path == prefix || strings.HasPrefix(path, prefix+"/")
			}
			if match {
				matched = true
				for _, name := range class.CheckSets {
					wanted[name] = true
				}
			}
		}
		if !matched {
			wanted[p.FullCheckSet] = true
		}
	}
	for _, item := range required {
		if item.RequiresCheck == nil {
			continue
		}
		id, sha, ok := strings.Cut(*item.RequiresCheck, "@")
		if !ok || id == "" || !state.Hex(sha, 64) {
			return nil, errors.New("invalid required wall check pin")
		}
		pinned[id] = sha
	}
	checks := []WallCheck{}
	for _, set := range p.CheckSets {
		for _, check := range set.Checks {
			sha, required := pinned[check.ID]
			if !wanted[set.Name] && !required {
				continue
			}
			if required && check.SHA256 != sha {
				return nil, errors.New("required check digest differs")
			}
			checks = append(checks, WallCheck{ID: check.ID, SHA256: check.SHA256, Argv: append([]string{}, check.Argv...), Execution: set.Execution})
			if required {
				delete(pinned, check.ID)
			}
		}
		delete(wanted, set.Name)
	}
	if len(wanted) != 0 || len(pinned) != 0 || len(checks) < 1 {
		return nil, errors.New("wall check union is missing")
	}
	needed, err := WorstCaseRunnerReplyBytes(checks, p.Qualification.OutputCapBytes)
	if err != nil {
		return nil, err
	}
	if needed > MaxRunnerResponseBytes {
		return nil, fmt.Errorf("wall check union of %d checks needs %d bytes of runner reply in the worst case; the budget is %d bytes; fix: narrow the wall or the paths the candidate changes", len(checks), needed, MaxRunnerResponseBytes)
	}
	return checks, nil
}

// WallCheckOmission names one configured check in a WallProfile that
// SelectWallChecks did not select, with its check-set class and reason
// ("skipped by scope" or "not selected").
type WallCheckOmission struct {
	ID     string
	Class  string
	Reason string
}

// OmittedWallChecks returns the configured checks in p.CheckSets that were not
// selected by SelectWallChecks(p, wallSets, paths), preserving deterministic
// sorted order by (ID, Class).
func OmittedWallChecks(p WallProfile, wallSets [][]string, paths []string, selected []WallCheck) ([]WallCheckOmission, error) {
	p, err := plan.CanonicalProfile(p)
	if err != nil || p.Qualification == nil {
		return nil, errors.New("wall qualification profile unavailable")
	}
	scopedSets := map[string]bool{}
	if len(p.Classes) > 0 && p.FullCheckSet != "" {
		scopedSets[p.FullCheckSet] = true
	}
	for _, class := range p.Classes {
		for _, name := range class.CheckSets {
			scopedSets[name] = true
		}
	}
	selectedIDs := make(map[string]bool, len(selected))
	for _, ch := range selected {
		selectedIDs[ch.ID] = true
	}
	omittedSeen := make(map[string]bool)
	var omitted []WallCheckOmission
	for _, set := range p.CheckSets {
		for _, check := range set.Checks {
			if selectedIDs[check.ID] || omittedSeen[check.ID] {
				continue
			}
			omittedSeen[check.ID] = true
			reason := "not selected"
			if len(paths) > 0 && scopedSets[set.Name] {
				reason = "skipped by scope"
			}
			omitted = append(omitted, WallCheckOmission{
				ID:     check.ID,
				Class:  set.Name,
				Reason: reason,
			})
		}
	}
	sort.Slice(omitted, func(i, j int) bool {
		if omitted[i].ID != omitted[j].ID {
			return omitted[i].ID < omitted[j].ID
		}
		return omitted[i].Class < omitted[j].Class
	})
	return omitted, nil
}

type RunnerBundleIdentity struct {
	ManifestSHA256 string `json:"manifest_sha256"`
	Paths          int    `json:"paths"`
	Bytes          int64  `json:"bytes"`
}
type RunnerBundle struct {
	ManifestSHA256 string `json:"manifest_sha256"`
	Paths          int    `json:"paths"`
	Bytes          int64  `json:"bytes"`
	ArchivePath    string `json:"archive_path"`
	ManifestPath   string `json:"manifest_path"`
}
type RunnerRequest struct {
	Schema         string               `json:"schema"`
	PlanSHA256     string               `json:"plan_sha256"`
	ProfileSHA256  string               `json:"profile_sha256"`
	CheckSetSHA256 string               `json:"check_set_sha256"`
	Commit         string               `json:"commit"`
	Tree           string               `json:"tree"`
	Bundle         RunnerBundle         `json:"bundle"`
	Checks         []plan.RequiredCheck `json:"checks"`
	OutputCapBytes int                  `json:"output_cap_bytes"`
	Daily          *DailyBinding        `json:"daily,omitempty"`
	LaneUnit       bool                 `json:"lane_unit,omitempty"`
}

// DailyBinding is a typed, request-digest-bound handoff. It never changes an
// ordinary landing request's bytes and conveys no independent authority.
type DailyBinding struct {
	Schema               string          `json:"schema"`
	RunID                string          `json:"run_id"`
	ControllerPID        int             `json:"controller_pid"`
	ControllerStartTicks string          `json:"controller_start_ticks"`
	LockDevice           uint64          `json:"lock_device"`
	LockInode            uint64          `json:"lock_inode"`
	ProfileReference     state.Reference `json:"profile_reference"`
	SettingsSHA256       string          `json:"settings_sha256"`
	GuardBinarySHA256    string          `json:"guard_binary_sha256"`
	ShimSHA256           string          `json:"shim_sha256"`
	WrapperSHA256        string          `json:"wrapper_sha256"`
}

func ValidateDailyBinding(b *DailyBinding) error {
	if b == nil {
		return nil
	}
	if b.Schema != "bifrost.guard-daily-runner-binding.v1" || !runnerHex(b.RunID, 32) || b.ControllerPID <= 0 || b.LockDevice == 0 || b.LockInode == 0 || !runnerHex(b.ProfileReference.SHA256, 64) || !filepath.IsAbs(b.ProfileReference.Path) || filepath.Clean(b.ProfileReference.Path) != b.ProfileReference.Path || !runnerHex(b.SettingsSHA256, 64) || !runnerHex(b.GuardBinarySHA256, 64) || !runnerHex(b.ShimSHA256, 64) || !runnerHex(b.WrapperSHA256, 64) {
		return errors.New("invalid daily runner binding")
	}
	n, err := strconv.ParseUint(b.ControllerStartTicks, 10, 64)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != b.ControllerStartTicks {
		return errors.New("invalid daily controller start")
	}
	return nil
}

type RunnerNode struct {
	Name              string  `json:"name"`
	IDSHA256          string  `json:"id_sha256"`
	EnvironmentSHA256 *string `json:"environment_sha256"`
}
type RunnerToolchain struct {
	GoVersion string `json:"go_version"`
	SHA256    string `json:"sha256"`
}
type RunnerJJ struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}
type RunnerObservations struct {
	Node      RunnerNode      `json:"node"`
	Toolchain RunnerToolchain `json:"toolchain"`
	JJ        RunnerJJ        `json:"jj"`
}
type RunnerCheckResult struct {
	ID              string   `json:"id"`
	SHA256          string   `json:"sha256"`
	Argv            []string `json:"argv"`
	RC              int      `json:"rc"`
	Output          []byte   `json:"output"`
	OutputTruncated bool     `json:"output_truncated"`
	FailureClass    *string  `json:"failure_class"`
	StartedAt       string   `json:"started_at"`
	FinishedAt      string   `json:"finished_at"`
}
type RunnerResult struct {
	Schema        string               `json:"schema"`
	RequestSHA256 string               `json:"request_sha256"`
	Bundle        RunnerBundleIdentity `json:"bundle"`
	Node          RunnerNode           `json:"node"`
	Toolchain     RunnerToolchain      `json:"toolchain"`
	JJ            RunnerJJ             `json:"jj"`
	Checks        []RunnerCheckResult  `json:"checks"`
	StartedAt     string               `json:"started_at"`
	FinishedAt    string               `json:"finished_at"`
	// Lease is runtime metadata. It is encoded only by the explicit v2 envelope.
	Lease *RunnerLeaseRef `json:"-"`
}

// RunnerResultV2 carries the required lease around the unchanged v1 result.
type RunnerResultV2 struct {
	Schema string         `json:"schema"`
	Result RunnerResult   `json:"result"`
	Lease  RunnerLeaseRef `json:"lease"`
}

// The v1 wire shape never acquires a lease key. Schema and runtime metadata
// must select the same version; silent upgrades and downgrades are refused.
func (r RunnerResult) MarshalJSON() ([]byte, error) {
	type legacy RunnerResult
	switch r.Schema {
	case RunnerResultSchema:
		if r.Lease != nil {
			return nil, leaseError("v1 result cannot carry lease")
		}
		return json.Marshal(legacy(r))
	case RunnerResultSchemaV2:
		if r.Lease == nil {
			return nil, leaseError("v2 result requires lease")
		}
		if err := validateRunnerLeaseRef(r.Lease); err != nil {
			return nil, err
		}
		ref := *r.Lease
		r.Schema, r.Lease = RunnerResultSchema, nil
		return json.Marshal(RunnerResultV2{RunnerResultSchemaV2, r, ref})
	default:
		if r.Lease != nil {
			return nil, leaseError("unknown result schema with lease")
		}
		return json.Marshal(legacy(r))
	}
}

func RunnerResultVersionValid(r RunnerResult) bool {
	return r.Schema == RunnerResultSchema && r.Lease == nil || r.Schema == RunnerResultSchemaV2 && r.Lease != nil && validateRunnerLeaseRef(r.Lease) == nil
}

// VerifyRunnerResultLease is the lease-aware observer boundary. A retained v1
// result proves no lease, even when its checks and other bindings are valid.
func VerifyRunnerResultLease(r RunnerResult, request RunnerRequest) error {
	if r.Schema != RunnerResultSchemaV2 || r.Lease == nil {
		return leaseError("external cleanup requires a v2 runner result")
	}
	raw, err := request.CanonicalJSON()
	if err != nil || r.RequestSHA256 != runnerDigest(raw) || r.Bundle.ManifestSHA256 != request.Bundle.ManifestSHA256 {
		return leaseError("runner request joins")
	}
	joined, err := verifyRunnerLeaseRef(*r.Lease, r.RequestSHA256, r.Bundle.ManifestSHA256, request.ProfileSHA256, NodeBinding{r.Node.Name, r.Node.IDSHA256})
	if err == nil && request.LaneUnit {
		return verifyLaneNodeResponse(joined.Terminal, r)
	}
	return err
}

func runnerDigest(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }
func runnerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func runnerCanonical(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}
func (r RunnerRequest) CanonicalJSON() ([]byte, error) { return runnerCanonical(r) }
func (r RunnerResult) CanonicalJSON() ([]byte, error)  { return runnerCanonical(r) }

// DecodeRunnerRequest requires exact closed canonical protocol bytes. The node
// still checks every binding against its compiled Profile and received manifest.
func DecodeRunnerRequest(raw []byte) (RunnerRequest, error) {
	var r RunnerRequest
	if len(raw) > MaxBytes {
		return r, fmt.Errorf("%w: request byte bound", ErrTransport)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return r, fmt.Errorf("%w: request decode: %v", ErrTransport, err)
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return r, fmt.Errorf("%w: request trailing data", ErrTransport)
	}
	canonical, err := r.CanonicalJSON()
	if err != nil || !bytes.Equal(canonical, raw) || ValidateDailyBinding(r.Daily) != nil {
		return r, fmt.Errorf("%w: noncanonical request", ErrTransport)
	}
	return r, nil
}

// ValidateRunnerTransportRequest checks policy before the transport retains a
// request or sends any bytes. The node separately verifies the received tree.
func ValidateRunnerTransportRequest(p plan.Profile, r RunnerRequest) error {
	if p.Qualification == nil || ValidateDailyBinding(r.Daily) != nil || r.Schema != RunnerRequestSchema || !runnerHex(r.PlanSHA256, 64) || !runnerHex(r.CheckSetSHA256, 64) || !runnerHex(r.Commit, 40) || !runnerHex(r.Tree, 40) || !runnerHex(r.Bundle.ManifestSHA256, 64) || r.Bundle.Paths < 1 || r.Bundle.Bytes < 0 || r.OutputCapBytes != p.Qualification.OutputCapBytes || len(r.Checks) < 1 {
		return fmt.Errorf("%w: transport request policy", ErrTransport)
	}
	if err := admitRunnerReply(r.Checks, r.OutputCapBytes); err != nil {
		return err
	}
	if err := validateLaneUnit(p, r); err != nil {
		return err
	}
	sha, err := plan.ProfileDigest(p)
	if err != nil || sha != r.ProfileSHA256 {
		return fmt.Errorf("%w: transport Profile", ErrTransport)
	}
	seen := map[string]bool{}
	for _, selected := range r.Checks {
		matched := false
		for _, set := range p.CheckSets {
			for _, check := range set.Checks {
				if selected.ID == check.ID && selected.SHA256 == check.SHA256 && reflect.DeepEqual(selected.Argv, check.Argv) && selected.Execution == set.Execution && executionPermitted("runner", set.Execution) {
					matched = true
				}
			}
		}
		if !matched || seen[selected.ID] {
			return fmt.Errorf("%w: transport check policy", ErrTransport)
		}
		seen[selected.ID] = true
	}
	return nil
}

func validateLaneUnit(p plan.Profile, r RunnerRequest) error {
	q := p.Qualification
	if r.LaneUnit && (q == nil || !q.LaneUnits || q.NodeLanes == nil || q.CheckConcurrency != 1 || len(r.Checks) != 1) {
		return fmt.Errorf("%w: lane units require one check under the serial lane policy", ErrTransport)
	}
	return nil
}

func DecodeRunnerResult(raw []byte) (RunnerResult, error) {
	var result RunnerResult
	if len(raw) > MaxRunnerResponseBytes {
		return result, ErrTransport
	}
	var header struct {
		Schema string `json:"schema"`
	}
	if json.Unmarshal(raw, &header) != nil {
		return result, ErrTransport
	}
	switch header.Schema {
	case RunnerResultSchema:
		if err := decodeLease(raw, &result); err != nil {
			return result, fmt.Errorf("%w: v1 result decode: %v", ErrTransport, err)
		}
	case RunnerResultSchemaV2:
		var v2 RunnerResultV2
		if err := decodeLease(raw, &v2); err != nil {
			return result, fmt.Errorf("%w: v2 result decode: %v", ErrTransport, err)
		}
		if v2.Result.Schema != RunnerResultSchema || v2.Result.Lease != nil || validateRunnerLeaseRef(&v2.Lease) != nil {
			return result, ErrTransport
		}
		result = v2.Result
		result.Schema, result.Lease = RunnerResultSchemaV2, &v2.Lease
	default:
		return result, fmt.Errorf("%w: result schema", ErrTransport)
	}
	return result, nil
}

func ValidateRunnerResult(p plan.Profile, request RunnerRequest, raw []byte, result RunnerResult) error {
	return validateRunnerResult(p, request, raw, result)
}

func executionPermitted(route, declared string) bool {
	return declared == route || route == "runner" && declared == "local-static"
}

// validateRunnerRequest binds one request to the Profile and the bundle. A
// single request is admitted by its worst-case reply. A lane selection is
// never sent as one request: each check travels alone, so the whole selection
// is admitted by the output the guard may retain before the record is
// written. Neither path trims; both refuse.
func validateRunnerRequest(p plan.Profile, b *bundle.Bundle, r RunnerRequest, execution string, laneSelection bool) error {
	if p.Qualification == nil || b == nil {
		return fmt.Errorf("%w: qualification Profile is unselected", ErrTransport)
	}
	q := p.Qualification
	if ValidateDailyBinding(r.Daily) != nil || r.Schema != RunnerRequestSchema || !runnerHex(r.PlanSHA256, 64) || !runnerHex(r.ProfileSHA256, 64) || !runnerHex(r.CheckSetSHA256, 64) || r.Commit != b.Commit() || r.Tree != b.Tree() || r.Bundle.ManifestSHA256 != b.Digest() || r.Bundle.Paths != b.PathCount() || r.Bundle.Bytes != b.ByteCount() || r.OutputCapBytes != q.OutputCapBytes || r.OutputCapBytes < 1 || r.OutputCapBytes > 262144 || len(r.Checks) < 1 {
		return fmt.Errorf("%w: request binding", ErrTransport)
	}
	if laneSelection {
		if needed := plan.LaneRetainedOutputBytes(len(r.Checks), q.OutputCapBytes); needed > plan.MaxLaneRetainedOutputBytes {
			return fmt.Errorf("%w: lane selection of %d checks may retain %d bytes of output; the budget is %d bytes; fix: split the selection or lower the Profile output cap", ErrTransport, len(r.Checks), needed, plan.MaxLaneRetainedOutputBytes)
		}
	} else if err := admitRunnerReply(r.Checks, r.OutputCapBytes); err != nil {
		return err
	}
	if err := validateLaneUnit(p, r); err != nil {
		return err
	}
	profileSHA, err := plan.ProfileDigest(p)
	if err != nil || profileSHA != r.ProfileSHA256 {
		return fmt.Errorf("%w: Profile digest", ErrTransport)
	}
	seen := map[string]bool{}
	for _, check := range r.Checks {
		matched := false
		for _, set := range p.CheckSets {
			for _, registered := range set.Checks {
				if registered.ID == check.ID && registered.SHA256 == check.SHA256 && reflect.DeepEqual(registered.Argv, check.Argv) && set.Execution == check.Execution {
					matched = true
				}
			}
		}
		if !matched || seen[check.ID] || !executionPermitted(execution, check.Execution) || len(check.Argv) == 0 || !filepath.IsAbs(check.Argv[0]) {
			return fmt.Errorf("%w: exact check vector", ErrTransport)
		}
		for _, arg := range check.Argv {
			if strings.ContainsRune(arg, 0) {
				return fmt.Errorf("%w: NUL argv", ErrTransport)
			}
		}
		seen[check.ID] = true
	}
	return nil
}

// RunCandidateProfile builds and scans one exact candidate, checks its tree,
// then qualifies that same bundle. It returns the request with the immutable
// export paths that were actually sent to the selected runner.
func RunCandidateProfile(ctx context.Context, p plan.Profile, gitDir string, request RunnerRequest, exportDirectory string) (RunnerRequest, RunnerResult, error) {
	if request.Bundle != (RunnerBundle{}) {
		return RunnerRequest{}, RunnerResult{}, errors.New("candidate bundle must be derived by qualification")
	}
	content, err := bundle.Build(ctx, gitDir, request.Commit, nil)
	if err != nil {
		return RunnerRequest{}, RunnerResult{}, err
	}
	if content.Tree() != request.Tree {
		return RunnerRequest{}, RunnerResult{}, errors.New("candidate bundle tree differs")
	}
	request.Bundle = RunnerBundle{ManifestSHA256: content.Digest(), Paths: content.PathCount(), Bytes: content.ByteCount()}
	result, err := RunProfile(ctx, p, content, request, exportDirectory)
	if err != nil {
		return RunnerRequest{}, result, err
	}
	request.Bundle.ArchivePath = filepath.Join(exportDirectory, content.Digest()+".tar")
	request.Bundle.ManifestPath = filepath.Join(exportDirectory, content.Digest()+".manifest.json")
	return request, result, nil
}

func RunProfile(ctx context.Context, p plan.Profile, b *bundle.Bundle, request RunnerRequest, exportDirectory string) (RunnerResult, error) {
	if err := validateRunnerRequest(p, b, request, "runner", false); err != nil {
		return RunnerResult{}, err
	}
	exported, err := b.Export(ctx, exportDirectory)
	if err != nil {
		return RunnerResult{}, err
	}
	return runProfileExported(ctx, p, request, exported)
}

// UsesLaneUnits selects lane units for a train or Daily run with runner checks;
// it preserves the local route when every selected check is static.
func UsesLaneUnits(p plan.Profile, train bool, checks []plan.RequiredCheck) bool {
	return plan.LaneRun(p, train, checks)
}

// RunProfileLaneUnits publishes one export and schedules singleton requests
// within the already-admitted train or Daily run. A nonzero check exit still
// yields a complete result; a transport stop cancels and joins running sends.
func RunProfileLaneUnits(ctx context.Context, p plan.Profile, b *bundle.Bundle, request RunnerRequest, exportDirectory string) ([]RunnerResult, error) {
	if err := validateRunnerRequest(p, b, request, "runner", true); err != nil {
		return nil, err
	}
	q := p.Qualification
	if !q.LaneUnits || q.NodeLanes == nil || q.CheckConcurrency != 1 || request.LaneUnit {
		return nil, fmt.Errorf("%w: lane train requires the serial lane policy", ErrTransport)
	}
	exported, err := b.Export(ctx, exportDirectory)
	if err != nil {
		return nil, err
	}
	results := make([]RunnerResult, len(request.Checks))
	safe := parallelCheckAdmissions(p, request.Checks)
	err = runLaneUnitWaves(ctx, q.NodeLanes.Count, request.Checks, safe, func(runCtx context.Context, i int) error {
		unit := request
		unit.LaneUnit = true
		unit.Checks = request.Checks[i : i+1]
		result, runErr := runProfileExported(runCtx, p, unit, exported)
		if runErr != nil {
			return laneUnitError(unit.Checks[0].ID, i, runErr)
		}
		results[i] = result
		return nil
	})
	if err != nil {
		return nil, err
	}
	return results, nil
}

// runLaneUnitWaves applies the same Profile-bound overlap policy as the
// multi-check receiver to independently transported singleton requests.
// Contiguous explicitly-safe checks may share node lanes. Every unmarked
// check drains the preceding wave and runs alone before later work starts.
func runLaneUnitWaves(ctx context.Context, concurrency int, checks []plan.RequiredCheck, safe map[string]bool, run func(context.Context, int) error) error {
	if concurrency < 1 {
		return fmt.Errorf("%w: lane concurrency must be positive", ErrTransport)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for first := 0; first < len(checks); {
		end := first + 1
		if safe[checks[first].ID] {
			for end < len(checks) && safe[checks[end].ID] {
				end++
			}
		}
		jobs := make(chan int)
		var workers sync.WaitGroup
		var firstFailure sync.Once
		var runErr error
		for range min(concurrency, end-first) {
			workers.Go(func() {
				for i := range jobs {
					if ctx.Err() != nil {
						return
					}
					if err := run(ctx, i); err != nil {
						firstFailure.Do(func() {
							runErr = err
							cancel()
						})
						return
					}
				}
			})
		}
	dispatch:
		for i := first; i < end; i++ {
			select {
			case jobs <- i:
			case <-ctx.Done():
				break dispatch
			}
		}
		close(jobs)
		workers.Wait()
		if runErr != nil {
			return runErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		first = end
	}
	return nil
}

func runProfileExported(ctx context.Context, p plan.Profile, request RunnerRequest, exported bundle.Exported) (RunnerResult, error) {
	var result RunnerResult
	argv := p.Qualification.RunnerArgv
	if len(argv) == 0 || !filepath.IsAbs(argv[0]) {
		return result, fmt.Errorf("%w: runner argv unselected", ErrTransport)
	}
	for _, arg := range argv {
		if strings.ContainsRune(arg, 0) {
			return result, fmt.Errorf("%w: invalid runner argv", ErrTransport)
		}
	}
	request.Bundle.ArchivePath = exported.ArchivePath
	request.Bundle.ManifestPath = exported.ManifestPath
	raw, err := request.CanonicalJSON()
	if err != nil {
		return result, err
	}
	c := exec.CommandContext(ctx, argv[0], argv[1:]...)
	c.Env, err = runnerEnvironment(p)
	if err != nil {
		return result, fmt.Errorf("%w: execution PATH: %v", ErrTransport, err)
	}
	c.Stdin = bytes.NewReader(raw)
	c.Dir = "/"

	c.Cancel = func() error { return c.Process.Signal(syscall.SIGTERM) }
	c.WaitDelay = 35 * time.Second
	if request.Daily != nil {

		c.WaitDelay = 60 * time.Second
	}
	stdout, stderr, stderrAvailable, stderrTruncated, err := captureRunnerProcess(c, MaxRunnerResponseBytes)
	captureFailure := func(cause error) *runnerProcessError {

		outcome := "UNKNOWN"
		if lease, readErr := ReadRunnerLease(filepath.Join(filepath.Dir(filepath.Dir(exported.ArchivePath)), "runner-leases"), runnerDigest(raw)); readErr == nil {
			result.Lease = &lease.Ref
			if lease.Terminal != nil {
				outcome = lease.Terminal.Outcome
			}
		}
		var exitCode *int
		if c.ProcessState != nil && c.ProcessState.ExitCode() >= 0 {
			code := c.ProcessState.ExitCode()
			exitCode = &code
		}
		return &runnerProcessError{
			requestSHA256: runnerDigest(raw), terminalOutcome: outcome, exitCode: exitCode,
			stderr: stderr, stderrAvailable: stderrAvailable, stderrTruncated: stderrTruncated,
			cause: cause,
		}
	}
	if err != nil {
		cause := fmt.Errorf("%w: runner failed: %v; stderr=%q; fix: restore the selected runner transport, then qualify again", ErrTransport, err, stderr)
		failure := captureFailure(cause)
		return result, failure
	}
	result, err = DecodeRunnerResult(stdout)
	if err != nil {
		if request.LaneUnit {
			failure := captureFailure(err)
			return result, failure
		}
		return result, err
	}

	if err := validateRunnerResult(p, request, raw, result); err != nil {
		if request.LaneUnit {
			result = RunnerResult{}
			failure := captureFailure(err)
			return result, failure
		}
		return RunnerResult{}, err
	}
	if request.LaneUnit && result.Lease == nil {
		result = RunnerResult{}
		failure := captureFailure(fmt.Errorf("%w: lane unit requires a retained runner lease", ErrTransport))
		return result, failure
	}
	return result, nil
}

// FoldLaneResults checks the exact ordered union before any output or receipt
// is published. Each result was independently validated against its request.
func FoldLaneResults(request RunnerRequest, results []RunnerResult) (RunnerResult, error) {
	if len(results) == 0 || len(results) != len(request.Checks) {
		return RunnerResult{}, fmt.Errorf("%w: incomplete lane unit coverage", ErrTransport)
	}
	first := results[0]
	folded := RunnerResult{Node: first.Node, Toolchain: first.Toolchain, JJ: first.JJ, StartedAt: first.StartedAt, FinishedAt: first.FinishedAt, Checks: make([]RunnerCheckResult, 0, len(results))}
	seen := make(map[string]bool, len(results))
	bundle := RunnerBundleIdentity{request.Bundle.ManifestSHA256, request.Bundle.Paths, request.Bundle.Bytes}
	for i, result := range results {
		check := request.Checks[i]
		if len(result.Checks) != 1 || seen[check.ID] || result.Checks[0].ID != check.ID || result.Checks[0].SHA256 != check.SHA256 || !reflect.DeepEqual(result.Checks[0].Argv, check.Argv) {
			return RunnerResult{}, fmt.Errorf("%w: lane unit checks differ from the selected set", ErrTransport)
		}
		if !reflect.DeepEqual(result.Node, first.Node) || result.Toolchain != first.Toolchain || result.JJ != first.JJ || result.Bundle != bundle {
			return RunnerResult{}, fmt.Errorf("%w: lane unit execution observations differ", ErrTransport)
		}
		seen[check.ID] = true
		folded.Checks = append(folded.Checks, result.Checks[0])
		folded.StartedAt = min(folded.StartedAt, result.StartedAt)
		folded.FinishedAt = max(folded.FinishedAt, result.FinishedAt)
	}
	return folded, nil
}

func runnerEnvironment(p plan.Profile) ([]string, error) {
	path, err := plan.ExecutionPath(p)
	if err != nil {
		return nil, err
	}
	return []string{"PATH=" + path, "LC_ALL=C", "TZ=UTC"}, nil
}

// Regular unlinked capture files avoid a child-inherited pipe keeping Wait alive.
// The visible protocol has a hard byte bound; an overlarge result is never read
// unboundedly or accepted as a truncated protocol document.
func captureRunnerProcess(c *exec.Cmd, limit int) ([]byte, []byte, bool, bool, error) {
	out, err := os.CreateTemp("", "kuku-qualification-out-")
	if err != nil {
		return nil, nil, false, false, err
	}
	defer out.Close()
	_ = os.Remove(out.Name())
	errout, err := os.CreateTemp("", "kuku-qualification-err-")
	if err != nil {
		return nil, nil, false, false, err
	}
	defer errout.Close()
	_ = os.Remove(errout.Name())
	c.Stdout = out
	c.Stderr = errout
	runErr := c.Run()
	if _, err := out.Seek(0, io.SeekStart); err != nil {
		return nil, nil, false, false, err
	}
	raw, err := io.ReadAll(io.LimitReader(out, int64(limit)+1))
	if err != nil {
		return nil, nil, false, false, err
	}
	if _, err := errout.Seek(0, io.SeekStart); err != nil {
		return nil, nil, false, false, err
	}
	diagnostic, diagnosticErr := io.ReadAll(io.LimitReader(errout, 4097))
	available := diagnosticErr == nil
	truncated := available && len(diagnostic) > 4096
	if !available {
		diagnostic = nil
	} else if truncated {
		diagnostic = diagnostic[:4096]
	}
	if len(raw) > limit {
		return nil, diagnostic, available, truncated, fmt.Errorf("runner response exceeds bound")
	}
	return raw, diagnostic, available, truncated, runErr
}

func validateRunnerObservations(p plan.Profile, o RunnerObservations, checks []plan.RequiredCheck) error {
	if p.Qualification == nil {
		return ErrTransport
	}
	q := p.Qualification
	requiresEnvironment := q.RequiresEnvironment
	for _, set := range p.CheckSets {
		if set.RequiresEnvironment {
			for _, declared := range set.Checks {
				for _, selected := range checks {
					if declared.ID == selected.ID {
						requiresEnvironment = true
					}
				}
			}
		}
	}
	allowed := false
	for _, node := range q.Nodes {
		if node.Name == o.Node.Name && node.IDSHA256 == o.Node.IDSHA256 {
			allowed = true
			if requiresEnvironment {
				allowed = false
				if o.Node.EnvironmentSHA256 != nil {
					for _, sha := range node.EnvironmentSHA256s {
						if sha == *o.Node.EnvironmentSHA256 {
							allowed = true
						}
					}
				}
			}
		}
	}
	if !allowed || o.Node.EnvironmentSHA256 != nil && !runnerHex(*o.Node.EnvironmentSHA256, 64) {
		return fmt.Errorf("%w: node/environment observation", ErrTransport)
	}
	allowed = false
	for _, v := range q.Toolchains {
		if v.GoVersion == o.Toolchain.GoVersion && v.SHA256 == o.Toolchain.SHA256 {
			allowed = true
		}
	}
	if !allowed {
		return fmt.Errorf("%w: toolchain observation", ErrTransport)
	}
	allowed = false
	for _, v := range q.JJ {
		if v.Version == o.JJ.Version && v.SHA256 == o.JJ.SHA256 {
			allowed = true
		}
	}
	if !allowed {
		return fmt.Errorf("%w: jj observation", ErrTransport)
	}
	return nil
}
func runnerTime(s string) (time.Time, bool) {
	v, e := time.Parse("2006-01-02T15:04:05Z", s)
	return v, e == nil && v.Format("2006-01-02T15:04:05Z") == s
}
func validateRunnerResult(p plan.Profile, request RunnerRequest, raw []byte, r RunnerResult) error {
	if err := validateRunnerResultFields(p, request, raw, r); err != nil {
		return err
	}
	if r.Lease != nil {
		if err := VerifyRunnerResultLease(r, request); err != nil {
			return fmt.Errorf("%w: %v", ErrTransport, err)
		}
	}
	return nil
}

func validateRunnerResultFields(p plan.Profile, request RunnerRequest, raw []byte, r RunnerResult) error {
	if err := ValidateRunnerTransportRequest(p, request); err != nil {
		return fmt.Errorf("%w: response request and Profile binding: %v", ErrTransport, err)
	}
	if !RunnerResultVersionValid(r) || r.RequestSHA256 != runnerDigest(raw) || r.Bundle != (RunnerBundleIdentity{request.Bundle.ManifestSHA256, request.Bundle.Paths, request.Bundle.Bytes}) || len(r.Checks) != len(request.Checks) {
		return fmt.Errorf("%w: response binding", ErrTransport)
	}
	if err := validateRunnerObservations(p, RunnerObservations{r.Node, r.Toolchain, r.JJ}, request.Checks); err != nil {
		return err
	}
	start, ok := runnerTime(r.StartedAt)
	finish, ok2 := runnerTime(r.FinishedAt)
	if !ok || !ok2 || finish.Before(start) {
		return fmt.Errorf("%w: response time range", ErrTransport)
	}
	previous, fence := start, start
	parallel := p.Qualification != nil && p.Qualification.CheckConcurrency > 1
	safe := parallelCheckAdmissions(p, request.Checks)
	for i, check := range r.Checks {
		want := request.Checks[i]
		a, ok := runnerTime(check.StartedAt)
		z, ok2 := runnerTime(check.FinishedAt)
		invalidOrder := a.Before(previous)
		if parallel {
			invalidOrder = a.Before(fence) || (!safe[check.ID] && a.Before(previous))
		}
		if check.ID != want.ID || check.SHA256 != want.SHA256 || !reflect.DeepEqual(check.Argv, want.Argv) || check.RC < 0 || check.RC > 255 || check.Output == nil || len(check.Output) > request.OutputCapBytes || check.OutputTruncated && len(check.Output) != request.OutputCapBytes || check.RC == 0 && check.FailureClass != nil || !ok || !ok2 || invalidOrder || z.Before(a) || z.After(finish) {
			return fmt.Errorf("%w: incomplete or altered check result %q", ErrTransport, check.ID)
		}
		if z.After(previous) {
			previous = z
		}
		if !safe[check.ID] {
			fence = z
		}
		if check.FailureClass != nil && !runnerFailureClass(*check.FailureClass) {
			return fmt.Errorf("%w: unknown check failure class", ErrTransport)
		}
	}
	if parallel {

		for _, check := range r.Checks {
			a, _ := runnerTime(check.StartedAt)
			active := 0
			for _, other := range r.Checks {
				begin, _ := runnerTime(other.StartedAt)
				end, _ := runnerTime(other.FinishedAt)
				if !begin.After(a) && end.After(a) {
					active++
				}
			}
			if active > p.Qualification.CheckConcurrency {
				return fmt.Errorf("%w: check concurrency exceeded", ErrTransport)
			}
		}
	}
	return nil
}

// Processors the Go tools of one Daily check may use. See dailyFanoutBound.
const (
	dailySharedGoProcs = "GOMAXPROCS=2"
	dailyAloneGoProcs  = "GOMAXPROCS=4"
)

func dailyFanoutBound(p plan.Profile, request RunnerRequest) []string {
	if request.Daily == nil {
		return nil
	}
	procs := dailyAloneGoProcs
	if len(parallelCheckAdmissions(p, request.Checks)) != 0 {
		procs = dailySharedGoProcs
	}
	return []string{procs, "CARGO_BUILD_JOBS=2"}
}

// The admission is bound by the Profile digest and never comes from the
// request. Unmarked checks remain exclusive with every other check.
func parallelCheckAdmissions(p plan.Profile, selected []plan.RequiredCheck) map[string]bool {
	safe := make(map[string]bool)
	wanted := make(map[string]bool)
	for _, check := range selected {
		wanted[check.ID] = true
	}
	for _, set := range p.CheckSets {
		for _, check := range set.Checks {
			if wanted[check.ID] && check.ParallelSafe {
				safe[check.ID] = true
			}
		}
	}

	for _, check := range selected {
		if !safe[check.ID] {
			continue
		}
		for _, other := range selected {
			if !safe[other.ID] && check.SHA256 == other.SHA256 && reflect.DeepEqual(check.Argv, other.Argv) {
				delete(safe, check.ID)
				break
			}
		}
	}
	return safe
}

// ReceivedTreeCustody carries caller-retained request and tree descriptors
// across full-tree verification and check execution without pathname
// re-resolution. The caller owns the underlying descriptors and closes them
// after execution returns.
type ReceivedTreeCustody struct {
	ReqRoot   *os.Root
	CloneRoot *os.Root
	CloneDir  string
	Rebind    func() error
}

// RunReceived is the node-side primitive. Observations must be measured by the
// selected runner, not accepted from the request. This function first rehashes
// the complete received tree; every check then runs even after an earlier RED.
// It provides no sandbox by itself: the selected runner must establish its fence.
// A mixed cohort includes its local-static-tagged checks at this same remote
// node; no local result is fabricated and no selected check is dropped.
func RunReceived(ctx context.Context, p plan.Profile, request RunnerRequest, receivedRoot string, canonicalManifest []byte, observed RunnerObservations) (RunnerResult, error) {
	return runReceived(ctx, p, request, receivedRoot, canonicalManifest, observed, "runner", "", "", nil)
}

// RunReceivedWithLaneTmp receives an already-owned short per-unit directory.
// A TMPDIR is scratch selection, not a sandbox or authority boundary.
func RunReceivedWithLaneTmp(ctx context.Context, p plan.Profile, request RunnerRequest, receivedRoot string, canonicalManifest []byte, observed RunnerObservations, scratch string) (RunnerResult, error) {
	if !filepath.IsAbs(scratch) || filepath.Clean(scratch) != scratch || scratch == "/tmp" {
		return RunnerResult{}, fmt.Errorf("%w: invalid lane temporary directory", ErrTransport)
	}
	return runReceived(ctx, p, request, receivedRoot, canonicalManifest, observed, "runner", scratch, "", nil)
}

// RunReceivedWithLaneTmpCustody is the retained-custody variant of
// RunReceivedWithLaneTmp.
func RunReceivedWithLaneTmpCustody(ctx context.Context, p plan.Profile, request RunnerRequest, receivedRoot string, canonicalManifest []byte, observed RunnerObservations, scratch string, custody ReceivedTreeCustody) (RunnerResult, error) {
	if !filepath.IsAbs(scratch) || filepath.Clean(scratch) != scratch || scratch == "/tmp" {
		return RunnerResult{}, fmt.Errorf("%w: invalid lane temporary directory", ErrTransport)
	}
	return runReceived(ctx, p, request, receivedRoot, canonicalManifest, observed, "runner", scratch, "", &custody)
}

// RunReceivedWithLaneResources receives directories allocated by the selected
// node adapter. The disk target is runner-owned and never comes from a request.
func RunReceivedWithLaneResources(ctx context.Context, p plan.Profile, request RunnerRequest, receivedRoot string, canonicalManifest []byte, observed RunnerObservations, scratch, cargoTarget string) (RunnerResult, error) {
	if !filepath.IsAbs(scratch) || filepath.Clean(scratch) != scratch || scratch == "/tmp" {
		return RunnerResult{}, fmt.Errorf("%w: invalid lane temporary directory", ErrTransport)
	}
	return runReceived(ctx, p, request, receivedRoot, canonicalManifest, observed, "runner", scratch, cargoTarget, nil)
}

// RunReceivedWithLaneResourcesCustody is the retained-custody variant of
// RunReceivedWithLaneResources.
func RunReceivedWithLaneResourcesCustody(ctx context.Context, p plan.Profile, request RunnerRequest, receivedRoot string, canonicalManifest []byte, observed RunnerObservations, scratch, cargoTarget string, custody ReceivedTreeCustody) (RunnerResult, error) {
	if !filepath.IsAbs(scratch) || filepath.Clean(scratch) != scratch || scratch == "/tmp" {
		return RunnerResult{}, fmt.Errorf("%w: invalid lane temporary directory", ErrTransport)
	}
	return runReceived(ctx, p, request, receivedRoot, canonicalManifest, observed, "runner", scratch, cargoTarget, &custody)
}

// RunLocalStatic is an explicit labelled local route. It never accepts a runner
// check, and is never called as transport recovery. Its Profile must separately
// admit this node and its exact observations.
func RunLocalStatic(ctx context.Context, p plan.Profile, request RunnerRequest, receivedRoot string, canonicalManifest []byte, observed RunnerObservations) (RunnerResult, error) {
	return runReceived(ctx, p, request, receivedRoot, canonicalManifest, observed, "local-static", "", "", nil)
}

func runReceived(ctx context.Context, p plan.Profile, request RunnerRequest, root string, manifest []byte, observed RunnerObservations, execution, laneTmp, cargoTarget string, custody *ReceivedTreeCustody) (RunnerResult, error) {
	var result RunnerResult
	m, err := bundle.DecodeManifest(manifest)
	if err != nil {
		return result, err
	}
	if !filepath.IsAbs(root) || ValidateDailyBinding(request.Daily) != nil || request.Schema != RunnerRequestSchema || !runnerHex(request.PlanSHA256, 64) || !runnerHex(request.CheckSetSHA256, 64) || request.Commit != m.Commit || request.Tree != m.Tree || request.Bundle.ManifestSHA256 != runnerDigest(manifest) || request.Bundle.Paths != m.Paths || request.Bundle.Bytes != m.Bytes || p.Qualification == nil || request.OutputCapBytes != p.Qualification.OutputCapBytes || request.OutputCapBytes < 1 || request.OutputCapBytes > 262144 || len(request.Checks) < 1 {
		return result, fmt.Errorf("%w: received manifest binding", ErrTransport)
	}
	if err := admitRunnerReply(request.Checks, request.OutputCapBytes); err != nil {
		return result, err
	}
	if err := validateLaneUnit(p, request); err != nil {
		return result, err
	}
	if request.LaneUnit && (laneTmp == "" || cargoTarget == "" || cargoTarget == laneTmp) {
		return result, fmt.Errorf("%w: lane unit requires private scratch and Cargo target", ErrTransport)
	}
	if laneTmp != "" && p.Qualification.CheckConcurrency > 1 {
		return result, fmt.Errorf("%w: lane temp requires serial checks", ErrTransport)
	}
	wallCargo := p.Qualification.CargoTargetMode == plan.CargoTargetOwnedWallDiskV1
	if cargoTarget != "" && ((!wallCargo && !request.LaneUnit) || !filepath.IsAbs(cargoTarget) || filepath.Clean(cargoTarget) != cargoTarget || cargoTarget == "/") {
		return result, fmt.Errorf("%w: invalid owned Cargo target", ErrTransport)
	}
	profileSHA, err := plan.ProfileDigest(p)
	if err != nil || profileSHA != request.ProfileSHA256 {
		return result, fmt.Errorf("%w: received Profile binding", ErrTransport)
	}
	seen := map[string]bool{}
	for _, check := range request.Checks {
		registered := false
		for _, set := range p.CheckSets {
			for _, r := range set.Checks {
				if set.Execution == check.Execution && executionPermitted(execution, check.Execution) && r.ID == check.ID && r.SHA256 == check.SHA256 && reflect.DeepEqual(r.Argv, check.Argv) {
					registered = true
				}
			}
		}
		if !registered || seen[check.ID] || len(check.Argv) == 0 || !filepath.IsAbs(check.Argv[0]) {
			return result, fmt.Errorf("%w: received exact check vector", ErrTransport)
		}
		seen[check.ID] = true
		if wallCargo {
			isCargo, classifyErr := plan.CargoWallCheck(check.Argv)
			if classifyErr != nil || (isCargo && cargoTarget == "") {
				return result, fmt.Errorf("%w: owned Cargo target required for admitted check", ErrTransport)
			}
		}
	}
	if err := validateRunnerObservations(p, observed, request.Checks); err != nil {
		return result, err
	}
	if custody != nil {
		if custody.ReqRoot == nil || custody.CloneRoot == nil || custody.Rebind == nil || !filepath.IsAbs(custody.CloneDir) || filepath.Clean(custody.CloneDir) != custody.CloneDir {
			return result, fmt.Errorf("%w: retained tree custody incomplete", ErrTransport)
		}
		if err := custody.Rebind(); err != nil {
			return result, fmt.Errorf("%w: retained tree custody rebind before verify: %v", ErrTransport, err)
		}
		if err := bundle.VerifyTreeRoot(ctx, custody.CloneRoot, manifest); err != nil {
			return result, err
		}
		if err := custody.Rebind(); err != nil {
			return result, fmt.Errorf("%w: retained tree custody rebind after verify: %v", ErrTransport, err)
		}
	} else if err := bundle.VerifyTree(ctx, root, manifest); err != nil {
		return result, err
	}
	raw, err := request.CanonicalJSON()
	if err != nil {
		return result, err
	}
	result = RunnerResult{Schema: RunnerResultSchema, RequestSHA256: runnerDigest(raw), Bundle: RunnerBundleIdentity{request.Bundle.ManifestSHA256, request.Bundle.Paths, request.Bundle.Bytes}, Node: observed.Node, Toolchain: observed.Toolchain, JJ: observed.JJ, Checks: []RunnerCheckResult{}, StartedAt: time.Now().UTC().Format("2006-01-02T15:04:05Z")}
	environment, err := runnerEnvironment(p)
	if err != nil {
		return RunnerResult{}, fmt.Errorf("%w: execution PATH: %v", ErrTransport, err)
	}
	environment = append(environment, dailyFanoutBound(p, request)...)
	if laneTmp != "" {
		environment = append(environment, "TMPDIR="+laneTmp)
	}
	var unitArgv []string
	captureDirectory := ""
	if request.LaneUnit {
		home := filepath.Join(laneTmp, "home")
		unitArgv, environment, err = laneUnitCommand(request.Checks[0].Argv, environment, home, cargoTarget)
		if err != nil {
			return RunnerResult{}, err
		}
		if err := os.Mkdir(home, 0700); err != nil {
			return RunnerResult{}, fmt.Errorf("%w: lane unit home: %v", ErrTransport, err)
		}
		captureDirectory = filepath.Dir(root)
	}
	result.Checks = make([]RunnerCheckResult, len(request.Checks))
	concurrency := p.Qualification.CheckConcurrency
	if concurrency < 1 {
		concurrency = 1
	}
	safe := parallelCheckAdmissions(p, request.Checks)
	var custodyMu sync.Mutex
	var custodyErr error
	recordCustodyErr := func(err error) {
		if err == nil {
			return
		}
		custodyMu.Lock()
		if custodyErr == nil {
			custodyErr = err
		}
		custodyMu.Unlock()
	}
	hasCustodyErr := func() bool {
		custodyMu.Lock()
		defer custodyMu.Unlock()
		return custodyErr != nil
	}
	runCheck := func(i int) {
		if custody != nil {
			if hasCustodyErr() {
				return
			}
			if err := custody.Rebind(); err != nil {
				recordCustodyErr(fmt.Errorf("%w: retained tree custody rebind before check: %v", ErrTransport, err))
				return
			}
		}
		check := request.Checks[i]
		r := RunnerCheckResult{ID: check.ID, SHA256: check.SHA256, Argv: append([]string{}, check.Argv...), Output: []byte{}, StartedAt: time.Now().UTC().Format("2006-01-02T15:04:05Z")}
		argv := check.Argv
		if request.LaneUnit {
			argv = unitArgv
		}
		argv, cargo, bindErr := bindCargo(ctx, argv, check.SHA256)
		if bindErr != nil {
			recordCustodyErr(bindErr)
			return
		}
		workDir := root
		if custody != nil {
			workDir = custody.CloneDir
		}
		var scratchDirs []string
		if laneTmp != "" {
			scratchDirs = append(scratchDirs, laneTmp)
		}
		if cargoTarget != "" {
			scratchDirs = append(scratchDirs, cargoTarget)
		}
		if len(p.Qualification.ProtectRecordRoots) > 0 {
			var isoErr error
			argv, isoErr = wrapRecordRootIsolation(argv, workDir, scratchDirs, p.Qualification.ProtectRecordRoots)
			if isoErr != nil {
				recordCustodyErr(isoErr)
				return
			}
		}
		c := exec.CommandContext(ctx, argv[0], argv[1:]...)
		c.Env = append([]string{}, environment...)
		if wallCargo && !request.LaneUnit {
			if isCargo, _ := plan.CargoWallCheck(check.Argv); isCargo {

				c.Env = append(c.Env, "CARGO_TARGET_DIR="+cargoTarget, "CARGO_BUILD_BUILD_DIR="+cargoTarget)
			}
		}
		c.Dir = workDir
		c.WaitDelay = 5 * time.Second
		var output []byte
		var truncated bool
		var rc int
		var runErr error
		if custody != nil {
			if concurrency > 1 {
				scratchName, mkErr := createRootTempDir(custody.ReqRoot, ".kuku-check-tmp-")
				if mkErr == nil {
					defer func() { _ = custody.ReqRoot.RemoveAll(scratchName) }()
					c.Env = append(c.Env, "TMPDIR="+filepath.Join(custody.ReqRoot.Name(), scratchName))
					output, truncated, rc, runErr = captureCheckRoot(c, request.OutputCapBytes, custody.ReqRoot)
				} else {
					output, rc, runErr = []byte{}, 255, mkErr
				}
			} else {
				output, truncated, rc, runErr = captureCheckRoot(c, request.OutputCapBytes, custody.ReqRoot)
			}
		} else if concurrency > 1 {
			var scratch string

			scratch, runErr = os.MkdirTemp(filepath.Dir(root), ".kuku-check-tmp-")
			if runErr == nil {
				defer os.RemoveAll(scratch)
				c.Env = append(c.Env, "TMPDIR="+scratch)
				output, truncated, rc, runErr = captureCheck(c, request.OutputCapBytes, scratch)
			} else {
				output, rc = []byte{}, 255
			}
		} else {
			output, truncated, rc, runErr = captureCheck(c, request.OutputCapBytes, captureDirectory)
		}
		if err := cargo.verify(ctx); err != nil {
			recordCustodyErr(err)
			return
		}
		r.Output = output
		r.OutputTruncated = truncated
		r.RC = rc
		if runErr != nil {
			class := classifyCheckFailure(ctx, runErr, output)
			r.FailureClass = &class
		}
		r.FinishedAt = time.Now().UTC().Format("2006-01-02T15:04:05Z")
		result.Checks[i] = r
	}

	for first := 0; first < len(request.Checks); {
		if concurrency == 1 || !safe[request.Checks[first].ID] {
			runCheck(first)
			first++
			continue
		}
		end := first
		for end < len(request.Checks) && safe[request.Checks[end].ID] {
			end++
		}
		jobs := make(chan int)
		var workers sync.WaitGroup
		for i := 0; i < concurrency && i < end-first; i++ {
			workers.Add(1)
			go func() {
				defer workers.Done()
				for index := range jobs {
					runCheck(index)
				}
			}()
		}
		for i := first; i < end; i++ {
			jobs <- i
		}
		close(jobs)
		workers.Wait()
		first = end
	}
	if hasCustodyErr() {
		return RunnerResult{}, custodyErr
	}
	result.FinishedAt = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	if err := validateRunnerResult(p, request, raw, result); err != nil {
		return RunnerResult{}, err
	}
	return result, nil
}

func laneUnitCommand(argv, environment []string, home, target string) ([]string, []string, error) {
	environment = append(environment, "HOME="+home, "CARGO_TARGET_DIR="+target, "CARGO_BUILD_BUILD_DIR="+target)
	command := argv
	if argv[0] == "/usr/bin/env" {
		launched := []string{argv[0]}
		var declaredHome string
		cargoHome, rustupHome := false, false
		i := 1
		for ; i < len(argv); i++ {
			key, value, ok := strings.Cut(argv[i], "=")
			if !ok || strings.HasPrefix(key, "-") {
				break
			}
			switch key {
			case "HOME":
				declaredHome = value
			case "TMPDIR", "CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR", "CARGO_BUILD_BUILD_DIR":
			default:
				cargoHome = cargoHome || key == "CARGO_HOME"
				rustupHome = rustupHome || key == "RUSTUP_HOME"
				launched = append(launched, argv[i])
			}
		}
		command = argv[i:]
		if len(command) == 0 || strings.HasPrefix(command[0], "-") {
			return nil, nil, fmt.Errorf("%w: lane unit requires a direct env command", ErrTransport)
		}
		if filepath.IsAbs(declaredHome) {
			if !cargoHome {
				environment = append(environment, "CARGO_HOME="+filepath.Join(declaredHome, ".cargo"))
			}
			if !rustupHome {
				environment = append(environment, "RUSTUP_HOME="+filepath.Join(declaredHome, ".rustup"))
			}
		}
		argv = append(launched, command...)
	}
	if filepath.Base(command[0]) == "cargo" {
		for _, arg := range command[1:] {
			for _, option := range []string{"--target-dir", "--build-dir", "--config"} {
				if arg == option || strings.HasPrefix(arg, option+"=") {
					return nil, nil, fmt.Errorf("%w: lane unit refuses Cargo target overrides", ErrTransport)
				}
			}
		}
	}
	return argv, environment, nil
}
func runnerFailureClass(value string) bool {
	switch value {
	case "ASSERTION", "BUILD", "TIMEOUT", "CRASH", "RESOURCE", "ENVIRONMENT", "TRANSPORT", "UNCLASSIFIED":
		return true
	default:
		return false
	}
}

func classifyCheckFailure(ctx context.Context, err error, output []byte) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "TIMEOUT"
	}
	if ctx.Err() != nil {
		return "ENVIRONMENT"
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {

		build := false
		for _, line := range bytes.Split(output, []byte("\n")) {
			line = bytes.TrimSpace(line)
			if bytes.Equal(line, []byte("rustc-LLVM ERROR: out of memory")) {
				return "RESOURCE"
			}
			if exit.ExitCode() == 101 && (bytes.Equal(line, []byte("error: could not compile")) || bytes.HasPrefix(line, []byte("error: could not compile "))) {
				build = true
			}
		}
		if build {
			return "BUILD"
		}
		if exit.ExitCode() < 0 {
			return "CRASH"
		}
		return "ASSERTION"
	}
	var start *os.PathError
	if errors.As(err, &start) {
		return "ENVIRONMENT"
	}
	return "UNCLASSIFIED"
}

// captureCheck runs c with stdout and stderr spooled to one unlinked file and
// returns the kept bytes, whether the stream exceeded cap, the exit code and the
// run error. A stream within cap is kept whole. A longer stream is kept as its
// head, one marker line and its tail, filled to exactly cap bytes, so every
// reader's invariant holds unchanged (len <= cap; truncated => len == cap) while
// a receipt still carries the final lines, where a test runner prints its
// summary. The marker names the omitted and total byte counts and the sha256 of
// the whole stream, so the kept bytes state honestly what they are.
func captureCheck(c *exec.Cmd, cap int, directory string) ([]byte, bool, int, error) {
	f, err := os.CreateTemp(directory, "kuku-qualification-check-")
	if err != nil {
		return []byte{}, false, 255, err
	}
	defer f.Close()
	_ = os.Remove(f.Name())
	return runCapturedCheck(c, f, cap)
}

var (
	custodyTempMu  sync.Mutex
	custodyTempSeq uint64
)

func nextCustodyTempName(prefix string) string {
	custodyTempMu.Lock()
	custodyTempSeq++
	seq := custodyTempSeq
	custodyTempMu.Unlock()
	return prefix + strconv.Itoa(os.Getpid()) + "-" + strconv.FormatUint(seq, 10) + "-" + strconv.FormatInt(time.Now().UnixNano(), 16)
}

func createRootTempFile(root *os.Root, prefix string) (*os.File, string, error) {
	if root == nil {
		return nil, "", errors.New("retained request root unavailable")
	}
	for range 64 {
		name := nextCustodyTempName(prefix)
		f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err == nil {
			return f, name, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, "", err
		}
	}
	return nil, "", errors.New("retained spool file allocation exhausted")
}

func createRootTempDir(root *os.Root, prefix string) (string, error) {
	if root == nil {
		return "", errors.New("retained request root unavailable")
	}
	for range 64 {
		name := nextCustodyTempName(prefix)
		err := root.Mkdir(name, 0700)
		if err == nil {
			return name, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return "", err
		}
	}
	return "", errors.New("retained scratch directory allocation exhausted")
}

// captureCheckRoot runs c with stdout and stderr spooled to one O_EXCL file
// created and unlinked strictly through the retained request root.
func captureCheckRoot(c *exec.Cmd, cap int, reqRoot *os.Root) ([]byte, bool, int, error) {
	f, name, err := createRootTempFile(reqRoot, ".kuku-qualification-check-")
	if err != nil {
		return []byte{}, false, 255, err
	}
	defer f.Close()
	if err := reqRoot.Remove(name); err != nil {
		return []byte{}, false, 255, err
	}
	return runCapturedCheck(c, f, cap)
}

func runCapturedCheck(c *exec.Cmd, f *os.File, cap int) ([]byte, bool, int, error) {
	c.Stdout = f
	c.Stderr = f
	runErr := c.Run()
	rc := 0
	if runErr != nil {
		rc = 255
		var ee *exec.ExitError
		if errors.As(runErr, &ee) && ee.ExitCode() >= 0 && ee.ExitCode() <= 255 {
			rc = ee.ExitCode()
		}
	}
	info, err := f.Stat()
	if err != nil {
		return []byte{}, false, 255, err
	}
	if info.Size() <= int64(cap) {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return []byte{}, false, 255, err
		}
		raw, err := io.ReadAll(io.LimitReader(f, int64(cap)+1))
		if err != nil {
			return []byte{}, false, 255, err
		}
		if len(raw) > cap {
			return raw[:cap], true, rc, runErr
		}
		return raw, false, rc, runErr
	}
	kept, err := keepHeadAndTail(f, info.Size(), cap)
	if err != nil {
		return []byte{}, false, 255, err
	}
	return kept, true, rc, runErr
}

// captureTailMax bounds the tail kept from an over-long check stream: a quarter
// of the cap, at most 64 KiB. The head takes the rest of the cap.
const captureTailMax = 64 << 10

// keepHeadAndTail reads a spooled stream of size bytes (size > cap) and returns
// exactly cap bytes: head, marker line, tail. When cap is too small to hold a
// marker and any head at all, it keeps the head alone, as the guard always did.
func keepHeadAndTail(f *os.File, size int64, cap int) ([]byte, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, f); err != nil {
		return nil, err
	}
	sum := hex.EncodeToString(digest.Sum(nil))
	tail := cap / 4
	if tail > captureTailMax {
		tail = captureTailMax
	}
	// The marker's length depends on the digits of the omitted count, which
	// depends on the marker's length: a few rounds settle it.
	var marker string
	head := 0
	for round := 0; round < 4; round++ {
		omitted := size - int64(head) - int64(tail)
		marker = fmt.Sprintf("\n[kuku: output truncated: %d bytes omitted of %d; full stream sha256 %s]\n", omitted, size, sum)
		head = cap - tail - len(marker)
	}
	if head < 1 || int64(head)+int64(tail)+int64(len(marker)) != int64(cap) || size-int64(head)-int64(tail) < 1 {
		raw := make([]byte, cap)
		if _, err := f.ReadAt(raw, 0); err != nil {
			return nil, err
		}
		return raw, nil
	}
	kept := make([]byte, 0, cap)
	headBytes := make([]byte, head)
	if _, err := f.ReadAt(headBytes, 0); err != nil {
		return nil, err
	}
	tailBytes := make([]byte, tail)
	if tail > 0 {
		if _, err := f.ReadAt(tailBytes, size-int64(tail)); err != nil {
			return nil, err
		}
	}
	kept = append(kept, headBytes...)
	kept = append(kept, marker...)
	kept = append(kept, tailBytes...)
	return kept, nil
}
