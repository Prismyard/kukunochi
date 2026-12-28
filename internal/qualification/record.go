package qualification

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/checkreuse"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/plan"
)

const (
	RecordSchema   = "bifrost.guard-qualification.v1"
	RecordSchemaV2 = "bifrost.guard-qualification.v2"
	RecordSchemaV3 = "bifrost.guard-qualification.v3"
	RecordSchemaV4 = "bifrost.guard-qualification.v4"
)

var ErrRecord = errors.New("qualification record refused")

type CheckClass struct {
	Class         string  `json:"class"`
	RequiresCheck *string `json:"requires_check"`
}
type CheckSet struct {
	ID      string       `json:"id"`
	SHA256  string       `json:"sha256"`
	Classes []CheckClass `json:"classes"`
}
type BundleBinding struct {
	ManifestSHA256 string `json:"manifest_sha256"`
	Paths          int    `json:"paths"`
	Bytes          int64  `json:"bytes"`
}
type NodeBinding struct {
	Name     string `json:"name"`
	IDSHA256 string `json:"id_sha256"`
}
type ToolchainBinding struct {
	GoVersion string `json:"go_version"`
	SHA256    string `json:"sha256"`
}
type JJBinding struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}
type ArtifactRef struct {
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}
type ReproducerRef struct {
	Kind   string `json:"kind"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}
type RepairRef struct {
	OfAttemptID           *string `json:"of_attempt_id"`
	OfQualificationSHA256 *string `json:"of_qualification_sha256"`
	Candidate             *string `json:"candidate"`
}
type CheckResult struct {
	ID              string       `json:"id"`
	SHA256          string       `json:"sha256"`
	Argv            []string     `json:"argv"`
	RC              int          `json:"rc"`
	OutputSHA256    string       `json:"output_sha256"`
	OutputBytes     int64        `json:"output_bytes"`
	OutputTruncated bool         `json:"output_truncated"`
	FailureClass    *string      `json:"failure_class"`
	Phase           *string      `json:"phase"`
	StartedAt       *string      `json:"started_at"`
	FinishedAt      *string      `json:"finished_at"`
	OutputRef       *ArtifactRef `json:"output_ref"`
}
type Predecessor = plan.Predecessor
type Writer struct {
	Impl          string  `json:"impl"`
	Version       string  `json:"version"`
	BinarySHA256  string  `json:"binary_sha256"`
	ShimSHA256    *string `json:"shim_sha256"`
	ProfileSHA256 string  `json:"profile_sha256"`
	Confidence    string  `json:"confidence"`
}

// RecordInput is detached data, never an imported qualification handle. NewRecord
// validates shape; Rebind separately proves every execution and repository binding.
type RecordInput struct {
	Schema            string                  `json:"schema"`
	Authority         bool                    `json:"authority"`
	PlanSHA256        string                  `json:"plan_sha256"`
	ProfileSHA256     string                  `json:"profile_sha256"`
	CheckSet          CheckSet                `json:"check_set"`
	Candidate         string                  `json:"candidate"`
	Tree              string                  `json:"tree"`
	Base              string                  `json:"base"`
	Scope             jj.LandingScopeEvidence `json:"scope"`
	Bundle            BundleBinding           `json:"bundle"`
	Node              NodeBinding             `json:"node"`
	Toolchain         ToolchainBinding        `json:"toolchain"`
	JJ                JJBinding               `json:"jj"`
	RunnerArgvSHA256  string                  `json:"runner_argv_sha256"`
	EnvironmentSHA256 *string                 `json:"environment_sha256"`
	AttemptID         *string                 `json:"attempt_id"`
	Checks            []CheckResult           `json:"checks"`
	Result            string                  `json:"result"`
	StartedAt         string                  `json:"started_at"`
	FinishedAt        string                  `json:"finished_at"`
	ReproducerRef     *ReproducerRef          `json:"reproducer_ref"`
	Repair            *RepairRef              `json:"repair"`
	Predecessor       *Predecessor            `json:"predecessor"`
	Writer            Writer                  `json:"writer"`
}

// RecordInputV2 adds a mandatory lease binding around the unchanged closed v1
// qualification body. The outer schema is the only lease-aware receipt contract.
type RecordInputV2 struct {
	Schema        string         `json:"schema"`
	Qualification RecordInput    `json:"qualification"`
	RunnerLease   RunnerLeaseRef `json:"runner_lease"`
}

// LaneRunnerResult records one canonical runner response by digest. The
// qualification body holds its check result and output content address.
type LaneRunnerResult struct {
	CheckID      string         `json:"check_id"`
	ResultSHA256 string         `json:"result_sha256"`
	StartedAt    string         `json:"started_at"`
	FinishedAt   string         `json:"finished_at"`
	RunnerLease  RunnerLeaseRef `json:"runner_lease"`
}

type RecordInputV4 struct {
	Schema        string             `json:"schema"`
	Qualification RecordInput        `json:"qualification"`
	RunnerResults []LaneRunnerResult `json:"runner_results"`
	DeliberateRed bool               `json:"deliberate_red,omitempty"`
}

type Record struct {
	canonical string
	digest    string
	storeMu   sync.RWMutex
	directory string
}

func (r *Record) Digest() string {
	if r == nil {
		return ""
	}
	return r.digest
}
func (r *Record) CanonicalJSON() []byte {
	if r == nil {
		return nil
	}
	return []byte(r.canonical)
}
func (r *Record) Schema() string {
	if r == nil {
		return ""
	}
	var header struct {
		Schema string `json:"schema"`
	}
	_ = json.Unmarshal([]byte(r.canonical), &header)
	return header.Schema
}

// View returns the unchanged v1 qualification body. Versioned execution and
// lease proof remain available through the version-specific accessors.
func (r *Record) View() RecordInput {
	var v RecordInput
	if r != nil {
		if r.Schema() == RecordSchemaV2 {
			var v2 RecordInputV2
			_ = json.Unmarshal([]byte(r.canonical), &v2)
			return v2.Qualification
		}
		if r.Schema() == RecordSchemaV3 {
			var v3 RecordInputV3
			_ = json.Unmarshal([]byte(r.canonical), &v3)
			return v3.Qualification
		}
		if r.Schema() == RecordSchemaV4 {
			return r.laneView().Qualification
		}
		_ = json.Unmarshal([]byte(r.canonical), &v)
	}
	return v
}

func (r *Record) laneView() RecordInputV4 {
	var v RecordInputV4
	_ = json.Unmarshal([]byte(r.canonical), &v)
	return v
}

// NewLaneRecord retains a compact projection of each exact runner response.
// It checks the projection against the body before the receipt can be written.
func NewLaneRecord(body RecordInput, results []RunnerResult, deliberateRed bool) (*Record, error) {
	if len(results) != len(body.Checks) {
		return nil, recordError("lane results do not cover every check")
	}
	input := RecordInputV4{Schema: RecordSchemaV4, Qualification: body, RunnerResults: make([]LaneRunnerResult, len(results)), DeliberateRed: deliberateRed}
	for i, result := range results {
		if result.Schema != RunnerResultSchemaV2 || result.Lease == nil || result.RequestSHA256 != result.Lease.RequestSHA256 ||
			result.Bundle != (RunnerBundleIdentity{body.Bundle.ManifestSHA256, body.Bundle.Paths, body.Bundle.Bytes}) ||
			result.Node.Name != body.Node.Name || result.Node.IDSHA256 != body.Node.IDSHA256 || !reflect.DeepEqual(result.Node.EnvironmentSHA256, body.EnvironmentSHA256) ||
			result.Toolchain != (RunnerToolchain{body.Toolchain.GoVersion, body.Toolchain.SHA256}) || result.JJ != (RunnerJJ{body.JJ.Version, body.JJ.SHA256}) ||
			len(result.Checks) != 1 {
			return nil, recordError("lane result binding")
		}
		actual, check := result.Checks[0], body.Checks[i]
		if check.StartedAt == nil || check.FinishedAt == nil || actual.ID != check.ID || actual.SHA256 != check.SHA256 || !reflect.DeepEqual(actual.Argv, check.Argv) ||
			actual.RC != check.RC || actual.Output == nil || recordDigest(actual.Output) != check.OutputSHA256 || int64(len(actual.Output)) != check.OutputBytes ||
			actual.OutputTruncated != check.OutputTruncated || !reflect.DeepEqual(actual.FailureClass, check.FailureClass) ||
			actual.StartedAt != *check.StartedAt || actual.FinishedAt != *check.FinishedAt {
			return nil, recordError("lane check result differs from the qualification body")
		}
		raw, err := result.CanonicalJSON()
		if err != nil {
			return nil, err
		}
		input.RunnerResults[i] = LaneRunnerResult{CheckID: actual.ID, ResultSHA256: recordDigest(raw), StartedAt: result.StartedAt, FinishedAt: result.FinishedAt, RunnerLease: *result.Lease}
	}
	return NewRecordV4(input)
}

func NewRecordV4(input RecordInputV4) (*Record, error) {
	if input.Schema != RecordSchemaV4 {
		return nil, recordError("v4 schema")
	}
	body, err := NewRecord(input.Qualification)
	if err != nil {
		return nil, err
	}
	v := body.View()
	input.Qualification = v
	if len(input.RunnerResults) != len(v.Checks) {
		return nil, recordError("lane results do not cover every check")
	}
	seenChecks, seenRequests, seenLeases := map[string]bool{}, map[string]bool{}, map[string]bool{}
	start, finish := input.RunnerResults[0].StartedAt, input.RunnerResults[0].FinishedAt
	red := input.DeliberateRed
	for i, unit := range input.RunnerResults {
		check, ref := v.Checks[i], unit.RunnerLease
		if unit.CheckID != check.ID || seenChecks[check.ID] || !recordHex(unit.ResultSHA256, 64) ||
			validateRunnerLeaseRef(&ref) != nil || seenRequests[ref.RequestSHA256] || seenLeases[ref.LeaseID] ||
			!strings.HasPrefix(ref.LeaseID, v.Bundle.ManifestSHA256+"-") || ref.UnitID != RunnerUnitID(ref.LeaseID, false) ||
			!recordUTC(unit.StartedAt) || !recordUTC(unit.FinishedAt) || unit.FinishedAt < unit.StartedAt ||
			check.StartedAt == nil || *check.StartedAt < unit.StartedAt || *check.FinishedAt > unit.FinishedAt {
			return nil, recordError("invalid or duplicate lane result")
		}
		seenChecks[check.ID], seenRequests[ref.RequestSHA256], seenLeases[ref.LeaseID] = true, true, true
		start, finish = min(start, unit.StartedAt), max(finish, unit.FinishedAt)
		red = red || check.RC != 0
	}
	if start != v.StartedAt || finish != v.FinishedAt || red != (v.Result == "RED") {
		return nil, recordError("lane qualification time or verdict differs")
	}
	raw, err := runnerCanonical(input)
	if err != nil {
		return nil, recordError("v4 encoding")
	}
	if len(raw) > MaxBytes {
		return nil, ErrLimit
	}
	return &Record{canonical: string(raw), digest: recordDigest(raw)}, nil
}

func (r *Record) RunnerLease() *RunnerLeaseRef {
	if r != nil && r.Schema() == RecordSchemaV3 {
		var v RecordInputV3
		_ = json.Unmarshal([]byte(r.canonical), &v)
		return v.RunnerLease
	}
	if r == nil || r.Schema() != RecordSchemaV2 {
		return nil
	}
	var v RecordInputV2
	_ = json.Unmarshal([]byte(r.canonical), &v)
	return &v.RunnerLease
}

func NewRecordV2(input RecordInputV2) (*Record, error) {
	if input.Schema != RecordSchemaV2 {
		return nil, recordError("v2 schema")
	}
	legacy, err := NewRecord(input.Qualification)
	if err != nil {
		return nil, err
	}
	if err := validateRunnerLeaseRef(&input.RunnerLease); err != nil {
		return nil, recordError("v2 runner lease")
	}
	input.Qualification = legacy.View()
	raw, err := runnerCanonical(input)
	if err != nil {
		return nil, recordError("v2 encoding")
	}
	if len(raw) > MaxBytes {
		return nil, ErrLimit
	}
	return &Record{canonical: string(raw), digest: recordDigest(raw)}, nil
}

func NewRecord(input RecordInput) (*Record, error) {
	raw, err := json.Marshal(input)
	if err != nil {
		return nil, recordError("encoding")
	}
	var v RecordInput
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, recordError("encoding")
	}
	if err := validateRecord(v); err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if len(raw) > MaxBytes {
		return nil, ErrLimit
	}
	return &Record{canonical: string(raw), digest: recordDigest(raw)}, nil
}

// AdmitRecordSize checks the captured scope and measured reuse metadata before
// dispatch. Unlike the plan's selection-only allowance, this encodes the actual
// variable-size fields. Remaining fields use their validated maxima; lane paths use
// the encoded allowance enforced before each lease reservation. The writer's
// independent MaxBytes check remains the final boundary.
func AdmitRecordSize(scope jj.LandingScopeEvidence, selection plan.CheckSelection, predecessor *Predecessor, lane bool, execution *NativeExecution) error {
	const hex = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	const commit = "ffffffffffffffffffffffffffffffffffffffff"
	const stamp = "2006-01-02T15:04:05Z"
	wide, attempt, environment := strings.Repeat("\x01", 128), strings.Repeat("f", 32), hex
	body := RecordInput{Schema: RecordSchema, PlanSHA256: hex, ProfileSHA256: hex,
		CheckSet:  CheckSet{ID: selection.ID, SHA256: selection.SHA256, Classes: []CheckClass{}},
		Candidate: commit, Tree: commit, Base: commit, Scope: scope,
		Bundle: BundleBinding{ManifestSHA256: hex, Paths: 1000000, Bytes: 1<<63 - 1},
		Node:   NodeBinding{wide, hex}, Toolchain: ToolchainBinding{wide, hex}, JJ: JJBinding{wide, hex},
		RunnerArgvSHA256: hex, EnvironmentSHA256: &environment, AttemptID: &attempt,
		Checks: []CheckResult{}, Result: "GREEN", StartedAt: stamp, FinishedAt: stamp, Predecessor: predecessor,
		Writer: Writer{Impl: "go", Version: wide, BinarySHA256: hex, ProfileSHA256: hex, Confidence: "declared"}}
	for _, class := range selection.Classes {
		body.CheckSet.Classes = append(body.CheckSet.Classes, CheckClass{Class: class.Class, RequiresCheck: class.RequiresCheck})
	}
	leaseID := hex + "-" + attempt
	lease := RunnerLeaseRef{Directory: "/" + strings.Repeat("\x01", maxRunnerLeasePathBytes-1),
		RequestSHA256: hex, IntentSHA256: hex, TerminalSHA256: hex, LeaseID: leaseID,
		ReceivedPath: "/" + strings.Repeat("\x01", maxRunnerLeasePathBytes-len(leaseID)-2) + "/" + leaseID,
		UnitID:       RunnerUnitID(leaseID, true)}
	var envelope any = RecordInputV2{Schema: RecordSchemaV2, Qualification: body, RunnerLease: lease}
	if lane {
		envelope = RecordInputV4{Schema: RecordSchemaV4, Qualification: body, RunnerResults: []LaneRunnerResult{}, DeliberateRed: true}
	}
	raw, err := runnerCanonical(envelope)
	if err != nil {
		return recordError("pre-dispatch envelope encoding")
	}
	fresh := int64(len(raw))
	var reuse int64
	if execution != nil {
		measured := *execution

		measured.Mode, measured.SourceQualificationSHA256 = "reused", hex
		measured.Key = checkreuse.Key{Tree: commit, PolicySHA256: hex, InputsSHA256: hex, ToolchainSHA256: hex}
		measured.Checks = []plan.RequiredCheck{}
		v3 := RecordInputV3{Schema: RecordSchemaV3, Qualification: body, Execution: measured}

		if !lane {
			v3.RunnerLease = &lease
		}
		encoded, err := runnerCanonical(v3)
		if err != nil {
			return recordError("pre-dispatch reuse envelope encoding")
		}
		reuse = int64(len(encoded))
	}
	if needed := max(fresh, reuse); needed > MaxBytes {
		return fmt.Errorf("%w: qualification record needs at least %d bytes before dispatch; the budget is %d bytes", ErrLimit, needed, MaxBytes)
	}
	for _, check := range selection.Checks {
		bodyRow, laneRow, executionRow, err := plan.WorstCaseRecordRows(check)
		if err != nil {
			return err
		}
		fresh += int64(len(bodyRow)) + 1
		if lane {
			fresh += int64(len(laneRow)) + 1
		}
		if execution != nil {
			reuse += int64(len(bodyRow)) + 1 + int64(len(executionRow)) + 1
		}
		if needed := max(fresh, reuse); needed > MaxBytes {
			return fmt.Errorf("%w: qualification record needs at least %d bytes before dispatch; the budget is %d bytes", ErrLimit, needed, MaxBytes)
		}
	}
	return nil
}

// DecodeRecord rejects every omitted, duplicated, reordered or unknown key by
// strict typed decoding followed by exact canonical byte equality.
func DecodeRecord(raw []byte, expectedSHA256 string) (*Record, error) {
	if len(raw) == 0 || len(raw) > MaxBytes {
		return nil, ErrLimit
	}
	if !recordHex(expectedSHA256, 64) || recordDigest(raw) != expectedSHA256 {
		return nil, recordError("digest")
	}
	var header struct {
		Schema string `json:"schema"`
	}
	if json.Unmarshal(raw, &header) != nil {
		return nil, recordError("JSON shape")
	}
	if header.Schema == RecordSchemaV2 {
		var v2 RecordInputV2
		if err := decodeLease(raw, &v2); err != nil {
			return nil, recordError("v2 JSON shape")
		}
		return NewRecordV2(v2)
	}
	if header.Schema == RecordSchemaV3 {
		var v3 RecordInputV3
		if err := decodeLease(raw, &v3); err != nil {
			return nil, recordError("v3 JSON shape")
		}
		return NewRecordV3(v3)
	}
	if header.Schema == RecordSchemaV4 {
		var v4 RecordInputV4
		if err := decodeLease(raw, &v4); err != nil {
			return nil, recordError("v4 JSON shape")
		}
		return NewRecordV4(v4)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var v RecordInput
	if err := decoder.Decode(&v); err != nil {
		return nil, recordError("JSON shape")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, recordError("trailing data")
	}
	r, err := NewRecord(v)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(raw, r.CanonicalJSON()) {
		return nil, recordError("noncanonical bytes")
	}
	return r, nil
}

func validateRecord(v RecordInput) error {
	if v.Schema != RecordSchema || v.Authority || !recordHex(v.PlanSHA256, 64) || !recordHex(v.ProfileSHA256, 64) || !recordName(v.CheckSet.ID) || !recordHex(v.CheckSet.SHA256, 64) {
		return recordError("identity")
	}
	if !recordHex(v.Candidate, 40) || !recordHex(v.Tree, 40) || !recordHex(v.Base, 40) {
		return recordError("tree")
	}
	if !recordHex(v.Scope.Operation, 128) || !recordName(v.Scope.CallerWorkspace) || v.Scope.CallerWorkspace == "default" || v.Scope.Carriers == nil || len(v.Scope.Carriers) > jj.MaxTrainCarriers || !recordHex(v.Scope.ProjectionSHA256, 64) || !recordHex(v.Scope.AncestrySHA256, 64) {
		return recordError("scope")
	}
	for i, id := range v.Scope.Carriers {
		if !recordHex(id, 40) || id == v.Candidate || i > 0 && v.Scope.Carriers[i-1] >= id {
			return recordError("carriers")
		}
	}
	projection, err := jj.CanonicalScopeProjection(v.Scope.Projection)
	if err != nil || recordDigest(projection) != v.Scope.ProjectionSHA256 {
		return recordError("projection")
	}
	if !recordHex(v.Bundle.ManifestSHA256, 64) || v.Bundle.Paths < 1 || v.Bundle.Paths > 1000000 || v.Bundle.Bytes < 0 {
		return recordError("bundle")
	}
	if !recordName(v.Node.Name) || !recordHex(v.Node.IDSHA256, 64) || !recordName(v.Toolchain.GoVersion) || !recordHex(v.Toolchain.SHA256, 64) || !recordName(v.JJ.Version) || !recordHex(v.JJ.SHA256, 64) || !recordHex(v.RunnerArgvSHA256, 64) {
		return recordError("runtime")
	}
	if !nullableHex(v.EnvironmentSHA256, 64) || !nullableHex(v.AttemptID, 32) {
		return recordError("extensions")
	}

	if v.CheckSet.Classes == nil {
		return recordError("classes")
	}
	seen := map[string]bool{}
	for _, c := range v.CheckSet.Classes {
		if !recordName(c.Class) || seen[c.Class] || c.RequiresCheck != nil && !requiredCheckRef(*c.RequiresCheck) {
			return recordError("class")
		}
		seen[c.Class] = true
	}
	if len(v.Checks) < 1 {
		return recordError("checks")
	}
	for _, c := range v.Checks {
		if !recordName(c.ID) || !recordHex(c.SHA256, 64) || !recordArgv(c.Argv) || !recordHex(c.OutputSHA256, 64) || c.OutputBytes < 0 || c.OutputBytes > 262144 {
			return recordError("check")
		}
		if c.RC < 0 || c.RC > 255 {
			return rebindFailure("RB7", "rc outside 0..255")
		}
		if c.FailureClass != nil && !oneOf(*c.FailureClass, "ASSERTION", "BUILD", "TIMEOUT", "CRASH", "RESOURCE", "ENVIRONMENT", "TRANSPORT", "UNCLASSIFIED") {
			return recordError("failure_class")
		}
		if c.Phase != nil && !oneOf(*c.Phase, "observe", "reproduce", "diagnose", "prove_red", "repair", "qualify", "compose", "train", "bough_fold", "land") {
			return recordError("phase")
		}
		if c.StartedAt != nil && !recordUTC(*c.StartedAt) || c.FinishedAt != nil && !recordUTC(*c.FinishedAt) || c.OutputRef != nil && !validArtifact(*c.OutputRef) {
			return recordError("check extension")
		}
		if c.RC == 0 && c.FailureClass != nil {
			return rebindFailure("RB7", "zero rc requires null failure_class")
		}
		if c.StartedAt == nil && c.FinishedAt != nil || c.StartedAt != nil && c.FinishedAt == nil || c.StartedAt != nil && *c.FinishedAt < *c.StartedAt {
			return rebindFailure("RB7", "check times must be paired and ordered")
		}
	}
	if !oneOf(v.Result, "GREEN", "RED") || !recordUTC(v.StartedAt) || !recordUTC(v.FinishedAt) || v.FinishedAt < v.StartedAt {
		return recordError("result or time")
	}
	if v.ReproducerRef != nil && (!oneOf(v.ReproducerRef.Kind, "REPRODUCER", "BUNDLE_MANIFEST") || !validArtifact(ArtifactRef{v.ReproducerRef.SHA256, v.ReproducerRef.Bytes})) {
		return recordError("reproducer")
	}
	if v.Repair != nil && (!nullableHex(v.Repair.OfAttemptID, 32) || !nullableHex(v.Repair.OfQualificationSHA256, 64) || !nullableHex(v.Repair.Candidate, 40) || v.Repair.OfAttemptID == nil && v.Repair.OfQualificationSHA256 == nil && v.Repair.Candidate == nil) {
		return recordError("repair")
	}
	if v.Predecessor != nil && (!recordHex(v.Predecessor.QualificationSHA256, 64) || !recordHex(v.Predecessor.PlanSHA256, 64) || !recordHex(v.Predecessor.Carrier, 40) || !recordHex(v.Predecessor.Base, 40)) {
		return recordError("predecessor")
	}
	if v.Writer.Impl != "go" || !recordName(v.Writer.Version) || !recordHex(v.Writer.BinarySHA256, 64) || !nullableHex(v.Writer.ShimSHA256, 64) || v.Writer.ProfileSHA256 != v.ProfileSHA256 || !oneOf(v.Writer.Confidence, "declared", "attested") {
		return recordError("writer")
	}
	return nil
}

func recordError(reason string) error { return fmt.Errorf("%w: %s", ErrRecord, reason) }
func recordDigest(raw []byte) string  { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func recordHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func nullableHex(s *string, n int) bool { return s == nil || recordHex(*s, n) }
func recordName(s string) bool {
	return len(s) > 0 && len(s) <= 128 && utf8.ValidString(s) && !strings.ContainsAny(s, "\x00\r\n/")
}
func recordArgv(argv []string) bool {
	if len(argv) < 1 || len(argv) > 128 || argv[0] == "" {
		return false
	}
	for _, s := range argv {
		if len(s) > 4096 || !utf8.ValidString(s) || strings.IndexByte(s, 0) >= 0 {
			return false
		}
	}
	return true
}
func validArtifact(a ArtifactRef) bool {
	return recordHex(a.SHA256, 64) && a.Bytes >= 1 && a.Bytes <= MaxBytes
}
func oneOf(s string, values ...string) bool {
	for _, v := range values {
		if s == v {
			return true
		}
	}
	return false
}
func requiredCheckRef(s string) bool {
	i := strings.LastIndexByte(s, '@')
	return i > 0 && recordName(s[:i]) && recordHex(s[i+1:], 64)
}
func recordUTC(s string) bool {
	if len(s) != 20 {
		return false
	}
	t, e := time.Parse("2006-01-02T15:04:05Z", s)
	return e == nil && t.Format("2006-01-02T15:04:05Z") == s
}

// ArgvDigest is the digest of the canonical JSON argv, not a shell rendering.
func ArgvDigest(argv []string) string { raw, _ := json.Marshal(argv); return recordDigest(raw) }
