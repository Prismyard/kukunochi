package qualification

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/checkreuse"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/plan"
	"github.com/prismyard/kukunochi/internal/state"
)

const NativeExecutionContract = "native-committed-tree-explicit-env-v1"

// NativeExecution records measured executable identities separately from the
// current repository scope. Reuse never manufactures a new runner lease.
type NativeExecution struct {
	Mode                      string               `json:"mode"`
	Key                       checkreuse.Key       `json:"key"`
	Contract                  string               `json:"contract"`
	ControllerSHA256          string               `json:"controller_sha256"`
	RunnerExecutableSHA256    string               `json:"runner_executable_sha256"`
	RunnerExecutable          string               `json:"runner_executable"`
	GoExecutable              string               `json:"go_executable"`
	RunnerInterpreter         string               `json:"runner_interpreter"`
	RunnerInterpreterSHA256   string               `json:"runner_interpreter_sha256"`
	Hostname                  string               `json:"hostname"`
	ExecutionPath             string               `json:"execution_path"`
	OutputCapBytes            int                  `json:"output_cap_bytes"`
	Checks                    []plan.RequiredCheck `json:"checks"`
	SourceQualificationSHA256 string               `json:"source_qualification_sha256,omitempty"`
}

type RecordInputV3 struct {
	Schema        string          `json:"schema"`
	Qualification RecordInput     `json:"qualification"`
	Execution     NativeExecution `json:"execution"`
	RunnerLease   *RunnerLeaseRef `json:"runner_lease"`
}

func (r *Record) Execution() *NativeExecution {
	if r == nil || r.Schema() != RecordSchemaV3 {
		return nil
	}
	var v RecordInputV3
	_ = json.Unmarshal(r.CanonicalJSON(), &v)
	return &v.Execution
}

// NativeReuseKey hashes only committed content and explicit execution inputs.
// Commit IDs, scope, bundle-manifest commit fields and scratch paths are absent.
func NativeReuseKey(v RecordInput, execution NativeExecution) (checkreuse.Key, error) {
	if RequiresFreshCargo(execution.Checks) {
		return checkreuse.Key{}, recordError("selected Rust toolchain requires fresh execution")
	}
	if execution.Contract != NativeExecutionContract || !recordHex(v.Tree, 40) || !recordHex(v.ProfileSHA256, 64) || !recordHex(execution.ControllerSHA256, 64) || !recordHex(execution.RunnerExecutableSHA256, 64) || !filepath.IsAbs(execution.RunnerExecutable) || filepath.Clean(execution.RunnerExecutable) != execution.RunnerExecutable || !filepath.IsAbs(execution.GoExecutable) || filepath.Clean(execution.GoExecutable) != execution.GoExecutable || execution.ControllerSHA256 != v.Writer.BinarySHA256 || execution.OutputCapBytes < 1 || execution.OutputCapBytes > 262144 || execution.ExecutionPath == "" || len(execution.Checks) != len(v.Checks) {
		return checkreuse.Key{}, recordError("native execution binding")
	}
	if !recordName(execution.Hostname) || (execution.RunnerInterpreter == "") != (execution.RunnerInterpreterSHA256 == "") || execution.RunnerInterpreter != "" && (!filepath.IsAbs(execution.RunnerInterpreter) || filepath.Clean(execution.RunnerInterpreter) != execution.RunnerInterpreter || !recordHex(execution.RunnerInterpreterSHA256, 64)) {
		return checkreuse.Key{}, recordError("native interpreter or hostname")
	}
	for i, check := range execution.Checks {
		actual := v.Checks[i]
		if check.ID != actual.ID || check.SHA256 != actual.SHA256 || !reflect.DeepEqual(check.Argv, actual.Argv) || !oneOf(check.Execution, "runner", "local-static") {
			return checkreuse.Key{}, recordError("native execution check inputs")
		}
	}
	inputs, err := json.Marshal(struct {
		Contract      string               `json:"contract"`
		CheckSet      CheckSet             `json:"check_set"`
		Checks        []plan.RequiredCheck `json:"checks"`
		ExecutionPath string               `json:"execution_path"`
		OutputCap     int                  `json:"output_cap_bytes"`
	}{execution.Contract, v.CheckSet, execution.Checks, execution.ExecutionPath, execution.OutputCapBytes})
	if err != nil {
		return checkreuse.Key{}, err
	}
	tools, err := json.Marshal(struct {
		Node           NodeBinding      `json:"node"`
		Go             ToolchainBinding `json:"go"`
		JJ             JJBinding        `json:"jj"`
		Environment    *string          `json:"environment_sha256"`
		Controller     string           `json:"controller_sha256"`
		Runner         string           `json:"runner_executable_sha256"`
		RunnerArgv     string           `json:"runner_argv_sha256"`
		RunnerPath     string           `json:"runner_executable"`
		GoPath         string           `json:"go_executable"`
		Interpreter    string           `json:"runner_interpreter"`
		InterpreterSHA string           `json:"runner_interpreter_sha256"`
		Hostname       string           `json:"hostname"`
	}{v.Node, v.Toolchain, v.JJ, v.EnvironmentSHA256, execution.ControllerSHA256, execution.RunnerExecutableSHA256, v.RunnerArgvSHA256, execution.RunnerExecutable, execution.GoExecutable, execution.RunnerInterpreter, execution.RunnerInterpreterSHA256, execution.Hostname})
	if err != nil {
		return checkreuse.Key{}, err
	}
	key := checkreuse.Key{Tree: v.Tree, PolicySHA256: v.ProfileSHA256, InputsSHA256: recordDigest(inputs), ToolchainSHA256: recordDigest(tools)}
	_, err = key.Digest()
	return key, err
}

func NewRecordV3(input RecordInputV3) (*Record, error) {
	if input.Schema != RecordSchemaV3 {
		return nil, recordError("v3 schema")
	}
	body, err := NewRecord(input.Qualification)
	if err != nil {
		return nil, err
	}
	input.Qualification = body.View()
	key, err := NativeReuseKey(input.Qualification, input.Execution)
	if err != nil || key != input.Execution.Key {
		return nil, recordError("v3 content key")
	}
	switch input.Execution.Mode {
	case "fresh":
		if input.Execution.SourceQualificationSHA256 != "" {
			return nil, recordError("fresh origin")
		}
		if input.RunnerLease != nil && validateRunnerLeaseRef(input.RunnerLease) != nil {
			return nil, recordError("fresh runner lease")
		}
	case "reused":
		if !recordHex(input.Execution.SourceQualificationSHA256, 64) || input.RunnerLease != nil || input.Qualification.Result != "GREEN" {
			return nil, recordError("reused origin or lease")
		}
	default:
		return nil, recordError("native execution mode")
	}
	raw, err := runnerCanonical(input)
	if err != nil || len(raw) > MaxBytes {
		return nil, recordError("v3 encoding")
	}
	return &Record{canonical: string(raw), digest: recordDigest(raw)}, nil
}

// ReadNativeGreen performs one digest-addressed origin read, never a history
// search. Only original fresh v3 execution is an origin; chains are refused.
func ReadNativeGreen(directory, digest string, key checkreuse.Key) (*Record, error) {
	if !recordHex(digest, 64) {
		return nil, recordError("reuse origin digest")
	}
	source, err := ReadRecord(filepath.Join(directory, digest+".json"))
	if err != nil {
		return nil, err
	}
	execution := source.Execution()
	if execution == nil || execution.Mode != "fresh" || source.View().Result != "GREEN" {
		return nil, recordError("reuse origin is not original fresh GREEN")
	}
	derived, err := NativeReuseKey(source.View(), *execution)
	if err != nil || derived != key || execution.Key != key {
		return nil, recordError("reuse origin key differs")
	}
	if err := VerifyNativeExecution(source); err != nil {
		return nil, err
	}
	return source, nil
}

// VerifyNativeExecution validates retained execution, including the original
// external lease and every output. It does not import the old repository scope.
func VerifyNativeExecution(record *Record) error {
	execution := record.Execution()
	if execution == nil {
		return recordError("native execution metadata absent")
	}
	v := record.View()
	if execution.Mode != "fresh" || v.Result != "GREEN" {
		return recordError("native origin is not fresh GREEN")
	}
	derived, err := NativeReuseKey(v, *execution)
	if err != nil || derived != execution.Key {
		return recordError("native origin key")
	}
	if lease := record.RunnerLease(); lease != nil {
		legacy, err := NewRecordV2(RecordInputV2{Schema: RecordSchemaV2, Qualification: v, RunnerLease: *lease})
		if err != nil {
			return err
		}
		if err := VerifyRecordRunnerLease(legacy); err != nil {
			return err
		}
	}
	for _, check := range v.Checks {
		if check.RC != 0 || check.FailureClass != nil || check.OutputBytes > int64(execution.OutputCapBytes) || check.OutputTruncated && check.OutputBytes != int64(execution.OutputCapBytes) {
			return recordError("native origin is not a complete green check")
		}
		if check.StartedAt == nil || check.FinishedAt == nil || *check.StartedAt < v.StartedAt || *check.FinishedAt < *check.StartedAt || *check.FinishedAt > v.FinishedAt {
			return recordError("native origin execution times differ")
		}
		if _, err := record.ReadOutput(check.OutputSHA256, check.OutputBytes); err != nil {
			return err
		}
		if check.OutputRef != nil {
			if _, err := record.ReadOutput(check.OutputRef.SHA256, check.OutputRef.Bytes); err != nil {
				return err
			}
		}
	}
	if v.ReproducerRef != nil && v.ReproducerRef.Kind == "REPRODUCER" {
		if _, err := record.ReadOutput(v.ReproducerRef.SHA256, v.ReproducerRef.Bytes); err != nil {
			return err
		}
	}
	return nil
}

func directCheckCommand(argv []string) []string {
	if len(argv) > 0 && argv[0] == "/usr/bin/env" {
		argv = argv[1:]
		for len(argv) > 0 && strings.Contains(argv[0], "=") && !strings.HasPrefix(argv[0], "-") {
			argv = argv[1:]
		}
	}
	return argv
}

// VerifyLaneTools measures the direct tool named in each selected check.
// The approved /usr/bin/env form contains only assignments followed by an
// absolute command. Unknown indirection, including a second unpinned script
// interpreter, takes the fresh path. This does not attest transitive tools.
func VerifyLaneTools(execution NativeExecution, runnerArgv []string, node string) error {
	if RequiresFreshCargo(execution.Checks) {
		return recordError("selected Rust toolchain requires fresh execution")
	}
	for _, check := range execution.Checks {
		if len(check.Argv) > 0 && check.Argv[0] == "/usr/bin/env" {
			if _, err := NativeExecutableDigest(check.Argv[0]); err != nil {
				return err
			}
		}
		argv := directCheckCommand(check.Argv)
		if len(argv) == 0 || !filepath.IsAbs(argv[0]) {
			return recordError("lane command unavailable")
		}
		actual, err := NativeExecutableDigest(argv[0])
		if err != nil || actual != check.SHA256 {
			return recordError("current lane command differs")
		}
		if _, interpreter, code := AdviceCommand(argv[:1]); code != "" || interpreter != "" {
			return recordError("lane command interpreter unmeasured")
		}
	}
	if prefix, ok := strings.CutSuffix(filepath.Base(execution.RunnerExecutable), "-qualify-house-local"); ok {
		if len(runnerArgv) != 3 || runnerArgv[0] != execution.RunnerExecutable || runnerArgv[1] != "send" || runnerArgv[2] != node || !wrapperToken(prefix) || !wrapperToken(node) {
			return recordError("lane wrapper command")
		}
		return verifyHouseLaneWrapper(execution, prefix, node)
	}
	return nil
}

func wrapperToken(s string) bool {
	if len(s) == 0 || len(s) > 128 || s[0] == '-' {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// The generated local wrapper pins a sibling runner and one frozen settings
// file. Re-read both dependencies without executing the wrapper. A change in
// the switch's closed format conservatively disables the shortcut.
func verifyHouseLaneWrapper(execution NativeExecution, prefix, node string) error {
	path := execution.RunnerExecutable
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || len(raw) > 16384 || recordDigest(raw) != execution.RunnerExecutableSHA256 {
		return recordError("lane wrapper observation")
	}
	header := `#!/bin/sh
set -eu
[ "$#" -eq 2 ] && [ "$1" = send ] && [ "$2" = ` + node + ` ] || exit 2
exec `
	runner := filepath.Join(filepath.Dir(path), prefix+"-qualify-runner")
	pins, ok := strings.CutPrefix(string(raw), header+runner+" --"+prefix+"-locked-profile-v1 ")
	if !ok || !strings.HasSuffix(pins, "\n") {
		return recordError("lane wrapper format")
	}
	token, want, ok := strings.Cut(strings.TrimSuffix(pins, "\n"), " local-house ")
	ref, err := state.ParseReference(token)
	if !ok || err != nil || !state.Hex(want, 64) || ref.Path != filepath.Join(filepath.Dir(filepath.Dir(path)), prefix+"-guard-entry", "profiles", ref.SHA256+".json") {
		return recordError("lane wrapper pins")
	}
	if _, err := ref.Read(4 << 20); err != nil {
		return recordError("lane wrapper settings unavailable")
	}
	if actual, err := NativeExecutableDigest(runner); err != nil || actual != want {
		return recordError("lane wrapper runner unavailable")
	}
	return nil
}

// LaneOrigin is the detached measurement of a fresh v4 run. The v4
// contract remains closed: the leases, responses, outputs and original
// scope stay in that receipt. This small immutable record joins the exact
// measured execution key to its digest, independently of the lookup index.
type LaneOrigin struct {
	Schema        string         `json:"schema"`
	Key           checkreuse.Key `json:"key"`
	ReceiptSHA256 string         `json:"receipt_sha256"`
}

const LaneOriginSchema = "bifrost.guard-lane-origin.v1"

func laneOriginBytes(digest string, key checkreuse.Key) ([]byte, error) {
	return state.Encode(LaneOrigin{Schema: LaneOriginSchema, Key: key, ReceiptSHA256: digest})
}

// PublishLaneGreen follows publication of the original immutable receipt.
// A failure leaves that receipt usable as fresh evidence. It can never make a
// partially published measurement or an index entry alone sufficient for a hit.
func PublishLaneGreen(directory string, record *Record, execution NativeExecution, profile plan.Profile, jjExecutable string) error {
	if execution.Mode != "fresh" || execution.SourceQualificationSHA256 != "" {
		return recordError("lane origin is not fresh")
	}
	source, err := verifyLaneGreen(directory, record.Digest(), execution, profile)
	if err != nil {
		return err
	}
	if err := VerifyCurrentNativeIdentity(source.View(), execution, jjExecutable); err != nil {
		return err
	}
	base := filepath.Join(directory, "reuse")
	store, err := state.OpenWriterWithChildren(base, []string{"lanes"}, nil)
	if err != nil {
		return err
	}
	if err := store.Close(); err != nil {
		return err
	}
	index := filepath.Join(base, "lanes")
	raw, err := laneOriginBytes(source.Digest(), execution.Key)
	if err != nil {
		return err
	}
	if err := publishArtifact(index, "origin-"+source.Digest()+".json", raw); err != nil {
		return err
	}
	return checkreuse.Publish(index, execution.Key, source.Digest())
}

// ReadLaneGreen is used before skipping dispatch and again at rebind. It
// deliberately does not consult the index. The caller separately remeasures
// the current node and executable identities.
func ReadLaneGreen(directory, digest string, execution NativeExecution, profile plan.Profile) (*Record, error) {
	if !recordHex(digest, 64) {
		return nil, recordError("lane reuse origin digest")
	}
	raw, err := state.Read(filepath.Join(directory, "reuse", "lanes"), "origin-"+digest+".json", 8192)
	if err != nil {
		return nil, err
	}
	want, err := laneOriginBytes(digest, execution.Key)
	if err != nil || !bytes.Equal(raw, want) {
		return nil, recordError("lane measurement differs from the original green")
	}
	return verifyLaneGreen(directory, digest, execution, profile)
}

func verifyLaneGreen(directory, digest string, execution NativeExecution, profile plan.Profile) (*Record, error) {
	if !recordHex(digest, 64) || profile.Qualification == nil || profile.Qualification.GreenReuse != plan.GreenReuseExactContentV1 ||
		!UsesLaneUnits(profile, true, execution.Checks) || execution.OutputCapBytes != profile.Qualification.OutputCapBytes {
		return nil, recordError("lane reuse policy")
	}
	source, err := ReadRecord(filepath.Join(directory, digest+".json"))
	if err != nil {
		return nil, err
	}
	if source.Schema() != RecordSchemaV4 {
		return nil, recordError("lane origin must be an original v4 receipt")
	}
	lane := source.laneView()
	v := lane.Qualification
	if err := VerifyLaneTools(execution, profile.Qualification.RunnerArgv, v.Node.Name); err != nil {
		return nil, err
	}
	key, err := NativeReuseKey(v, execution)
	if err != nil || key != execution.Key || v.Result != "GREEN" || lane.DeliberateRed || v.EnvironmentSHA256 != nil ||
		v.RunnerArgvSHA256 != ArgvDigest(profile.Qualification.RunnerArgv) {
		return nil, recordError("lane origin is not an exact fresh green")
	}
	for i, check := range v.Checks {
		output, err := source.ReadOutput(check.OutputSHA256, check.OutputBytes)
		if err != nil {
			return nil, err
		}
		if err := verifyLaneRunnerResult(profile, v, execution.Checks[i], check, lane.RunnerResults[i], output); err != nil {
			return nil, err
		}
		if check.OutputRef != nil {
			if _, err := source.ReadOutput(check.OutputRef.SHA256, check.OutputRef.Bytes); err != nil {
				return nil, err
			}
		}
	}
	if v.ReproducerRef != nil && v.ReproducerRef.Kind == "REPRODUCER" {
		if _, err := source.ReadOutput(v.ReproducerRef.SHA256, v.ReproducerRef.Bytes); err != nil {
			return nil, err
		}
	}
	return source, nil
}

func verifyCurrentNativeReuse(ctx context.Context, reader jj.Reader, record *Record, landingPlan *plan.Plan, profile plan.Profile) error {
	execution := record.Execution()
	if execution == nil {
		return verifyRecordRunnerLease(record)
	}
	if profile.Qualification == nil || profile.Qualification.GreenReuse != plan.GreenReuseExactContentV1 {
		return recordError("native reuse is not explicitly enabled")
	}
	selection, err := plan.RequiredChecks(landingPlan, profile)
	path, pathErr := plan.ExecutionPath(profile)
	if err != nil || pathErr != nil || !reflect.DeepEqual(execution.Checks, selection.Checks) || execution.ExecutionPath != path || execution.OutputCapBytes != profile.Qualification.OutputCapBytes {
		return recordError("native execution policy inputs differ")
	}
	runner := ""
	local := true
	for _, check := range selection.Checks {
		local = local && check.Execution == "local-static"
	}
	if local {
		runner, err = os.Executable()
		if err == nil {
			runner, err = filepath.EvalSymlinks(runner)
		}
	} else if len(profile.Qualification.RunnerArgv) > 0 {
		runner = profile.Qualification.RunnerArgv[0]
	}
	if err != nil || runner == "" || execution.RunnerExecutable != runner {
		return recordError("native runner path differs from execution policy")
	}
	if execution.Mode == "fresh" {
		return VerifyNativeExecution(record)
	}
	if err := VerifyCurrentNativeIdentity(record.View(), *execution, reader.Executable); err != nil {
		return err
	}
	record.storeMu.RLock()
	directory := record.directory
	record.storeMu.RUnlock()
	if directory == "" {
		return recordError("reuse origin store unavailable")
	}
	var source *Record
	if UsesLaneUnits(profile, landingPlan.View().Train != nil, selection.Checks) {
		source, err = ReadLaneGreen(directory, execution.SourceQualificationSHA256, *execution, profile)
	} else {
		source, err = ReadNativeGreen(directory, execution.SourceQualificationSHA256, execution.Key)
	}
	if err != nil {
		return err
	}
	old, current := source.View(), record.View()
	if !reflect.DeepEqual(old.Checks, current.Checks) || old.Node != current.Node || old.Toolchain != current.Toolchain || old.JJ != current.JJ || !reflect.DeepEqual(old.EnvironmentSHA256, current.EnvironmentSHA256) || old.RunnerArgvSHA256 != current.RunnerArgvSHA256 || old.StartedAt != current.StartedAt || old.FinishedAt != current.FinishedAt || old.CheckSet.SHA256 != current.CheckSet.SHA256 {
		return recordError("reused execution differs from its original green")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

func CurrentNativeControllerDigest() (string, error) {
	file, err := os.Open("/proc/self/exe")
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// Same-node reuse measures current files. A recorded remote identity or an
// allowlist entry is never substituted for an unavailable current observation.
func VerifyCurrentNativeIdentity(v RecordInput, execution NativeExecution, jjExecutable string) error {

	if RequiresFreshCargo(execution.Checks) {
		return recordError("selected Rust toolchain requires fresh execution")
	}
	for _, check := range execution.Checks {
		if argv := directCheckCommand(check.Argv); len(argv) > 0 && argv[0] == "/usr/bin/cargo" {
			if actual, err := cargoProxy(); err != nil || actual != check.SHA256 {
				return recordError("current Cargo proxy differs")
			}
		}
	}
	controller, err := CurrentNativeControllerDigest()
	if err != nil || controller != execution.ControllerSHA256 || v.EnvironmentSHA256 != nil {
		return recordError("current controller or explicit environment unavailable")
	}
	hostname, err := os.Hostname()
	if err != nil || hostname != execution.Hostname {
		return recordError("current native hostname differs")
	}
	_, interpreter, code := AdviceCommand([]string{execution.RunnerExecutable})
	if code != "" || interpreter != execution.RunnerInterpreter {
		return recordError("current native runner interpreter differs")
	}
	if interpreter != "" {
		actual, err := NativeExecutableDigest(interpreter)
		if err != nil || actual != execution.RunnerInterpreterSHA256 {
			return recordError("current native runner interpreter bytes differ")
		}
	}
	for _, tool := range []struct{ path, sha string }{{execution.GoExecutable, v.Toolchain.SHA256}, {jjExecutable, v.JJ.SHA256}, {execution.RunnerExecutable, execution.RunnerExecutableSHA256}} {
		actual, err := NativeExecutableDigest(tool.path)
		if err != nil || actual != tool.sha {
			return recordError("current native toolchain differs")
		}
	}
	file, err := os.OpenFile("/etc/machine-id", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 4096 {
		return recordError("current native node identity unavailable")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || len(raw) < 1 || len(raw) > 4096 || recordDigest(raw) != v.Node.IDSHA256 {
		return recordError("current native node differs from the original node")
	}
	return nil
}

// Availability is part of a hit: equal bytes with lost execute permission must
// not stand in for a command that would now fail to start.
func NativeExecutableDigest(path string) (string, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0111 == 0 || before.Mode().Perm()&0022 != 0 {
		return "", recordError("native executable is unavailable")
	}
	digest, err := ExecutableDigest(path)
	if err != nil {
		return "", err
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return "", recordError("native executable changed during observation")
	}
	return digest, nil
}
