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
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/plan"
	"github.com/prismyard/kukunochi/internal/timing"
)

// RebindFailure names the first failed mandatory predicate. A canonical and
// self-consistently rehashed record can still fail every one of these gates.
type RebindFailure struct{ Predicate, Detail string }

func (e *RebindFailure) Error() string      { return "QUALIFICATION " + e.Predicate + ": " + e.Detail }
func (e *RebindFailure) Unwrap() error      { return ErrQualifier }
func rebindFailure(id, detail string) error { return &RebindFailure{id, detail} }

// ValidatePathAdmission is a static pre-lock refusal gate, not a Scope or Seal
// constructor. Qualified landing calls it before even a queued generation
// lease; Rebind repeats it before importing the complete execution evidence.
// Only Profile metadata and qualification bytes are decoded here. Candidate
// content remains opaque and is bound by the normal tree/bundle checks.
func ValidatePathAdmission(record *Record, landingPlan *plan.Plan, profile plan.Profile) error {
	if landingPlan == nil {
		return rebindFailure("RB1", "missing plan")
	}
	pv := landingPlan.View()
	required, err := plan.RequiredPathClasses(profile, pv.ChangedPaths)
	if err != nil {
		return rebindFailure("RB6", err.Error())
	}
	if len(required) == 0 {
		return nil
	}
	if record == nil {
		return rebindFailure("RB1", "path-class admission requires a qualification record")
	}
	r, err := DecodeRecord(record.CanonicalJSON(), record.Digest())
	if err != nil {
		return rebindFailure("RB1", "path-class qualification record integrity")
	}
	v := r.View()
	profileSHA, err := plan.ProfileDigest(profile)
	if err != nil || profileSHA != pv.ProfileSHA256 || v.ProfileSHA256 != profileSHA || v.PlanSHA256 != landingPlan.Digest() {
		return rebindFailure("RB1", "path-class plan or Profile differs")
	}
	if v.Candidate != pv.Candidate || v.Tree != pv.CandidateTree || v.Base != pv.Expected.Trunk {
		return rebindFailure("RB2", "path-class qualification is for another candidate, tree or base")
	}
	if v.Result != "GREEN" {
		return rebindFailure("RB5", "path-class qualification is not GREEN")
	}
	selection, err := plan.RequiredChecks(landingPlan, profile)
	if err != nil || v.CheckSet.ID != selection.ID || v.CheckSet.SHA256 != selection.SHA256 {
		return rebindFailure("RB6", "path-class check-set differs")
	}
	for _, class := range required {
		matches := 0
		for _, actual := range v.CheckSet.Classes {
			if actual.Class == class.Class && reflect.DeepEqual(actual.RequiresCheck, class.RequiresCheck) {
				matches++
			}
		}
		if matches != 1 {
			return rebindFailure("RB6", "path-class requires_check is missing or substituted")
		}
		matches = 0
		for _, expected := range selection.Checks {
			if expected.ID+"@"+expected.SHA256 != *class.RequiresCheck {
				continue
			}
			for _, actual := range v.Checks {
				if actual.ID == expected.ID && actual.SHA256 == expected.SHA256 && reflect.DeepEqual(actual.Argv, expected.Argv) {
					if actual.RC != 0 || actual.FailureClass != nil {
						return rebindFailure("RB7", "path-class requires_check is not GREEN")
					}
					matches++
				}
			}
		}
		if matches != 1 {
			return rebindFailure("RB6", "path-class exact requires_check is missing, duplicated or substituted")
		}
	}
	return nil
}

// Rebind is the only record-to-Scope/Seal import path. It independently derives
// source, Profile, private operation scope and artifacts before constructing the
// opaque handles. No durable record is mutation authority.
func Rebind(ctx context.Context, reader jj.Reader, record *Record, landingPlan *plan.Plan, profile plan.Profile) (*Scope, *Seal, error) {
	return rebindValidated(ctx, reader, record, landingPlan, profile, func(ctx context.Context, p *plan.Plan, v RecordInput, carriers []string) (*Scope, error) {
		captured, err := reconstructScope(ctx, reader, p, v, carriers)
		if err != nil {
			return nil, err
		}
		if _, err := reader.RecheckLandingScope(ctx, captured); err != nil {
			return nil, rebindFailure("RB3", "capture is abandoned, unavailable or governed scope moved")
		}
		return BindLandingScope(reader, captured)
	})
}

// The shared static predicate body has no permission switch. The only callers
// are the normal constructor and the two explicit predecessor-chain paths.
func rebindValidated(ctx context.Context, reader jj.Reader, record *Record, landingPlan *plan.Plan, profile plan.Profile, bindScope func(context.Context, *plan.Plan, RecordInput, []string) (*Scope, error)) (*Scope, *Seal, error) {
	defer timing.Start(ctx, "qualification.rebind")()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if record == nil || landingPlan == nil {
		return nil, nil, rebindFailure("RB1", "missing record or plan")
	}
	if err := ValidatePathAdmission(record, landingPlan, profile); err != nil {
		return nil, nil, err
	}
	r, err := DecodeRecord(record.CanonicalJSON(), record.Digest())
	if err != nil {
		if failure, ok := err.(*RebindFailure); ok {
			return nil, nil, failure
		}
		return nil, nil, rebindFailure("RB1", "record integrity")
	}
	v := r.View()
	record.storeMu.RLock()
	r.directory = record.directory
	record.storeMu.RUnlock()
	schema := r.Schema()
	if schema != RecordSchemaV4 {
		if err := verifyCurrentNativeReuse(ctx, reader, r, landingPlan, profile); err != nil {
			return nil, nil, rebindFailure("RB1", "runner lease custody or exact joins")
		}
	}
	p, err := plan.Decode(landingPlan.CanonicalJSON(), landingPlan.Digest())
	if err != nil {
		return nil, nil, rebindFailure("RB1", "plan integrity")
	}
	pv := p.View()
	if pv.Train != nil {
		if err := reader.VerifyTrainComposition(ctx, pv.Repository, pv.Train.Composition); err != nil {
			return nil, nil, rebindFailure("RB2", "train composition proof differs")
		}
	}
	if !reflect.DeepEqual(v.Predecessor, pv.Predecessor) {
		return nil, nil, rebindFailure("RB2", "plan predecessor differs")
	}
	profileDigest, err := plan.ProfileDigest(profile)
	if err != nil || profileDigest != v.ProfileSHA256 || profileDigest != pv.ProfileSHA256 || v.PlanSHA256 != p.Digest() {
		return nil, nil, rebindFailure("RB1", "plan or Profile digest differs")
	}
	canonicalProfile, err := plan.CanonicalProfile(profile)
	if err != nil {
		return nil, nil, rebindFailure("RB1", "Profile shape")
	}
	selection, err := plan.RequiredChecks(p, canonicalProfile)
	if err != nil || v.CheckSet.ID != selection.ID || v.CheckSet.SHA256 != selection.SHA256 {
		return nil, nil, rebindFailure("RB1", "check-set digest differs")
	}
	laneUnits := UsesLaneUnits(canonicalProfile, pv.Train != nil, selection.Checks)

	laneHit := laneUnits && schema == RecordSchemaV3 && r.Execution().Mode == "reused"
	if laneUnits != (schema == RecordSchemaV4 || laneHit) {
		return nil, nil, rebindFailure("RB1", "lane receipt differs from the plan and Profile route")
	}
	if v.Candidate != pv.Candidate || v.Tree != pv.CandidateTree || v.Base != pv.Expected.Trunk {
		return nil, nil, rebindFailure("RB2", "candidate, tree or base differs")
	}
	for _, binding := range []struct{ commit, tree string }{{v.Candidate, pv.CandidateTree}, {v.Base, pv.BaseTree}} {
		raw, err := reader.Query(ctx, pv.Repository, pv.Operation, "log", "--no-graph", "-r", "commit_id("+binding.commit+")", "-T", `commit_id ++ "\n"`)
		if err != nil || string(raw) != binding.commit+"\n" {
			return nil, nil, rebindFailure("RB2", "candidate or base unavailable at capture")
		}
		tree, err := localGitTree(ctx, pv.Repository, binding.commit, reader)
		if err != nil || tree != binding.tree {
			return nil, nil, rebindFailure("RB2", "local tree differs")
		}
	}
	carriers := append(append([]string{}, pv.Admits...), pv.AdmitMerges...)
	if pv.Train != nil {
		carriers = append(carriers, pv.Train.Composition.Heads...)
	}
	carriers = uniqueCarriers(carriers, v.Candidate)
	policy := canonicalProfile.Qualification
	if policy == nil {
		return nil, nil, rebindFailure("RB4", "qualification policy absent")
	}
	nodeAllowed, toolchainAllowed, jjAllowed := false, false, false
	var environments []string
	for _, node := range policy.Nodes {
		if node.Name == v.Node.Name && node.IDSHA256 == v.Node.IDSHA256 {
			nodeAllowed = true
			environments = node.EnvironmentSHA256s
		}
	}
	for _, toolchain := range policy.Toolchains {
		if toolchain.GoVersion == v.Toolchain.GoVersion && toolchain.SHA256 == v.Toolchain.SHA256 {
			toolchainAllowed = true
		}
	}
	for _, tool := range policy.JJ {
		if tool.Version == v.JJ.Version && tool.SHA256 == v.JJ.SHA256 {
			jjAllowed = true
		}
	}
	localJJ, err := ExecutableDigest(reader.Executable)
	if err != nil || !nodeAllowed || !toolchainAllowed || !jjAllowed || localJJ != v.JJ.SHA256 || ArgvDigest(policy.RunnerArgv) != v.RunnerArgvSHA256 {
		return nil, nil, rebindFailure("RB4", "node, toolchain, jj or runner binding differs")
	}
	if v.Result != "GREEN" {
		return nil, nil, rebindFailure("RB5", "record is not GREEN")
	}
	if len(v.Checks) != len(selection.Checks) || len(v.CheckSet.Classes) != len(selection.Classes) {
		return nil, nil, rebindFailure("RB6", "required check or class count differs")
	}
	for i, class := range selection.Classes {
		if v.CheckSet.Classes[i].Class != class.Class || !reflect.DeepEqual(v.CheckSet.Classes[i].RequiresCheck, class.RequiresCheck) {
			return nil, nil, rebindFailure("RB6", "path classes or requires_check differs")
		}
	}
	for i, check := range selection.Checks {
		actual := v.Checks[i]
		if actual.ID != check.ID || actual.SHA256 != check.SHA256 || !reflect.DeepEqual(actual.Argv, check.Argv) {
			return nil, nil, rebindFailure("RB6", "required checks are missing, duplicated, reordered or substituted")
		}
	}
	for _, check := range v.Checks {
		if check.RC != 0 || check.FailureClass != nil {
			return nil, nil, rebindFailure("RB7", "check did not exit successfully")
		}
		if check.StartedAt == nil && check.FinishedAt != nil || check.StartedAt != nil && check.FinishedAt == nil {
			return nil, nil, rebindFailure("RB7", "partial check time")
		}
		if check.StartedAt != nil && (*check.StartedAt < v.StartedAt || *check.FinishedAt < *check.StartedAt || *check.FinishedAt > v.FinishedAt) {
			return nil, nil, rebindFailure("RB7", "check time outside record interval")
		}
	}
	cap := int64(policy.OutputCapBytes)
	if cap < 1 || cap > 262144 {
		return nil, nil, rebindFailure("RB8", "Profile output cap invalid")
	}
	var laneResults []LaneRunnerResult
	if schema == RecordSchemaV4 {
		laneResults = r.laneView().RunnerResults
	}
	for i, check := range v.Checks {
		if check.OutputBytes > cap || check.OutputTruncated && check.OutputBytes != cap {
			return nil, nil, rebindFailure("RB8", "output bound or truncation differs")
		}
		output, err := record.ReadOutput(check.OutputSHA256, check.OutputBytes)
		if err != nil {
			return nil, nil, rebindFailure("RB8", "check output artifact unavailable or changed")
		}
		if schema == RecordSchemaV4 {
			if err := verifyLaneRunnerResult(canonicalProfile, v, selection.Checks[i], check, laneResults[i], output); err != nil {
				return nil, nil, rebindFailure("RB8", "lane result custody or exact joins")
			}
		}
		if check.OutputRef != nil {
			if _, err := record.ReadOutput(check.OutputRef.SHA256, check.OutputRef.Bytes); err != nil {
				return nil, nil, rebindFailure("RB8", "output_ref artifact unavailable or changed")
			}
		}
	}
	if v.ReproducerRef != nil && v.ReproducerRef.Kind == "REPRODUCER" {
		if _, err := record.ReadOutput(v.ReproducerRef.SHA256, v.ReproducerRef.Bytes); err != nil {
			return nil, nil, rebindFailure("RB8", "reproducer artifact unavailable or changed")
		}
	}
	localBundle, err := bundle.Build(ctx, filepath.Join(pv.Repository, ".git"), v.Candidate, reader.Env)
	if err != nil || localBundle.Tree() != v.Tree || localBundle.Digest() != v.Bundle.ManifestSHA256 || localBundle.PathCount() != v.Bundle.Paths || localBundle.ByteCount() != v.Bundle.Bytes {
		return nil, nil, rebindFailure("RB9", "candidate bundle manifest differs")
	}
	if v.ReproducerRef != nil && v.ReproducerRef.Kind == "BUNDLE_MANIFEST" && (v.ReproducerRef.SHA256 != localBundle.Digest() || v.ReproducerRef.Bytes != int64(len(localBundle.CanonicalManifest()))) {
		return nil, nil, rebindFailure("RB9", "bundle-manifest reference differs")
	}
	requiresEnvironment := policy.RequiresEnvironment
	for _, set := range canonicalProfile.CheckSets {
		for _, check := range set.Checks {
			for _, required := range selection.Checks {
				if check.ID == required.ID {
					requiresEnvironment = requiresEnvironment || set.RequiresEnvironment
				}
			}
		}
	}
	if requiresEnvironment && (v.EnvironmentSHA256 == nil || !containsDigest(environments, *v.EnvironmentSHA256)) {
		return nil, nil, rebindFailure("RB10", "required environment is absent or not node-allowlisted")
	}

	if err := validateRecord(v); err != nil {
		return nil, nil, rebindFailure("RB11", "nullable extension shape differs")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	scope, err := bindScope(ctx, p, v, carriers)
	if err != nil {
		return nil, nil, err
	}
	if scope == nil {
		return nil, nil, nil
	}
	seal := &Seal{scope: scope, operation: scope.operation, candidate: scope.candidate, payload: string(p.CanonicalJSON()), result: string(record.CanonicalJSON()), qualified: true}
	seal.digest = sealDigest(seal.operation, seal.candidate, sha256.Sum256([]byte(seal.payload)), sha256.Sum256([]byte(seal.result)))
	return scope, seal, nil
}

func verifyLaneRunnerResult(profile plan.Profile, v RecordInput, expected plan.RequiredCheck, check CheckResult, unit LaneRunnerResult, output []byte) error {
	ref := unit.RunnerLease
	joined, err := verifyRunnerLeaseRef(ref, ref.RequestSHA256, v.Bundle.ManifestSHA256, v.ProfileSHA256, v.Node)
	if err != nil || joined.Terminal.Outcome != "SUCCEEDED" {
		return leaseError("lane transport custody")
	}
	request := joined.Request
	if request.Daily != nil || !request.LaneUnit || request.PlanSHA256 != v.PlanSHA256 || request.CheckSetSHA256 != v.CheckSet.SHA256 ||
		request.Commit != v.Candidate || request.Tree != v.Tree || request.Bundle.Paths != v.Bundle.Paths || request.Bundle.Bytes != v.Bundle.Bytes ||
		len(request.Checks) != 1 || !reflect.DeepEqual(request.Checks[0], expected) {
		return leaseError("lane request joins")
	}
	result := RunnerResult{
		Schema: RunnerResultSchemaV2, RequestSHA256: ref.RequestSHA256, Lease: &ref,
		Bundle:    RunnerBundleIdentity{v.Bundle.ManifestSHA256, v.Bundle.Paths, v.Bundle.Bytes},
		Node:      RunnerNode{v.Node.Name, v.Node.IDSHA256, v.EnvironmentSHA256},
		Toolchain: RunnerToolchain{v.Toolchain.GoVersion, v.Toolchain.SHA256},
		JJ:        RunnerJJ{v.JJ.Version, v.JJ.SHA256}, StartedAt: unit.StartedAt, FinishedAt: unit.FinishedAt,
		Checks: []RunnerCheckResult{{ID: check.ID, SHA256: check.SHA256, Argv: check.Argv, RC: check.RC, Output: output,
			OutputTruncated: check.OutputTruncated, FailureClass: check.FailureClass, StartedAt: *check.StartedAt, FinishedAt: *check.FinishedAt}},
	}
	raw, err := result.CanonicalJSON()
	if err != nil || runnerDigest(raw) != unit.ResultSHA256 {
		return recordError("lane response digest differs")
	}
	if err := verifyLaneNodeResponse(joined.Terminal, result); err != nil {
		return err
	}
	requestRaw, err := request.CanonicalJSON()
	if err != nil {
		return err
	}
	return validateRunnerResultFields(profile, request, requestRaw, result)
}

func reconstructScope(ctx context.Context, reader jj.Reader, p *plan.Plan, v RecordInput, carriers []string) (*jj.LandingScope, error) {
	pv := p.View()
	if v.Scope.Operation != pv.Operation || !reflect.DeepEqual(v.Scope.Carriers, carriers) {
		return nil, rebindFailure("RB3", "operation or explicit carriers differ")
	}
	if err := verifyCallerWorkspace(ctx, reader, pv.Repository, pv.CallerRoot, v.Scope.Operation, v.Scope.CallerWorkspace, pv.CallerTarget); err != nil {
		return nil, rebindFailure("RB3", "caller workspace differs")
	}
	captured, err := reader.CaptureLandingScopeAt(ctx, pv.Repository, jj.LandingRefs{Candidate: v.Candidate, Carriers: carriers, CallerWorkspace: v.Scope.CallerWorkspace}, v.Scope.Operation)
	if err != nil {
		return nil, rebindFailure("RB3", "retained operation unavailable")
	}
	evidence, err := captured.Evidence()
	if err != nil || !reflect.DeepEqual(evidence, v.Scope) {
		return nil, rebindFailure("RB3", "projection or bounded ancestry differs")
	}
	return captured, nil
}

func containsDigest(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
func uniqueCarriers(values []string, candidate string) []string {
	seen := map[string]bool{}
	result := []string{}
	for _, v := range values {
		if v != candidate && !seen[v] {
			seen[v] = true
			result = append(result, v)
		}
	}
	sort.Strings(result)
	return result
}

func localGitTree(ctx context.Context, repository, commit string, reader jj.Reader) (string, error) {
	tree, err := gitobject.ResolveTree(ctx, filepath.Join(repository, ".git"), commit)
	if err != nil || !recordHex(tree, 40) {
		return "", ErrRecord
	}
	return tree, nil
}

func verifyCallerWorkspace(ctx context.Context, reader jj.Reader, repository, caller, operation, name, target string) error {
	const template = `"{\"name\":" ++ json(name) ++ ",\"root\":" ++ json(root) ++ "}\n"`
	raw, err := reader.Query(ctx, repository, operation, "workspace", "list", "-T", template)
	if err != nil || len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return ErrRecord
	}
	matched := 0
	for _, line := range bytes.Split(raw[:len(raw)-1], []byte{'\n'}) {
		var row struct {
			Name string `json:"name"`
			Root string `json:"root"`
		}
		decoder := json.NewDecoder(bytes.NewReader(line))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&row); err != nil {
			return ErrRecord
		}
		if row.Name == name {
			if row.Root != caller {
				return ErrRecord
			}
			matched++
		}
	}
	if matched != 1 {
		return ErrRecord
	}
	raw, err = reader.Query(ctx, caller, operation, "log", "--no-graph", "-r", "@", "-T", `commit_id ++ "\n"`)
	if err != nil || string(raw) != target+"\n" {
		return ErrRecord
	}
	return nil
}

type executableDigestKey struct {
	path      string
	dev, ino  uint64
	mode      os.FileMode
	size      int64
	mtimeSec  int64
	mtimeNsec int64
	uid       uint32
	nlink     uint64
	ctime     int64
}

var executableDigestCache struct {
	mu      sync.Mutex
	entries map[executableDigestKey]string
}

func executableCTime(info os.FileInfo) int64 {
	value := reflect.ValueOf(info.Sys())
	if !value.IsValid() || value.Kind() != reflect.Ptr || value.IsNil() {
		return -1
	}
	value = value.Elem()
	for _, name := range []string{"Ctim", "Ctimespec"} {
		field := value.FieldByName(name)
		if field.IsValid() && field.Kind() == reflect.Struct {
			sec, nsec := field.FieldByName("Sec"), field.FieldByName("Nsec")
			if sec.IsValid() && nsec.IsValid() && sec.CanInt() && nsec.CanInt() {
				return sec.Int()*1e9 + nsec.Int()
			}
		}
	}
	return -1
}

func executableCacheKey(path string, info os.FileInfo) (executableDigestKey, bool) {
	if info.Size() < 1<<20 {
		return executableDigestKey{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return executableDigestKey{}, false
	}
	ctime := executableCTime(info)
	if ctime < 0 {
		return executableDigestKey{}, false
	}
	writableBySelf := info.Mode().Perm()&0222 != 0 && st.Uid == uint32(os.Geteuid())
	if writableBySelf && time.Since(time.Unix(0, ctime)) < 2*time.Second {
		return executableDigestKey{}, false
	}
	return executableDigestKey{
		path:      path,
		dev:       uint64(st.Dev),
		ino:       st.Ino,
		mode:      info.Mode(),
		size:      info.Size(),
		mtimeSec:  info.ModTime().Unix(),
		mtimeNsec: int64(info.ModTime().Nanosecond()),
		uid:       st.Uid,
		nlink:     uint64(st.Nlink),
		ctime:     ctime,
	}, true
}

// ExecutableDigest hashes an exact no-follow regular file with bounded memory.
// It never derives identity from environment or a wrapper assertion.
func ExecutableDigest(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", ErrRecord
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > 256<<20 {
		return "", ErrRecord
	}
	key, cacheable := executableCacheKey(path, before)
	if cacheable {
		named, namedErr := os.Lstat(path)
		if namedErr == nil && os.SameFile(before, named) {
			if namedKey, ok := executableCacheKey(path, named); ok && namedKey == key {
				executableDigestCache.mu.Lock()
				cached, hit := executableDigestCache.entries[key]
				executableDigestCache.mu.Unlock()
				if hit {
					return cached, nil
				}
			}
		}
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, (256<<20)+1))
	if err != nil || n != before.Size() {
		return "", ErrRecord
	}
	after, err := f.Stat()
	named, namedErr := os.Lstat(path)
	if err != nil || namedErr != nil || !os.SameFile(before, named) || after.Size() != before.Size() || after.Mode() != before.Mode() || !after.ModTime().Equal(before.ModTime()) {
		return "", ErrRecord
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if cacheable {
		executableDigestCache.mu.Lock()
		if executableDigestCache.entries == nil {
			executableDigestCache.entries = make(map[executableDigestKey]string)
		} else if len(executableDigestCache.entries) >= 64 {
			clear(executableDigestCache.entries)
		}
		executableDigestCache.entries[key] = digest
		executableDigestCache.mu.Unlock()
	}
	return digest, nil
}
