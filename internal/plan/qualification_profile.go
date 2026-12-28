package plan

import (
	"encoding/json"
	"math"
	"strings"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/kukupolicy"
)

type QualificationNode struct {
	Name               string   `json:"name"`
	IDSHA256           string   `json:"id_sha256"`
	EnvironmentSHA256s []string `json:"environment_sha256s"`
}

type QualificationToolchain struct {
	GoVersion string `json:"go_version"`
	SHA256    string `json:"sha256"`
}

type QualificationJJ struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// QualificationPolicy is explicit execution metadata. No node, executable,
// output limit or environment pin is inferred when this policy is absent.
type QualificationPolicy struct {
	// Local binds fresh same-machine commands without remote-runner claims.
	Local               bool                     `json:"local,omitempty"`
	Nodes               []QualificationNode      `json:"nodes"`
	Toolchains          []QualificationToolchain `json:"toolchains"`
	JJ                  []QualificationJJ        `json:"jj"`
	RunnerArgv          []string                 `json:"runner_argv"`
	OutputCapBytes      int                      `json:"output_cap_bytes"`
	RequiresEnvironment bool                     `json:"requires_environment"`
	// CheckConcurrency is opt-in; an absent value preserves serial execution.
	CheckConcurrency int `json:"check_concurrency,omitempty"`
	// NodeLanes opts into a shared, cross-process node budget. An absent field
	// preserves the legacy single exclusive node lock and profile encoding.
	NodeLanes *NodeLanePolicy `json:"node_lanes,omitempty"`
	// LaneUnits sends each selected runner check of a train or Daily run separately.
	LaneUnits bool `json:"lane_units,omitempty"`
	// CargoTargetMode opts into an owned per-wall target on disk. An absent
	// value preserves the exact legacy profile encoding and runner behavior.
	CargoTargetMode string `json:"cargo_target_mode,omitempty"`
	// GreenReuse opts deterministic, explicitly bound checks into exact-key reuse.
	// An absent value preserves fresh execution and the previous profile bytes.
	GreenReuse string `json:"green_reuse,omitempty"`
	// TreeSeedMode opts runner-backed qualification into strict verified private
	// tree-seed materialization. Absent ("") preserves cold archive extraction
	// and legacy serialized profile bytes.
	TreeSeedMode string `json:"tree_seed_mode,omitempty"`
	// Isolation selects an explicit OS check isolation boundary. Absent (nil)
	// preserves legacy serialized profile bytes and same-UID default advice.
	Isolation *kukupolicy.CheckIsolationPolicy `json:"isolation,omitempty"`
	// CheckUser selects an optional dedicated unprivileged OS check account.
	// Absent (nil) preserves legacy serialized profile bytes and same-UID defaults.
	CheckUser *kukupolicy.CheckUserPolicy `json:"check_user,omitempty"`
	// ProtectRecordRoots lists guard record directories that check execution
	// must mask inaccessible (0000 empty tmpfs in a private mount namespace)
	// so candidate test code cannot read or write live guard records by path.
	// Absent (empty) preserves legacy serialized profile bytes.
	ProtectRecordRoots []string `json:"protect_record_roots,omitempty"`
}

const CargoTargetOwnedWallDiskV1 = "owned_wall_disk_v1"
const GreenReuseExactContentV1 = "exact-content-v1"
const TreeSeedVerifiedReflinkV1 = "verified_reflink_v1"

// NodeLanePolicy binds one common legacy lock and its bounded lane count.
// Every profile sharing a physical host budget must use the same lock path.
type NodeLanePolicy struct {
	LockPath string `json:"lock_path"`
	Count    int    `json:"count"`
}

const MaxNodeLanes = 16

// MaxLaneRetainedOutputBytes is the most check output one lane run may hold
// in memory. A train or Daily run keeps every unit's output until its record
// is written, so the worst case is the selected checks times the Profile's
// per-check output cap. The budget is a fixed number and never a reading of
// the machine: the same selection is admitted or refused on every node.
const MaxLaneRetainedOutputBytes int64 = 256 << 20

// LaneRetainedOutputBytes is the worst case for a selection: every check
// keeps its whole output cap.
func LaneRetainedOutputBytes(checks, outputCapBytes int) int64 {
	if checks < 0 || outputCapBytes < 0 || outputCapBytes > 0 && int64(checks) > math.MaxInt64/int64(outputCapBytes) {
		return math.MaxInt64
	}
	return int64(checks) * int64(outputCapBytes)
}

type RequiredClass struct {
	Class         string  `json:"class"`
	RequiresCheck *string `json:"requires_check"`
}

type RequiredCheck struct {
	ID        string   `json:"id"`
	SHA256    string   `json:"sha256"`
	Argv      []string `json:"argv"`
	Execution string   `json:"execution"`
}

type CheckSelection struct {
	ID      string          `json:"id"`
	SHA256  string          `json:"sha256"`
	Classes []RequiredClass `json:"classes"`
	Checks  []RequiredCheck `json:"checks"`
}

func CanonicalProfile(profile Profile) (Profile, error) { return canonicalProfile(profile) }

// ProfileDigest has the same no-final-LF encoding already used inside Plan.
func ProfileDigest(profile Profile) (string, error) {
	canonical, err := canonicalProfile(profile)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	return digest(raw), nil
}

// RequiredChecks derives the complete union from plan paths, not the plan's
// rendered check-set assertions. Output order is the declared Profile order.
// The union is admitted whole by its worked-out worst-case sizes or refused;
// no check count applies and nothing is ever trimmed.
func RequiredChecks(p *Plan, profile Profile) (CheckSelection, error) {
	selection, canonical, train, err := deriveChecks(p, profile)
	if err != nil {
		return CheckSelection{}, err
	}
	if err := admitSelection(selection, canonical, train); err != nil {
		return CheckSelection{}, err
	}
	return selection, nil
}

// deriveChecks is the unbounded derivation: the exact ordered union and its
// digest, with no admission, plus the canonical Profile and whether the plan
// is a train. Only RequiredChecks and its tests call it.
func deriveChecks(p *Plan, profile Profile) (CheckSelection, Profile, bool, error) {
	if p == nil {
		return CheckSelection{}, Profile{}, false, invalid("qualification requires an immutable plan")
	}
	canonical, err := canonicalProfile(profile)
	if err != nil {
		return CheckSelection{}, Profile{}, false, err
	}
	if canonical.Qualification == nil {
		return CheckSelection{}, Profile{}, false, invalid("Profile has no qualification execution policy")
	}
	view := p.View()
	profileSHA, err := ProfileDigest(canonical)
	if err != nil || view.ProfileSHA256 != profileSHA {
		return CheckSelection{}, Profile{}, false, invalid("qualification Profile does not match the plan")
	}
	paths := view.ChangedPaths
	if _, err := RequiredPathClasses(canonical, paths); err != nil {
		return CheckSelection{}, Profile{}, false, err
	}
	selections, _ := selectChecks(canonical, paths)
	sets, classes, requiredIDs := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, row := range selections {
		for _, name := range row.CheckSets {
			sets[name] = true
		}
		for _, name := range row.Classes {
			classes[name] = true
		}
	}
	result := CheckSelection{Classes: []RequiredClass{}, Checks: []RequiredCheck{}}
	for _, class := range canonical.Classes {
		if !classes[class.Name] {
			continue
		}
		row := RequiredClass{Class: class.Name}
		if class.RequiresCheck != "" {
			pin := class.RequiresCheck
			row.RequiresCheck = &pin
			id, _, _ := parseRequiredCheck(pin)
			requiredIDs[id] = true
		}
		result.Classes = append(result.Classes, row)
	}
	if classes["unclassified"] {
		result.Classes = append(result.Classes, RequiredClass{Class: "unclassified"})
	}
	setNames := []string{}
	extraRequired := false
	for _, set := range canonical.CheckSets {
		if sets[set.Name] {
			setNames = append(setNames, set.Name)
		}
		for _, check := range set.Checks {
			if !sets[set.Name] && !requiredIDs[check.ID] {
				continue
			}
			extraRequired = extraRequired || !sets[set.Name]
			result.Checks = append(result.Checks, RequiredCheck{ID: check.ID, SHA256: check.SHA256, Argv: append([]string{}, check.Argv...), Execution: set.Execution})
		}
	}

	definition := struct {
		Sets    []string        `json:"sets"`
		Classes []RequiredClass `json:"classes"`
		Checks  []RequiredCheck `json:"checks"`
	}{Sets: setNames, Classes: result.Classes, Checks: result.Checks}
	raw, err := json.Marshal(definition)
	if err != nil {
		return CheckSelection{}, Profile{}, false, err
	}
	result.SHA256 = digest(raw)
	result.ID = "union-" + result.SHA256
	if len(setNames) == 1 && !extraRequired {
		result.ID = setNames[0]
	}
	return result, canonical, view.Train != nil, nil
}

func canonicalQualificationPolicy(input *QualificationPolicy) (*QualificationPolicy, error) {
	if input == nil {
		return nil, nil
	}
	policy := *input
	policy.Nodes = append([]QualificationNode{}, input.Nodes...)
	policy.Toolchains = append([]QualificationToolchain{}, input.Toolchains...)
	policy.JJ = append([]QualificationJJ{}, input.JJ...)
	policy.RunnerArgv = append([]string{}, input.RunnerArgv...)
	if policy.GreenReuse != "" && policy.GreenReuse != GreenReuseExactContentV1 {
		return nil, invalid("Profile green reuse mode is unsupported")
	}
	if input.Isolation != nil {
		if err := input.Isolation.Validate(false); err != nil {
			return nil, invalid("Profile check isolation policy: " + err.Error())
		}
		policy.Isolation = input.Isolation.Clone()
	}
	if input.CheckUser != nil {
		if err := input.CheckUser.Validate(false); err != nil {
			return nil, invalid("Profile check user policy: " + err.Error())
		}
		policy.CheckUser = input.CheckUser.Clone()
	}
	if len(input.ProtectRecordRoots) > 0 {
		if len(input.ProtectRecordRoots) > kukupolicy.MaxExtraROPaths {
			return nil, invalid("Profile protect_record_roots exceeds limit")
		}
		seenRoots := map[string]bool{}
		roots := make([]string, 0, len(input.ProtectRecordRoots))
		for _, root := range input.ProtectRecordRoots {
			if !absolute(root) || root == "/" || len(root) > 4096 || !utf8.ValidString(root) || strings.ContainsAny(root, "\x00\r\n\t") || seenRoots[root] {
				return nil, invalid("Profile protect_record_roots requires unique canonical absolute directories")
			}
			seenRoots[root] = true
			roots = append(roots, root)
		}
		policy.ProtectRecordRoots = roots
	} else {
		policy.ProtectRecordRoots = nil
	}
	if policy.LaneUnits && (policy.Local || policy.NodeLanes == nil || policy.CheckConcurrency != 1) {
		return nil, invalid("Profile lane units require a runner, node lanes and check_concurrency=1")
	}
	if policy.TreeSeedMode != "" {
		if policy.Local || policy.TreeSeedMode != TreeSeedVerifiedReflinkV1 || policy.NodeLanes == nil || len(policy.RunnerArgv) != 3 || policy.RunnerArgv[1] != "send" || policy.RunnerArgv[2] == "" {
			return nil, invalid("Profile tree seed mode requires non-local verified_reflink_v1, node lanes, and exact send runner")
		}
	}
	if policy.Local {
		if len(policy.Nodes) != 0 || len(policy.Toolchains) != 0 || len(policy.JJ) != 0 || len(policy.RunnerArgv) != 0 || policy.RequiresEnvironment || policy.NodeLanes != nil || policy.CargoTargetMode != "" || policy.OutputCapBytes < 1 || policy.OutputCapBytes > 262144 || policy.CheckConcurrency < 0 || policy.CheckConcurrency > 4 {
			return nil, invalid("local qualification permits bounded fresh commands, not remote runner or node claims")
		}
		return &policy, nil
	}
	if policy.CargoTargetMode != "" && policy.CargoTargetMode != CargoTargetOwnedWallDiskV1 {
		return nil, invalid("Profile cargo target mode is unsupported")
	}
	if policy.CargoTargetMode != "" && policy.CheckConcurrency > 1 {
		return nil, invalid("Profile owned cargo target requires serial checks")
	}
	if input.NodeLanes != nil {
		lanes := *input.NodeLanes
		if !absolute(lanes.LockPath) || lanes.LockPath == "/" || lanes.Count < 1 || lanes.Count > MaxNodeLanes || policy.CheckConcurrency > 1 {
			return nil, invalid("Profile node lanes require one absolute lock path, 1..16 lanes, and serial checks")
		}
		policy.NodeLanes = &lanes
	}
	if len(policy.Nodes) == 0 || len(policy.Toolchains) == 0 || len(policy.JJ) == 0 || policy.OutputCapBytes < 1 || policy.OutputCapBytes > 262144 || policy.CheckConcurrency < 0 || policy.CheckConcurrency > 4 ||
		len(policy.RunnerArgv) == 0 || !absolute(policy.RunnerArgv[0]) {
		return nil, invalid("Profile qualification policy requires explicit nodes, toolchains, jj, runner and bounded output")
	}
	for _, argument := range policy.RunnerArgv {
		if !utf8.ValidString(argument) || strings.IndexByte(argument, 0) >= 0 {
			return nil, invalid("Profile runner argv is invalid UTF-8 or contains NUL")
		}
	}
	seen := map[string]bool{}
	for index := range policy.Nodes {
		node := &policy.Nodes[index]
		if !qualificationName(node.Name) || !hexID(node.IDSHA256, 64) || seen[node.Name] {
			return nil, invalid("Profile qualification node is invalid or duplicated")
		}
		seen[node.Name] = true
		node.EnvironmentSHA256s = append([]string{}, input.Nodes[index].EnvironmentSHA256s...)
		environments := map[string]bool{}
		for _, sha := range node.EnvironmentSHA256s {
			if !hexID(sha, 64) || environments[sha] {
				return nil, invalid("Profile node environment digest is invalid or duplicated")
			}
			environments[sha] = true
		}
		if policy.RequiresEnvironment && len(node.EnvironmentSHA256s) == 0 {
			return nil, invalid("Profile requires an explicit environment allowlist for every node")
		}
	}
	seen = map[string]bool{}
	for _, toolchain := range policy.Toolchains {
		key := toolchain.GoVersion + "\x00" + toolchain.SHA256
		if !qualificationName(toolchain.GoVersion) || !hexID(toolchain.SHA256, 64) || seen[key] {
			return nil, invalid("Profile qualification toolchain is invalid or duplicated")
		}
		seen[key] = true
	}
	seen = map[string]bool{}
	for _, jj := range policy.JJ {
		key := jj.Version + "\x00" + jj.SHA256
		if !qualificationName(jj.Version) || !hexID(jj.SHA256, 64) || seen[key] {
			return nil, invalid("Profile qualification jj is invalid or duplicated")
		}
		seen[key] = true
	}
	return &policy, nil
}

func qualificationName(value string) bool {
	return len(value) >= 1 && len(value) <= 128 && utf8.ValidString(value) && !strings.ContainsAny(value, "\x00\r\n/")
}

func parseRequiredCheck(value string) (string, string, bool) {
	parts := strings.Split(value, "@")
	if len(parts) != 2 || !name(parts[0]) || !hexID(parts[1], 64) {
		return "", "", false
	}
	return parts[0], parts[1], true
}
