package receipt

import (
	"bytes"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/state"
)

const NonProjectingIntentSchema = "bifrost.trunk-generation-intent.v5"
const NonProjectingTerminalSchema = "bifrost.trunk-generation-receipt.v5"
const PublicNonProjectingIntentSchema = "kuku.fold-generation-intent.v1"
const PublicNonProjectingTerminalSchema = "kuku.fold-generation-receipt.v1"

// NonProjectingTerminalFor returns the matched terminal schema for
// intentSchema, or "" when intentSchema is not a non-projecting intent schema.
func NonProjectingTerminalFor(intentSchema string) string {
	switch intentSchema {
	case NonProjectingIntentSchema:
		return NonProjectingTerminalSchema
	case PublicNonProjectingIntentSchema:
		return PublicNonProjectingTerminalSchema
	default:
		return ""
	}
}

// NonProjectingIntentFor returns the matched intent schema for
// terminalSchema, or "" when terminalSchema is not a non-projecting terminal schema.
func NonProjectingIntentFor(terminalSchema string) string {
	switch terminalSchema {
	case NonProjectingTerminalSchema:
		return NonProjectingIntentSchema
	case PublicNonProjectingTerminalSchema:
		return PublicNonProjectingIntentSchema
	default:
		return ""
	}
}

// NonProjectingSchemaPair reports whether intentSchema and terminalSchema
// form an exact matched non-projecting schema pair.
func NonProjectingSchemaPair(intentSchema, terminalSchema string) bool {
	return intentSchema != "" && NonProjectingTerminalFor(intentSchema) == terminalSchema
}

const PreserveWorkspaces = "PRESERVE_WORKSPACES"
const NonProjectingApplied = "APPLIED_NON_PROJECTING"

// NativeRequest is fixed before execution and retained verbatim in the native
// intent. It correlates one public primary phase to one exact qualified input;
// it is neither a claim of execution nor admission of network obligations.
type NativeRequest struct {
	Schema             string `json:"schema"`
	Mode               string `json:"mode"`
	PublicIntentSHA256 string `json:"public_intent_sha256"`
	Phase              string `json:"phase"`
	PreparedSHA256     string `json:"prepared_sha256"`
	Repository         string `json:"repository"`
	Primary            string `json:"primary"`
	Expected           string `json:"expected"`
	Candidate          string `json:"candidate"`
	Tree               string `json:"tree"`
}

// NativeTransactionID is the immutable custody slot for one public phase.
// Recapturing observations may change request bytes, never this slot. A key is
// correlation only: this land seam admits primary requests, not successor/ON
// execution. The explicit phase domain keeps future owner slots disjoint.
func NativeTransactionID(publicIntentSHA256, phase string) string {
	if !state.Hex(publicIntentSHA256, 64) || (phase != "primary" && phase != "successor") {
		return ""
	}
	raw, _ := state.Encode(struct {
		Domain             string `json:"domain"`
		PublicIntentSHA256 string `json:"public_intent_sha256"`
		Phase              string `json:"phase"`
	}{"kuku.fold-native-identity.v1", publicIntentSHA256, phase})
	return "trunk-generation-native-" + digest(raw)
}

type GenerationWorkspace struct {
	Name     string   `json:"name"`
	Root     string   `json:"root"`
	Target   string   `json:"target"`
	Parents  []string `json:"parents"`
	Empty    bool     `json:"empty"`
	Conflict bool     `json:"conflict"`
}

type GenerationWorkspaceState struct {
	Target      string   `json:"target"`
	Parents     []string `json:"parents"`
	State       string   `json:"state"`
	Conflict    string   `json:"conflict"`
	Bookmarks   []string `json:"bookmarks"`
	Workspaces  []string `json:"workspaces"`
	Descendants []string `json:"descendants"`
}

type NonProjectingBinding struct {
	Mode                string                   `json:"mode"`
	NativeRequest       string                   `json:"native_request"`
	NativeRequestSHA256 string                   `json:"native_request_sha256"`
	Workspaces          []GenerationWorkspace    `json:"workspaces"`
	Default             GenerationWorkspaceState `json:"default"`
	Caller              GenerationWorkspaceState `json:"caller"`
	CallerRoot          string                   `json:"caller_root"`
	Main                string                   `json:"historical_main"`
	MainGit             string                   `json:"historical_main_git"`
}

// GenerationStep is supplied by a source-owned complete operation-history
// reader. The reader must validate the whole interval and reconciled branches,
// not sample endpoints. Exactly one effect is tagged with the retained native
// request digest; unrelated steps carry no tag. No generic boolean proof exists.
type GenerationStep struct {
	Operation           string                   `json:"operation"`
	Primary             string                   `json:"primary"`
	Git                 string                   `json:"git"`
	Workspaces          []GenerationWorkspace    `json:"workspaces"`
	NativeRequestSHA256 string                   `json:"native_request_sha256"`
	Default             GenerationWorkspaceState `json:"default"`
	Caller              GenerationWorkspaceState `json:"caller"`
}

func DecodeNativeRequest(raw []byte) (NativeRequest, error) {
	var r NativeRequest
	if len(raw) == 0 || len(raw) > 64<<10 {
		return r, fmt.Errorf("native request exceeds its bounded record shape")
	}
	if err := state.Decode(raw, &r); err != nil {
		return r, err
	}
	canonical, err := state.Encode(r)
	if err != nil || !bytes.Equal(raw, canonical) || r.Schema != "kuku.fold-native-request.v1" || r.Mode != PreserveWorkspaces || r.Phase != "primary" || r.Primary == "" || !state.Hex(r.PublicIntentSHA256, 64) || !state.Hex(r.PreparedSHA256, 64) || !localPath(r.Repository) || !state.Hex(r.Expected, 40) || !state.Hex(r.Candidate, 40) || !state.Hex(r.Tree, 40) || r.Expected == r.Candidate {
		return r, fmt.Errorf("non-projecting native request is absent or malformed")
	}
	if _, _, err := (ValidationPolicy{PrimaryReference: r.Primary}).PrimaryBinding(); err != nil {
		return r, err
	}
	return r, nil
}

// FoldSuccessorRequest is a distinct native role. It never enters the primary
// receipt decoder or changes what a v5 primary receipt establishes.
type FoldSuccessorRequest struct {
	Schema          string `json:"schema"`
	IntentSHA256    string `json:"intent_sha256"`
	BoughID         string `json:"bough_id"`
	FormationSHA256 string `json:"formation_sha256"`
	Epoch           uint64 `json:"epoch"`
	Repository      string `json:"repository"`
	Primary         string `json:"primary"`
	Bough           string `json:"bough"`
	Expected        string `json:"expected"`
	Candidate       string `json:"candidate"`
	Tree            string `json:"tree"`
	Operation       string `json:"operation"`
	SnapshotSHA256  string `json:"snapshot_sha256"`
}

type FoldSuccessorProof struct {
	Schema        string `json:"schema"`
	RequestSHA256 string `json:"request_sha256"`
	From          string `json:"from"`
	To            string `json:"to"`
	DAGSHA256     string `json:"dag_sha256"`
}

func DecodeFoldSuccessorRequest(raw []byte) (FoldSuccessorRequest, error) {
	var r FoldSuccessorRequest
	if len(raw) == 0 || len(raw) > 16<<10 || state.Decode(raw, &r) != nil {
		return r, fmt.Errorf("invalid bounded successor native request")
	}
	canonical, err := state.Encode(r)
	if err != nil || !bytes.Equal(raw, canonical) || r.Schema != "kuku.fold-successor-request.v1" || !state.Hex(r.IntentSHA256, 64) || !state.Hex(r.BoughID, 32) || !state.Hex(r.FormationSHA256, 64) || r.BoughID != r.FormationSHA256[:32] || r.Epoch == ^uint64(0) || !localPath(r.Repository) || r.Primary == r.Bough || !state.Hex(r.Expected, 40) || !state.Hex(r.Candidate, 40) || r.Expected == r.Candidate || !state.Hex(r.Tree, 40) || !state.Hex(r.Operation, 128) || !state.Hex(r.SnapshotSHA256, 64) {
		return r, fmt.Errorf("successor native binding differs")
	}
	for _, name := range []string{r.Primary, r.Bough} {
		if _, _, err := (ValidationPolicy{PrimaryReference: name}).PrimaryBinding(); err != nil {
			return r, err
		}
	}
	return r, nil
}
func DecodeFoldSuccessorProof(raw []byte) (FoldSuccessorProof, error) {
	var p FoldSuccessorProof
	if len(raw) == 0 || len(raw) > 16<<10 || state.Decode(raw, &p) != nil {
		return p, fmt.Errorf("invalid bounded successor proof")
	}
	canonical, err := state.Encode(p)
	if err != nil || !bytes.Equal(raw, canonical) || p.Schema != "kuku.fold-successor-proof.v1" || !state.Hex(p.RequestSHA256, 64) || !state.Hex(p.From, 128) || !state.Hex(p.To, 128) || p.From == p.To || !state.Hex(p.DAGSHA256, 64) {
		return p, fmt.Errorf("successor proof binding differs")
	}
	return p, nil
}

func ValidateGenerationWorkspaces(rows []GenerationWorkspace) error {
	if len(rows) < 1 || len(rows) > 100000 {
		return fmt.Errorf("complete bounded workspace inventory required")
	}
	previous := ""
	roots := map[string]bool{}
	targets := map[string]GenerationWorkspace{}
	for _, row := range rows {
		if !localText(row.Name) || row.Name <= previous || !localPath(row.Root) || roots[row.Root] || !state.Hex(row.Target, 40) || row.Parents == nil || len(row.Parents) > 64 || row.Conflict {
			return fmt.Errorf("workspace inventory is malformed, ambiguous or conflicted")
		}
		for _, p := range row.Parents {
			if !state.Hex(p, 40) {
				return fmt.Errorf("workspace parent is malformed")
			}
		}
		if first, ok := targets[row.Target]; ok && (!reflect.DeepEqual(first.Parents, row.Parents) || first.Empty != row.Empty) {
			return fmt.Errorf("workspaces sharing a target disagree on commit facts")
		}
		targets[row.Target] = row
		previous, roots[row.Root] = row.Name, true
	}
	return nil
}

func ValidateNonProjectingBinding(b NonProjectingBinding) (NativeRequest, error) {
	r, err := DecodeNativeRequest([]byte(b.NativeRequest))
	if err != nil || b.Mode != PreserveWorkspaces || digest([]byte(b.NativeRequest)) != b.NativeRequestSHA256 {
		return r, fmt.Errorf("non-projecting native request binding differs")
	}
	if err := ValidateGenerationWorkspaces(b.Workspaces); err != nil {
		return r, err
	}
	if b.Caller.State != "empty" || b.Caller.Conflict != "clean" {
		return r, fmt.Errorf("actual public caller must be an empty conflict-free working-copy commit")
	}
	for _, id := range []string{b.Main, b.MainGit} {
		if id != "none" && !state.Hex(id, 40) {
			return r, fmt.Errorf("historical main binding malformed")
		}
	}
	def, caller := false, false
	for _, row := range b.Workspaces {
		if row.Name == "default" {
			def = row.Root == r.Repository && workspaceRowMatches(row, b.Default)
		}
		if row.Root == b.CallerRoot {
			caller = workspaceRowMatches(row, b.Caller)
		}
		if row.Target == r.Candidate {
			return r, fmt.Errorf("workspace points at protected candidate")
		}
	}
	for _, s := range []GenerationWorkspaceState{b.Default, b.Caller} {
		if !state.Hex(s.Target, 40) || s.Parents == nil || (s.State != "empty" && s.State != "changes") || s.Conflict != "clean" || s.Bookmarks == nil || s.Workspaces == nil || s.Descendants == nil {
			return r, fmt.Errorf("complete clean default and caller facts required")
		}
		names := []string{}
		for _, row := range b.Workspaces {
			if row.Target == s.Target {
				names = append(names, row.Name)
			}
		}
		if !reflect.DeepEqual(names, s.Workspaces) {
			return r, fmt.Errorf("workspace membership differs from complete inventory")
		}
		for _, id := range append(append([]string{}, s.Parents...), s.Descendants...) {
			if !state.Hex(id, 40) {
				return r, fmt.Errorf("workspace identity malformed")
			}
		}
	}
	if !def || !caller {
		return r, fmt.Errorf("default or caller does not join complete inventory")
	}
	if b.Default.Target == b.Caller.Target && !reflect.DeepEqual(b.Default, b.Caller) {
		return r, fmt.Errorf("coincident default and caller facts contradict each other")
	}
	return r, nil
}

func workspaceRowMatches(row GenerationWorkspace, s GenerationWorkspaceState) bool {
	return row.Target == s.Target && reflect.DeepEqual(row.Parents, s.Parents) && row.Empty == (s.State == "empty") && row.Conflict == (s.Conflict != "clean")
}

// ValidateNonProjectingChronology checks the complete reader's closed output.
// The source owner remains responsible for proving completeness/operation DAG
// and binding the actual effect tag. Matching current tips are never enough.
func ValidateNonProjectingChronology(b NonProjectingBinding, qualified, final string, steps []GenerationStep, moved bool) error {
	r, err := ValidateNonProjectingBinding(b)
	if err != nil {
		return err
	}
	if !state.Hex(qualified, 128) || !state.Hex(final, 128) || len(steps) < 1 || len(steps) > 65536 || steps[0].Operation != qualified || steps[len(steps)-1].Operation != final {
		return fmt.Errorf("complete exact chronology endpoints required")
	}
	seen := map[string]bool{}
	effects := 0
	tip := r.Expected
	for index, s := range steps {
		if !state.Hex(s.Operation, 128) || seen[s.Operation] || !reflect.DeepEqual(s.Workspaces, b.Workspaces) || !reflect.DeepEqual(s.Default, b.Default) || !reflect.DeepEqual(s.Caller, b.Caller) {
			return fmt.Errorf("chronology repeats an operation or changes workspace inventory")
		}
		seen[s.Operation] = true
		if s.Primary == tip && s.Git == tip {
			if s.NativeRequestSHA256 != "" {
				return fmt.Errorf("native tag on a non-effect operation")
			}
			continue
		}
		if index == 0 || !moved || effects != 0 || tip != r.Expected || s.Primary != r.Candidate || s.Git != r.Candidate || s.NativeRequestSHA256 != b.NativeRequestSHA256 {
			return fmt.Errorf("foreign, missing, repeated or ABA native effect")
		}
		effects++
		tip = r.Candidate
	}
	if (effects == 1) != moved {
		return fmt.Errorf("native effect chronology is absent")
	}
	return nil
}

type generationFacts struct {
	version            int
	candidate          string
	local              string
	git                string
	defaultTarget      string
	defaultParent      string
	qualifiedAt        string
	qualifiedOperation string
	mode               string
	primaryReference   string
	aliasConfig        string
}

func validateTrunkGeneration(pair Pair, policy ValidationPolicy, ops jsonOps) (ValidatedPair, error) {
	return validateGenerationBound(pair, policy, ops, false)
}
func validateGenerationBound(pair Pair, policy ValidationPolicy, ops jsonOps, reobserved bool) (ValidatedPair, error) {
	primary, alias, err := policy.PrimaryBinding()
	if err != nil {
		return ValidatedPair{}, err
	}
	intent, terminal, err := decodePair(pair, ops, true)
	if err != nil {
		return ValidatedPair{}, err
	}
	intentSchema, _ := fieldString(intent, "schema")
	version, terminalSchema := generationSchemas(intentSchema)
	if version == 0 {
		return ValidatedPair{}, fmt.Errorf("%s generation intent schema is not recognized", pair.Transaction)
	}
	if err := requirePairEnvelope(pair, intent, terminal, policy, intentSchema, terminalSchema, "trunk-generation-"); err != nil {
		return ValidatedPair{}, err
	}
	if !shellExtractedStringIs(intent, terminalSchema, "expected_terminal", "schema") {
		return ValidatedPair{}, fmt.Errorf("%s generation intent names an unexpected terminal", pair.Transaction)
	}
	facts, err := validateGenerationIntent(pair, intent, version, primary, alias)
	if err != nil {
		return ValidatedPair{}, err
	}
	if version >= 4 {
		if err := validateV4VectorDigest(intent); err != nil {
			return ValidatedPair{}, fmt.Errorf("%s generation intent vector: %w", pair.Transaction, err)
		}
	}
	state, err := validateGenerationTerminalBound(pair, intent, terminal, facts, reobserved)
	if err != nil {
		return ValidatedPair{}, err
	}
	if version >= 4 {
		if err := validateV4VectorDigest(terminal); err != nil {
			return ValidatedPair{}, fmt.Errorf("%s generation terminal vector: %w", pair.Transaction, err)
		}
	}
	if reobserved {

		if state != "PARTIAL" {
			return ValidatedPair{}, fmt.Errorf("%s expected a retained partial generation", pair.Transaction)
		}
		return ValidatedPair{Family: pair.Family, Transaction: pair.Transaction, SchemaVersion: version, TerminalState: state, generationCandidate: facts.candidate}, nil
	}
	if version == 5 {
		if _, id, _, err := DecodeNonProjectingIntent(pair.Intent.Raw, policy); err != nil || id != pair.Transaction {
			return ValidatedPair{}, fmt.Errorf("%s exact native intent binding differs: %v", pair.Transaction, err)
		}
		if _, err := decodeNonProjecting(intent, terminal, facts); err != nil {
			return ValidatedPair{}, err
		}

		return ValidatedPair{Family: pair.Family, Transaction: pair.Transaction, SchemaVersion: version, TerminalState: state, generationCandidate: facts.candidate}, nil
	}
	after, _ := fieldString(terminal, "default_target", "after")
	observedLocal, _ := fieldString(terminal, "observed_after", "local_trunk")
	observedGit, _ := fieldString(terminal, "observed_after", "git_trunk")
	observedAlias, _ := fieldString(terminal, "observed_after", "trunk_alias_target")
	observedAliasConfig, _ := fieldString(terminal, "observed_after", "trunk_alias_config")
	observedParent, _ := fieldString(terminal, "observed_after", "default_parent")

	projection := pairProjection{
		family: pair.Family, state: state, candidate: facts.candidate,
		localTrunk: observedLocal, gitTrunk: observedGit, aliasTarget: observedAlias,
		aliasConfig: observedAliasConfig, validatedAliasConfig: alias, defaultTarget: after, defaultParent: observedParent,
	}
	return ValidatedPair{Family: pair.Family, Transaction: pair.Transaction, SchemaVersion: version,
		TerminalState: state, projection: projection, generationCandidate: facts.candidate}, nil
}

func generationSchemas(intentSchema string) (int, string) {
	switch intentSchema {
	case generationIntentSchemaV2:
		return 2, generationTerminalSchemaV2
	case generationIntentSchemaV3:
		return 3, generationTerminalSchemaV3
	case generationIntentSchemaV4:
		return 4, generationTerminalSchemaV4
	case NonProjectingIntentSchema:
		return 5, NonProjectingTerminalSchema
	case PublicNonProjectingIntentSchema:
		return 5, PublicNonProjectingTerminalSchema
	default:
		return 0, ""
	}
}

func validateGenerationIntent(pair Pair, intent jsonView, version int, primary, alias string) (generationFacts, error) {
	facts := generationFacts{version: version, primaryReference: primary, aliasConfig: alias}
	if primary != "trunk" {
		if !stringIs(intent, primary, "expected", "primary_reference") {
			return generationFacts{}, fmt.Errorf("%s generation primary reference differs from policy", pair.Transaction)
		}
	} else if value, present := intent.path("expected", "primary_reference"); present && !stringViewEquals(value, primary) {
		return generationFacts{}, fmt.Errorf("%s generation primary reference differs from policy", pair.Transaction)
	}
	facts.candidate, _ = fieldString(intent, "candidate")
	facts.local, _ = fieldString(intent, "expected", "local_trunk")
	facts.git, _ = fieldString(intent, "expected", "git_trunk")
	facts.defaultParent, _ = fieldString(intent, "expected", "default_parent")
	facts.defaultTarget, _ = fieldString(intent, "expected", "default_target")
	facts.qualifiedAt, _ = fieldString(intent, "qualified_at_utc")
	facts.qualifiedOperation, _ = shellExtractedString(intent, "qualified_operation")
	created, _ := fieldString(intent, "created_at_utc")
	parents, parentsOK := fieldArray(intent, "candidate_parents")
	verification, verificationOK := fieldArray(intent, "verification")
	if !stringIs(intent, "QUALIFIED", "state") || !isGenerationCommit(intent, "candidate") ||
		!parentsOK || len(parents) == 0 || !allCommits(parents) || !isUTC(intent, "created_at_utc") ||
		!isUTC(intent, "qualified_at_utc") || facts.qualifiedAt > created || !isOpaque(intent, "qualified_operation") ||
		!isGenerationCommit(intent, "expected", "local_trunk") || !isGenerationCommit(intent, "expected", "git_trunk") || facts.local != facts.git ||
		!stringIs(intent, alias, "expected", "trunk_alias_config") || !isGenerationCommit(intent, "expected", "default_parent") ||
		version < 5 && facts.defaultParent != facts.local || !isGenerationCommit(intent, "expected", "default_target") || !isGenerationCommit(intent, "expected", "caller_target") ||
		!isGenerationCommit(intent, "observed_before", "trunk_alias_target") || !stringIs(intent, alias, "observed_before", "trunk_alias_config") ||
		!stringIs(intent, facts.local, "observed_before", "trunk_alias_target") || !verificationOK || len(verification) == 0 ||
		!boolIs(intent, false, "mutation_attempted") {
		return generationFacts{}, fmt.Errorf("%s generation intent is malformed", pair.Transaction)
	}
	builtinCount := 0
	for _, entry := range verification {
		builtin, err := validateVerificationEntry(entry, facts.candidate)
		if err != nil {
			return generationFacts{}, fmt.Errorf("%s generation verification: %w", pair.Transaction, err)
		}
		if builtin {
			builtinCount++
		}
	}
	if version >= 4 && builtinCount != 1 || version < 4 && builtinCount != 0 {
		return generationFacts{}, fmt.Errorf("%s generation hash-vector count is invalid", pair.Transaction)
	}
	merge, hasMerge := intent.field("merge_admission")
	if version == 2 {
		if hasMerge {
			return generationFacts{}, fmt.Errorf("%s v2 generation unexpectedly has merge admission", pair.Transaction)
		}
		return facts, nil
	}
	if !hasMerge || merge.kind() != jsonObject {
		return generationFacts{}, fmt.Errorf("%s generation has no merge admission", pair.Transaction)
	}
	mode, err := validateMergeAdmission(merge, parents, facts.local)
	if err != nil {
		return generationFacts{}, fmt.Errorf("%s generation merge admission: %w", pair.Transaction, err)
	}
	facts.mode = mode
	if version == 5 && len(parents) > 1 {
		roles, _ := fieldArray(merge, "candidate_parent_roles")
		seen := map[string]bool{}
		canonical := 0
		for index, parent := range parents {
			id, _ := parent.string()
			if seen[id] {
				return generationFacts{}, fmt.Errorf("%s v5 candidate repeats a direct parent", pair.Transaction)
			}
			seen[id] = true
			want := "admitted_head"
			if id == facts.local {
				want = "canonical_parent"
				canonical++
			}
			if !stringIs(roles[index], want, "role") {
				return generationFacts{}, fmt.Errorf("%s v5 direct merge parent lacks its exact canonical/admitted role", pair.Transaction)
			}
		}
		if canonical != 1 {
			return generationFacts{}, fmt.Errorf("%s v5 merge lacks exactly one canonical primary parent", pair.Transaction)
		}
	}
	return facts, nil
}

func validateVerificationEntry(entry jsonView, candidate string) (bool, error) {
	command, commandOK := fieldString(entry, "command")
	if !commandOK || !isOpaque(entry, "command") || !entryNumberIntegral(entry, "exit") || !isGenerationDigest(entry, "output_sha256") {
		return false, fmt.Errorf("malformed verification entry")
	}
	vector, hasVector := entry.field("candidate_file_hashes")
	if !hasVector {
		if !hasExactKeys(entry, "command", "exit", "output_sha256") {
			return false, fmt.Errorf("verification entry has unexpected keys")
		}
		return command == "builtin:candidate-file-sha256-vector-v1", nil
	}
	if !hasExactKeys(entry, "candidate_file_hashes", "command", "exit", "output_sha256") ||
		command != "builtin:candidate-file-sha256-vector-v1" || !numberPathEqualsInt(entry, 0, "exit") {
		return false, fmt.Errorf("malformed builtin verification entry")
	}
	if err := validateHashVector(vector, candidate); err != nil {
		return false, err
	}
	return true, nil
}

func validateHashVector(vector jsonView, candidate string) error {
	rows, rowsOK := fieldArray(vector, "rows")
	count, countOK := vector.path("expected_count")
	comparison, compareOK := count.numberCompareInt(1_000_000)
	if !hasExactKeys(vector, "algorithm", "candidate", "expected_count", "rows") ||
		!stringIs(vector, "sha256", "algorithm") || !isGenerationCommit(vector, "candidate") || !stringIs(vector, candidate, "candidate") ||
		!countOK || !count.numberIntegral() || !compareOK || comparison > 0 || !numberAtLeastZero(count) ||
		!rowsOK || !numberEqualsLength(count, len(rows)) {
		return fmt.Errorf("malformed candidate hash vector")
	}
	previous := ""
	seen := make(map[string]struct{}, len(rows))
	for index, row := range rows {
		path, pathOK := fieldString(row, "path")
		if !hasExactKeys(row, "path", "sha256") || !pathOK || !validRepositoryPath(path) || !isGenerationDigest(row, "sha256") {
			return fmt.Errorf("malformed candidate hash row")
		}
		if index > 0 && path < previous {
			return fmt.Errorf("candidate hash rows are not sorted")
		}
		if _, duplicate := seen[path]; duplicate {
			return fmt.Errorf("candidate hash rows duplicate a path")
		}
		seen[path] = struct{}{}
		previous = path
	}
	return nil
}

func validateV4VectorDigest(value jsonView) error {
	verification, ok := fieldArray(value, "verification")
	if !ok {
		return fmt.Errorf("verification is unavailable")
	}
	var vector jsonView
	want := ""
	count := 0
	for _, entry := range verification {
		if stringIs(entry, "builtin:candidate-file-sha256-vector-v1", "command") {
			count++
			vector, _ = entry.path("candidate_file_hashes")
			want, _ = fieldString(entry, "output_sha256")
		}
	}
	if count != 1 || vector.kind() != jsonObject {
		return fmt.Errorf("single candidate hash vector is absent")
	}
	canonical, err := vector.marshalCompactSorted()
	if err != nil || digest(canonical) != want {
		return fmt.Errorf("candidate hash vector digest mismatch")
	}
	return nil
}

func validateMergeAdmission(merge jsonView, parents []jsonView, canonical string) (string, error) {
	if !hasExactKeys(merge, "candidate_owned_change", "candidate_parent_roles", "candidate_tree_relation", "canonical_parent",
		"closure", "closure_definition", "closure_order", "mode", "resolutions_forbidden", "top_head") ||
		!isGenerationCommit(merge, "canonical_parent") || !stringIs(merge, canonical, "canonical_parent") ||
		!stringIs(merge, "EXPECTED_TRUNK_RANGE_BURIED_MERGES", "closure_definition") ||
		!hasBoolean(merge, "candidate_owned_change") || !hasBoolean(merge, "resolutions_forbidden") {
		return "", fmt.Errorf("malformed merge-admission envelope")
	}
	roles, rolesOK := fieldArray(merge, "candidate_parent_roles")
	closure, closureOK := fieldArray(merge, "closure")
	if !rolesOK || len(roles) == 0 || !closureOK || len(roles) != len(parents) {
		return "", fmt.Errorf("malformed merge-admission arrays")
	}
	for index, role := range roles {
		commit, _ := fieldString(role, "commit_id")
		parent, _ := parents[index].string()
		roleName, _ := fieldString(role, "role")
		if !hasExactKeys(role, "commit_id", "role") || !isGenerationCommit(role, "commit_id") || commit != parent ||
			(roleName != "canonical_parent" && roleName != "canonical_lineage_parent" && roleName != "admitted_head") {
			return "", fmt.Errorf("malformed candidate parent role")
		}
	}
	for _, entry := range closure {
		parents, ok := fieldArray(entry, "parents")
		role, _ := fieldString(entry, "role")
		if !hasExactKeys(entry, "clean", "commit_id", "parents", "role", "tree_id") || !isGenerationCommit(entry, "commit_id") ||
			!isGenerationCommit(entry, "tree_id") || !boolIs(entry, true, "clean") || !ok || len(parents) < 2 || !allCommits(parents) ||
			(role != "direct_admitted_head" && role != "historical_merge_ancestor") {
			return "", fmt.Errorf("malformed closure entry")
		}
	}
	mode, _ := fieldString(merge, "mode")
	switch mode {
	case "DIRECT_HEADS_V1":
		top, topOK := merge.field("top_head")
		if !topOK || top.kind() != jsonNull || !stringIs(merge, "NONE", "closure_order") || len(closure) != 0 ||
			!stringIs(merge, "SCOPED_GENERAL", "candidate_tree_relation") || !boolIs(merge, false, "resolutions_forbidden") {
			return "", fmt.Errorf("malformed direct-heads relation")
		}
	case "EXACT_MERGE_CLOSURE_V1":
		top, _ := fieldString(merge, "top_head")
		if !isGenerationCommit(merge, "top_head") || !stringIs(merge, "TOP_HEAD_THEN_COMMIT_ID_ASC", "closure_order") ||
			!stringIs(merge, "UNMODIFIED_PARENT_MERGE", "candidate_tree_relation") || !boolIs(merge, false, "candidate_owned_change") ||
			!boolIs(merge, true, "resolutions_forbidden") || len(parents) != 2 || len(closure) == 0 ||
			!stringIs(closure[0], top, "commit_id") || !stringIs(closure[0], "direct_admitted_head", "role") ||
			countRole(roles, "canonical_parent", canonical) != 1 || countRole(roles, "admitted_head", top) != 1 ||
			!onlyRoles(roles, "canonical_parent", "admitted_head") || !closureTailIsUniqueSorted(closure) {
			return "", fmt.Errorf("malformed exact merge closure")
		}
	default:
		return "", fmt.Errorf("unknown merge admission mode")
	}
	return mode, nil
}

func validateGenerationTerminal(pair Pair, intent, terminal jsonView, facts generationFacts) (string, error) {
	return validateGenerationTerminalBound(pair, intent, terminal, facts, false)
}
func validateGenerationTerminalBound(pair Pair, intent, terminal jsonView, facts generationFacts, reobserved bool) (string, error) {
	if facts.primaryReference != "trunk" {
		if !stringIs(terminal, facts.primaryReference, "expected", "primary_reference") {
			return "", fmt.Errorf("%s generation terminal primary reference differs from policy", pair.Transaction)
		}
	} else if value, present := terminal.path("expected", "primary_reference"); present && !stringViewEquals(value, facts.primaryReference) {
		return "", fmt.Errorf("%s generation terminal primary reference differs from policy", pair.Transaction)
	}
	state, stateOK := fieldString(terminal, "state")
	createdIntent, _ := fieldString(intent, "created_at_utc")
	created, _ := fieldString(terminal, "created_at_utc")
	qualifiedAt, _ := fieldString(terminal, "qualified_at_utc")
	before, _ := fieldString(terminal, "default_target", "before")
	after, _ := fieldString(terminal, "default_target", "after")
	if !stateOK || !stringIs(terminal, facts.candidate, "candidate") ||
		!fieldsEqual(terminal, []string{"candidate_parents"}, intent, []string{"candidate_parents"}) ||
		!stringIs(terminal, facts.qualifiedOperation, "qualified_operation") || !stringIs(terminal, "QUALIFIED", "intent", "state") ||
		!isUTC(terminal, "created_at_utc") || !isUTC(terminal, "qualified_at_utc") || qualifiedAt > created || createdIntent > created ||
		qualifiedAt != facts.qualifiedAt || !isOpaque(terminal, "qualified_operation") || !isOpaque(terminal, "final_operation") ||
		!fieldsEqual(terminal, []string{"expected", "local_trunk"}, intent, []string{"expected", "local_trunk"}) ||
		!fieldsEqual(terminal, []string{"expected", "git_trunk"}, intent, []string{"expected", "git_trunk"}) ||
		!stringIs(terminal, facts.aliasConfig, "expected", "trunk_alias_config") ||
		!fieldsEqual(terminal, []string{"expected", "default_parent"}, intent, []string{"expected", "default_parent"}) ||
		!fieldsEqual(terminal, []string{"expected", "default_target"}, intent, []string{"expected", "default_target"}) ||
		!fieldsEqual(terminal, []string{"expected", "caller_target"}, intent, []string{"expected", "caller_target"}) ||
		!fieldsEqual(terminal, []string{"verification"}, intent, []string{"verification"}) ||
		!isCommit(terminal, "default_target", "before") || !isCommit(terminal, "default_target", "after") || before != facts.defaultTarget ||
		!isCommit(terminal, "observed_after", "local_trunk") || !isCommit(terminal, "observed_after", "git_trunk") ||
		!isCommit(terminal, "observed_after", "trunk_alias_target") || !stringIs(terminal, facts.aliasConfig, "observed_after", "trunk_alias_config") ||
		!isCommit(terminal, "observed_after", "default_parent") || !hasString(terminal, "observed_after", "default_state") ||
		!hasString(terminal, "observed_after", "default_conflict") || !hasString(terminal, "observed_after", "default_bookmarks") ||
		!hasString(terminal, "observed_after", "default_descendants") || !hasString(terminal, "observed_after", "default_workspaces") ||
		!isOptionalCommit(terminal, "historical_main", "before") || !isOptionalCommit(terminal, "historical_main", "after") ||
		!isOptionalCommit(terminal, "historical_main", "git_before") || !isOptionalCommit(terminal, "historical_main", "git_after") {
		return "", fmt.Errorf("%s generation terminal is malformed", pair.Transaction)
	}
	if facts.version == 2 {
		if _, has := terminal.field("merge_admission"); has {
			return "", fmt.Errorf("%s v2 terminal unexpectedly has merge admission", pair.Transaction)
		}
	} else {
		if !fieldsEqual(terminal, []string{"merge_admission"}, intent, []string{"merge_admission"}) {
			return "", fmt.Errorf("%s terminal merge admission differs", pair.Transaction)
		}
		admitted, ok := fieldArray(terminal, "admitted_heads")
		if !ok {
			return "", fmt.Errorf("%s terminal admitted heads are malformed", pair.Transaction)
		}
		if facts.version == 5 {
			roles, _ := fieldArray(intent, "merge_admission", "candidate_parent_roles")
			want := roleCommits(roles, "admitted_head")
			got, ok := uniqueSortedStrings(admitted)
			if !ok || len(admitted) != len(want) || !equalStrings(got, want) {
				return "", fmt.Errorf("%s v5 exact admitted-head set differs", pair.Transaction)
			}
		}
		if facts.mode == "DIRECT_HEADS_V1" {
			roles, _ := fieldArray(intent, "merge_admission", "candidate_parent_roles")
			want := roleCommits(roles, "admitted_head")
			got, ok := uniqueSortedStrings(admitted)
			if !ok || !equalStrings(got, want) {
				return "", fmt.Errorf("%s terminal admitted heads differ", pair.Transaction)
			}
		} else {
			top, _ := fieldString(intent, "merge_admission", "top_head")
			if len(admitted) != 1 || !stringViewEquals(admitted[0], top) {
				return "", fmt.Errorf("%s terminal exact-closure head differs", pair.Transaction)
			}
			resolutions, ok := fieldArray(terminal, "declared_resolutions")
			if !ok || len(resolutions) != 0 {
				return "", fmt.Errorf("%s terminal declares forbidden resolutions", pair.Transaction)
			}
		}
	}
	switch state {
	case "PARTIAL":
		if !reobserved || facts.version != 4 || installedEvidence == nil || !installedEvidence.partial(pair, terminal) {
			return "", fmt.Errorf("%s generation terminal holds future mutation", pair.Transaction)
		}
	case NonProjectingApplied:
		if facts.version != 5 || !stringIs(terminal, state, "stage") || !boolIs(terminal, true, "mutation_attempted") ||
			!stringIs(terminal, facts.candidate, "observed_after", "local_trunk") || !stringIs(terminal, facts.candidate, "observed_after", "git_trunk") || !stringIs(terminal, facts.candidate, "observed_after", "trunk_alias_target") {
			return "", fmt.Errorf("%s non-projecting effect relation differs", pair.Transaction)
		}
	case "LANDED":
		if facts.version == 5 || !stringIs(terminal, state, "stage") || !boolIs(terminal, true, "mutation_attempted") ||
			!stringIs(terminal, facts.candidate, "observed_after", "local_trunk") ||
			!stringIs(terminal, facts.candidate, "observed_after", "git_trunk") ||
			!stringIs(terminal, facts.candidate, "observed_after", "trunk_alias_target") ||
			!stringIs(terminal, facts.candidate, "observed_after", "default_parent") ||
			!stringIs(terminal, "empty", "observed_after", "default_state") || !stringIs(terminal, "clean", "observed_after", "default_conflict") ||
			!stringIs(terminal, "", "observed_after", "default_bookmarks") || !stringIs(terminal, "0", "observed_after", "default_descendants") ||
			!stringIs(terminal, "default", "observed_after", "default_workspaces") ||
			!fieldsEqual(terminal, []string{"historical_main", "before"}, terminal, []string{"historical_main", "after"}) ||
			!fieldsEqual(terminal, []string{"historical_main", "git_before"}, terminal, []string{"historical_main", "git_after"}) {
			return "", fmt.Errorf("%s LANDED generation relation is malformed", pair.Transaction)
		}
		_ = after
	case "ABORTED_BEFORE_MUTATION":
		if !stringIs(terminal, state, "stage") || !boolIs(terminal, false, "mutation_attempted") || after != before ||
			!stringIs(terminal, facts.local, "observed_after", "local_trunk") || !stringIs(terminal, facts.git, "observed_after", "git_trunk") ||
			!stringIs(terminal, facts.local, "observed_after", "trunk_alias_target") ||
			!stringIs(terminal, facts.defaultParent, "observed_after", "default_parent") ||
			!fieldsEqual(terminal, []string{"historical_main", "before"}, terminal, []string{"historical_main", "after"}) ||
			!fieldsEqual(terminal, []string{"historical_main", "git_before"}, terminal, []string{"historical_main", "git_after"}) {
			return "", fmt.Errorf("%s aborted generation relation is malformed", pair.Transaction)
		}
	default:
		return "", fmt.Errorf("%s generation terminal holds future mutation", pair.Transaction)
	}
	return state, nil
}

func allCommits(values []jsonView) bool {
	for _, value := range values {
		text, ok := value.string()
		if !ok || !exactCommitText(text) {
			return false
		}
	}
	return true
}

func decodeGenerationField(v jsonView, key string, dst any) error {
	field, ok := v.field(key)
	if !ok {
		return fmt.Errorf("missing %s", key)
	}
	raw, err := field.marshalCompactSorted()
	if err != nil {
		return err
	}
	switch target := dst.(type) {
	case *NonProjectingBinding:
		return state.Decode(raw, target)
	case *[]GenerationStep:
		// state.Decode enforces exact case-sensitive typed keys recursively. Its
		// object-only entry is preserved by this fixed, non-persisted wrapper.
		var envelope struct {
			Steps []GenerationStep `json:"steps"`
		}
		wrapped := append([]byte(`{"steps":`), raw...)
		wrapped = append(wrapped, '}')
		if err := state.Decode(wrapped, &envelope); err != nil {
			return err
		}
		*target = envelope.Steps
		return nil
	default:
		return fmt.Errorf("unsupported generation field shape")
	}
}

func decodeNonProjecting(intent, terminal jsonView, facts generationFacts) (NonProjectingBinding, error) {
	var b, after NonProjectingBinding
	if err := decodeGenerationField(intent, "non_projecting", &b); err != nil {
		return b, err
	}
	r, err := ValidateNonProjectingBinding(b)
	if err != nil {
		return b, err
	}
	if r.Candidate != facts.candidate || r.Expected != facts.local || r.Primary != facts.primaryReference ||
		b.Default.Target != facts.defaultTarget || !reflect.DeepEqual(b.Default.Parents, []string{facts.defaultParent}) || !stringIs(intent, b.Caller.Target, "expected", "caller_target") {
		return b, fmt.Errorf("native request differs from qualified generation")
	}
	mutation, ok := fieldArray(intent, "mutation")
	if !ok || len(mutation) != 1 || !stringViewEquals(mutation[0], "conditional_local_primary_move_preserve_all_workspaces") {
		return b, fmt.Errorf("non-projecting mutation declaration differs")
	}
	if err := decodeGenerationField(terminal, "non_projecting", &after); err != nil {
		return b, err
	}
	if !reflect.DeepEqual(b, after) {
		return b, fmt.Errorf("non-projecting terminal binding differs")
	}
	if !stringIs(terminal, b.Default.Target, "default_target", "after") || !stringIs(terminal, strings.Join(b.Default.Parents, ","), "observed_after", "default_parent") ||
		!stringIs(terminal, b.Default.State, "observed_after", "default_state") || !stringIs(terminal, b.Default.Conflict, "observed_after", "default_conflict") ||
		!stringIs(terminal, strings.Join(b.Default.Bookmarks, ","), "observed_after", "default_bookmarks") || !stringIs(terminal, fmt.Sprint(len(b.Default.Descendants)), "observed_after", "default_descendants") || !stringIs(terminal, strings.Join(b.Default.Workspaces, ","), "observed_after", "default_workspaces") ||
		!stringIs(terminal, b.Main, "historical_main", "before") || !stringIs(terminal, b.MainGit, "historical_main", "git_before") || !fieldsEqual(terminal, []string{"historical_main", "before"}, terminal, []string{"historical_main", "after"}) || !fieldsEqual(terminal, []string{"historical_main", "git_before"}, terminal, []string{"historical_main", "git_after"}) {
		return b, fmt.Errorf("non-projecting default or historical main changed")
	}
	var steps []GenerationStep
	if err := decodeGenerationField(terminal, "non_projecting_chronology", &steps); err != nil {
		return b, err
	}
	final, _ := fieldString(terminal, "final_operation")
	moved := stringIs(terminal, NonProjectingApplied, "state")
	return b, ValidateNonProjectingChronology(b, facts.qualifiedOperation, final, steps, moved)
}

// DecodeNonProjectingIntent admits a retained, unresolved v5 request for
// read-only reconciliation. It never interprets absence as permission to retry.
func DecodeNonProjectingIntent(raw []byte, policy ValidationPolicy) (NonProjectingBinding, string, string, error) {
	decoded, err := (jqSubstrate{}).decode(raw, true)
	if err != nil {
		return NonProjectingBinding{}, "", "", err
	}
	v := jsonView{ops: jqSubstrate{}, raw: decoded}

	transaction, txOK := fieldString(v, "transaction_id")
	qualified, opOK := fieldString(v, "qualified_operation")
	if !txOK || !opOK || !state.Hex(qualified, 128) {
		return NonProjectingBinding{}, "", "", fmt.Errorf("exact native transaction/qualified-operation fields required")
	}
	primary, alias, err := policy.PrimaryBinding()
	if err != nil {
		return NonProjectingBinding{}, "", "", err
	}
	facts, err := validateGenerationIntent(Pair{Transaction: transaction}, v, 5, primary, alias)
	if err != nil {
		return NonProjectingBinding{}, "", "", err
	}
	var b NonProjectingBinding
	if err = decodeGenerationField(v, "non_projecting", &b); err != nil {
		return b, "", "", err
	}
	r, err := ValidateNonProjectingBinding(b)
	if err != nil {
		return b, "", "", err
	}
	intentSchema := ""
	switch {
	case stringIs(v, NonProjectingIntentSchema, "schema"):
		intentSchema = NonProjectingIntentSchema
	case stringIs(v, PublicNonProjectingIntentSchema, "schema"):
		intentSchema = PublicNonProjectingIntentSchema
	}
	expectedTerminalSchema := NonProjectingTerminalFor(intentSchema)
	if expectedTerminalSchema == "" || transaction != NativeTransactionID(r.PublicIntentSHA256, r.Phase) ||
		!pathBindsTransaction(policy.ReceiptRoot+"/"+transaction+".intent.json", transaction, IntentRecord, policy) ||
		!stringIs(v, policy.ReceiptRoot+"/"+transaction+".terminal.json", "expected_terminal", "path") || !stringIs(v, expectedTerminalSchema, "expected_terminal", "schema") ||
		r.Repository != policy.RepositoryRoot || r.Primary != primary || r.Candidate != facts.candidate || r.Expected != facts.local || b.Default.Target != facts.defaultTarget || !reflect.DeepEqual(b.Default.Parents, []string{facts.defaultParent}) || !stringIs(v, b.Caller.Target, "expected", "caller_target") {
		return b, "", "", fmt.Errorf("retained native intent correlation differs")
	}
	if err = validateV4VectorDigest(v); err != nil {
		return b, "", "", err
	}
	mutation, ok := fieldArray(v, "mutation")
	if !ok || len(mutation) != 1 || !stringViewEquals(mutation[0], "conditional_local_primary_move_preserve_all_workspaces") {
		return b, "", "", fmt.Errorf("retained mutation declaration differs")
	}
	return b, transaction, qualified, nil
}

func isGenerationCommit(value jsonView, path ...string) bool {
	field, ok := value.path(path...)
	text, stringOK := field.string()
	return ok && stringOK && exactCommitText(text)
}

func isGenerationDigest(value jsonView, path ...string) bool {
	field, ok := value.path(path...)
	text, stringOK := field.string()
	return ok && stringOK && len(text) == 64 && exactCommitText(text)
}

func entryNumberIntegral(value jsonView, path ...string) bool {
	field, ok := value.path(path...)
	return ok && field.numberIntegral()
}

func numberPathEqualsInt(value jsonView, number int64, path ...string) bool {
	field, ok := value.path(path...)
	return ok && numberEqualsInt(field, number)
}

func numberAtLeastZero(value jsonView) bool {
	comparison, ok := value.numberCompareInt(0)
	return ok && comparison >= 0
}

func validRepositoryPath(path string) bool {
	return path != "" && utf8.RuneCountInString(path) <= 1024 && !strings.ContainsAny(path, "\n\r\t") &&
		!strings.HasPrefix(path, "/") && path != "." && path != ".." && !strings.HasPrefix(path, "../") &&
		!strings.Contains(path, "/../") && !strings.HasSuffix(path, "/..") && !strings.HasPrefix(path, "./") &&
		!strings.Contains(path, "/./") && !strings.HasSuffix(path, "/.")
}

func hasBoolean(value jsonView, path ...string) bool {
	_, ok := fieldBool(value, path...)
	return ok
}

func countRole(roles []jsonView, role, commit string) int {
	count := 0
	for _, value := range roles {
		if stringIs(value, role, "role") && stringIs(value, commit, "commit_id") {
			count++
		}
	}
	return count
}

func onlyRoles(roles []jsonView, allowed ...string) bool {
	for _, value := range roles {
		role, ok := fieldString(value, "role")
		if !ok || !containsString(allowed, role) {
			return false
		}
	}
	return true
}

func closureTailIsUniqueSorted(closure []jsonView) bool {
	seen := make(map[string]struct{}, len(closure))
	previous := ""
	for index, entry := range closure {
		commit, _ := fieldString(entry, "commit_id")
		if _, duplicate := seen[commit]; duplicate {
			return false
		}
		seen[commit] = struct{}{}
		if index > 0 {
			if !stringIs(entry, "historical_merge_ancestor", "role") || index > 1 && commit < previous {
				return false
			}
			previous = commit
		}
	}
	return true
}

func roleCommits(roles []jsonView, role string) []string {
	values := make([]string, 0)
	for _, value := range roles {
		if stringIs(value, role, "role") {
			commit, _ := fieldString(value, "commit_id")
			values = append(values, commit)
		}
	}
	sort.Strings(values)
	return uniqueStrings(values)
}

func uniqueSortedStrings(values []jsonView) ([]string, bool) {
	result := make([]string, len(values))
	for index, value := range values {
		var ok bool
		result[index], ok = value.string()
		if !ok {
			return nil, false
		}
	}
	sort.Strings(result)
	return uniqueStrings(result), true
}

func uniqueStrings(values []string) []string {
	if len(values) == 0 {
		return values
	}
	result := values[:1]
	for _, value := range values[1:] {
		if value != result[len(result)-1] {
			result = append(result, value)
		}
	}
	return result
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func stringViewEquals(value jsonView, want string) bool {
	got, ok := value.string()
	return ok && got == want
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
