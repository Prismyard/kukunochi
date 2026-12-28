package receipt

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/prismyard/kukunochi/internal/profile"
)

const (
	defaultDetachIntentSchema   = "bifrost.default-bookmarked-merge-detach-intent.v1"
	defaultDetachTerminalSchema = "bifrost.default-bookmarked-merge-detach-receipt.v1"
	archiveDetachIntentSchema   = "bifrost.default-message-archive-detach-20261006-intent.v1"
	archiveDetachTerminalSchema = "bifrost.default-message-archive-detach-20261006-receipt.v1"
	defaultRepairIntentSchema   = "bifrost.trunk-default-repair-intent.v2"
	defaultRepairTerminalSchema = "bifrost.trunk-default-repair-receipt.v2"
	refreshIntentSchema         = "bifrost.trunk-default-projection-refresh-intent.v1"
	refreshTerminalSchema       = "bifrost.trunk-default-projection-refresh-receipt.v1"
	generationIntentSchemaV2    = "bifrost.trunk-generation-intent.v2"
	generationTerminalSchemaV2  = "bifrost.trunk-generation-receipt.v2"
	generationIntentSchemaV3    = "bifrost.trunk-generation-intent.v3"
	generationTerminalSchemaV3  = "bifrost.trunk-generation-receipt.v3"
	generationIntentSchemaV4    = "bifrost.trunk-generation-intent.v4"
	generationTerminalSchemaV4  = "bifrost.trunk-generation-receipt.v4"
)

// ProjectionState is the closed audit_current_projection_evidence vocabulary.
type ProjectionState string

const (
	ProjectionMatched         ProjectionState = "MATCHED"
	ProjectionNoMatch         ProjectionState = "NO_MATCH"
	ProjectionNoLocalEvidence ProjectionState = "NO_LOCAL_EVIDENCE"
	ProjectionHold            ProjectionState = "HOLD"
	ProjectionInvalidRoot     ProjectionState = "INVALID_ROOT"
	ProjectionUnreadable      ProjectionState = "UNREADABLE"
)

type ValidationPolicy struct {
	ReceiptRoot                    string
	FormerReceiptRoots             []string
	RepositoryRoot                 string
	CanonicalRepository            string
	HistoricalMain                 string
	CanonicalArchiveLifecycleRoots [2]string
	CanonicalArchiveOwner          string
	ProductionFalseArchiveFixture  bool
	// Empty values retain the exact legacy trunk binding. Non-default lines
	// come from the immutable settings profile, never from receipt contents.
	PrimaryReference   string
	PrimaryAliasConfig string
}

func (p ValidationPolicy) PrimaryBinding() (string, string, error) {
	reference := p.PrimaryReference
	if reference == "" {
		reference = "trunk"
	}
	if _, err := profile.ProtectedReference(reference); err != nil {
		return "", "", err
	}
	alias := "trunk"
	if reference != "trunk" {
		alias = "bookmarks(exact:" + strconv.Quote(reference) + ")"
	}
	if p.PrimaryAliasConfig != "" && p.PrimaryAliasConfig != alias {
		return "", "", errors.New("primary alias differs from the protected reference policy")
	}
	return reference, alias, nil
}

func (p ValidationPolicy) normalized(snapshot RootSnapshot) ValidationPolicy {
	if p.ReceiptRoot == "" {
		p.ReceiptRoot = snapshot.Root
	}
	return p
}

// ValidatedPair is the minimum typed output of a full pair validation. The
// terminal value remains private to this package; callers receive only the
// family, schema version, terminal state, candidate identity for negative
// evidence, and projection behavior.
type ValidatedPair struct {
	Family              Family
	Transaction         string
	SchemaVersion       int
	TerminalState       string
	projection          pairProjection
	generationCandidate string
}

// GenerationCandidate identifies the candidate named in a fully validated
// generation pair, even for an inert abort or a non-projecting v5 fold.
// Its presence blocks an absence claim. It cannot prove a landing.
func (p ValidatedPair) GenerationCandidate() string {
	return p.generationCandidate
}

// ValidationReport is a fail-closed aggregate. Pairs is populated only when
// every recognized pair passed its complete family validator.
type ValidationReport struct {
	PairState PairState
	Pairs     []ValidatedPair
	Err       error
}

// PairMemo retains successful pure pair validations for one transaction run.
// Its zero value is ready for use. The caller must still freshly sample every
// receipt through its existing store; this memo owns no filesystem inventory.
// A memo must not be shared between runs or used concurrently.
type PairMemo struct {
	bound   bool
	policy  ValidationPolicy
	results map[pairMemoKey]ValidatedPair
}

// A source-only adapter can corroborate a retained generation with a
// separately bound observation. Its results are never memoized. Portable
// builds have no adapter, no additional family and no partial admission.
type retainedEvidenceAdapter interface {
	requiresHistory(string) bool
	family() Family
	transaction() string
	join(map[string]Pair, ValidationPolicy, string, jsonOps) (map[string]ValidatedPair, error)
	partial(Pair, jsonView) bool
	matches(pairProjection, ProjectionTarget) bool
	checkCounts([]ValidatedPair) error
	checkSuccessor(ValidationPolicy, ProjectionTarget, bool, []string) error
}

var installedEvidence retainedEvidenceAdapter

// CheckGenerationSuccessor permits a retained-evidence adapter to refuse a
// proposed transaction. It never replaces any normal generation predicate.
func CheckGenerationSuccessor(policy ValidationPolicy, prior ProjectionTarget, projecting bool, heads []string) error {
	if installedEvidence == nil {
		return nil
	}
	return installedEvidence.checkSuccessor(policy, prior, projecting, heads)
}

type pairMemoKey struct {
	family      Family
	transaction string
	intent      [sha256.Size]byte
	terminal    [sha256.Size]byte
}

func (m *PairMemo) bind(policy ValidationPolicy) {
	if m == nil || m.bound && reflect.DeepEqual(m.policy, policy) {
		return
	}
	m.policy = policy
	if policy.FormerReceiptRoots != nil {
		m.policy.FormerReceiptRoots = append([]string{}, policy.FormerReceiptRoots...)
	}
	m.bound = true
	m.results = make(map[pairMemoKey]ValidatedPair)
}

// ProjectionTarget is the separately sampled repository tuple used by audit.
type ProjectionTarget struct {
	LocalTrunk    string
	GitTrunk      string
	DefaultTarget string
	DefaultParent string
}

type pairProjection struct {
	family Family
	state  string

	candidate            string
	localTrunk           string
	gitTrunk             string
	aliasTarget          string
	aliasConfig          string
	validatedAliasConfig string
	defaultTarget        string
	defaultParent        string
	defaultState         string
	defaultConflict      string
	defaultBookmarks     string
	defaultDescendants   string
	defaultWorkspaces    string
	emptyDiff            bool
	physicalMatch        bool
	carrierUnchanged     bool
}

var ErrReceiptValidation = errors.New("receipt pair validation failed")

// Projection evaluates only already validated pairs. A HOLD can therefore not
// be turned into MATCHED by a plausible-looking terminal in the same root.
func (r ValidationReport) Projection(target ProjectionTarget, includeRepairs bool) ProjectionState {
	switch r.PairState {
	case PairNoLocalEvidence:
		return ProjectionNoLocalEvidence
	case PairHold:
		return ProjectionHold
	case PairInvalidRoot:
		return ProjectionInvalidRoot
	case PairUnreadable:
		return ProjectionUnreadable
	case PairClear:
	default:
		return ProjectionUnreadable
	}
	for _, pair := range r.Pairs {
		if !includeRepairs && pair.Family != FamilyTrunkGeneration {
			continue
		}
		if pair.projection.matches(target) {
			return ProjectionMatched
		}
	}
	return ProjectionNoMatch
}

func (p pairProjection) matches(target ProjectionTarget) bool {
	switch p.family {
	case FamilyTrunkGeneration:

		return p.candidate == target.LocalTrunk &&
			p.localTrunk == target.LocalTrunk && p.gitTrunk == target.GitTrunk &&
			p.aliasTarget == target.LocalTrunk && p.aliasConfig == p.validatedAliasConfig &&
			p.defaultParent == target.DefaultParent && p.defaultTarget == target.DefaultTarget
	case FamilyDefaultRepair:
		return p.state == "REPAIRED" && p.localTrunk == target.LocalTrunk &&
			p.gitTrunk == target.GitTrunk && p.aliasTarget == target.LocalTrunk &&
			p.aliasConfig == "trunk" && p.defaultParent == target.DefaultParent &&
			p.defaultTarget == target.DefaultTarget
	case FamilyDefaultDetach:
		return p.state == "RECOVERED" && p.localTrunk == target.LocalTrunk &&
			p.gitTrunk == target.GitTrunk && p.aliasTarget == target.LocalTrunk &&
			p.defaultTarget == target.DefaultTarget && p.defaultParent == target.DefaultParent &&
			p.defaultState == "empty" && p.defaultConflict == "clean" &&
			p.defaultBookmarks == "" && p.physicalMatch
	case FamilyArchiveDetach:
		return p.state == "RECOVERED" && p.localTrunk == target.LocalTrunk &&
			p.gitTrunk == target.GitTrunk && p.aliasTarget == target.LocalTrunk &&
			p.aliasConfig == "trunk" && p.defaultTarget == target.DefaultTarget &&
			p.defaultParent == target.DefaultParent && p.defaultState == "empty" &&
			p.defaultConflict == "clean" && p.defaultBookmarks == "" &&
			p.defaultDescendants == "0" && p.defaultWorkspaces == "default" &&
			p.emptyDiff && p.physicalMatch && p.carrierUnchanged
	case FamilyProjectionRefresh:
		return p.state == "PROJECTION_REBOUND" && p.localTrunk == target.LocalTrunk &&
			p.gitTrunk == target.GitTrunk && p.aliasTarget == target.LocalTrunk &&
			p.aliasConfig == "trunk" && p.defaultTarget == target.DefaultTarget &&
			p.defaultParent == target.DefaultParent && p.defaultState == "empty" &&
			p.defaultConflict == "clean" && p.defaultBookmarks == "" &&
			p.defaultDescendants == "0" && p.defaultWorkspaces == "default" &&
			p.emptyDiff && p.physicalMatch
	default:
		return installedEvidence != nil && p.family == installedEvidence.family() && installedEvidence.matches(p, target)
	}
}

func validateSnapshotWith(snapshot RootSnapshot, policy ValidationPolicy, ops jsonOps) ValidationReport {
	return validateSnapshotWithMemo(snapshot, policy, ops, nil)
}

func validateSnapshotWithMemo(snapshot RootSnapshot, policy ValidationPolicy, ops jsonOps, memo *PairMemo) ValidationReport {
	return validateSnapshotUsing(snapshot, policy, ops, memo, installedEvidence)
}

func validateSnapshotUsing(snapshot RootSnapshot, policy ValidationPolicy, ops jsonOps, memo *PairMemo, adapter retainedEvidenceAdapter) ValidationReport {
	if snapshot.scanErr != nil {
		return validationHold(snapshot.scanErr)
	}
	requireHistory := snapshot.fullRoot && adapter != nil && adapter.requiresHistory(snapshot.Root)
	if requireHistory && snapshot.State == PairNoLocalEvidence {
		return validationHold(errors.New("required retained history absent"))
	}
	if snapshot.State == PairNoLocalEvidence && len(snapshot.Records) == 0 {
		return ValidationReport{PairState: PairNoLocalEvidence}
	}
	if snapshot.State == PairInvalidRoot {
		return ValidationReport{PairState: PairInvalidRoot}
	}
	if snapshot.State == PairUnreadable {
		return ValidationReport{PairState: PairUnreadable}
	}
	if ops == nil {
		return validationHold(errors.New("JSON substrate is unavailable"))
	}
	pairs, err := ClassifyPairs(snapshot)
	if err != nil {
		return validationHold(err)
	}
	policy = policy.normalized(snapshot)
	memo.bind(policy)
	byTransaction := make(map[string]Pair, len(pairs))
	for _, pair := range pairs {
		byTransaction[pair.Transaction] = pair
	}
	var joined map[string]ValidatedPair
	if adapter != nil {
		if requireHistory {
			if _, ok := byTransaction[adapter.transaction()]; !ok {
				return validationHold(errors.New("required retained history absent"))
			}
		}
		joined, err = adapter.join(byTransaction, policy, snapshot.Root, ops)
		if err != nil {
			return validationHold(err)
		}
	}
	validated := make([]ValidatedPair, 0, len(pairs))
	hasLocal := false
	for _, pair := range pairs {
		if retained, ok := joined[pair.Transaction]; ok {
			validated = append(validated, retained)
			continue
		}
		hasLocal = hasLocal || pair.Family == FamilyLocalRef

		cacheable := memo != nil && pair.Family != FamilyProjectionRefresh && pair.Settlement.Name == ""
		var key pairMemoKey
		if cacheable {
			key = pairMemoKey{family: pair.Family, transaction: pair.Transaction,
				intent: sha256.Sum256(pair.Intent.Raw), terminal: sha256.Sum256(pair.Terminal.Raw)}
			if result, ok := memo.results[key]; ok {
				validated = append(validated, result)
				continue
			}
		}
		result, err := validatePair(pair, byTransaction, policy, ops)
		if err != nil {
			return validationHold(err)
		}
		if cacheable {
			memo.results[key] = result
		}
		validated = append(validated, result)
	}
	if hasLocal {
		if _, err := LocalCompletionChains(snapshot, policy); err != nil {
			return validationHold(err)
		}
	}
	return ValidationReport{PairState: PairClear, Pairs: validated}
}

func validationHold(cause error) ValidationReport {
	return ValidationReport{PairState: PairHold, Err: fmt.Errorf("%w: %w", ErrReceiptValidation, cause)}
}

func validatePair(pair Pair, all map[string]Pair, policy ValidationPolicy, ops jsonOps) (ValidatedPair, error) {
	switch pair.Family {
	case FamilyDefaultDetach:
		return validateDefaultDetach(pair, policy, ops)
	case FamilyArchiveDetach:
		return validateArchiveDetach(pair, policy, ops)
	case FamilyDefaultRepair:
		return validateDefaultRepair(pair, policy, ops)
	case FamilyProjectionRefresh:
		return validateProjectionRefresh(pair, all, policy, ops)
	case FamilyTrunkGeneration:
		return validateTrunkGeneration(pair, policy, ops)
	case FamilyLocalRef:
		return validateLocalPair(pair, policy)
	default:
		return ValidatedPair{}, fmt.Errorf("unrecognized family %q", pair.Family)
	}
}

func decodePair(pair Pair, ops jsonOps, duplicateFree bool) (jsonView, jsonView, error) {
	intent, err := ops.decode(pair.Intent.Raw, duplicateFree)
	if err != nil {
		return jsonView{}, jsonView{}, fmt.Errorf("%s intent JSON: %w", pair.Transaction, err)
	}
	terminal, err := ops.decode(pair.Terminal.Raw, duplicateFree)
	if err != nil {
		return jsonView{}, jsonView{}, fmt.Errorf("%s terminal JSON: %w", pair.Transaction, err)
	}
	intentView := jsonView{ops: ops, raw: intent}
	terminalView := jsonView{ops: ops, raw: terminal}
	if intentView.kind() != jsonObject || terminalView.kind() != jsonObject {
		return jsonView{}, jsonView{}, fmt.Errorf("%s records must be JSON objects", pair.Transaction)
	}
	return intentView, terminalView, nil
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func hasExactKeys(value jsonView, keys ...string) bool {
	actual, ok := value.keys()
	if !ok || len(actual) != len(keys) {
		return false
	}
	actual = append([]string(nil), actual...)
	want := append([]string(nil), keys...)
	sort.Strings(actual)
	sort.Strings(want)
	for index := range want {
		if actual[index] != want[index] {
			return false
		}
	}
	return true
}

func fieldString(value jsonView, path ...string) (string, bool) {
	field, ok := value.path(path...)
	if !ok {
		return "", false
	}
	return field.string()
}

func fieldBool(value jsonView, path ...string) (bool, bool) {
	field, ok := value.path(path...)
	if !ok {
		return false, false
	}
	return field.boolean()
}

func fieldArray(value jsonView, path ...string) ([]jsonView, bool) {
	field, ok := value.path(path...)
	if !ok {
		return nil, false
	}
	return field.array()
}

func fieldsEqual(left jsonView, leftPath []string, right jsonView, rightPath []string) bool {
	l, ok := left.path(leftPath...)
	if !ok {
		return false
	}
	r, ok := right.path(rightPath...)
	return ok && l.equal(r)
}

func stringIs(value jsonView, want string, path ...string) bool {
	got, ok := fieldString(value, path...)
	return ok && got == want
}

// shellExtractedString models zsh command substitution around jq -r: every
// trailing LF byte is removed from the captured value. Callers must still
// apply the source site's raw jq predicate independently.
func shellExtractedString(value jsonView, path ...string) (string, bool) {
	text, ok := fieldString(value, path...)
	return strings.TrimRight(text, "\n"), ok
}

func shellExtractedStringIs(value jsonView, want string, path ...string) bool {
	got, ok := shellExtractedString(value, path...)
	return ok && got == want
}

func boolIs(value jsonView, want bool, path ...string) bool {
	got, ok := fieldBool(value, path...)
	return ok && got == want
}

func isUTC(value jsonView, path ...string) bool {
	field, ok := value.path(path...)
	return ok && field.matches(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
}

func isOpaque(value jsonView, path ...string) bool {
	field, ok := value.path(path...)
	text, stringOK := field.string()
	return ok && stringOK && text != "" && field.matches(`^[^\n]+$`)
}

func isOpaqueStrict(value jsonView, path ...string) bool {
	field, ok := value.path(path...)
	text, stringOK := field.string()
	return ok && stringOK && text != "" && field.matches(`^[^\n\r\t]+$`)
}

func isCommit(value jsonView, path ...string) bool {
	field, ok := value.path(path...)
	return ok && field.matches(`^[0-9a-f]{40,128}$`)
}

func isOptionalCommit(value jsonView, path ...string) bool {
	field, ok := value.path(path...)
	if !ok {
		return false
	}
	if text, stringOK := field.string(); stringOK && text == "none" {
		return true
	}
	return field.matches(`^[0-9a-f]{40,128}$`)
}

func isDigest(value jsonView, path ...string) bool {
	field, ok := value.path(path...)
	return ok && field.matches(`^[0-9a-f]{64}$`)
}

func isSafeTransaction(transaction, prefix string) bool {
	if !strings.HasPrefix(transaction, prefix) {
		return false
	}
	for _, c := range []byte(transaction) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func pathBindsTransaction(path, transaction string, kind RecordKind, policy ValidationPolicy) bool {
	if !filepath.IsAbs(path) || strings.Contains(path, "/./") || strings.Contains(path, "/../") || strings.HasSuffix(path, "/") {
		return false
	}
	want := transaction + "." + string(kind) + ".json"
	for _, root := range append([]string{policy.ReceiptRoot}, policy.FormerReceiptRoots...) {
		if path == root+"/"+want {
			return true
		}
	}
	return false
}

func requirePairEnvelope(pair Pair, intent, terminal jsonView, policy ValidationPolicy, intentSchema, terminalSchema, prefix string) error {
	transaction, ok := shellExtractedString(intent, "transaction_id")
	if !ok || transaction != pair.Transaction || !isSafeTransaction(transaction, prefix) {
		return fmt.Errorf("%s intent transaction does not bind its filename", pair.Transaction)
	}
	if !stringIs(intent, intentSchema, "schema") || !stringIs(intent, "QUALIFIED", "state") {
		return fmt.Errorf("%s intent schema/state mismatch", pair.Transaction)
	}
	terminalTransaction, ok := fieldString(terminal, "transaction_id")
	if !ok || terminalTransaction != transaction || !stringIs(terminal, terminalSchema, "schema") {
		return fmt.Errorf("%s terminal schema/transaction mismatch", pair.Transaction)
	}
	declared, ok := fieldString(intent, "expected_terminal", "path")
	if !ok {
		declared, ok = fieldString(intent, "expected_terminal")
	}
	if !ok || !pathBindsTransaction(strings.TrimRight(declared, "\n"), transaction, TerminalRecord, policy) {
		return fmt.Errorf("%s declared terminal path does not bind", pair.Transaction)
	}
	embedded, ok := fieldString(terminal, "intent", "path")
	if !ok || !pathBindsTransaction(embedded, transaction, IntentRecord, policy) {
		return fmt.Errorf("%s embedded intent path does not bind", pair.Transaction)
	}
	if !stringIs(terminal, digest(pair.Intent.Raw), "intent", "sha256") {
		return fmt.Errorf("%s intent digest mismatch", pair.Transaction)
	}
	return nil
}
