package receipt

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/profile"
	"github.com/prismyard/kukunochi/internal/state"
)

const LocalIntentSchema = "kuku.local-ref-intent.v1"
const LocalTerminalSchema = "kuku.local-ref-receipt.v1"
const LocalCheckReuseSchema = "kuku.local-check-reuse.v1"

type LocalWorkspace struct {
	Name   string `json:"name"`
	Root   string `json:"root"`
	Target string `json:"target"`
}

// LocalObservation records workspace targets, not filesystem equality or a
// default projection. A local landing never changes any workspace target.
type LocalObservation struct {
	Operation        string           `json:"operation"`
	Primary          string           `json:"primary"`
	Git              string           `json:"git"`
	CandidateTree    string           `json:"candidate_tree"`
	CandidateParents []string         `json:"candidate_parents"`
	ExpectedAncestor bool             `json:"expected_ancestor"`
	RangeMerges      []string         `json:"range_merges"`
	WorkspaceTargets []LocalWorkspace `json:"workspace_targets"`
}

type LocalCheckSpec struct {
	ID          string   `json:"id"`
	CommittedID string   `json:"committed_id,omitempty"`
	Argv        []string `json:"argv"`
	SHA256      string   `json:"sha256"`
}

type LocalCheckResult struct {
	LocalCheckSpec    `json:"spec"`
	ExecutedArgv      []string         `json:"executed_argv"`
	Env               []string         `json:"env"`
	Dir               string           `json:"dir"`
	InterpreterPath   string           `json:"interpreter_path"`
	InterpreterSHA256 string           `json:"interpreter_sha256"`
	OutputSHA256      string           `json:"output_sha256"`
	Code              string           `json:"code"`
	RC                int              `json:"rc"`
	Reuse             *LocalCheckReuse `json:"reuse,omitempty"`
}

// LocalCheckReuse preserves the retained execution's identity. It does not
// claim that the command ran again for this transaction.
type LocalCheckReuse struct {
	Schema       string `json:"schema"`
	KeySHA256    string `json:"key_sha256"`
	SourceSHA256 string `json:"source_sha256"`
}

// LocalCheckOmitted names a configured check that did not run freshly in this
// transaction together with its reason (e.g. "reused green", "skipped by scope",
// or "not selected").
type LocalCheckOmitted struct {
	ID     string `json:"id"`
	Class  string `json:"class,omitempty"`
	Reason string `json:"reason"`
}

type LocalIntent struct {
	PreviousTransaction   string              `json:"previous_transaction,omitempty"`
	PolicyBase            string              `json:"policy_base,omitempty"`
	QualifyOnly           bool                `json:"qualify_only,omitempty"`
	ExternalRollback      bool                `json:"external_rollback,omitempty"`
	Schema                string              `json:"schema"`
	Authority             bool                `json:"authority"`
	Projection            string              `json:"projection"`
	Transaction           string              `json:"transaction"`
	ReceiptRoot           string              `json:"receipt_root"`
	Repository            string              `json:"repository"`
	PrimaryRef            string              `json:"primary_ref"`
	SettingsSHA256        string              `json:"settings_sha256"`
	CommittedPolicySHA256 string              `json:"committed_policy_sha256,omitempty"`
	Expected              string              `json:"expected"`
	Candidate             string              `json:"candidate"`
	Actor                 string              `json:"actor"`
	RollbackOf            string              `json:"rollback_of"`
	Qualified             LocalObservation    `json:"qualified"`
	Checks                []LocalCheckResult  `json:"checks"`
	OmissionsStatus       string              `json:"omissions_status,omitempty"`
	ChecksOmitted         []LocalCheckOmitted `json:"checks_omitted,omitempty"`
	CreatedAt             string              `json:"created_at"`
}

type LocalTerminal struct {
	Schema        string            `json:"schema"`
	Authority     bool              `json:"authority"`
	Projection    string            `json:"projection"`
	Transaction   string            `json:"transaction"`
	IntentSHA256  string            `json:"intent_sha256"`
	State         string            `json:"state"`
	MutationTried bool              `json:"mutation_tried"`
	Observed      *LocalObservation `json:"observed"`
	Reason        string            `json:"reason"`
	CreatedAt     string            `json:"created_at"`
}

func localPath(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/" && !strings.ContainsAny(p, "\x00\r\n")
}

func localText(s string) bool {
	return s != "" && len(s) <= 4096 && !strings.ContainsAny(s, "\x00\r\n")
}

func validLocalObservation(o LocalObservation) bool {
	if !state.Hex(o.Operation, 128) || !state.Hex(o.Primary, 40) || !state.Hex(o.Git, 40) || !state.Hex(o.CandidateTree, 40) || len(o.CandidateParents) > 64 || len(o.WorkspaceTargets) < 1 || len(o.WorkspaceTargets) > 100000 {
		return false
	}
	for _, id := range append(append([]string{}, o.CandidateParents...), o.RangeMerges...) {
		if !state.Hex(id, 40) {
			return false
		}
	}
	prior := ""
	roots := map[string]bool{}
	for _, w := range o.WorkspaceTargets {
		if !localText(w.Name) || w.Name <= prior || !localPath(w.Root) || !state.Hex(w.Target, 40) || roots[w.Root] {
			return false
		}
		prior, roots[w.Root] = w.Name, true
	}
	return true
}

func ValidateLocalObservation(o LocalObservation) error {
	if !validLocalObservation(o) {
		return errors.New("local observation identity or workspace inventory is malformed")
	}
	return nil
}

// ValidateLocalChecks joins execution evidence to the complete selected list.
// Reused evidence is explicit; the caller independently validates its source.
func ValidateLocalChecks(specs []LocalCheckSpec, results []LocalCheckResult) error {
	if len(specs) < 1 || len(specs) > 64 || len(specs) != len(results) {
		return errors.New("local qualification requires every selected check")
	}
	seen := map[string]bool{}
	seenCommitted := map[string]bool{}
	var reuse *LocalCheckReuse
	for i, spec := range specs {
		r := results[i]
		if !localText(spec.ID) || seen[spec.ID] || (spec.CommittedID != "" && (!localText(spec.CommittedID) || seenCommitted[spec.CommittedID])) || len(spec.Argv) < 1 || len(spec.Argv) > 256 || !state.Hex(spec.SHA256, 64) || !reflect.DeepEqual(spec, r.LocalCheckSpec) || r.RC != 0 || r.Code != "GREEN" || !state.Hex(r.OutputSHA256, 64) || !localPath(r.Dir) || len(r.ExecutedArgv) < 1 || len(r.Env) > 256 {
			return fmt.Errorf("local check %d is missing, changed, or not green", i+1)
		}
		for _, arg := range append(append([]string{}, spec.Argv...), r.ExecutedArgv...) {
			if strings.ContainsRune(arg, 0) {
				return errors.New("local check argv contains NUL")
			}
		}
		if (r.InterpreterPath == "") != (r.InterpreterSHA256 == "") || r.InterpreterPath != "" && (!localPath(r.InterpreterPath) || !state.Hex(r.InterpreterSHA256, 64)) {
			return errors.New("local check interpreter binding differs")
		}
		if r.Reuse != nil && (r.Reuse.Schema != LocalCheckReuseSchema || !state.Hex(r.Reuse.KeySHA256, 64) || !state.Hex(r.Reuse.SourceSHA256, 64)) {
			return errors.New("local check reuse binding differs")
		}
		if i == 0 {
			reuse = r.Reuse
		} else if !reflect.DeepEqual(reuse, r.Reuse) {
			return errors.New("local check reuse cohort differs")
		}
		envKeys := map[string]bool{}
		for _, entry := range r.Env {
			key, _, ok := strings.Cut(entry, "=")
			if !ok || key == "" || envKeys[key] || strings.ContainsRune(entry, 0) {
				return errors.New("local check environment binding is malformed")
			}
			envKeys[key] = true
		}
		seen[spec.ID] = true
		if spec.CommittedID != "" {
			seenCommitted[spec.CommittedID] = true
		}
	}
	return nil
}

// ValidateLocalOmissions checks recorded omitted-check metadata on a local
// receipt or qualification record. Empty status represents a legacy receipt
// written before omission recording and requires an empty list.
func ValidateLocalOmissions(status string, omitted []LocalCheckOmitted, checks []LocalCheckResult, committedPolicySHA256 string) error {
	switch status {
	case "", PortableOmissionsNotRecorded:
		if len(omitted) > 0 {
			return errors.New("local receipt omitted checks require omissions_status=recorded")
		}
		return nil
	case PortableOmissionsRecorded:
	default:
		return errors.New("local receipt omissions_status is invalid")
	}
	if len(omitted) > portableMaxOmitted {
		return errors.New("local receipt omitted checks exceed limit")
	}
	seen := make(map[string]bool, len(omitted))
	seenIDs := make(map[string]bool, len(omitted))
	for _, o := range omitted {
		if !localText(o.ID) || len(o.ID) > 256 || !localText(o.Reason) || len(o.Reason) > portableMaxTextBytes {
			return errors.New("local receipt omitted check requires bounded non-empty id and reason")
		}
		if o.Class != "" && (!localText(o.Class) || len(o.Class) > 128) {
			return errors.New("local receipt omitted check class is invalid")
		}
		key := o.ID + "\x00" + o.Class
		if seen[key] {
			return errors.New("local receipt omitted check is duplicated")
		}
		seen[key] = true
		seenIDs[o.ID] = true
	}
	for _, ch := range checks {
		if ch.Reuse == nil {
			continue
		}
		id := ch.ID
		if committedPolicySHA256 != "" && ch.CommittedID != "" {
			id = ch.CommittedID
		}
		if !seenIDs[id] {
			return errors.New("local receipt reused green check must be named in checks_omitted")
		}
	}
	return nil
}

// MergeLocalOmissions combines pre-execution configured omissions with any
// checks satisfied by reused green evidence, returning a canonical sorted slice
// (nil when empty so omitempty encoding stays canonical).
func MergeLocalOmissions(status, committedPolicySHA256 string, configured []LocalCheckOmitted, checks []LocalCheckResult) ([]LocalCheckOmitted, error) {
	switch status {
	case "", PortableOmissionsNotRecorded:
		if len(configured) > 0 {
			return nil, errors.New("local receipt omitted checks require omissions_status=recorded")
		}
		return nil, nil
	case PortableOmissionsRecorded:
	default:
		return nil, errors.New("local receipt omissions_status is invalid")
	}
	out := make([]LocalCheckOmitted, 0, len(configured)+len(checks))
	seen := make(map[string]bool, len(configured)+len(checks))
	add := func(item LocalCheckOmitted) error {
		key := item.ID + "\x00" + item.Class
		if seen[key] {
			return nil
		}
		seen[key] = true
		out = append(out, item)
		return nil
	}
	for _, o := range configured {
		if err := add(o); err != nil {
			return nil, err
		}
	}
	for _, ch := range checks {
		if ch.Reuse == nil {
			continue
		}
		id := ch.ID
		if committedPolicySHA256 != "" && ch.CommittedID != "" {
			id = ch.CommittedID
		}
		if err := add(LocalCheckOmitted{ID: id, Reason: "reused green"}); err != nil {
			return nil, err
		}
	}
	if len(out) == 0 {
		return nil, nil
	}

	for i := 1; i < len(out); i++ {
		for j := i; j > 0; j-- {
			a, b := out[j-1], out[j]
			if a.ID < b.ID || (a.ID == b.ID && (a.Class < b.Class || (a.Class == b.Class && a.Reason <= b.Reason))) {
				break
			}
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	if err := ValidateLocalOmissions(status, out, checks, committedPolicySHA256); err != nil {
		return nil, err
	}
	return out, nil
}

func canonicalLocal(raw []byte, value any) error {
	if len(raw) == 0 || len(raw) > 16<<20 {
		return errors.New("local receipt size")
	}
	if err := state.Decode(raw, value); err != nil {
		return err
	}
	canonical, err := state.Encode(value)
	if err != nil || !bytes.Equal(raw, canonical) {
		return errors.New("local receipt is not canonical")
	}
	return nil
}

func validLocalPolicyBase(i LocalIntent) bool {
	return (i.PolicyBase == "" || state.Hex(i.PolicyBase, 40)) &&
		(i.PreviousTransaction == "" || (localTransactionID(i.PreviousTransaction) || localFoldPredecessorID(i.PreviousTransaction)) && i.PreviousTransaction != i.Transaction && i.PolicyBase != "") &&
		(!localFoldPredecessorID(i.PreviousTransaction) || i.PolicyBase == i.Expected && !i.ExternalRollback) &&
		(!i.ExternalRollback || i.RollbackOf != "" && !i.QualifyOnly && i.PolicyBase != "" && i.PolicyBase != i.Expected) &&
		(i.PolicyBase == "" || i.QualifyOnly || i.PolicyBase == i.Expected || i.ExternalRollback)
}

func validateLocalPair(pair Pair, policy ValidationPolicy) (ValidatedPair, error) {
	intent, terminal, err := resolvedLocalPair(pair, policy)
	if err != nil {
		return ValidatedPair{}, err
	}
	if intent.Transaction != pair.Transaction {
		return ValidatedPair{}, errors.New("local receipt filename and transaction differ")
	}
	return ValidatedPair{Family: FamilyLocalRef, Transaction: pair.Transaction, SchemaVersion: 1, TerminalState: terminal.State}, nil
}

func DecodeLocalPair(intentRaw, terminalRaw []byte, policy ValidationPolicy) (LocalIntent, LocalTerminal, error) {
	return decodeLocalPair(intentRaw, terminalRaw, policy, false)
}
func decodeLocalPair(intentRaw, terminalRaw []byte, policy ValidationPolicy, held bool) (LocalIntent, LocalTerminal, error) {
	var i LocalIntent
	var t LocalTerminal
	fail := func(message string) (LocalIntent, LocalTerminal, error) { return i, t, errors.New(message) }
	if err := canonicalLocal(intentRaw, &i); err != nil {
		return i, t, err
	}
	if err := canonicalLocal(terminalRaw, &t); err != nil {
		return i, t, err
	}
	primary, _, err := policy.PrimaryBinding()
	if err != nil {
		return i, t, err
	}
	if i.Schema != LocalIntentSchema || t.Schema != LocalTerminalSchema || i.Authority || t.Authority || i.Projection != "none" || t.Projection != "none" || !strings.HasPrefix(i.Transaction, string(FamilyLocalRef)+"-") || !state.Hex(strings.TrimPrefix(i.Transaction, string(FamilyLocalRef)+"-"), 32) || i.Transaction != t.Transaction || t.IntentSHA256 != state.Digest(intentRaw) || i.ReceiptRoot != policy.ReceiptRoot || i.Repository != policy.RepositoryRoot || profile.IsReservedRepository(i.Repository) || i.PrimaryRef != primary || !state.Hex(i.SettingsSHA256, 64) || (i.CommittedPolicySHA256 != "" && !state.Hex(i.CommittedPolicySHA256, 64)) || !state.Hex(i.Expected, 40) || !state.Hex(i.Candidate, 40) || (i.Expected == i.Candidate) != i.QualifyOnly || i.QualifyOnly && i.RollbackOf != "" || !localText(i.Actor) || i.RollbackOf != "" && !state.Hex(i.RollbackOf, 40) || !validLocalObservation(i.Qualified) || i.Qualified.Primary != i.Expected || i.Qualified.Git != i.Expected || !i.Qualified.ExpectedAncestor || !i.QualifyOnly && (len(i.Qualified.CandidateParents) != 1 || len(i.Qualified.RangeMerges) != 0) || i.RollbackOf != "" && i.Qualified.CandidateParents[0] != i.Expected {
		return fail("local receipt binding differs")
	}
	if _, err := profile.ProtectedReference(i.PrimaryRef); err != nil || !localPath(i.Repository) || !localPath(i.ReceiptRoot) {
		return fail("local receipt root or line invalid")
	}
	if !validLocalPolicyBase(i) {
		return fail("local receipt causal predecessor or policy base differs")
	}
	for _, date := range []string{i.CreatedAt, t.CreatedAt} {
		if _, err := time.Parse(time.RFC3339Nano, date); err != nil {
			return fail("local receipt timestamp invalid")
		}
	}
	specs := make([]LocalCheckSpec, len(i.Checks))
	for n, check := range i.Checks {
		if i.CommittedPolicySHA256 == "" && check.CommittedID != "" {
			return fail("local receipt committed check binding differs")
		}
		specs[n] = check.LocalCheckSpec
	}
	if err := ValidateLocalChecks(specs, i.Checks); err != nil {
		return i, t, err
	}
	if err := ValidateLocalOmissions(i.OmissionsStatus, i.ChecksOmitted, i.Checks, i.CommittedPolicySHA256); err != nil {
		return i, t, err
	}
	if t.Observed == nil || !validLocalObservation(*t.Observed) {
		return fail("local terminal lacks a complete final observation")
	}
	if held {
		if t.State != "UNKNOWN_AFTER_MUTATION_ATTEMPT" || !t.MutationTried || t.Reason == "" || i.QualifyOnly || i.RollbackOf != "" || !settlementObservation(i, *t.Observed) {
			return fail("local effect has no settleable post-move observation")
		}
		return i, t, nil
	}
	switch t.State {
	case "LANDED", "QUALIFIED":
		if (t.State == "QUALIFIED") != i.QualifyOnly || t.MutationTried == i.QualifyOnly || t.Observed.Primary != i.Candidate || t.Observed.Git != i.Candidate || t.Observed.CandidateTree != i.Qualified.CandidateTree || t.Observed.ExpectedAncestor != i.Qualified.ExpectedAncestor || !reflect.DeepEqual(t.Observed.RangeMerges, i.Qualified.RangeMerges) || !reflect.DeepEqual(t.Observed.CandidateParents, i.Qualified.CandidateParents) || !reflect.DeepEqual(t.Observed.WorkspaceTargets, i.Qualified.WorkspaceTargets) {
			return fail("local landing postcondition differs")
		}
	case "REFUSED_BEFORE_MUTATION":
		if t.MutationTried || t.Reason == "" {
			return fail("local refusal effect state differs")
		}
	default:
		return fail("local transaction has unknown effects")
	}
	return i, t, nil
}

func localTransactionID(id string) bool {
	return strings.HasPrefix(id, string(FamilyLocalRef)+"-") && state.Hex(strings.TrimPrefix(id, string(FamilyLocalRef)+"-"), 32)
}

func localFoldPredecessorID(id string) bool {
	const prefix = "trunk-generation-native-"
	return strings.HasPrefix(id, prefix) && state.Hex(strings.TrimPrefix(id, prefix), 64)
}

// This is the retained-pair join, not native execution authority. The caller
// must separately authenticate public completion and the live native history.
func validateLocalFoldPredecessor(intent LocalIntent, pair Pair, policy ValidationPolicy) error {
	if pair.Transaction != intent.PreviousTransaction || !localFoldPredecessorID(pair.Transaction) {
		return errors.New("retained native predecessor missing")
	}
	validated, err := validateTrunkGeneration(pair, policy, jqSubstrate{})
	if err != nil || validated.SchemaVersion != 5 || validated.TerminalState != NonProjectingApplied {
		return errors.Join(errors.New("native predecessor has no valid applied terminal"), err)
	}
	binding, _, _, err := DecodeNonProjectingIntent(pair.Intent.Raw, policy)
	if err != nil {
		return err
	}
	request, err := ValidateNonProjectingBinding(binding)
	if err != nil {
		return err
	}
	if request.Phase != "primary" || request.Candidate != intent.PolicyBase || request.Candidate != intent.Expected || intent.ExternalRollback {
		return errors.New("native predecessor does not match the selected primary base")
	}
	return nil
}

// LocalCompletionChain joins a causal head to its oldest retained root. Only
// roots without predecessor metadata need legacy operation-ancestry ordering.
type LocalCompletionChain struct {
	RootIntent   LocalIntent
	RootTerminal LocalTerminal
	HeadIntent   LocalIntent
	HeadTerminal LocalTerminal
}

// LocalCompletionChains validates links against completed retained pairs, not
// an unchecked checkpoint. Failed transactions never advance the causal head.
func LocalCompletionChains(snapshot RootSnapshot, policy ValidationPolicy) ([]LocalCompletionChain, error) {
	pairs, err := ClassifyPairs(snapshot)
	if err != nil {
		return nil, err
	}
	type completion struct {
		intent   LocalIntent
		terminal LocalTerminal
	}
	completed := map[string]completion{}
	native := map[string]Pair{}
	intents := []LocalIntent{}
	for _, pair := range pairs {
		if localFoldPredecessorID(pair.Transaction) {
			native[pair.Transaction] = pair
		}
		if pair.Family != FamilyLocalRef {
			continue
		}
		i, terminal, err := resolvedLocalPair(pair, policy)
		if err != nil {
			return nil, err
		}
		intents = append(intents, i)
		if terminal.State == "LANDED" || terminal.State == "QUALIFIED" || terminal.State == LocalReobserved {
			completed[i.Transaction] = completion{i, terminal}
		}
	}
	fail := func(message string) ([]LocalCompletionChain, error) {
		return nil, fmt.Errorf("%w: %s", ErrReceiptValidation, message)
	}
	for _, intent := range intents {
		if intent.PreviousTransaction == "" {
			continue
		}
		if localFoldPredecessorID(intent.PreviousTransaction) {
			if err := validateLocalFoldPredecessor(intent, native[intent.PreviousTransaction], policy); err != nil {
				return fail(err.Error())
			}
			continue
		}
		previous, ok := completed[intent.PreviousTransaction]
		if !ok {
			return fail("local causal predecessor is missing or not completed")
		}
		if intent.PolicyBase != previous.intent.Candidate || !intent.QualifyOnly && !intent.ExternalRollback && intent.Expected != previous.intent.Candidate {
			return fail("local causal predecessor does not match the selected policy base")
		}
	}
	successors := map[string]string{}
	for id, item := range completed {
		previous := item.intent.PreviousTransaction
		if previous == "" {
			continue
		}
		if other := successors[previous]; other != "" && other != id {
			return fail("local causal predecessor has conflicting completed successors")
		}
		successors[previous] = id
	}
	chains := []LocalCompletionChain{}
	visited := map[string]bool{}
	for id, item := range completed {
		if localTransactionID(item.intent.PreviousTransaction) {
			continue
		}
		chain := LocalCompletionChain{RootIntent: item.intent, RootTerminal: item.terminal, HeadIntent: item.intent, HeadTerminal: item.terminal}
		for current := id; current != ""; current = successors[current] {
			if visited[current] {
				return fail("local causal predecessor chain is cyclic or overlapping")
			}
			visited[current] = true
			head := completed[current]
			chain.HeadIntent, chain.HeadTerminal = head.intent, head.terminal
		}
		chains = append(chains, chain)
	}
	if len(visited) != len(completed) {
		return fail("local causal predecessor chain is cyclic")
	}
	return chains, nil
}

// ValidateLocalPredecessor validates a proposed intent before publication.
func ValidateLocalPredecessor(intent LocalIntent, snapshot RootSnapshot, policy ValidationPolicy) error {
	if !validLocalPolicyBase(intent) {
		return fmt.Errorf("%w: proposed local predecessor or policy base binding differs", ErrReceiptValidation)
	}
	chains, err := LocalCompletionChains(snapshot, policy)
	if err != nil {
		return err
	}
	if intent.PreviousTransaction == "" {
		if len(chains) != 0 {
			return fmt.Errorf("%w: completed history requires a causal predecessor", ErrReceiptValidation)
		}
		return nil
	}
	if localFoldPredecessorID(intent.PreviousTransaction) {
		for _, chain := range chains {
			if chain.RootIntent.PreviousTransaction == intent.PreviousTransaction {
				return fmt.Errorf("%w: native predecessor already has a completed local successor", ErrReceiptValidation)
			}
		}
		pairs, err := ClassifyPairs(snapshot)
		if err != nil {
			return err
		}
		for _, pair := range pairs {
			if pair.Transaction == intent.PreviousTransaction {
				if err := validateLocalFoldPredecessor(intent, pair, policy); err != nil {
					return errors.Join(ErrReceiptValidation, err)
				}
				return nil
			}
		}
		return fmt.Errorf("%w: retained native predecessor missing", ErrReceiptValidation)
	}
	for _, chain := range chains {
		if chain.HeadIntent.Transaction != intent.PreviousTransaction {
			continue
		}
		if intent.PolicyBase != chain.HeadIntent.Candidate || !intent.QualifyOnly && !intent.ExternalRollback && intent.Expected != chain.HeadIntent.Candidate {
			return fmt.Errorf("%w: local causal predecessor policy base changed", ErrReceiptValidation)
		}
		return nil
	}
	return fmt.Errorf("%w: proposed local causal predecessor is not a retained completed head", ErrReceiptValidation)
}
