package room

import (
	"context"
	"errors"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
	"path/filepath"
	"reflect"
	"slices"
	"syscall"
	"time"
)

const CloseSchema = "bifrost.guard-room-close.v2"
const PendingSchema = "bifrost.guard-room-close-pending.v1"

type FileIdentity struct {
	Device  uint64 `json:"device"`
	Inode   uint64 `json:"inode"`
	Mode    uint32 `json:"mode"`
	UID     uint32 `json:"uid"`
	GID     uint32 `json:"gid"`
	Links   uint64 `json:"links"`
	Size    int64  `json:"size"`
	MTimeNS int64  `json:"mtime_ns"`
	CTimeNS int64  `json:"ctime_ns"`
}
type RepositoryBinding struct {
	Repository            string       `json:"repository"`
	LocatorPath           string       `json:"locator_path"`
	LocatorSHA256         string       `json:"locator_sha256"`
	LocatorValue          string       `json:"locator_value"`
	GitDirectory          string       `json:"git_directory"`
	RepositoryStateSHA256 *string      `json:"repository_state_sha256"`
	Root                  FileIdentity `json:"root"`
	JJ                    FileIdentity `json:"jj"`
	RepositoryIdentity    FileIdentity `json:"repository_identity"`
	Locator               FileIdentity `json:"locator"`
	Git                   FileIdentity `json:"git"`
}
type TargetEvidence struct {
	Operation              string   `json:"operation"`
	Commit                 string   `json:"commit"`
	Tree                   string   `json:"tree"`
	RecordedTree           string   `json:"recorded_tree"`
	WorkingCopyOperation   string   `json:"working_copy_operation"`
	WorkingCopyStateSHA256 *string  `json:"working_copy_state_sha256"`
	Parents                []string `json:"parents"`
	Empty                  bool     `json:"empty"`
	Conflict               bool     `json:"conflict"`
}
type CardEvidence struct {
	Reference state.Reference `json:"reference"`
	Identity  FileIdentity    `json:"identity"`
	Raw       []byte          `json:"-"`
}
type BookmarkEvidence struct {
	Name   string `json:"name"`
	Commit string `json:"commit"`
}
type CommitNode struct {
	Commit  string   `json:"commit"`
	Parents []string `json:"parents"`
}
type LandedEvidence struct {
	Workspace          string          `json:"workspace"`
	CarrierBookmark    string          `json:"carrier_bookmark"`
	CallerTarget       string          `json:"caller_target"`
	TransactionID      string          `json:"transaction_id"`
	Candidate          string          `json:"candidate"`
	Intent             state.Reference `json:"intent"`
	Terminal           state.Reference `json:"terminal"`
	SchemaVersion      int             `json:"schema_version"`
	QualifiedOperation string          `json:"qualified_operation"`
	FinalOperation     string          `json:"final_operation"`
}
type Provenance struct {
	Operation      string           `json:"operation"`
	Carrier        BookmarkEvidence `json:"carrier"`
	Trunk          BookmarkEvidence `json:"trunk"`
	ParentToTrunk  []CommitNode     `json:"parent_to_trunk"`
	SourceToTarget []CommitNode     `json:"source_to_target"`
	Landed         *LandedEvidence  `json:"landed"`
}

// A nil proof object means unestablished, never zero/false. Nested scalar facts
// are populated only as complete typed observations from the bound backend.
type Observation struct {
	Operation  *string            `json:"operation"`
	Workspace  *string            `json:"workspace"`
	Root       *string            `json:"root"`
	From       time.Time          `json:"observed_from"`
	To         time.Time          `json:"observed_to"`
	Binding    *RepositoryBinding `json:"binding"`
	Target     *TargetEvidence    `json:"target"`
	Card       *CardEvidence      `json:"card"`
	Provenance *Provenance        `json:"provenance"`
	Patterns   *[]string          `json:"sparse_patterns"`
	Physical   *Physical          `json:"physical"`
}
type Writer struct {
	Impl          string  `json:"impl"`
	Version       string  `json:"version"`
	BinarySHA256  string  `json:"binary_sha256"`
	ShimSHA256    *string `json:"shim_sha256"`
	ProfileSHA256 string  `json:"profile_sha256"`
	Confidence    string  `json:"confidence"`
}
type Accounting struct {
	Index int `json:"index"`
	Of    int `json:"of"`
}
type GateResult struct {
	Gate   string `json:"gate"`
	Result string `json:"result" enum:"PASS|FAIL|NOT_REACHED|NOT_OBSERVED"`
}
type PublicationStatus struct {
	Published bool    `json:"published"`
	Durable   bool    `json:"durable"`
	Error     *string `json:"error"`
}
type CloseRecord struct {
	Schema             string              `json:"schema"`
	Authority          bool                `json:"authority"`
	ID                 string              `json:"close_id"`
	AttemptID          string              `json:"attempt_id"`
	SupersedesSHA256   *string             `json:"supersedes_sha256"`
	Key                string              `json:"transaction_room_key"`
	TransactionID      string              `json:"transaction_id"`
	Workspace          string              `json:"workspace"`
	Request            RequestBinding      `json:"request"`
	Role               string              `json:"role"`
	Accounting         *Accounting         `json:"accounting"`
	Writer             *Writer             `json:"writer"`
	State              string              `json:"state" enum:"CLOSED|HELD|UNKNOWN_AFTER_MUTATION_ATTEMPT"`
	FailedGate         *string             `json:"failed_gate"`
	Action             string              `json:"action" enum:"NONE|SPARSE_CLEARED|ALREADY_EMPTY"`
	Release            state.Reference     `json:"release"`
	Before             *Observation        `json:"before"`
	Revalidated        *Observation        `json:"revalidated"`
	After              *Observation        `json:"after"`
	OpChanged          *bool               `json:"op_changed"`
	Processes          *ProcessObservation `json:"processes"`
	PendingSHA256      *string             `json:"pending_sha256"`
	PendingPublication *PublicationStatus  `json:"pending_publication"`
	MutationAttempted  *bool               `json:"mutation_attempted"`
	RelatedDecision    *state.Reference    `json:"related_decision"`
	Preconditions      []GateResult        `json:"preconditions"`
	StartedAt          time.Time           `json:"started_at"`
	DecidedAt          time.Time           `json:"decided_at"`
}
type RequestBinding struct {
	Workspace     string `json:"workspace"`
	Root          string `json:"root"`
	Repository    string `json:"repository"`
	GitDirectory  string `json:"git_directory"`
	TransactionID string `json:"transaction_id"`
	Role          string `json:"role"`
}
type Pending struct {
	Schema        string          `json:"schema"`
	Authority     bool            `json:"authority"`
	AttemptID     string          `json:"attempt_id"`
	DecisionID    string          `json:"close_id"`
	Key           string          `json:"transaction_room_key"`
	TransactionID string          `json:"transaction_id"`
	Workspace     string          `json:"workspace"`
	Root          string          `json:"root"`
	Repository    string          `json:"repository"`
	Release       state.Reference `json:"release"`
	Before        *Observation    `json:"before"`
	At            time.Time       `json:"at"`
}
type AttemptRecord struct {
	Schema              string             `json:"schema"`
	Authority           bool               `json:"authority"`
	ID                  string             `json:"attempt_id"`
	CloseID             string             `json:"close_id"`
	Workspace           string             `json:"workspace"`
	TransactionID       *string            `json:"transaction_id"`
	IntentSHA256        *string            `json:"intent_sha256"`
	Verb                string             `json:"verb"`
	Outcome             string             `json:"outcome" enum:"CLOSED|HELD|UNKNOWN_AFTER_MUTATION_ATTEMPT"`
	Decision            *state.Reference   `json:"decision"`
	DecisionPublication PublicationStatus  `json:"decision_publication"`
	LedgerPublication   *PublicationStatus `json:"ledger_publication"`
	Writer              *Writer            `json:"writer"`
	StartedAt           time.Time          `json:"started_at"`
	FinishedAt          time.Time          `json:"finished_at"`
}

const ContractMaxBytes = 64 << 10

// ReadCloseRecord validates a declaration, not the live estate. A Board may
// display only "closed per record <close_id>"; it never verifies the op log.
func ReadCloseRecord(raw []byte) (CloseRecord, error) {
	var r CloseRecord
	if len(raw) > ContractMaxBytes {
		return r, errors.New("close record byte bound")
	}
	if err := state.Decode(raw, &r); err != nil {
		return r, err
	}
	if r.Schema != CloseSchema || r.Authority || !state.Hex(r.ID, 32) || !state.Hex(r.AttemptID, 32) || r.Writer == nil || !validWriter(r.Writer) || r.DecidedAt.Before(r.StartedAt) || r.StartedAt.IsZero() || r.Role != "LANDED_ROOM" || r.Accounting != nil || r.Workspace == "" || r.Request.Workspace != r.Workspace || r.Request.TransactionID != r.TransactionID {
		return r, errors.New("close record declaration/binding invalid")
	}
	if r.SupersedesSHA256 != nil && !state.Hex(*r.SupersedesSHA256, 64) {
		return r, errors.New("supersedes digest invalid")
	}
	if r.Key != state.Digest([]byte(r.TransactionID+"\x00"+r.Workspace)) {
		return r, errors.New("transaction-room pair key invalid")
	}
	failed := ""
	if r.FailedGate != nil {
		failed = *r.FailedGate
		if !slices.Contains(gateOrder, failed) {
			return r, errors.New("unknown failed gate")
		}
	}
	if len(r.Preconditions) != len(gateOrder) {
		return r, errors.New("gate accounting incomplete")
	}
	for i, g := range r.Preconditions {
		if g.Gate != gateOrder[i] || !slices.Contains([]string{"PASS", "FAIL", "NOT_REACHED", "NOT_OBSERVED"}, g.Result) {
			return r, errors.New("closed gate vocabulary/order invalid")
		}
		if failed != "" {
			stop := slices.Index(gateOrder, failed)
			if i < stop && g.Result != "PASS" || i == stop && (g.Result != "FAIL" && g.Result != "NOT_OBSERVED") || i > stop && g.Result != "NOT_REACHED" {
				return r, errors.New("precondition reachability differs from failed gate")
			}
		}
	}
	for _, o := range []*Observation{r.Before, r.Revalidated, r.After} {
		if o == nil {
			continue
		}
		if o.Operation != nil && !state.Hex(*o.Operation, 128) {
			return r, errors.New("operation fact malformed")
		}
		if o.To.Before(o.From) {
			return r, errors.New("observation window reversed")
		}
	}
	switch r.State {
	case "CLOSED":
		if r.Before != nil && r.Revalidated != nil {
			for _, o := range []*Observation{r.Before, r.Revalidated} {
				if o.Patterns == nil || o.Physical == nil {
					return r, errors.New("closed action lacks initial sparse/physical proof")
				}
				if r.Action == "ALREADY_EMPTY" && (len(*o.Patterns) != 0 || o.Physical.Kind != "ONLY_JJ" || o.Physical.Entries != 0 || o.Physical.Bytes != 0) {
					return r, errors.New("ALREADY_EMPTY contradicts initial materialization")
				}
				if r.Action == "SPARSE_CLEARED" && (!slices.Equal(*o.Patterns, []string{"."}) || o.Physical.Kind != "TREE_MATCH") {
					return r, errors.New("SPARSE_CLEARED lacks FULL initial materialization")
				}
			}
		}
		if r.Request.Role != r.Role || !canonicalPath(r.Request.Root) || !canonicalPath(r.Request.Repository) || !canonicalPath(r.Request.GitDirectory) || !validReference(r.Release) {
			return r, errors.New("closed request/release not established")
		}
		if !establishedObservation(r.Request, r.Before) || !establishedObservation(r.Request, r.Revalidated) || !establishedObservation(r.Request, r.After) || !sameStable(r.Before, r.Revalidated, true) || !sameStable(r.Revalidated, r.After, false) || r.Processes == nil || !r.Processes.Complete || r.Processes.Leases == nil || len(r.Processes.Leases) != 0 || len(r.Processes.Diagnostics) != 0 || !durablePublication(r.PendingPublication) {
			return r, errors.New("closure established proof/binding inconsistent")
		}
		if failed != "" || r.Before == nil || r.Revalidated == nil || r.After == nil || r.After.Operation == nil || r.Revalidated.Operation == nil || r.OpChanged == nil || *r.OpChanged != (*r.After.Operation != *r.Revalidated.Operation) || r.MutationAttempted == nil || r.PendingSHA256 == nil || !state.Hex(*r.PendingSHA256, 64) || !reflect.DeepEqual(r.Preconditions, conditions("")) || r.After.Patterns == nil || len(*r.After.Patterns) != 0 || r.After.Physical == nil || r.After.Physical.Kind != "ONLY_JJ" || !slices.Contains([]string{"SPARSE_CLEARED", "ALREADY_EMPTY"}, r.Action) || *r.MutationAttempted != (r.Action == "SPARSE_CLEARED") {
			return r, errors.New("CLOSED_WITH_FAILED_GATE_OR_UNESTABLISHED_CLOSURE")
		}
	case "HELD":
		if r.Action != "NONE" || r.After != nil || r.OpChanged != nil || r.MutationAttempted == nil || *r.MutationAttempted || failed == "" {
			return r, errors.New("HELD_WITH_AFTER_OR_MUTATION")
		}
	case "UNKNOWN_AFTER_MUTATION_ATTEMPT":
		if r.MutationAttempted != nil && *r.MutationAttempted && (!establishedObservation(r.Request, r.Before) || !establishedObservation(r.Request, r.Revalidated) || !sameStable(r.Before, r.Revalidated, true) || !durablePublication(r.PendingPublication)) {
			return r, errors.New("mutation uncertainty lacks established pre-mutation evidence")
		}
		if failed == "" || reflect.DeepEqual(r.Preconditions, conditions("")) {
			return r, errors.New("UNKNOWN_CLAIMS_CLOSURE")
		}
	default:
		return r, errors.New("unknown closure outcome")
	}
	return r, nil
}
func ReadPending(raw []byte) (Pending, error) {
	var p Pending
	if len(raw) > ContractMaxBytes {
		return p, errors.New("intent byte bound")
	}
	if err := state.Decode(raw, &p); err != nil {
		return p, err
	}
	if p.Schema != PendingSchema || p.Authority || !state.Hex(p.AttemptID, 32) || !state.Hex(p.DecisionID, 32) || p.At.IsZero() {
		return p, errors.New("intent identity/schema invalid")
	}
	return p, nil
}
func ReadAttempt(raw []byte) (AttemptRecord, error) {
	var a AttemptRecord
	if len(raw) > ContractMaxBytes {
		return a, errors.New("attempt byte bound")
	}
	if err := state.Decode(raw, &a); err != nil {
		return a, err
	}
	if a.Schema != "bifrost.guard-attempt.v2" || a.Authority || a.Verb != "close-room" || !state.Hex(a.ID, 32) || !state.Hex(a.CloseID, 32) || a.Workspace == "" || a.TransactionID != nil || !slices.Contains([]string{"CLOSED", "HELD", "UNKNOWN_AFTER_MUTATION_ATTEMPT"}, a.Outcome) {
		return a, errors.New("standalone attempt join/schema invalid")
	}
	if !validWriter(a.Writer) || a.StartedAt.IsZero() || a.FinishedAt.Before(a.StartedAt) || a.IntentSHA256 != nil && !state.Hex(*a.IntentSHA256, 64) || a.Decision != nil && !validReference(*a.Decision) || a.DecisionPublication.Durable && !a.DecisionPublication.Published || a.DecisionPublication.Published != (a.Decision != nil) {
		return a, errors.New("attempt publication/writer/time inconsistent")
	}
	if a.Outcome == "CLOSED" && a.IntentSHA256 == nil {
		return a, errors.New("closed attempt lacks intent")
	}
	if !consistentPublication(a.DecisionPublication) || (a.LedgerPublication != nil && !consistentPublication(*a.LedgerPublication)) {
		return a, errors.New("attempt publication uncertainty not accounted")
	}
	return a, nil
}

// JoinCloseEvidence admits exact immutable byte joins. Supersession is ONLY a
// digest edge; timestamps and later HELD records never resolve UNKNOWN. The
// legacy digest is supplied by the historical v1 reader, which is unchanged.
func JoinCloseEvidence(intents map[string][]byte, records [][]byte, legacyClosedSHA *string) ([]CloseRecord, error) {
	result := []CloseRecord{}
	bySHA := map[string]CloseRecord{}
	closed := map[string]string{}
	for _, raw := range records {
		r, err := ReadCloseRecord(raw)
		if err != nil {
			return nil, err
		}
		digest := state.Digest(raw)
		if _, exists := bySHA[digest]; exists {
			return nil, errors.New("duplicate close bytes")
		}
		bySHA[digest] = r
		result = append(result, r)
	}
	for _, r := range result {
		if r.PendingSHA256 == nil {
			return nil, errors.New("outcome lacks exact intent SHA")
		}
		raw, ok := intents[*r.PendingSHA256]
		if !ok || state.Digest(raw) != *r.PendingSHA256 {
			return nil, errors.New("intent digest missing/mismatched")
		}
		if err := joinOutcomeIntent(r, raw); err != nil {
			return nil, err
		}
		if r.SupersedesSHA256 != nil {
			prior, ok := bySHA[*r.SupersedesSHA256]
			if !ok {
				if legacyClosedSHA == nil || *legacyClosedSHA != *r.SupersedesSHA256 {
					return nil, errors.New("supersedes target unavailable")
				}
			} else if prior.Key != r.Key || prior.Workspace != r.Workspace {
				return nil, errors.New("supersedes wrong pair")
			}
		}
		if r.State == "CLOSED" {
			if _, ok := closed[r.Key]; ok {
				return nil, errors.New("TWO_CLOSED_FOR_PAIR")
			}
			closed[r.Key] = r.ID
			if legacyClosedSHA != nil && (r.SupersedesSHA256 == nil || *r.SupersedesSHA256 != *legacyClosedSHA) {
				return nil, errors.New("V1_AND_UNLINKED_V2")
			}
		}
	}
	for sha, prior := range bySHA {
		if prior.State != "UNKNOWN_AFTER_MUTATION_ATTEMPT" {
			continue
		}
		for _, r := range result {
			if r.Key == prior.Key && r.State == "CLOSED" && (r.SupersedesSHA256 == nil || *r.SupersedesSHA256 != sha) {
				return nil, errors.New("unlinked CLOSED cannot resolve UNKNOWN")
			}
		}
	}
	return result, nil
}

func validReference(r state.Reference) bool { return canonicalPath(r.Path) && state.Hex(r.SHA256, 64) }

func JoinAttemptEvidence(raw, decision, intent []byte) (AttemptRecord, error) {
	a, err := ReadAttempt(raw)
	if err != nil {
		return a, err
	}
	if a.Decision == nil || a.Decision.SHA256 != state.Digest(decision) || a.IntentSHA256 == nil || *a.IntentSHA256 != state.Digest(intent) {
		return a, errors.New("attempt exact decision/intent digest missing")
	}
	r, err := ReadCloseRecord(decision)
	if err != nil {
		return a, err
	}
	if a.ID != r.AttemptID || a.CloseID != r.ID || a.Workspace != r.Workspace || a.Outcome != r.State || !reflect.DeepEqual(a.Writer, r.Writer) || !a.StartedAt.Equal(r.StartedAt) || !a.FinishedAt.Equal(r.DecidedAt) || r.PendingSHA256 == nil || *r.PendingSHA256 != *a.IntentSHA256 {
		return a, errors.New("attempt/decision repeated binding differs")
	}

	return a, joinOutcomeIntent(r, intent)
}

func joinOutcomeIntent(r CloseRecord, raw []byte) error {
	if r.PendingSHA256 == nil || *r.PendingSHA256 != state.Digest(raw) {
		return errors.New("outcome/intent digest differs")
	}
	p, err := ReadPending(raw)
	if err != nil || p.AttemptID != r.AttemptID || p.DecisionID != r.ID || p.Workspace != r.Workspace || p.Key != r.Key || p.TransactionID != r.TransactionID || p.Root != r.Request.Root || p.Repository != r.Request.Repository || p.Release != r.Release || !reflect.DeepEqual(p.Before, r.Before) {
		return errors.New("outcome/intent join invalid")
	}
	return nil
}
func durablePublication(p *PublicationStatus) bool {
	return p != nil && p.Published && p.Durable && p.Error == nil
}
func consistentPublication(p PublicationStatus) bool {
	if p.Durable {
		return p.Published && p.Error == nil
	}
	return p.Error != nil
}

// This validates self-contained declared proofs only; it never re-reads live
// files, infers admission from timestamps, or substitutes a missing proof.
func establishedObservation(r RequestBinding, o *Observation) bool {
	if o == nil || o.Operation == nil || !state.Hex(*o.Operation, 128) || o.Workspace == nil || *o.Workspace != r.Workspace || o.Root == nil || *o.Root != r.Root || o.From.IsZero() || o.To.Before(o.From) || o.Binding == nil || o.Target == nil || o.Card == nil || o.Provenance == nil || o.Provenance.Landed == nil || o.Patterns == nil || *o.Patterns == nil || o.Physical == nil {
		return false
	}
	b, t, p := o.Binding, o.Target, o.Provenance
	if b.Repository != r.Repository || b.GitDirectory != r.GitDirectory || b.LocatorPath != filepath.Join(r.Root, ".jj", "repo") || b.RepositoryStateSHA256 == nil || !state.Hex(*b.RepositoryStateSHA256, 64) || state.Digest([]byte(b.LocatorValue)) != b.LocatorSHA256 || resolveLocator(r.Root, []byte(b.LocatorValue)) != r.Repository {
		return false
	}
	for _, id := range []FileIdentity{b.Root, b.JJ, b.RepositoryIdentity, b.Locator, b.Git, o.Card.Identity} {
		if !identityKnown(id) {
			return false
		}
	}
	for _, id := range []FileIdentity{b.Root, b.JJ, b.RepositoryIdentity, b.Git} {
		if id.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			return false
		}
	}
	if b.Locator.Mode&syscall.S_IFMT != syscall.S_IFREG || o.Card.Identity.Mode&syscall.S_IFMT != syscall.S_IFREG || o.Card.Identity.Mode&0777 != 0444 || o.Card.Identity.Links != 1 || filepath.Base(o.Card.Reference.Path) != r.Workspace+".json" {
		return false
	}
	if !validReference(o.Card.Reference) || t.Operation != *o.Operation || p.Operation != *o.Operation || !state.Hex(t.Commit, 40) || !state.Hex(t.Tree, 40) || t.RecordedTree != t.Tree || !state.Hex(t.WorkingCopyOperation, 128) || t.WorkingCopyStateSHA256 == nil || !state.Hex(*t.WorkingCopyStateSHA256, 64) || len(t.Parents) != 1 || !state.Hex(t.Parents[0], 40) || !t.Empty || t.Conflict {
		return false
	}
	l := p.Landed
	if l.Workspace != r.Workspace || l.TransactionID != r.TransactionID || l.CallerTarget != t.Commit || l.CarrierBookmark != "candidate/"+r.Workspace || l.Candidate != t.Parents[0] || p.Carrier.Name != l.CarrierBookmark || p.Carrier.Commit != l.Candidate || p.Trunk.Name != "trunk" || !ancestry(p.ParentToTrunk, p.Trunk.Commit, t.Parents[0]) || !validReference(l.Intent) || !validReference(l.Terminal) || !state.Hex(l.QualifiedOperation, 128) || !state.Hex(l.FinalOperation, 128) {
		return false
	}
	if !state.Hex(o.Physical.Fingerprint, 64) || o.Physical.Entries < 0 || o.Physical.Bytes < 0 {
		return false
	}
	if len(*o.Patterns) == 0 {
		return o.Physical.Kind == "ONLY_JJ" && o.Physical.Entries == 0 && o.Physical.Bytes == 0
	}
	return slices.Equal(*o.Patterns, []string{"."}) && o.Physical.Kind == "TREE_MATCH"
}

type Backend interface {
	Observe(context.Context, string) (*Observation, error)
	EndInspection(context.Context) error
	FinalProcesses(context.Context, string) (ProcessObservation, error)
	ClearSparse(context.Context, string) error
}
type Request struct {
	Workspace     string
	Root          string
	Repository    string
	GitDirectory  string
	TransactionID string
	Release       state.Reference
	ReleaseInputs []state.Reference
	Role          string
	Accounting    *Accounting
}
type RecordStore interface {
	Path() string
	Recheck() error
	Read(string, int64) ([]byte, error)
	List(string) ([]string, error)
	Publish(string, []byte) error
	PublishContent(string, []byte) error
}
type Engine struct {
	Lock    *receipt.Store
	State   RecordStore
	Backend Backend
	Writer  *Writer
	Policy  receipt.ValidationPolicy
	Now     func() time.Time
}
