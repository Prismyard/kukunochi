package land

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/jqjson"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/timing"
)

type generationActor struct {
	Name              string `json:"name"`
	AttributionStatus string `json:"attribution_status"`
	Authority         bool   `json:"authority"`
}
type generationVerification struct {
	Command             string          `json:"command"`
	Exit                int             `json:"exit"`
	OutputSHA256        string          `json:"output_sha256"`
	CandidateFileHashes json.RawMessage `json:"candidate_file_hashes,omitempty"`
}
type generationExpected struct {
	PrimaryReference string `json:"primary_reference,omitempty"`
	LocalTrunk       string `json:"local_trunk"`
	GitTrunk         string `json:"git_trunk"`
	TrunkAliasConfig string `json:"trunk_alias_config"`
	DefaultParent    string `json:"default_parent"`
	DefaultTarget    string `json:"default_target"`
	CallerTarget     string `json:"caller_target"`
}
type generationParentRole struct {
	CommitID string `json:"commit_id"`
	Role     string `json:"role"`
}
type generationClosure struct {
	CommitID string   `json:"commit_id"`
	Role     string   `json:"role"`
	Parents  []string `json:"parents"`
	TreeID   string   `json:"tree_id"`
	Clean    bool     `json:"clean"`
}
type generationMerge struct {
	Mode                  string                 `json:"mode"`
	CanonicalParent       string                 `json:"canonical_parent"`
	TopHead               *string                `json:"top_head"`
	CandidateParentRoles  []generationParentRole `json:"candidate_parent_roles"`
	ClosureDefinition     string                 `json:"closure_definition"`
	ClosureOrder          string                 `json:"closure_order"`
	Closure               []generationClosure    `json:"closure"`
	CandidateTreeRelation string                 `json:"candidate_tree_relation"`
	CandidateOwnedChange  bool                   `json:"candidate_owned_change"`
	ResolutionsForbidden  bool                   `json:"resolutions_forbidden"`
}
type generationBefore struct {
	Alias       string `json:"trunk_alias_target"`
	AliasConfig string `json:"trunk_alias_config"`
}
type generationTerminalRef struct {
	Path   string `json:"path"`
	Schema string `json:"schema"`
}
type generationIntent struct {
	Schema             string                        `json:"schema"`
	State              string                        `json:"state"`
	TransactionID      string                        `json:"transaction_id"`
	CreatedAt          string                        `json:"created_at_utc"`
	QualifiedAt        string                        `json:"qualified_at_utc"`
	Actor              generationActor               `json:"actor"`
	Node               string                        `json:"node"`
	Candidate          string                        `json:"candidate"`
	CandidateParents   []string                      `json:"candidate_parents"`
	CandidateBookmarks []string                      `json:"candidate_bookmarks"`
	Merge              generationMerge               `json:"merge_admission"`
	Expected           generationExpected            `json:"expected"`
	Before             generationBefore              `json:"observed_before"`
	QualifiedOperation string                        `json:"qualified_operation"`
	Verification       []generationVerification      `json:"verification"`
	ExpectedTerminal   generationTerminalRef         `json:"expected_terminal"`
	MutationAttempted  bool                          `json:"mutation_attempted"`
	Mutation           []string                      `json:"mutation"`
	NonProjecting      *receipt.NonProjectingBinding `json:"non_projecting,omitempty"`
}
type generationAfter struct {
	Trunk              string `json:"local_trunk"`
	Git                string `json:"git_trunk"`
	Alias              string `json:"trunk_alias_target"`
	AliasConfig        string `json:"trunk_alias_config"`
	DefaultParent      string `json:"default_parent"`
	DefaultState       string `json:"default_state"`
	DefaultConflict    string `json:"default_conflict"`
	DefaultBookmarks   string `json:"default_bookmarks"`
	DefaultDescendants string `json:"default_descendants"`
	DefaultWorkspaces  string `json:"default_workspaces"`
}
type generationTargets struct {
	Before string `json:"before"`
	After  string `json:"after"`
}
type generationMain struct {
	Before    string `json:"before"`
	After     string `json:"after"`
	GitBefore string `json:"git_before"`
	GitAfter  string `json:"git_after"`
}
type generationIntentRef struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	State  string `json:"state"`
}
type generationTerminal struct {
	Schema             string                        `json:"schema"`
	State              string                        `json:"state"`
	Stage              string                        `json:"stage"`
	TransactionID      string                        `json:"transaction_id"`
	CreatedAt          string                        `json:"created_at_utc"`
	QualifiedAt        string                        `json:"qualified_at_utc"`
	Actor              generationActor               `json:"actor"`
	Node               string                        `json:"node"`
	Candidate          string                        `json:"candidate"`
	CandidateParents   []string                      `json:"candidate_parents"`
	CandidateBookmarks []string                      `json:"candidate_bookmarks"`
	Merge              generationMerge               `json:"merge_admission"`
	Expected           generationExpected            `json:"expected"`
	After              generationAfter               `json:"observed_after"`
	Targets            generationTargets             `json:"default_target"`
	Main               generationMain                `json:"historical_main"`
	Scopes             []string                      `json:"scopes"`
	Changes            []ChangeRow                   `json:"changed_paths"`
	Deletions          []string                      `json:"declared_deletions"`
	Artifacts          []string                      `json:"artifact_exceptions"`
	Admissions         []string                      `json:"admitted_heads"`
	Resolutions        []string                      `json:"declared_resolutions"`
	Verification       []generationVerification      `json:"verification"`
	Commits            []IntegratedCommit            `json:"integrated_commits"`
	QualifiedOperation string                        `json:"qualified_operation"`
	Intent             generationIntentRef           `json:"intent"`
	MutationAttempted  bool                          `json:"mutation_attempted"`
	FinalOperation     string                        `json:"final_operation"`
	NonProjecting      *receipt.NonProjectingBinding `json:"non_projecting,omitempty"`
	Chronology         []receipt.GenerationStep      `json:"non_projecting_chronology,omitempty"`
}

func (x *transactionRun) prepareRecords() error {
	r, o := x.p.Request, x.p.Observation
	if x.nonProjecting() {
		if _, err := x.t.RestoreNonProjecting(x.p, x.t.Native.Bytes()); err != nil {
			return err
		}
	}
	if (r.ReviewedDigests == "") != (x.p.ReviewedDigestsSHA256 == "") || r.ReviewedDigests != "" && (len(x.p.ReviewedDigestsSHA256) != 64 || !lowerHex(x.p.ReviewedDigestsSHA256)) {
		return errors.New("optional candidate digest record binding is invalid")
	}
	if len(x.p.SHA256VectorJSON) == 0 || transactionHash(x.p.SHA256VectorJSON) != x.p.SHA256VectorDigest || len(x.p.SHA256Rows) != r.SHA256Count ||
		!bytes.Equal(x.p.SHA256VectorJSON, vectorJSON(r.Candidate, r.SHA256Count, x.p.SHA256Rows)) {
		return errors.New("completed candidate hash-vector binding is invalid")
	}
	stamp := x.t.Now().UTC()
	x.recordTime = stamp
	x.qualified = stamp.Format(time.RFC3339)
	x.r.TransactionID = "trunk-generation-" + stamp.Format("20060102T150405.000000000Z") + "-" + r.Candidate
	if x.nonProjecting() {
		x.r.TransactionID = x.t.Native.TransactionID()
	}
	x.r.IntentPath = filepath.Join(x.t.Store.Root(), x.r.TransactionID+".intent.json")
	x.r.TerminalPath = filepath.Join(x.t.Store.Root(), x.r.TransactionID+".terminal.json")
	x.merge = generationMerge{Mode: o.MergeAdmissionMode, CanonicalParent: r.ExpectedTrunk,
		CandidateParentRoles: []generationParentRole{}, ClosureDefinition: "EXPECTED_TRUNK_RANGE_BURIED_MERGES",
		ClosureOrder: "NONE", Closure: []generationClosure{}, CandidateTreeRelation: "SCOPED_GENERAL",
		CandidateOwnedChange: x.r.Before.CandidateOwnChanges}
	for _, parent := range o.CandidateParents {
		role := "canonical_lineage_parent"
		if parent == r.ExpectedTrunk {
			role = "canonical_parent"
		} else if contains(r.Admits, parent) {
			role = "admitted_head"
		}
		x.merge.CandidateParentRoles = append(x.merge.CandidateParentRoles, generationParentRole{CommitID: parent, Role: role})
	}
	if o.MergeAdmissionMode == "EXACT_MERGE_CLOSURE_V1" {
		if !equalStrings(r.AdmitMerges, o.MergeClosure) || len(o.MergeClosure) == 0 || len(o.CandidateParents) != 2 || len(r.Admits) != 1 || r.Admits[0] != o.MergeTopHead || len(r.Resolutions) != 0 || x.r.Before.CandidateOwnChanges {
			return errors.New("completed exact merge-closure binding is invalid")
		}
		top := o.MergeTopHead
		x.merge.TopHead = &top
		x.merge.ClosureOrder, x.merge.CandidateTreeRelation = "TOP_HEAD_THEN_COMMIT_ID_ASC", "UNMODIFIED_PARENT_MERGE"
		x.merge.ResolutionsForbidden = true
		for index, id := range o.MergeClosure {
			facts, err := x.t.Backend.CommitFacts(x.ctx, id)
			if err != nil {
				return err
			}
			if !facts.Clean || len(facts.Parents) < 2 || validateID("closure-tree", facts.Tree) != nil {
				return fmt.Errorf("merge-closure immutable facts no longer validate: %s", id)
			}
			role := "historical_merge_ancestor"
			if index == 0 {
				role = "direct_admitted_head"
			}
			x.merge.Closure = append(x.merge.Closure, generationClosure{CommitID: id, Role: role, Parents: append([]string{}, facts.Parents...), TreeID: facts.Tree, Clean: true})
		}
	} else if o.MergeAdmissionMode != "DIRECT_HEADS_V1" || len(r.AdmitMerges) != 0 || len(o.BuriedMerges) != 0 {
		return errors.New("completed direct-head admission binding is invalid")
	}
	var err error
	x.commits, err = x.t.Backend.IntegratedCommits(x.ctx, r.ExpectedTrunk, r.Candidate)
	if err != nil {
		return err
	}
	if x.commits == nil {
		x.commits = []IntegratedCommit{}
	}
	for _, commit := range x.commits {
		if validateID("integrated-commit", commit.CommitID) != nil || strings.ContainsAny(commit.Description, "\r\n") {
			return errors.New("integrated commit inventory is malformed")
		}
	}
	return nil
}

func (x *transactionRun) expectedRecord() generationExpected {
	r, o := x.p.Request, x.p.Observation
	primary := x.t.Policy.PrimaryReference
	if primary == "trunk" {
		primary = ""
	}
	return generationExpected{PrimaryReference: primary, LocalTrunk: r.ExpectedTrunk, GitTrunk: r.ExpectedGit, TrunkAliasConfig: x.t.Policy.PrimaryAliasConfig, DefaultParent: r.ExpectedDefault, DefaultTarget: o.DefaultTarget, CallerTarget: o.CallerTarget}
}

// The receipt reader requires qualification <= intent <= terminal. Keep
// the latest observed UTC time within this run, starting at qualification.
// UTC strips the monotonic reading so a wall clock step remains observable.
// A forward step takes effect immediately, without adding any correction.
func (x *transactionRun) recordCreatedAt() string {
	wall := x.t.Now().UTC()
	if wall.Before(x.recordTime) {
		x.r.MaxReceiptTimeAdjustment = max(x.r.MaxReceiptTimeAdjustment, x.recordTime.Sub(wall))
	} else {
		x.recordTime = wall
	}
	return x.recordTime.Format(time.RFC3339)
}

func (x *transactionRun) intent() ([]byte, error) {
	r, o := x.p.Request, x.p.Observation
	intentSchema, terminalSchema, err := x.t.nonProjectingSchemas()
	if err != nil {
		return nil, err
	}
	mutation := []string{"conditional_local_trunk_move_from_expected_tip_to_candidate", "rebase_exact_empty_default_target_onto_candidate"}
	if x.nonProjecting() {
		mutation = []string{"conditional_local_primary_move_preserve_all_workspaces"}
	}
	return generationJSON(generationIntent{
		Schema: intentSchema, State: "QUALIFIED", TransactionID: x.r.TransactionID,
		CreatedAt: x.recordCreatedAt(), QualifiedAt: x.qualified,
		Actor: generationActor{Name: r.Actor, AttributionStatus: "self_declared"}, Node: x.t.Node,
		Candidate: r.Candidate, CandidateParents: generationArray(o.CandidateParents), CandidateBookmarks: generationArray(x.bookmarks),
		Merge: generationMergeArrays(x.merge), Expected: x.expectedRecord(), Before: generationBefore{Alias: x.r.Before.Alias, AliasConfig: x.r.Before.AliasConfig},
		QualifiedOperation: x.r.Before.Operation, Verification: generationArray(x.checks),
		ExpectedTerminal: generationTerminalRef{Path: x.r.TerminalPath, Schema: terminalSchema},
		Mutation:         mutation, NonProjecting: x.binding,
	})
}

func (x *transactionRun) publishTerminal() error {
	return x.publishTerminalState(x.r.State, x.r.Stage)
}

func (x *transactionRun) publishTerminalState(state, stage string) error {
	if err := x.t.Store.Recheck(); err != nil {
		return err
	}
	r, o, after := x.p.Request, x.p.Observation, x.r.After
	_, schema, _ := x.t.nonProjectingSchemas()
	raw, err := generationJSON(generationTerminal{
		Schema: schema, State: state, Stage: stage,
		TransactionID: x.r.TransactionID, CreatedAt: x.recordCreatedAt(), QualifiedAt: x.qualified,
		Actor: generationActor{Name: r.Actor, AttributionStatus: "self_declared"}, Node: x.t.Node,
		Candidate: r.Candidate, CandidateParents: generationArray(o.CandidateParents), CandidateBookmarks: generationArray(x.bookmarks), Merge: generationMergeArrays(x.merge),
		Expected: x.expectedRecord(),
		After: generationAfter{Trunk: after.Trunk, Git: after.Git, Alias: after.Alias, AliasConfig: after.AliasConfig,
			DefaultParent: strings.Join(after.Default.Parents, ","), DefaultState: after.Default.State, DefaultConflict: after.Default.Conflict,
			DefaultBookmarks: strings.Join(after.Default.Bookmarks, ","), DefaultDescendants: fmt.Sprint(len(after.Default.Descendants)), DefaultWorkspaces: strings.Join(after.Default.Workspaces, ",")},
		Targets: generationTargets{Before: o.DefaultTarget, After: after.Default.Target},
		Main:    generationMain{Before: x.r.Before.Main, After: after.Main, GitBefore: x.r.Before.MainGit, GitAfter: after.MainGit},
		Scopes:  generationArray(r.Scopes), Changes: generationArray(x.p.Changes), Deletions: generationArray(r.Deletes), Artifacts: generationArray(r.Artifacts), Admissions: generationArray(r.Admits), Resolutions: generationArray(r.Resolutions),
		Verification: generationArray(x.checks), Commits: generationArray(x.commits), QualifiedOperation: x.r.Before.Operation,
		Intent:            generationIntentRef{Path: x.r.IntentPath, SHA256: x.r.IntentSHA256, State: "QUALIFIED"},
		MutationAttempted: x.r.MutationTried, FinalOperation: after.Operation, NonProjecting: x.binding, Chronology: x.chronology,
	})
	if err != nil {
		return err
	}
	if state == "LANDED" || state == receipt.NonProjectingApplied || state == "ABORTED_BEFORE_MUTATION" {
		if err := x.validateOwnPair(raw); err != nil {
			return err
		}
	}
	terminalSHA256 := transactionHash(raw)
	publishDone := timing.Start(x.ctx, "land.terminal_publish")
	err = x.t.Store.Publish(filepath.Base(x.r.TerminalPath), raw)
	publishDone()
	var publication *receipt.PublicationError
	if err == nil || errors.As(err, &publication) && publication.Published {
		x.r.TerminalPublished, x.r.TerminalSHA256 = true, terminalSHA256
		_ = reportTransactionProgress(x.ctx, x.t.Backend, "terminal", x.r.TransactionID)
		if observer, ok := x.t.Backend.(transactionTerminalObserver); ok {
			observed := x.r
			observed.State, observed.Stage = state, stage

			observed.UnderLockMilliseconds = time.Since(x.lockStarted).Milliseconds()
			observed.PhysicalLegs = append([]PhysicalLeg(nil), x.r.PhysicalLegs...)
			observer.ObserveTerminal(x.ctx, observed)
		}
	}
	return err
}

func generationArray[T any](values []T) []T { return append([]T{}, values...) }

func generationMergeArrays(value generationMerge) generationMerge {
	value.CandidateParentRoles = generationArray(value.CandidateParentRoles)
	value.Closure = generationArray(value.Closure)
	for index := range value.Closure {
		value.Closure[index].Parents = generationArray(value.Closure[index].Parents)
	}
	return value
}

func generationJSON(value any) ([]byte, error) {

	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	decoded, err := jqjson.DecodeJQ(raw)
	if err != nil {
		return nil, err
	}
	raw, err = jqjson.Marshal(decoded, jqjson.Pretty)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}
