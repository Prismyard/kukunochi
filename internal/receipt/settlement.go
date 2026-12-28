package receipt

import (
	"errors"
	"reflect"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/state"
)

const (
	LocalSettlementSchema            = "kuku.local-ref-settlement.v1"
	LocalReobserved                  = "REOBSERVED"
	settlementPrefix                 = "kuku-settlement-"
	settlementRecord      RecordKind = "settlement"
)

// A third, immutable record. Its name is deliberately unknown to v0.5 and
// matches that reader's evidence glob. It can never replace a terminal.
type LocalSettlement struct {
	Schema          string           `json:"schema"`
	Transaction     string           `json:"transaction"`
	IntentSHA256    string           `json:"intent_sha256"`
	TerminalSHA256  string           `json:"terminal_sha256"`
	SettingsSHA256  string           `json:"settings_sha256"`
	State           string           `json:"state"`
	ParentOperation string           `json:"parent_operation"`
	MoveOperation   string           `json:"move_operation"`
	BeforeMove      []LocalWorkspace `json:"before_move"`
	AfterMove       []LocalWorkspace `json:"after_move"`
	Current         LocalObservation `json:"current"`
	PhysicalGit     string           `json:"physical_git"`
	CreatedAt       string           `json:"created_at"`
}

func (s LocalSettlement) Name() string {
	return settlementPrefix + strings.TrimPrefix(s.Transaction, string(FamilyLocalRef)+"-") + ".terminal.json"
}

// SameSettlementMembers requires the original default and complete sorted
// membership. A sibling may advance outside the protected move itself.
func (i LocalIntent) SameSettlementMembers(b []LocalWorkspace) bool {
	a := i.Qualified.WorkspaceTargets
	if len(a) != len(b) {
		return false
	}
	found := false
	for k, w := range a {
		if w.Name != b[k].Name || w.Root != b[k].Root || !state.Hex(b[k].Target, 40) {
			return false
		}
		if w.Name == "default" {
			if w.Root != i.Repository || w.Target != b[k].Target {
				return false
			}
			found = true
		}
	}
	return found
}

func settlementObservation(i LocalIntent, o LocalObservation) bool {
	q := i.Qualified
	return validLocalObservation(o) && o.Primary == i.Candidate && o.Git == i.Candidate &&
		o.Operation != q.Operation && o.CandidateTree == q.CandidateTree && o.ExpectedAncestor &&
		reflect.DeepEqual(o.CandidateParents, q.CandidateParents) && reflect.DeepEqual(o.RangeMerges, q.RangeMerges) &&
		i.SameSettlementMembers(o.WorkspaceTargets)
}

// HeldLocalInput deliberately never accepts an ordinary success, a missing
// terminal, a rollback or an unknown effect without an exact post-move sample.
func HeldLocalInput(p Pair, policy ValidationPolicy) (LocalIntent, LocalTerminal, error) {
	i, t, e := decodeLocalPair(p.Intent.Raw, p.Terminal.Raw, policy, true)
	if e == nil && (p.Family != FamilyLocalRef || i.Transaction != p.Transaction ||
		p.Intent.Name != i.Transaction+".intent.json" || p.Terminal.Name != i.Transaction+".terminal.json") {
		e = ErrReceiptInventory
	}
	return i, t, e
}

func resolvedLocalPair(p Pair, policy ValidationPolicy) (LocalIntent, LocalTerminal, error) {
	if p.Settlement.Name == "" {
		return DecodeLocalPair(p.Intent.Raw, p.Terminal.Raw, policy)
	}
	i, t, e := HeldLocalInput(p, policy)
	if e != nil {
		return i, t, e
	}
	var s LocalSettlement
	if e = canonicalLocal(p.Settlement.Raw, &s); e != nil {
		return i, t, e
	}
	date, e := time.Parse(time.RFC3339Nano, s.CreatedAt)
	prior, _ := time.Parse(time.RFC3339Nano, t.CreatedAt)
	if e != nil || date.Before(prior) || s.Name() != p.Settlement.Name || s.Schema != LocalSettlementSchema ||
		s.State != LocalReobserved || s.Transaction != i.Transaction || s.SettingsSHA256 != i.SettingsSHA256 ||
		s.IntentSHA256 != state.Digest(p.Intent.Raw) || s.TerminalSHA256 != state.Digest(p.Terminal.Raw) ||
		!state.Hex(s.ParentOperation, 128) || !state.Hex(s.MoveOperation, 128) || s.MoveOperation == s.ParentOperation ||
		s.MoveOperation == i.Qualified.Operation || s.ParentOperation == t.Observed.Operation || s.Current.Operation == s.ParentOperation ||
		!i.SameSettlementMembers(s.BeforeMove) || !reflect.DeepEqual(s.BeforeMove, s.AfterMove) ||
		s.ParentOperation == i.Qualified.Operation && !reflect.DeepEqual(s.BeforeMove, i.Qualified.WorkspaceTargets) ||
		s.MoveOperation == t.Observed.Operation && !reflect.DeepEqual(s.AfterMove, t.Observed.WorkspaceTargets) ||
		s.MoveOperation == s.Current.Operation && s.MoveOperation != t.Observed.Operation ||
		s.Current.Operation == t.Observed.Operation && !reflect.DeepEqual(s.Current, *t.Observed) ||
		s.PhysicalGit != i.Candidate || !settlementObservation(i, s.Current) {
		return i, t, errors.New("invalid linked local settlement")
	}

	t.State = LocalReobserved
	return i, t, nil
}
