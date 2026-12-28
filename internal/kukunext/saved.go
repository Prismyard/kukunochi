package kukunext

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/plan"
	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

// Revision deliberately omits free-form reasons, caller paths and room names.
type Revision struct {
	Number              int    `json:"revision"`
	State               string `json:"state"`
	PlanSHA256          string `json:"plan_sha256"`
	QualificationSHA256 string `json:"qualification_sha256,omitempty"`
}

type SavedChecks struct {
	ExpectedTrunk  string `json:"expected_trunk"`
	PhysicalBase   string `json:"physical_base"`
	Operation      string `json:"operation"`
	ProfileSHA256  string `json:"profile_sha256"`
	Candidate      string `json:"candidate"`
	Tree           string `json:"tree"`
	CheckSetSHA256 string `json:"check_set_sha256"`
	Observation    string `json:"observation"`
}

// Flag apparent duplicate completions and success after cancellation. This is
// a diagnostic, deliberately independent of any reconciliation authority.
func possibleSuccessor(before, after string) bool {
	switch before {
	case "QUALIFYING":
		return after == "QUALIFIED" || after == "RED" || after == "REQUEUED"
	case "QUALIFIED":
		return after == "LANDED" || after == "HOLD" || after == "REFUSED" || after == "REQUEUED"
	case "HOLD":
		return after == "LANDED"
	default:
		return after == "REQUEUED" && before != "LANDED"
	}
}

func (e *Explanation) inspect(records map[string][]qualification.QueueEntry, planBytes, recordBytes []byte) error {
	var row *ExplanationRow
	key := state.Digest(planBytes)
	for i := range e.Rows {
		if e.Rows[i].Plan == key {
			if row != nil {
				return errors.New("plan matches multiple queue IDs")
			}
			row = &e.Rows[i]
		}
	}
	if row == nil {
		return errors.New("plan digest not found in latest queue revisions")
	}
	p, err := plan.Decode(planBytes, row.Plan)
	if err != nil {
		return errors.New("saved plan failed native decoding")
	}
	var rec *qualification.Record
	if recordBytes != nil {
		rec, err = qualification.DecodeRecord(recordBytes, row.Qualification)
		if err != nil {
			return errors.New("qualification malformed or different from the latest queue digest")
		}
	}
	history := records[row.ID]
	return inspectRow(row, history[len(history)-1], p, p.View(), rec)
}

func inspectRow(row *ExplanationRow, ticket qualification.QueueEntry, p *plan.Plan, v plan.View, rec *qualification.Record) error {
	if v.Train == nil || !slices.Equal(v.Train.Composition.Heads, row.Heads) || predKey(v.Predecessor) != row.Predecessor {
		return errors.New("queue heads or predecessor differ from the train plan")
	}
	room := "train-" + ticket.ID

	native := settings.DTO{Schema: settings.Schema, Roots: settings.Roots{Workspaces: filepath.Dir(v.CallerRoot)}}
	if ticket.Room != room || v.CallerRoot != ticket.CallerRoot || filepath.Base(v.CallerRoot) != room ||
		v.Train.Composition.Bookmark != "candidate/"+room || v.Profile.TrainAllocatorRoot != native.AllocatorRoot() ||
		v.Profile.MaxStackDepth < 1 || v.Profile.QualificationConcurrency < 1 {
		return errors.New("train room, caller or allocator policy differs")
	}
	aggregate := v.Train.Composition.Aggregate
	if aggregate == v.Expected.Trunk || aggregate == v.Candidate {
		return errors.New("aggregate repeats the base or train candidate")
	}
	seen := map[string]bool{v.Expected.Trunk: true, v.Candidate: true, aggregate: true}
	for _, head := range row.Heads {
		if seen[head] {
			return errors.New("train has repeated or conflicting heads")
		}
		seen[head] = true
	}
	if v.Predecessor == nil && v.PendingPredecessor == nil && v.Expected.Trunk != v.Train.PhysicalBase {
		return errors.New("train has a different base without a predecessor")
	}
	selection, err := plan.RequiredChecks(p, v.Profile)
	if err != nil {
		return errors.New("could not derive required checks for the saved plan")
	}

	row.Saved = &SavedChecks{ExpectedTrunk: v.Expected.Trunk, PhysicalBase: v.Train.PhysicalBase, Operation: v.Operation,
		ProfileSHA256: v.ProfileSHA256, Candidate: v.Candidate, Tree: v.CandidateTree, CheckSetSHA256: selection.SHA256, Observation: "MISSING"}
	var observed *qualification.RecordInput
	if rec != nil {
		q := rec.View()
		if q.PlanSHA256 != row.Plan || q.Candidate != v.Candidate || q.Tree != v.CandidateTree || q.Base != v.Expected.Trunk || q.ProfileSHA256 != v.ProfileSHA256 || !sameValue(q.Predecessor, v.Predecessor) {
			return errors.New("qualification differs from pinned plan, candidate, tree, base, profile or predecessor")
		}
		if q.CheckSet.ID != selection.ID || q.CheckSet.SHA256 != selection.SHA256 || !slices.EqualFunc(q.CheckSet.Classes, selection.Classes, func(g qualification.CheckClass, w plan.RequiredClass) bool {
			return g.Class == w.Class && sameValue(g.RequiresCheck, w.RequiresCheck)
		}) {
			return errors.New("qualification does not cover the selected policy")
		}
		if err := inspectExecution(row, rec, q, v, selection); err != nil {
			return err
		}
		observed = &q
		row.Saved.Observation = q.Result

		for _, revision := range row.History {
			if revision.State == "RED" && q.Result != "RED" ||
				(revision.State == "LANDED" || revision.State == "QUALIFIED" || revision.State == "HOLD" || revision.State == "REFUSED") && q.Result != "GREEN" {
				row.Problems = append(row.Problems, "OUTCOME_CONFLICT")
				break
			}
		}
		if len(q.Checks) > len(selection.Checks) {
			row.Problems = append(row.Problems, "UNEXPECTED_CHECKS")
		}

		if q.AttemptID == nil {
			row.Problems = append(row.Problems, "MISSING_TRAIN_ATTEMPT")
		}
		if slices.ContainsFunc(q.Checks, func(c qualification.CheckResult) bool {
			return c.Phase == nil || *c.Phase != "qualify" || c.StartedAt == nil || c.FinishedAt == nil
		}) {
			row.Problems = append(row.Problems, "INCOMPLETE_TRAIN_CHECK_METADATA")
		}
	} else {
		row.Problems = append(row.Problems, "MISSING_QUALIFICATION_BYTES")
	}

	for i, want := range selection.Checks {
		c := Requirement{Name: fmt.Sprintf("check-%d", i+1), Status: "MISSING", CheckSHA256: want.SHA256}
		if observed != nil && i < len(observed.Checks) {
			got := observed.Checks[i]
			c.EvidenceSHA256 = got.OutputSHA256
			c.OutputTruncated = got.OutputTruncated
			switch {
			case got.ID != want.ID || got.SHA256 != want.SHA256 || !slices.Equal(got.Argv, want.Argv):
				c.Status = "CONFLICT"
			case got.RC != 0 || got.FailureClass != nil:
				c.Status = "FAILED"
			default:
				c.Status = "SATISFIED"
			}
		}
		if c.Status != "SATISFIED" {
			if observed != nil && observed.Result == "GREEN" && !slices.Contains(row.Problems, "OUTCOME_CONFLICT") {
				row.Problems = append(row.Problems, "OUTCOME_CONFLICT")
			}
			row.Problems = append(row.Problems, c.Status+"/"+c.Name)
		}
		row.Requirements = append(row.Requirements, c)
	}
	if observed != nil && observed.Result == "RED" {
		if i := slices.Index(row.Problems, "RECORDED_RED"); i >= 0 {
			row.Problems[i] = row.redReason()
		} else if i := slices.Index(row.Problems, "BASIS_CHANGED"); i >= 0 && !slices.Contains(row.Problems, "OUTCOME_CONFLICT") {
			row.Problems = slices.Insert(row.Problems, i, row.redReason())
		} else {
			row.Problems = append(row.Problems, row.redReason())
		}
	}
	return nil
}

// DecodeRecord checks the canonical projection and its digest. Read only the
// fields that can be compared to this train without reopening a repository.
type savedScope struct {
	Workspaces map[string]string
	Commits    map[string]savedCommit
	Bookmarks  map[string]savedBookmark
}

type savedCommit struct {
	ID         string   `json:"id"`
	Bookmarks  []string `json:"bookmarks"`
	Workspaces []string `json:"workspaces"`
}

type savedBookmark struct {
	Name    string   `json:"name"`
	Remote  string   `json:"remote,omitempty"`
	Target  []string `json:"target"`
	HasNull bool     `json:"target_has_null_term,omitempty"`
}

func savedScopeMatches(room string, q qualification.RecordInput, v plan.View) bool {
	carriers := append(slices.Clone(v.Admits), v.AdmitMerges...)
	carriers = append(carriers, v.Train.Composition.Heads...)
	slices.Sort(carriers)
	carriers = slices.DeleteFunc(slices.Compact(carriers), func(id string) bool { return id == v.Candidate })
	if q.Scope.Operation != v.Operation || q.Scope.CallerWorkspace != room || !slices.Equal(q.Scope.Carriers, carriers) {
		return false
	}
	var scope savedScope
	if json.Unmarshal(q.Scope.Projection, &scope) != nil || len(scope.Workspaces) != 2 ||
		scope.Workspaces[room] != v.CallerTarget || scope.Workspaces["default"] == v.CallerTarget || !state.Hex(scope.Workspaces["default"], 40) {
		return false
	}
	for name, id := range scope.Workspaces {
		if scope.Commits[id].ID != id || !slices.Contains(scope.Commits[id].Workspaces, name) {
			return false
		}
	}
	for _, id := range append(carriers, v.Candidate) {
		if scope.Commits[id].ID != id {
			return false
		}
	}
	bookmark := v.Train.Composition.Bookmark
	local := scope.Bookmarks[bookmark+"\x00"]
	if !slices.Contains(scope.Commits[v.Candidate].Bookmarks, bookmark) ||
		local.Name != bookmark || local.Remote != "" || local.HasNull || len(local.Target) != 1 || local.Target[0] != v.Candidate {
		return false
	}
	for _, remote := range []string{"", "git"} {
		ref := scope.Bookmarks["trunk\x00"+remote]
		if ref.Name != "trunk" || ref.Remote != remote || ref.HasNull || len(ref.Target) != 1 || ref.Target[0] != v.Train.PhysicalBase {
			return false
		}
	}
	return true
}

// Compare declarations already present in detached bytes. Do not follow any
// paths, fetch artifacts or runner leases, or construct an admission handle.
func inspectExecution(row *ExplanationRow, rec *qualification.Record, q qualification.RecordInput, v plan.View, selection plan.CheckSelection) error {
	if !savedScopeMatches("train-"+row.ID, q, v) {
		return errors.New("qualification scope differs from plan operation, room, carriers or physical base")
	}
	policy := v.Profile.Qualification
	if policy == nil || policy.Local {
		return errors.New("saved train has no comparable runner policy")
	}
	node := slices.IndexFunc(policy.Nodes, func(n plan.QualificationNode) bool {
		return n.Name == q.Node.Name && n.IDSHA256 == q.Node.IDSHA256
	})
	if node < 0 || !slices.Contains(policy.Toolchains, plan.QualificationToolchain(q.Toolchain)) ||
		!slices.Contains(policy.JJ, plan.QualificationJJ(q.JJ)) || q.RunnerArgvSHA256 != qualification.ArgvDigest(policy.RunnerArgv) {
		return errors.New("reported node, tools or runner differ from embedded policy")
	}
	needsEnvironment := policy.RequiresEnvironment
	selected := make(map[string]bool, len(selection.Checks))
	for _, check := range selection.Checks {
		selected[check.ID] = true
	}
	for _, set := range v.Profile.CheckSets {
		if set.RequiresEnvironment && slices.ContainsFunc(set.Checks, func(c plan.Check) bool { return selected[c.ID] }) {
			needsEnvironment = true
		}
	}
	if needsEnvironment && (q.EnvironmentSHA256 == nil || !slices.Contains(policy.Nodes[node].EnvironmentSHA256s, *q.EnvironmentSHA256)) {
		return errors.New("required environment missing or different from embedded node policy")
	}
	for _, c := range q.Checks {
		if c.StartedAt != nil && (*c.StartedAt < q.StartedAt || *c.FinishedAt > q.FinishedAt) {
			return errors.New("check outside reported interval")
		}
		if c.OutputBytes > int64(policy.OutputCapBytes) || c.OutputTruncated && c.OutputBytes != int64(policy.OutputCapBytes) {
			return errors.New("reported output length or truncation differs from embedded policy")
		}
	}
	start, a := time.Parse(time.RFC3339, q.StartedAt)
	end, b := time.Parse(time.RFC3339, q.FinishedAt)
	if a != nil || b != nil || end.Before(start) {
		return errors.New("invalid reported interval")
	}
	duration := end.Sub(start).Milliseconds()
	row.ReportedDurationMS = &duration

	if exec := rec.Execution(); exec != nil {

		if needsEnvironment || q.EnvironmentSHA256 != nil {
			return errors.New("native execution metadata conflicts with environment binding")
		}
		path, err := plan.ExecutionPath(v.Profile)
		if err != nil || policy.GreenReuse != plan.GreenReuseExactContentV1 || exec.ExecutionPath != path ||
			exec.OutputCapBytes != policy.OutputCapBytes || !slices.EqualFunc(exec.Checks, selection.Checks, func(a, b plan.RequiredCheck) bool {
			return a.ID == b.ID && a.SHA256 == b.SHA256 && a.Execution == b.Execution && slices.Equal(a.Argv, b.Argv)
		}) {
			return errors.New("execution record differs from embedded reuse policy")
		}
		if slices.ContainsFunc(selection.Checks, func(c plan.RequiredCheck) bool { return c.Execution != "local-static" }) &&
			(len(policy.RunnerArgv) == 0 || exec.RunnerExecutable != policy.RunnerArgv[0]) {
			return errors.New("execution runner differs from embedded policy")
		}
		row.ExecutionMode, row.SourceQualificationSHA256 = exec.Mode, exec.SourceQualificationSHA256
	}
	lane := qualification.UsesLaneUnits(v.Profile, true, selection.Checks)
	laneHit := lane && row.ExecutionMode == "reused"
	if lane != (rec.Schema() == qualification.RecordSchemaV4 || laneHit) {
		return errors.New("qualification schema differs from embedded lane policy")
	}
	if lease := rec.RunnerLease(); lease != nil && (!strings.HasPrefix(lease.LeaseID, q.Bundle.ManifestSHA256+"-") ||
		lease.UnitID != qualification.RunnerUnitID(lease.LeaseID, false)) {
		return errors.New("reported lease differs from the train bundle or unit")
	}
	if rec.Schema() == qualification.RecordSchemaV4 {
		// DecodeRecord has already checked the exact v4 envelope.
		var header struct {
			DeliberateRed bool `json:"deliberate_red"`
		}
		if json.Unmarshal(rec.CanonicalJSON(), &header) != nil {
			return errors.New("invalid lane red metadata")
		}
		row.DeliberateRed = header.DeliberateRed
	}
	return nil
}

func predKey(v *plan.Predecessor) string {
	if v == nil {
		return ""
	}
	return v.QualificationSHA256
}
func sameValue[T comparable](a, b *T) bool { return a == b || a != nil && b != nil && *a == *b }
