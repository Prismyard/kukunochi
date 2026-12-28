package kukunext

import (
	"fmt"
	"path"
	"slices"
	"strings"
)

// StackReport describes supplied observations only. Affected is reachability
// through parents and prerequisites. File contacts never create order edges.
type StackReport struct {
	Window          *QueueWindow    `json:"window,omitempty"`
	Schema          string          `json:"schema"`
	SnapshotSHA256  string          `json:"snapshot_sha256"`
	BeforeSHA256    string          `json:"before_sha256,omitempty"`
	Movements       []StackMovement `json:"movements,omitempty"`
	Authority       bool            `json:"authority"`
	Base            string          `json:"base"`
	Operation       string          `json:"operation"`
	ProfileSHA256   string          `json:"profile_sha256"`
	ToolchainSHA256 string          `json:"toolchain_sha256"`
	Pairs           []StackPair     `json:"pairs"`
	Nodes           []StackNode     `json:"nodes"`
	Cycles          [][]string      `json:"cycles,omitempty"`
	OutOfOrder      []StackLink     `json:"out_of_order,omitempty"`
	Collisions      []StackContact  `json:"collisions,omitempty"`
	Disjoint        []StackContact  `json:"disjoint,omitempty"`
	Contacts        StackTotals     `json:"contact_totals"`
	Omitted         int             `json:"omitted_contacts,omitempty"`
	Limits          string          `json:"limits"`
}

// StackPair separates the path evidence available to this preview from
// semantic compatibility, which would require evidence outside a snapshot.
// Every pair is retained even if individual path details are truncated.
type StackPair struct {
	Left                  string      `json:"left"`
	Right                 string      `json:"right"`
	PathEvidence          string      `json:"path_evidence"`
	Contacts              StackTotals `json:"contact_totals"`
	SemanticCompatibility string      `json:"semantic_compatibility"`
}

// Totals include every contact, even after per-kind display limits.
type StackTotals struct {
	Overlap   int `json:"overlap"`
	Uncertain int `json:"uncertain"`
	Disjoint  int `json:"disjoint"`
}

type StackNode struct {
	QueueStates         []string `json:"queue_states,omitempty"`
	QueueSequence       int      `json:"queue_sequence,omitempty"`
	ExecutionSHA256     string   `json:"execution_sha256,omitempty"`
	ID                  string   `json:"id"`
	Head                string   `json:"head"`
	Tree                string   `json:"tree"`
	State               string   `json:"state"`
	HistorySHA256       string   `json:"history_sha256,omitempty"`
	Revision            int      `json:"revision"`
	PlanSHA256          string   `json:"plan_sha256"`
	QualificationSHA256 string   `json:"qualification_sha256,omitempty"`
	RequirementsSHA256  string   `json:"requirements_sha256,omitempty"`
	Parents             []string `json:"parents,omitempty"`
	DependsOn           []string `json:"depends_on,omitempty"`
	Descendants         []string `json:"descendants,omitempty"`
	Dependents          []string `json:"dependents,omitempty"`
	Affected            []string `json:"affected,omitempty"`
	ChangesSHA256       string   `json:"changes_sha256,omitempty"`
	CrossCutting        []string `json:"cross_cutting,omitempty"`
}

type StackLink struct {
	Item   string `json:"item"`
	Kind   string `json:"kind"`
	Target string `json:"target"`
}

type StackContact struct {
	Left      string `json:"left"`
	Right     string `json:"right"`
	Path      string `json:"path"`
	OtherPath string `json:"other_path,omitempty"`
	Kind      string `json:"kind"`
	Reason    string `json:"reason"`
}

type stackFiles struct {
	paths  []string
	byPath map[string][]Change
}

// Stack consumes queue order without sorting any caller-owned slice. Unknown
// parents are rejected by snapshot validation before computing reachability.
func Stack(s Snapshot) (StackReport, error) {
	if err := s.Validate(); err != nil {
		return StackReport{}, fmt.Errorf("stack: %w", err)
	}
	n := len(s.Items)
	r := StackReport{
		Window: s.Window.copy(), Pairs: make([]StackPair, 0, n*(n-1)/2),
		Schema: "kuku.next.stack.v1", SnapshotSHA256: s.Digest(), Base: s.Base, Operation: s.Operation,
		ProfileSHA256: s.ProfileSHA256, ToolchainSHA256: s.ToolchainSHA256,
		Limits: "Compare operation IDs even if the base was restored. Ranges assume common coordinates. Disjoint paths or hunks can still conflict semantically. Missing change lists are unknown.",
	}
	index := make(map[string]int, n)
	files := make([]stackFiles, n)
	for i, item := range s.Items {
		index[item.ID] = i
		node := StackNode{
			ID: item.ID, State: item.State, Head: item.Head, Tree: item.Tree, Revision: item.Revision, HistorySHA256: item.HistorySHA256,
			PlanSHA256: item.PlanSHA256, QualificationSHA256: item.QualificationSHA256,
			Parents: slices.Clone(item.Parents), DependsOn: slices.Clone(item.DependsOn)}
		node.QueueSequence = item.QueueSequence
		node.QueueStates = slices.Clone(item.QueueStates)
		if item.ExecutionMode != "" || item.ReportedDurationMS != nil || item.DeliberateRed {

			node.ExecutionSHA256 = fingerprint(struct {
				Mode          string
				Source        string
				DurationMS    *int64
				DeliberateRed bool
			}{item.ExecutionMode, item.SourceQualificationSHA256, item.ReportedDurationMS, item.DeliberateRed})
		}
		if len(item.Requirements) > 0 {
			node.RequirementsSHA256 = fingerprint(item.Requirements)
		}

		slices.Sort(node.DependsOn)
		files[i] = stackIndexChanges(item.Changes, &node)
		r.Nodes = append(r.Nodes, node)
	}
	r.linkStack(index)
	for i := range files {
		for j := i + 1; j < n; j++ {
			r.compareStackFiles(i, j, files[i], files[j])
		}
	}
	return r, nil
}

func (r *StackReport) linkStack(index map[string]int) {

	n := len(r.Nodes)
	// Each bit represents an independent transitive relation. Every edge
	// contributes to impact. Only a path made entirely of parent links
	// proves descent, and only a chain of declared requirements proves
	// transitive dependency. A mixed path carries only the impact bit.
	const (
		impact uint8 = 1 << iota
		ancestry
		requirement
	)
	reach := make([][]uint8, n)
	for i := range reach {
		reach[i] = make([]uint8, n)
	}
	for i, node := range r.Nodes {
		add := func(kind string, relation uint8, ids []string) {
			for _, id := range ids {
				link := StackLink{Item: node.ID, Kind: kind, Target: id}
				j := index[id]
				reach[j][i] |= impact | relation
				if j > i {
					r.OutOfOrder = append(r.OutOfOrder, link)
				}
			}
		}
		add("parent", ancestry, node.Parents)
		add("requires", requirement, node.DependsOn)
	}
	for k := range reach {
		for i := range reach {
			if reach[i][k] == 0 {
				continue
			}
			for j := range reach {
				reach[i][j] |= reach[i][k] & reach[k][j]
			}
		}
	}
	grouped := make([]bool, n)
	for i, row := range reach {
		begin := !grouped[i]
		var cycle []string
		for j, seen := range row {
			if seen&impact == 0 {
				continue
			}
			if i != j {
				id := r.Nodes[j].ID
				r.Nodes[i].Affected = append(r.Nodes[i].Affected, id)
				if seen&ancestry != 0 {
					r.Nodes[i].Descendants = append(r.Nodes[i].Descendants, id)
				}
				if seen&requirement != 0 {
					r.Nodes[i].Dependents = append(r.Nodes[i].Dependents, id)
				}
			}
			if begin && reach[j][i]&impact != 0 {
				cycle = append(cycle, r.Nodes[j].ID)
				grouped[j] = true
			}
		}
		if len(cycle) > 0 {
			r.Cycles = append(r.Cycles, cycle)
		}
	}
}

func stackIndexChanges(changes []Change, node *StackNode) stackFiles {
	f := stackFiles{byPath: map[string][]Change{}}
	if len(changes) == 0 {
		return f
	}
	ordered := slices.Clone(changes)
	slices.SortFunc(ordered, func(a, b Change) int {
		if a.Path != b.Path {
			return strings.Compare(a.Path, b.Path)
		}

		if a.Start != b.Start {
			return a.Start - b.Start
		}
		if a.End != b.End {
			return a.End - b.End
		}
		if a.Kind != b.Kind {
			return strings.Compare(a.Kind, b.Kind)
		}
		return strings.Compare(a.From, b.From)
	})
	for _, c := range ordered {
		f.byPath[c.Path] = append(f.byPath[c.Path], c)
		if c.Kind == "rename" {
			f.byPath[c.From] = append(f.byPath[c.From], c)
		}
	}
	node.ChangesSHA256 = fingerprint(ordered)
	for p := range f.byPath {
		f.paths = append(f.paths, p)
	}
	slices.Sort(f.paths)
	for _, p := range f.paths {

		switch path.Base(p) {
		case "kuku.toml", "go.mod", "go.sum", "go.work", "go.work.sum", "SOURCE_MANIFEST.json":
			node.CrossCutting = append(node.CrossCutting, p)
		default:
			if strings.HasSuffix("/"+p, "/.kuku/policy.json") || strings.Contains("/"+p, "/cmd/kuku-release/") || strings.HasPrefix(p, ".github/workflows/") {
				node.CrossCutting = append(node.CrossCutting, p)
			}
		}
	}
	return f
}

// Use one contact per path pair, even when an item has many edits to the same
// file. Only call hunks disjoint when every pair has known, separate ranges.
func stackRanges(left, right []Change) (kind, reason string) {
	var whole []string
	unknown := false
	for _, group := range [][]Change{left, right} {
		for _, c := range group {
			if c.Kind != "edit" {
				if !slices.Contains(whole, c.Kind) {
					whole = append(whole, c.Kind)
				}
			} else if c.Start == 0 {
				unknown = true
			}
		}
	}

	for _, a := range left {
		if a.Kind != "edit" || a.Start == 0 {
			continue
		}
		for _, b := range right {
			if b.Kind == "edit" && b.Start != 0 && a.Start <= b.End && b.Start <= a.End {
				evidence := fmt.Sprintf("inclusive lines %d-%d and %d-%d", a.Start, a.End, b.Start, b.End)
				if unknown || len(whole) > 0 {
					evidence += " with other uncertain changes"
				}
				return "OVERLAP", evidence
			}
		}
	}
	if len(whole) > 0 {
		return "UNCERTAIN", "whole path affected by " + strings.Join(whole, " and ")
	}
	if unknown {
		return "UNCERTAIN", "unknown line range"
	}
	return "DISJOINT", "separate supplied line ranges"
}

// Compare at a component boundary without allocating a suffix for every
// pair of paths in a dense snapshot.
func stackBelow(child, parent string) bool {
	return len(child) > len(parent) && child[len(parent)] == '/' && strings.HasPrefix(child, parent)
}

func (r *StackReport) compareStackFiles(i, j int, left, right stackFiles) {
	// The wire format admits at most 512 changes. Independent caps prevent
	// many disjoint contacts from concealing the first actual warning.
	const limit = 2048
	pair := StackPair{Left: r.Nodes[i].ID, Right: r.Nodes[j].ID, PathEvidence: "NO_SHARED_PATH", SemanticCompatibility: "UNKNOWN"}
	if len(left.paths) == 0 || len(right.paths) == 0 {
		pair.PathEvidence = "MISSING_CHANGES"
	}
	for _, a := range left.paths {
		for _, b := range right.paths {
			c := StackContact{Left: r.Nodes[i].ID, Right: r.Nodes[j].ID, Path: a}
			switch {
			case a == b:
				c.Kind, c.Reason = stackRanges(left.byPath[a], right.byPath[b])
			case stackBelow(a, b) || stackBelow(b, a):
				c.OtherPath = b
				c.Kind, c.Reason = "UNCERTAIN", "file and descendant path"
			default:
				continue
			}
			pair.PathEvidence = "CONTACT"
			list, total, local := &r.Collisions, &r.Contacts.Uncertain, &pair.Contacts.Uncertain
			switch c.Kind {
			case "DISJOINT":
				list, total, local = &r.Disjoint, &r.Contacts.Disjoint, &pair.Contacts.Disjoint
			case "OVERLAP":
				total, local = &r.Contacts.Overlap, &pair.Contacts.Overlap
			}
			*local++
			*total++
			if *total <= limit {
				*list = append(*list, c)
			} else {
				r.Omitted++
			}
		}
	}
	r.Pairs = append(r.Pairs, pair)
}

// StackMovement records why a stack input differs from an earlier observation.
// An empty ID denotes a changed snapshot basis, affecting every current node.
type StackMovement struct {
	ID       string   `json:"id,omitempty"`
	Fields   []string `json:"fields"`
	Affected []string `json:"affected,omitempty"`
}

// ComparedWith binds a preview to its earlier observation for JSON and text.
func (r StackReport) ComparedWith(before StackReport) StackReport {
	r.BeforeSHA256 = before.SnapshotSHA256
	r.Movements = r.MovementsSince(before)
	return r
}

// MovementsSince compares stack and evidence inputs. Elapsed cost is not a
// movement. Intermediate operations cannot be reconstructed from endpoint IDs.
func (r StackReport) MovementsSince(before StackReport) []StackMovement {
	var moves []StackMovement
	var basis []string
	if !sameWindow(r.Window, before.Window) {
		basis = append(basis, "window")
	}
	if r.Base != before.Base {
		basis = append(basis, "base")
	}
	if r.Operation != before.Operation {
		basis = append(basis, "operation")
	}
	if r.ProfileSHA256 != before.ProfileSHA256 {
		basis = append(basis, "profile")
	}
	if r.ToolchainSHA256 != before.ToolchainSHA256 {
		basis = append(basis, "toolchain")
	}
	old := map[string]int{}
	for i, n := range before.Nodes {
		old[n.ID] = i
	}
	if len(basis) > 0 {
		all := make([]string, 0, len(r.Nodes))
		for _, n := range r.Nodes {
			all = append(all, n.ID)
		}
		moves = append(moves, StackMovement{Fields: basis, Affected: all})
	}
	for i, n := range r.Nodes {
		j, ok := old[n.ID]
		if !ok {
			moves = append(moves, StackMovement{ID: n.ID, Fields: []string{"added"}, Affected: slices.Clone(n.Affected)})
			continue
		}
		delete(old, n.ID)
		prev := before.Nodes[j]
		var fields []string
		if i != j {
			fields = append(fields, "position")
		}
		if n.QueueSequence != prev.QueueSequence {
			fields = append(fields, "queue_sequence")
		}
		if !slices.Equal(n.QueueStates, prev.QueueStates) {
			fields = append(fields, "queue_states")
		}
		if n.ExecutionSHA256 != prev.ExecutionSHA256 {
			fields = append(fields, "execution")
		}
		if n.Head != prev.Head {
			fields = append(fields, "head")
		}
		if n.Tree != prev.Tree {
			fields = append(fields, "tree")
		}
		if n.HistorySHA256 != prev.HistorySHA256 {
			fields = append(fields, "history")
		}
		if n.Revision != prev.Revision {
			fields = append(fields, "revision")
		}
		if n.PlanSHA256 != prev.PlanSHA256 {
			fields = append(fields, "plan")
		}
		if n.State != prev.State {
			fields = append(fields, "state")
		}
		if n.QualificationSHA256 != prev.QualificationSHA256 {
			fields = append(fields, "qualification")
		}
		if n.RequirementsSHA256 != prev.RequirementsSHA256 {
			fields = append(fields, "requirements")
		}
		if !slices.Equal(n.Parents, prev.Parents) {
			fields = append(fields, "parents")
		}
		if !slices.Equal(n.DependsOn, prev.DependsOn) {
			fields = append(fields, "depends_on")
		}
		if n.ChangesSHA256 != prev.ChangesSHA256 {
			fields = append(fields, "changes")
		}
		if len(fields) == 0 {
			continue
		}
		affected := slices.Clone(n.Affected)
		for _, id := range prev.Affected {
			if !slices.Contains(affected, id) {
				affected = append(affected, id)
			}
		}
		moves = append(moves, StackMovement{ID: n.ID, Fields: fields, Affected: affected})
	}
	for _, n := range before.Nodes {
		if _, ok := old[n.ID]; ok {
			moves = append(moves, StackMovement{ID: n.ID, Fields: []string{"removed"}, Affected: slices.Clone(n.Affected)})
		}
	}
	return moves
}

func (r StackReport) Text() string {
	var b strings.Builder
	b.WriteString(r.Window.describe())
	fmt.Fprintf(&b, "Stack preview (advisory only)\nbase %s\noperation %s\nsnapshot %s\n", r.Base, r.Operation, r.SnapshotSHA256)
	if r.BeforeSHA256 != "" {
		fmt.Fprintf(&b, "compared with %s\n", r.BeforeSHA256)
		if len(r.Movements) == 0 {
			b.WriteString("No stack input movement observed.\n")
		}
	}
	for _, m := range r.Movements {
		name := m.ID
		if name == "" {
			name = "snapshot basis"
		}
		fmt.Fprintf(&b, "changed %s [%s]", name, strings.Join(m.Fields, ", "))
		if len(m.Affected) > 0 {
			fmt.Fprintf(&b, " affects %s", strings.Join(m.Affected, ", "))
		}
		b.WriteByte('\n')
	}
	for _, n := range r.Nodes {
		fmt.Fprintf(&b, "%s [%s] revision %d head %s tree %s\n", n.ID, n.State, n.Revision, n.Head, n.Tree)
		if len(n.Parents) > 0 {
			fmt.Fprintf(&b, "  observed parents %s\n", strings.Join(n.Parents, ", "))
		}
		if len(n.DependsOn) > 0 {
			fmt.Fprintf(&b, "  requires %s\n", strings.Join(n.DependsOn, ", "))
		}
		if len(n.Descendants) > 0 {
			fmt.Fprintf(&b, "  observed descendants %s\n", strings.Join(n.Descendants, ", "))
		}
		if len(n.Dependents) > 0 {
			fmt.Fprintf(&b, "  required by %s\n", strings.Join(n.Dependents, ", "))
		}
		if len(n.Affected) > 0 {
			fmt.Fprintf(&b, "  affected if moved %s\n", strings.Join(n.Affected, ", "))
		}
		if n.ChangesSHA256 == "" {
			b.WriteString("  changes unknown\n")
		}
		for _, p := range n.CrossCutting {
			fmt.Fprintf(&b, "  UNCERTAIN cross-cutting input %q may affect other items\n", p)
		}
	}
	for _, cycle := range r.Cycles {
		fmt.Fprintf(&b, "cycle members %s\n", strings.Join(cycle, ", "))
	}
	for _, l := range r.OutOfOrder {
		fmt.Fprintf(&b, "out of order %s %s %s\n", l.Item, l.Kind, l.Target)
	}

	quiet, missing := 0, 0
	for _, pair := range r.Pairs {
		switch pair.PathEvidence {
		case "NO_SHARED_PATH":
			quiet++
		case "MISSING_CHANGES":
			missing++
		default:
			continue
		}
		if quiet+missing <= 8 {
			fmt.Fprintf(&b, "UNKNOWN semantic compatibility %s / %s (%s)\n", pair.Left, pair.Right, pair.PathEvidence)
		}
	}
	if len(r.Pairs) > 0 {
		fmt.Fprintf(&b, "Semantic compatibility UNKNOWN for all %d pairs · %d without shared paths · %d missing changes\n", len(r.Pairs), quiet, missing)
		if quiet+missing > 8 {
			b.WriteString("Showing the first 8 pairs without contact details. See --json for all pairs.\n")
		}
	}
	for _, list := range [][]StackContact{r.Collisions, r.Disjoint} {
		for _, c := range list {
			fmt.Fprintf(&b, "%s %s / %s %q", c.Kind, c.Left, c.Right, c.Path)
			if c.OtherPath != "" {
				fmt.Fprintf(&b, " / %q", c.OtherPath)
			}
			fmt.Fprintf(&b, " (%s)\n", c.Reason)
		}
	}
	fmt.Fprintf(&b, "Contacts · %d overlap · %d uncertain · %d disjoint\n", r.Contacts.Overlap, r.Contacts.Uncertain, r.Contacts.Disjoint)
	if r.Omitted != 0 {
		fmt.Fprintf(&b, "INCOMPLETE %d path contacts omitted\n", r.Omitted)
	}
	b.WriteString(r.Limits)
	b.WriteByte('\n')
	return b.String()
}
