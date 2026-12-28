package jj

import (
	"context"
	"fmt"
	"github.com/prismyard/kukunochi/internal/profile"
	"reflect"
	"sort"
)

// LandingTransition is Contract G's exact operation/pointer stage. It grants
// no admission by itself; consumers must join it to a validated LANDED pair.
type LandingTransition struct {
	Operation     string `json:"operation"`
	LocalTrunk    string `json:"local_trunk"`
	GitTrunk      string `json:"git_trunk"`
	DefaultTarget string `json:"default_target"`
}

func (r Reader) transitionAt(ctx context.Context, root, op string) (LandingTransition, error) {
	return r.transitionAtFor(ctx, root, op, "trunk")
}

func (r Reader) transitionAtFor(ctx context.Context, root, op, primary string) (LandingTransition, error) {
	t := LandingTransition{Operation: op}
	local, remote := `bookmarks(exact:"`+primary+`")`, `remote_bookmarks(exact:"`+primary+`", exact:"git")`
	if primary == "trunk" {
		local, remote = "trunk", "trunk@git"
	}
	for _, item := range []struct {
		rev    string
		target *string
	}{{local, &t.LocalTrunk}, {remote, &t.GitTrunk}, {"default@", &t.DefaultTarget}} {
		raw, err := r.Query(ctx, root, op, "log", "--no-graph", "-r", item.rev, "-T", `commit_id ++ "\n"`)
		if err != nil || len(raw) != 41 || raw[40] != '\n' || !scopeHex(string(raw[:40]), 40) {
			return t, ErrScopeEvidence
		}
		*item.target = string(raw[:40])
	}
	return t, nil
}

func samePointers(a, b LandingTransition) bool {
	return a.LocalTrunk == b.LocalTrunk && a.GitTrunk == b.GitTrunk && a.DefaultTarget == b.DefaultTarget
}

// LandingTransitions derives every pointer-changing operation on the retained
// first-parent qualified..final chain. Reconciled side branches must preserve
// their fork-point pointers at every operation; a merge preserves its chain
// parent's pointers. Missing/truncated history and side-branch stages refuse.
// A caller writing an annex represents unavailable evidence as null.
func (r Reader) LandingTransitions(ctx context.Context, root, qualified, final string) ([]LandingTransition, error) {
	return r.landingTransitions(ctx, root, qualified, final, "trunk", true, false)
}

func (r Reader) LandingTransitionsFor(ctx context.Context, root, qualified, final, primary string) ([]LandingTransition, error) {
	if _, err := profile.ProtectedReference(primary); err != nil {
		return nil, ErrScopeEvidence
	}
	return r.landingTransitions(ctx, root, qualified, final, primary, primary == "trunk", false)
}

// LocalLandingTransitions shares the complete bounded operation proof, but a
// non-projecting pre-effect interval may correctly contain no pointer changes.
func (r Reader) LocalLandingTransitions(ctx context.Context, root, qualified, final, primary string) ([]LandingTransition, error) {
	if _, err := profile.ProtectedReference(primary); err != nil {
		return nil, ErrScopeEvidence
	}
	return r.landingTransitions(ctx, root, qualified, final, primary, primary == "trunk", true)
}

func (r Reader) landingTransitions(ctx context.Context, root, qualified, final, primary string, legacy, allowEmpty bool, protectedOnly ...bool) ([]LandingTransition, error) {
	if !scopeHex(qualified, 128) || !scopeHex(final, 128) {
		return nil, ErrScopeEvidence
	}
	graph, err := scopeHistory(ctx, r, root, final)
	if err != nil {
		return nil, err
	}
	ids, err := landingOperationChain(graph, qualified, final)
	if err != nil {
		return nil, err
	}
	views := map[string]LandingTransition{}
	read := func(op string) (LandingTransition, error) {
		if v, ok := views[op]; ok {
			return v, nil
		}
		var v LandingTransition
		var err error
		if legacy {
			v, err = r.transitionAt(ctx, root, op)
		} else {
			v, err = r.transitionAtFor(ctx, root, op, primary)
		}
		if len(protectedOnly) == 1 && protectedOnly[0] {
			v.DefaultTarget = ""
		}
		if err == nil {
			views[op] = v
		}
		return v, err
	}
	before, err := read(qualified)
	if err != nil {
		return nil, err
	}
	steps := []LandingTransition{}
	for _, id := range ids {
		after, err := read(id)
		if err != nil {
			return nil, err
		}
		if !samePointers(before, after) {
			if len(graph[id].Parents) != 1 {
				return nil, ErrScopeEvidence
			}
			steps = append(steps, after)
			if len(steps) > 8 {
				return nil, ErrScopeEvidence
			}
		}
		before = after
	}
	if err := checkLandingOperationBranches(graph, qualified, ids, func(id, fork string) error {
		view, err := read(id)
		if err != nil {
			return err
		}
		want, err := read(fork)
		if err != nil || !samePointers(view, want) {
			return ErrScopeEvidence
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if len(steps) == 0 && !allowEmpty {
		return nil, ErrScopeEvidence
	}
	return steps, nil
}

// The stage chain is explicit: never choose a different parent to accommodate
// a stage on a side branch. All returned operations follow the capture.
func landingOperationChain(graph map[string]scopeOperation, capture, head string) ([]string, error) {
	ids := []string{}
	for id := head; id != capture; {
		row, ok := graph[id]
		if !ok || len(row.Parents) == 0 || len(ids) >= scopeOperationLimit-1 {
			return nil, ErrScopeEvidence
		}
		ids = append(ids, id)
		id = row.Parents[0]
	}
	for i, j := 0, len(ids)-1; i < j; i, j = i+1, j-1 {
		ids[i], ids[j] = ids[j], ids[i]
	}
	return ids, nil
}

// Every off-chain operation must retain its fork-point view. A side merge may
// join only equal fork-point views; it cannot smuggle a later stage off-chain.
// Graph shape/cycles were already checked by scopeHistory.
func checkLandingOperationBranches(graph map[string]scopeOperation, capture string, chain []string, check func(id, fork string) error) error {
	anchors := map[string]string{capture: capture}
	for _, id := range chain {
		anchors[id] = id
	}
	var visit func(string) (string, error)
	visit = func(id string) (string, error) {
		if anchor, ok := anchors[id]; ok {
			return anchor, nil
		}
		row, ok := graph[id]
		if !ok || len(row.Parents) == 0 {
			return "", ErrScopeEvidence
		}
		anchor, err := visit(row.Parents[0])
		if err != nil {
			return "", err
		}
		for _, parent := range row.Parents[1:] {
			other, err := visit(parent)
			if err != nil {
				return "", err
			}
			if err := check(other, anchor); err != nil {
				return "", err
			}
		}
		if err := check(id, anchor); err != nil {
			return "", err
		}
		anchors[id] = anchor
		return anchor, nil
	}
	for _, id := range chain {
		for _, parent := range graph[id].Parents[1:] {
			if _, err := visit(parent); err != nil {
				return err
			}
		}
	}
	return nil
}

// LocalWorkspaceInterval visits every distinct operation in the retained
// interval, including both endpoints and any merged side histories. Endpoint
// samples alone cannot distinguish continuous membership from removal and
// re-registration. The visitor must not depend on traversal order.
func (r Reader) LocalWorkspaceInterval(ctx context.Context, root, start, end string, inspect func(string, []RegisteredRoom) error) error {
	if inspect == nil || !scopeHex(start, 128) || !scopeHex(end, 128) {
		return ErrScopeEvidence
	}
	graph, err := scopeHistory(ctx, r, root, end)
	if err != nil {
		return err
	}
	chain, err := landingOperationChain(graph, start, end)
	if err != nil {
		return err
	}
	seen := make(map[string]bool)
	visit := func(id string) error {
		if seen[id] {
			return nil
		}
		rooms, err := r.RegisteredRoomsDiagnosed(ctx, root, id)
		if err != nil {
			return err
		}
		seen[id] = true
		return inspect(id, rooms)
	}
	if err := visit(start); err != nil {
		return err
	}
	for _, id := range chain {
		if err := visit(id); err != nil {
			return err
		}
	}
	return checkLandingOperationBranches(graph, start, chain, func(id, _ string) error { return visit(id) })
}

// RecheckLandingScopeAfter admits exactly the ordered, independently validated
// predecessor stages. Every operation view is checked, including unrelated
// operations between stages, so endpoint equality never hides ABA.
func (r Reader) RecheckLandingScopeAfter(ctx context.Context, s *LandingScope, chain [][]LandingTransition) (string, error) {
	return recheckLandingScopeAfter(ctx, r, s, chain)
}

func recheckLandingScopeAfter(ctx context.Context, r scopeQuery, s *LandingScope, chain [][]LandingTransition) (string, error) {
	if s == nil || len(chain) < 1 || len(chain) > 8 {
		return "", ErrScopeEvidence
	}
	op, err := scopeHead(ctx, r, s.root)
	if err != nil {
		return "", err
	}
	graph, err := scopeHistory(ctx, r, s.root, op)
	if err != nil {
		return "", err
	}
	if _, ok := graph[s.operation]; !ok {
		return "", ErrScopeEvidence
	}

	steps := []LandingTransition{}
	seen := map[string]bool{}
	unabsorbed := false
	for _, member := range chain {
		if len(member) < 1 || len(member) > 8 {
			return "", ErrScopeEvidence
		}
		absorbed := 0
		for _, step := range member {
			if !scopeHex(step.Operation, 128) || !scopeHex(step.LocalTrunk, 40) || !scopeHex(step.GitTrunk, 40) || !scopeHex(step.DefaultTarget, 40) || seen[step.Operation] {
				return "", ErrScopeEvidence
			}
			seen[step.Operation] = true
			if s.ancestors[step.Operation] {
				absorbed++
			}
		}
		if absorbed != 0 && absorbed != len(member) {
			return "", fmt.Errorf("%w: capture is inside predecessor transitions", ErrScopeEvidence)
		}
		if absorbed == 0 {
			unabsorbed = true
			steps = append(steps, member...)
		} else if unabsorbed {
			return "", fmt.Errorf("%w: absorbed members are not a chain prefix", ErrScopeEvidence)
		}
	}
	ids, err := landingOperationChain(graph, s.operation, op)
	if err != nil {
		return "", err
	}
	expected := cloneScopeView(s.view)
	missing := map[string]bool{}
	type stageView struct {
		view    scopeView
		missing map[string]bool
	}
	views := map[string]stageView{s.operation: {view: s.view, missing: map[string]bool{}}}
	current := views[s.operation]
	check := func(id string, expected scopeView, missing map[string]bool) error {
		view, err := s.readView(ctx, r, id, nil, missing)
		if err != nil {
			return err
		}
		want := cloneScopeView(expected)
		for commit := range missing {
			if _, ok := view.Commits[commit]; !ok {
				delete(want.Commits, commit)
			}
		}
		if !reflect.DeepEqual(view, want) {
			return fmt.Errorf("%w at operation %s", ErrGovernedRefMoved, id)
		}
		return nil
	}
	stage := 0
	for _, id := range ids {
		if stage < len(steps) && steps[stage].Operation == id {
			if len(graph[id].Parents) != 1 {
				return "", fmt.Errorf("%w: predecessor stage is a merge", ErrScopeEvidence)
			}
			before := LandingTransition{LocalTrunk: expected.Bookmarks[s.primaryName()+"\x00"].Target[0], GitTrunk: expected.Bookmarks[s.primaryName()+"\x00git"].Target[0], DefaultTarget: expected.Workspaces["default"]}
			if samePointers(before, steps[stage]) {
				return "", fmt.Errorf("%w: redundant predecessor step", ErrScopeEvidence)
			}
			oldDefault := expected.Workspaces["default"]
			applyLandingStageFor(&expected, steps[stage], missing, s.primaryName())
			protected := oldDefault == s.candidate || oldDefault == s.view.Workspaces[s.caller] || len(s.view.Commits[oldDefault].Bookmarks) != 0
			for _, carrier := range s.carriers {
				protected = protected || carrier == oldDefault
			}
			for _, workspace := range s.view.Commits[oldDefault].Workspaces {
				protected = protected || workspace != "default"
			}
			if protected {
				delete(missing, oldDefault)
			}
			stage++
			allowed := map[string]bool{}
			for id := range missing {
				allowed[id] = true
			}
			current = stageView{cloneScopeView(expected), allowed}
		}
		if err := check(id, expected, missing); err != nil {
			return "", err
		}
		views[id] = current
	}
	if stage != len(steps) {
		return "", fmt.Errorf("%w: predecessor stages not complete", ErrScopeEvidence)
	}
	if err := checkLandingOperationBranches(graph, s.operation, ids, func(id, fork string) error {
		want := views[fork]
		return check(id, want.view, want.missing)
	}); err != nil {
		return "", err
	}
	if len(ids) == 0 {
		view, err := s.readView(ctx, r, op, nil)
		if err != nil || !reflect.DeepEqual(view, s.view) {
			return "", ErrScopeEvidence
		}
	}
	return op, nil
}

func cloneScopeView(v scopeView) scopeView {
	r := scopeView{Workspaces: map[string]string{}, Commits: map[string]scopeCommit{}, Bookmarks: map[string]scopeBookmark{}}
	for k, x := range v.Workspaces {
		r.Workspaces[k] = x
	}
	for k, x := range v.Commits {
		x.Bookmarks = append([]string{}, x.Bookmarks...)
		x.Workspaces = append([]string{}, x.Workspaces...)
		r.Commits[k] = x
	}
	for k, x := range v.Bookmarks {
		x.Target = append([]string{}, x.Target...)
		if x.TrackingTarget != nil {
			x.TrackingTarget = append([]string{}, x.TrackingTarget...)
		}
		r.Bookmarks[k] = x
	}
	return r
}

func applyLandingStage(v *scopeView, t LandingTransition, missing map[string]bool) {
	applyLandingStageFor(v, t, missing, "trunk")
}

func applyLandingStageFor(v *scopeView, t LandingTransition, missing map[string]bool, primary string) {
	oldDefault := v.Workspaces["default"]
	v.Workspaces["default"] = t.DefaultTarget
	if oldDefault != t.DefaultTarget {
		missing[oldDefault] = true
	}
	for _, remote := range []string{"", "git"} {
		key := primary + "\x00" + remote
		b := v.Bookmarks[key]
		target := t.LocalTrunk
		if remote == "git" {
			target = t.GitTrunk
		}
		b.Target = []string{target}
		b.TargetHasNullTerm = false
		if b.TrackingTarget != nil {
			b.TrackingTarget = []string{t.LocalTrunk}
			b.TrackingTargetHasNullTerm = false
		}
		v.Bookmarks[key] = b
	}
	for id, c := range v.Commits {
		c.Bookmarks = replaceMembership(c.Bookmarks, primary, id == t.LocalTrunk)
		c.Workspaces = replaceMembership(c.Workspaces, "default", id == t.DefaultTarget)
		v.Commits[id] = c
	}
}
func replaceMembership(values []string, name string, present bool) []string {
	result := []string{}
	for _, v := range values {
		if v != name {
			result = append(result, v)
		}
	}
	if present {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}

// ProtectedTransitions reads the same complete operation proof while allowing
// everyday workspace-target changes. Only the protected JJ/Git pair matters.
func (r Reader) ProtectedTransitions(ctx context.Context, root, from, to, primary string) ([]LandingTransition, error) {
	if _, err := profile.ProtectedReference(primary); err != nil {
		return nil, ErrScopeEvidence
	}
	return r.landingTransitions(ctx, root, from, to, primary, primary == "trunk", true, true)
}

// LocalMoveEdge proves a single move at its actual parent, and no later
// movement through the retained sample. Never choose among multiple parents.
func (r Reader) LocalMoveEdge(ctx context.Context, root, primary, start, end, expected, candidate, defaultTarget string) (string, string, error) {
	steps, err := r.LocalLandingTransitions(ctx, root, start, end, primary)
	if err != nil {
		return "", "", err
	}
	if len(steps) != 1 || steps[0].LocalTrunk != candidate || steps[0].GitTrunk != candidate || steps[0].DefaultTarget != defaultTarget {
		return "", "", ErrScopeEvidence
	}
	move := steps[0].Operation
	graph, err := scopeHistory(ctx, r, root, move)
	if err != nil {
		return "", "", err
	}
	edge := graph[move]
	if len(edge.Parents) != 1 {
		return "", "", ErrScopeEvidence
	}
	parent := edge.Parents[0]
	prev, err := r.transitionAtFor(ctx, root, parent, primary)
	if err != nil || prev.LocalTrunk != expected || prev.GitTrunk != expected || prev.DefaultTarget != defaultTarget {
		return "", "", ErrScopeEvidence
	}
	return parent, move, nil
}
