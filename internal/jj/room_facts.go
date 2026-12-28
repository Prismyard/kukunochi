package jj

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/prismyard/kukunochi/internal/state"
)

// These observations use the retained 0.45.1 public interface. Debug output is
// deliberately closed to the resolved-tree grammar; unfamiliar state is held.
type RoomWorkingCopyFacts struct {
	Tree, Operation string
	Patterns        []string
	Raw             []byte
}

var roomTreePattern = regexp.MustCompile(`(?m)^Current tree: MergedTree \{ tree_ids: Resolved\(TreeId\("([0-9a-f]{40})"\)\)`)
var roomOperationPattern = regexp.MustCompile(`(?m)^Current operation: OperationId\("([0-9a-f]{128})"\)`)

func (r Reader) roomRead(ctx context.Context, root, op string, args ...string) ([]byte, error) {
	if !state.Hex(op, 128) {
		return nil, errors.New("full room operation required")
	}
	raw, diagnostics, err := r.QueryWithDiagnostics(ctx, root, op, args...)
	if err != nil {
		return nil, err
	}
	if len(diagnostics) != 0 {
		return nil, &QueryFailure{Stderr: diagnostics, Err: errors.New("room read diagnostics")}
	}
	return raw, nil
}
func (r Reader) RoomWorkingCopy(ctx context.Context, root, op string) (RoomWorkingCopyFacts, error) {
	facts := RoomWorkingCopyFacts{}
	raw, err := r.roomRead(ctx, root, op, "debug", "working-copy")
	facts.Raw = raw
	if err != nil {
		return facts, err
	}
	trees, ops := roomTreePattern.FindAllSubmatch(raw, -1), roomOperationPattern.FindAllSubmatch(raw, -1)
	if len(trees) != 1 || len(ops) != 1 {
		return facts, fmt.Errorf("unrecognized recorded working-copy state: %q", raw)
	}
	facts.Tree, facts.Operation = string(trees[0][1]), string(ops[0][1])
	raw, err = r.roomRead(ctx, root, op, "sparse", "list")
	if err != nil {
		return facts, err
	}
	facts.Patterns = []string{}
	if len(raw) > 0 {
		if !bytes.HasSuffix(raw, []byte{'\n'}) {
			return facts, errors.New("unterminated sparse rows")
		}
		for _, line := range strings.Split(string(raw[:len(raw)-1]), "\n") {
			if line == "" || strings.ContainsAny(line, "\x00\r") {
				return facts, errors.New("malformed sparse row")
			}
			facts.Patterns = append(facts.Patterns, line)
		}
	}
	return facts, nil
}

type RoomCommitFacts struct {
	Commit     string   `json:"commit"`
	Parents    []string `json:"parents"`
	Empty      bool     `json:"empty"`
	Conflict   bool     `json:"conflict"`
	Bookmarks  []string `json:"bookmarks"`
	Workspaces []string `json:"workspaces"`
}

func (r Reader) RoomCurrent(ctx context.Context, root, op string) (RoomCommitFacts, error) {
	var result RoomCommitFacts
	raw, err := r.roomRead(ctx, root, op, "log", "--no-graph", "-r", "@", "-T", `"{\"commit\":" ++ json(commit_id) ++ ",\"parents\":" ++ json(parents.map(|p| p.commit_id())) ++ ",\"empty\":" ++ json(empty) ++ ",\"conflict\":" ++ json(conflict) ++ ",\"bookmarks\":" ++ json(local_bookmarks.map(|b| b.name())) ++ ",\"workspaces\":" ++ "[]" ++ "}\n"`)
	if err != nil {
		return result, err
	}
	if err = state.Decode(raw, &result); err != nil {
		return result, err
	}
	if !state.Hex(result.Commit, 40) || result.Workspaces == nil || result.Parents == nil || result.Bookmarks == nil {
		return result, errors.New("unbound physical working-copy fact")
	}
	result.Workspaces, err = r.WorkspacesForCommit(ctx, root, op, result.Commit)
	return result, err
}

func (r Reader) RoomCommit(ctx context.Context, root, op, id string) (RoomCommitFacts, error) {
	var result RoomCommitFacts
	if !state.Hex(id, 40) {
		return result, errors.New("full room commit required")
	}
	raw, err := r.roomRead(ctx, root, op, "log", "--no-graph", "-r", "commit_id("+id+")", "-T", `"{\"commit\":" ++ json(commit_id) ++ ",\"parents\":" ++ json(parents.map(|p| p.commit_id())) ++ ",\"empty\":" ++ json(empty) ++ ",\"conflict\":" ++ json(conflict) ++ ",\"bookmarks\":" ++ json(local_bookmarks.map(|b| b.name())) ++ ",\"workspaces\":" ++ "[]" ++ "}\n"`)
	if err != nil {
		return result, err
	}
	if err = state.Decode(raw, &result); err != nil {
		return result, err
	}
	if result.Commit != id || result.Parents == nil || result.Bookmarks == nil || result.Workspaces == nil {
		return result, errors.New("unbound commit fact")
	}
	for _, p := range result.Parents {
		if !state.Hex(p, 40) {
			return result, errors.New("invalid parent id")
		}
	}
	result.Workspaces, err = r.WorkspacesForCommit(ctx, root, op, result.Commit)
	return result, err
}
func (r Reader) RoomBookmark(ctx context.Context, root, op, name string) (string, error) {
	if name != "trunk" && !strings.HasPrefix(name, "candidate/") {
		return "", errors.New("unsupported room bookmark")
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/._-", c)) {
			return "", errors.New("unsafe bookmark name")
		}
	}
	raw, err := r.roomRead(ctx, root, op, "bookmark", "list", "exact:"+name, "-T", `"{\"name\":" ++ json(name) ++ ",\"remote\":" ++ if(remote, json(remote), "null") ++ ",\"present\":" ++ json(present) ++ ",\"conflict\":" ++ json(conflict) ++ ",\"normal_target\":" ++ if(normal_target, json(normal_target.commit_id()), "null") ++ ",\"removed_targets\":" ++ json(removed_targets.map(|c| c.commit_id())) ++ ",\"added_targets\":" ++ json(added_targets.map(|c| c.commit_id())) ++ "}\n"`)
	if err != nil {
		return "", err
	}
	var local *roomBookmarkState
	for _, line := range bytes.Split(bytes.TrimSuffix(raw, []byte{'\n'}), []byte{'\n'}) {
		var row roomBookmarkState
		if err = state.Decode(line, &row); err != nil {
			return "", err
		}
		if row.Name != name {
			return "", errors.New("bookmark name substituted")
		}
		if row.Remote != nil {
			continue
		}
		if local != nil {
			return "", errors.New("duplicate local bookmark")
		}
		copy := row
		local = &copy
	}
	if local == nil || !local.Present || local.Conflict || local.Normal == nil || !state.Hex(*local.Normal, 40) || local.Removed == nil || len(local.Removed) != 0 || len(local.Added) != 1 || local.Added[0] != *local.Normal {
		return "", errors.New("local bookmark absent, conflicted or not exactly normal")
	}
	return *local.Normal, nil
}

type roomBookmarkState struct {
	Name     string   `json:"name"`
	Remote   *string  `json:"remote"`
	Present  bool     `json:"present"`
	Conflict bool     `json:"conflict"`
	Normal   *string  `json:"normal_target"`
	Removed  []string `json:"removed_targets"`
	Added    []string `json:"added_targets"`
}

type RoomNode struct {
	Commit  string   `json:"commit"`
	Parents []string `json:"parents"`
}

// RoomAncestry captures the bounded operation-pinned DAG in ONE child query,
// retaining all real parent edges before reconstructing a selected proof path.
func (r Reader) RoomAncestry(ctx context.Context, root, op, descendant, ancestor string, limit int) ([]RoomNode, error) {
	if !state.Hex(descendant, 40) || !state.Hex(ancestor, 40) || limit < 1 || limit > 1024 {
		return nil, errors.New("invalid DAG proof bound/endpoint")
	}
	raw, err := r.roomRead(ctx, root, op, "log", "--no-graph", "-n", strconv.Itoa(limit+1), "-r", "commit_id("+ancestor+")::commit_id("+descendant+")", "-T", `"{\"commit\":" ++ json(commit_id) ++ ",\"parents\":" ++ json(parents.map(|p| p.commit_id())) ++ "}\n"`)
	if err != nil {
		return nil, err
	}
	lines := bytes.Split(bytes.TrimSuffix(raw, []byte{'\n'}), []byte{'\n'})
	if len(lines) > limit {
		return nil, errors.New("DAG proof bound exhausted")
	}
	nodes := map[string]RoomNode{}
	for _, line := range lines {
		var node RoomNode
		if err = state.Decode(line, &node); err != nil {
			return nil, err
		}
		if !state.Hex(node.Commit, 40) || node.Parents == nil || len(node.Parents) > 1024 {
			return nil, errors.New("invalid DAG row")
		}
		if _, exists := nodes[node.Commit]; exists {
			return nil, errors.New("duplicate DAG commit")
		}
		seen := map[string]bool{}
		for _, p := range node.Parents {
			if !state.Hex(p, 40) || seen[p] || p == node.Commit {
				return nil, errors.New("invalid DAG edge")
			}
			seen[p] = true
		}
		nodes[node.Commit] = node
	}
	if _, ok := nodes[descendant]; !ok {
		return nil, errors.New("DAG descendant unavailable")
	}
	if _, ok := nodes[ancestor]; !ok {
		return nil, errors.New("DAG ancestor unavailable/unrelated")
	}
	queue := []string{descendant}
	from := map[string]string{descendant: ""}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		if current == ancestor {
			path := []RoomNode{}
			for at := ancestor; at != ""; at = from[at] {
				path = append(path, nodes[at])
			}
			for i, j := 0, len(path)-1; i < j; i, j = i+1, j-1 {
				path[i], path[j] = path[j], path[i]
			}
			return path, nil
		}
		for _, p := range nodes[current].Parents {
			if _, inside := nodes[p]; !inside {
				continue
			}
			if _, seen := from[p]; seen {
				continue
			}
			from[p] = current
			queue = append(queue, p)
		}
	}
	return nil, errors.New("DAG proof path unavailable")
}
