package jj

import (
	"context"
	"errors"
	"fmt"
)

var ErrCallerTreeChanged = errors.New("landing caller tree changed")

type CallerTree struct {
	operation string
	root      string
	workspace string
	candidate string
	target    string
}

func (c *CallerTree) Operation() string { return c.operation }
func (c *CallerTree) Workspace() string { return c.workspace }
func (c *CallerTree) Candidate() string { return c.candidate }
func (c *CallerTree) Target() string    { return c.target }

const callerTreeCommitTemplate = `"{\"id\":" ++ json(commit_id) ++ ",\"parents\":" ++ json(parents.map(|p| p.commit_id())) ++ ",\"empty\":" ++ if(empty, "true", "false") ++ ",\"conflict\":" ++ if(conflict, "true", "false") ++ ",\"bookmarks\":" ++ json(local_bookmarks.map(|b| b.name())) ++ ",\"workspaces\":" ++ "[]" ++ "}\n"`

type callerTreeCommit struct {
	ID         string   `json:"id"`
	Parents    []string `json:"parents"`
	Empty      bool     `json:"empty"`
	Conflict   bool     `json:"conflict"`
	Bookmarks  []string `json:"bookmarks"`
	Workspaces []string `json:"workspaces"`
}

func (r Reader) CaptureCallerTree(ctx context.Context, root, operation, workspace, candidate string) (*CallerTree, error) {
	return captureCallerTree(ctx, r, root, operation, workspace, candidate)
}

func captureCallerTree(ctx context.Context, q scopeQuery, root, operation, workspace, candidate string) (*CallerTree, error) {
	if root == "" || !scopeHex(operation, 128) || !scopeName(workspace) || workspace == "default" || !scopeHex(candidate, 40) {
		return nil, fmt.Errorf("%w: invalid caller-tree declaration", ErrScopeEvidence)
	}
	target, err := observeCallerTree(ctx, q, root, operation, workspace, candidate)
	if err != nil {
		return nil, err
	}
	return &CallerTree{operation: operation, root: root, workspace: workspace, candidate: candidate, target: target}, nil
}

func (r Reader) RecheckCallerTree(ctx context.Context, bound *CallerTree, operation string) error {
	if bound == nil || bound.root == "" || !scopeHex(bound.operation, 128) || !scopeHex(operation, 128) || !scopeName(bound.workspace) || bound.workspace == "default" || !scopeHex(bound.candidate, 40) || !scopeHex(bound.target, 40) {
		return fmt.Errorf("%w: no caller-tree capture", ErrScopeEvidence)
	}
	target, err := observeCallerTree(ctx, r, bound.root, operation, bound.workspace, bound.candidate)
	if err != nil {
		return err
	}
	if target != bound.target {
		return fmt.Errorf("%w: workspace target moved", ErrCallerTreeChanged)
	}
	return nil
}

func observeCallerTree(ctx context.Context, q scopeQuery, root, operation, workspace, candidate string) (string, error) {
	query := func(args ...string) ([]byte, error) {
		raw, err := q.Query(ctx, root, operation, args...)
		if err != nil {
			return nil, fmt.Errorf("%w: pinned caller-tree read: %v", ErrScopeEvidence, err)
		}
		return raw, nil
	}

	raw, err := query("workspace", "list", "-T", scopeWorkspacesTemplate)
	if err != nil {
		return "", err
	}
	rooms, err := scopeRows[scopeWorkspace](raw, []string{"name", "target"}, nil)
	if err != nil {
		return "", err
	}
	target := ""
	seen := map[string]bool{}
	for _, room := range rooms {
		if !scopeName(room.Name) || !scopeHex(room.Target, 40) || seen[room.Name] {
			return "", fmt.Errorf("%w: caller workspace row", ErrScopeEvidence)
		}
		seen[room.Name] = true
		if room.Name == workspace {
			target = room.Target
		}
	}
	if target == "" {
		return "", fmt.Errorf("%w: caller workspace unavailable", ErrScopeEvidence)
	}

	raw, err = query("log", "--no-graph", "-r", "commit_id("+target+")", "-T", callerTreeCommitTemplate)
	if err != nil {
		return "", err
	}
	rows, err := scopeRows[callerTreeCommit](raw, []string{"id", "parents", "empty", "conflict", "bookmarks", "workspaces"}, nil)
	if err != nil || len(rows) != 1 {
		return "", fmt.Errorf("%w: caller target row", ErrScopeEvidence)
	}
	row := rows[0]
	row.Workspaces = []string{}
	for _, room := range rooms {
		if room.Target == row.ID {
			row.Workspaces = append(row.Workspaces, room.Name)
		}
	}
	if !scopeHex(row.ID, 40) || row.ID != target || !scopeIDs(row.Parents, 40) || !scopeNames(row.Bookmarks) || !scopeNames(row.Workspaces) {
		return "", fmt.Errorf("%w: caller target shape", ErrScopeEvidence)
	}
	if len(row.Parents) != 1 || row.Parents[0] != candidate || !row.Empty || row.Conflict || len(row.Bookmarks) != 0 || len(row.Workspaces) != 1 || row.Workspaces[0] != workspace {
		return "", fmt.Errorf("%w: caller is not the sole clean empty child of candidate", ErrCallerTreeChanged)
	}

	raw, err = query("diff", "--from", "commit_id("+candidate+")", "--to", "commit_id("+target+")", "--summary")
	if err != nil {
		return "", err
	}
	if len(raw) != 0 {
		return "", fmt.Errorf("%w: caller and candidate repository trees differ", ErrCallerTreeChanged)
	}
	return target, nil
}

