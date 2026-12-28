package jj

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/state"
)

type RegisteredRoom struct {
	Name     string   `json:"name"`
	Root     *string  `json:"root"`
	Target   string   `json:"target_commit"`
	Parents  []string `json:"parents"`
	Empty    bool     `json:"empty"`
	Conflict bool     `json:"conflict"`
}

const RegisteredRoomsTemplate = `"{\"name\":" ++ json(name) ++ ",\"root\":" ++ if(root, json(root.absolute()), "null") ++ ",\"target_commit\":" ++ json(target.commit_id()) ++ ",\"parents\":" ++ json(target.parents().map(|p| p.commit_id())) ++ ",\"empty\":" ++ json(target.empty()) ++ ",\"conflict\":" ++ json(target.conflict()) ++ "}\n"`

func (r Reader) RegisteredRooms(ctx context.Context, root, op string) ([]RegisteredRoom, error) {
	raw, diagnostic, e := r.QueryWithDiagnostics(ctx, root, op, "workspace", "list", "-T", RegisteredRoomsTemplate)
	if e != nil {
		return nil, e
	}
	if len(diagnostic) != 0 {
		return nil, errors.New("workspace read emitted diagnostics")
	}
	return decodeRegisteredRooms(raw)
}

// RegisteredRoomsDiagnosed is RegisteredRooms for callers that show the child's
// own stderr in their refusal. The accepted inputs and results are identical.
func (r Reader) RegisteredRoomsDiagnosed(ctx context.Context, root, op string) ([]RegisteredRoom, error) {
	raw, diagnostic, e := r.QueryWithDiagnostics(ctx, root, op, "workspace", "list", "-T", RegisteredRoomsTemplate)
	if e != nil {
		return nil, e
	}
	if len(diagnostic) != 0 {
		return nil, &ReadDiagnostics{Message: "workspace read emitted diagnostics", Stderr: diagnostic}
	}
	return decodeRegisteredRooms(raw)
}

func decodeRegisteredRooms(raw []byte) ([]RegisteredRoom, error) {
	rows := []RegisteredRoom{}
	names := map[string]bool{}
	roots := map[string]bool{}
	for _, line := range bytes.Split(bytes.TrimSuffix(raw, []byte{'\n'}), []byte{'\n'}) {
		var row RegisteredRoom
		if e := state.Decode(line, &row); e != nil {
			return nil, e
		}
		if row.Name == "" || names[row.Name] || !state.Hex(row.Target, 40) {
			return nil, errors.New("invalid workspace row")
		}
		names[row.Name] = true
		if row.Root != nil {
			if !filepath.IsAbs(*row.Root) || filepath.Clean(*row.Root) != *row.Root || roots[*row.Root] {
				return nil, errors.New("invalid or duplicate absolute root")
			}
			roots[*row.Root] = true
		}
		for _, p := range row.Parents {
			if !state.Hex(p, 40) {
				return nil, errors.New("invalid parent")
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// WorkspaceNames joins the complete registry to an exact commit. working_copies()
// is a multi-workspace display keyword and omits the sole workspace in jj 0.45.1.
func WorkspaceNames(rooms []RegisteredRoom, target string) []string {
	names := []string{}
	for _, room := range rooms {
		if room.Target == target {
			names = append(names, room.Name)
		}
	}
	sort.Strings(names)
	return names
}

func (r Reader) WorkspacesForCommit(ctx context.Context, root, op, target string) ([]string, error) {
	rooms, err := r.RegisteredRooms(ctx, root, op)
	if err != nil {
		return nil, err
	}
	return WorkspaceNames(rooms, target), nil
}

// WorkspaceNamesAt supports the closed read-only observer interface with the
// same registry decoder and operation binding as Reader.RegisteredRooms.
func WorkspaceNamesAt(ctx context.Context, q scopeQuery, root, op, target string) ([]string, error) {
	raw, err := q.Query(ctx, root, op, "workspace", "list", "-T", RegisteredRoomsTemplate)
	if err != nil {
		return nil, err
	}
	rooms, err := decodeRegisteredRooms(raw)
	if err != nil {
		return nil, err
	}
	return WorkspaceNames(rooms, target), nil
}

// BookmarkBinding contains stable reference state, excluding the target
// commit's derived bookmark annotations.
type BookmarkBinding struct {
	Name     string   `json:"name"`
	Remote   *string  `json:"remote"`
	Present  bool     `json:"present"`
	Conflict bool     `json:"conflict"`
	Normal   *string  `json:"normal_target"`
	Removed  []string `json:"removed_targets"`
	Added    []string `json:"added_targets"`
	Tracked  bool     `json:"tracked"`
}

const bookmarkBindingsTemplate = `"{\"name\":" ++ json(name) ++ ",\"remote\":" ++ if(remote, json(remote), "null") ++ ",\"present\":" ++ json(present) ++ ",\"conflict\":" ++ json(conflict) ++ ",\"normal_target\":" ++ if(normal_target, json(normal_target.commit_id()), "null") ++ ",\"removed_targets\":" ++ json(removed_targets.map(|c| c.commit_id())) ++ ",\"added_targets\":" ++ json(added_targets.map(|c| c.commit_id())) ++ ",\"tracked\":" ++ json(tracked) ++ "}\n"`

const bookmarkConflictHint = "Hint: Some bookmarks have conflicts. Use `jj bookmark set <name> -r <rev>` to resolve.\n"

// BookmarkBindings observes every local and remote reference at one exact
// operation. Sorted reference and target sets permit semantic byte comparison.
func (r Reader) BookmarkBindings(ctx context.Context, root, operation string) ([]BookmarkBinding, error) {
	return r.bookmarkBindings(ctx, root, operation, false)
}

// BookmarkBindingsAllowingConflictHint is the opt-in carrier-census variant:
// it leaves BookmarkBindings unchanged for all other callers, admits only the
// exact repository-wide JJ 0.45.1 conflicted-bookmark hint as sole stderr, and
// preserves every decode, duplicate, target, and semantic check.
func (r Reader) BookmarkBindingsAllowingConflictHint(ctx context.Context, root, operation string) ([]BookmarkBinding, error) {
	return r.bookmarkBindings(ctx, root, operation, true)
}

func (r Reader) bookmarkBindings(ctx context.Context, root, operation string, allowConflictHint bool) ([]BookmarkBinding, error) {
	raw, diagnostics, err := r.QueryWithDiagnostics(ctx, root, operation, "bookmark", "list", "--all-remotes", "--sort", "name", "-T", bookmarkBindingsTemplate)
	if err != nil {
		return nil, err
	}
	if len(diagnostics) != 0 && !(allowConflictHint && string(diagnostics) == bookmarkConflictHint) {
		return nil, errors.New("bookmark binding census emitted diagnostics")
	}
	rows := []BookmarkBinding{}
	seen := map[string]bool{}
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		var row BookmarkBinding
		if err := state.Decode(line, &row); err != nil {
			return nil, err
		}
		if err := validateBookmarkBinding(row); err != nil {
			return nil, err
		}
		key := row.Name + "\x00"
		if row.Remote != nil {
			key += *row.Remote
		}
		if seen[key] {
			return nil, errors.New("bookmark binding census contains a duplicate reference")
		}
		seen[key] = true
		sort.Strings(row.Removed)
		sort.Strings(row.Added)
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Name != rows[j].Name {
			return rows[i].Name < rows[j].Name
		}
		if rows[i].Remote == nil {
			return rows[j].Remote != nil
		}
		return rows[j].Remote != nil && *rows[i].Remote < *rows[j].Remote
	})
	return rows, nil
}

func validateBookmarkBinding(row BookmarkBinding) error {
	nameValid := func(name string) bool {
		return strings.TrimSpace(name) != "" && len(name) <= 4096 && !strings.ContainsAny(name, "\x00\r\n\t")
	}
	if !nameValid(row.Name) || row.Remote != nil && !nameValid(*row.Remote) || row.Normal != nil && !state.Hex(*row.Normal, 40) || row.Removed == nil || row.Added == nil {
		return errors.New("bookmark binding census is malformed")
	}
	for _, targets := range [][]string{row.Removed, row.Added} {
		seen := map[string]bool{}
		for _, target := range targets {
			if !state.Hex(target, 40) || seen[target] {
				return errors.New("bookmark binding census contains invalid or duplicate target IDs")
			}
			seen[target] = true
		}
	}
	return nil
}

// RequireSettledGitBookmarks prevents an unrelated JJ mutation from flushing
// pre-existing local bookmark exports. It observes no physical Git refs and
// never imports, exports or repairs them; callers retain their effect checks.
func RequireSettledGitBookmarks(rows []BookmarkBinding) error {
	local, git := map[string]string{}, map[string]string{}
	names := map[string]bool{}
	for _, row := range rows {
		if err := validateBookmarkBinding(row); err != nil {
			return err
		}
		if row.Remote != nil && *row.Remote != "git" {
			continue
		}
		target := ""
		clean := !row.Conflict && len(row.Removed) == 0
		if row.Present {
			clean = clean && row.Normal != nil && len(row.Added) == 1 && row.Added[0] == *row.Normal
			if clean {
				target = *row.Normal
			}
		} else {
			clean = clean && row.Normal == nil && len(row.Added) == 0
		}
		if !clean || row.Remote != nil && row.Present && !row.Tracked {
			return fmt.Errorf("PENDING_GIT_EXPORT: bookmark %s is not a clean settled local/Git pair; settle it through the ordinary repository workflow before mutation", strconv.Quote(row.Name))
		}
		names[row.Name] = true
		if row.Remote == nil {
			local[row.Name] = target
		} else {
			git[row.Name] = target
		}
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	for _, name := range ordered {
		if local[name] != git[name] {
			return fmt.Errorf("PENDING_GIT_EXPORT: bookmark %s has a missing or stale local/Git mirror; settle it through the ordinary repository workflow before mutation", strconv.Quote(name))
		}
	}
	return nil
}

type ArchivedOperation struct {
	ID          string          `json:"id"`
	Parents     []string        `json:"parents"`
	Description string          `json:"description"`
	Time        json.RawMessage `json:"time"`
	ViewID      *string         `json:"view_id"`
	Raw         []byte          `json:"raw"`
	Diagnostics []byte          `json:"diagnostics"`
}

func (r Reader) ResolveArchivedOperation(ctx context.Context, root, id string) (ArchivedOperation, error) {
	result := ArchivedOperation{ID: id}
	if !state.Hex(id, 128) {
		return result, errors.New("archival resolver requires full operation id")
	}

	raw, diagnostics, e := r.QueryWithDiagnostics(ctx, root, id, "op", "log", "--no-graph", "-n", "1", "-T", `"{\"id\":" ++ json(id) ++ ",\"parents\":" ++ json(parents.map(|p| p.id())) ++ ",\"description\":" ++ json(description) ++ ",\"time\":" ++ json(time) ++ "}\n"`)
	result.Raw = raw
	result.Diagnostics = diagnostics
	if e != nil {
		var failure *QueryFailure
		if errors.As(e, &failure) {
			result.Diagnostics = append([]byte(nil), failure.Stderr...)
		}
		return result, e
	}
	if len(diagnostics) > 0 {
		return result, errors.New("archival resolver diagnostics")
	}
	var decoded struct {
		ID          string          `json:"id"`
		Parents     []string        `json:"parents"`
		Description string          `json:"description"`
		Time        json.RawMessage `json:"time"`
	}
	if e := state.Decode(raw, &decoded); e != nil {
		return result, e
	}
	if decoded.ID != id {
		return result, errors.New("archival resolver substituted operation")
	}
	result.Parents = decoded.Parents
	result.Description = decoded.Description
	result.Time = decoded.Time

	return result, nil
}

// ClearSparse is the only reclaim mutation. It snapshots only the exact target
// root as required by jj's sparse operation and explicitly disables auto stale
// repair. Caller admission and the generation mutex belong to room.Engine.
func (m Mutator) ClearSparse(ctx context.Context, root string) (MutationResult, error) {
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root || m.Executable == "" || m.Dir == "" {
		return MutationResult{}, errors.New("sparse process binding missing")
	}
	result := helpers.RunProcess(ctx, helpers.ProcessSpec{Path: m.Executable, Args: []string{"--config", "snapshot.auto-update-stale=false", "-R", root, "sparse", "set", "--clear"}, Dir: m.Dir, Env: m.Env})
	output := MutationResult{Stdout: result.Stdout, Stderr: result.Stderr}
	if result.Err != nil || result.Exit != 0 {
		return output, &MutationFailure{Result: output, Exit: result.Exit, Err: result.Err}
	}
	return output, nil
}
