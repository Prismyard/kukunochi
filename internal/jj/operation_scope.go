package jj

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"

	"github.com/prismyard/kukunochi/internal/profile"
	"github.com/prismyard/kukunochi/internal/timing"
)

var (
	ErrScopeEvidence    = errors.New("landing operation evidence unavailable or malformed")
	ErrGovernedRefMoved = errors.New("landing governed reference changed")
)

// LandingRefs names exact protected revisions and the caller's registered room.
// Capture also governs local trunk, trunk@git, main, main@git, default, and the local/Git
// bookmarks and workspaces attached to these revisions or either room's target.
// Callers must include every admitted carrier, not just the candidate.
type LandingRefs struct {
	Candidate       string
	Carriers        []string
	CallerWorkspace string
	Primary         string
	// Nil retains the legacy main-inclusive capture; explicit false omits it.
	HistoricalMain *bool
}

// LandingScope is an immutable operation-pinned observation. It is a prerequisite
// for a native landing transaction, not a transaction or authority to mutate.
// It does not check files, configuration, receipts, or landing eligibility.
type LandingScope struct {
	operation string
	candidate string
	root      string
	caller    string
	commits   []string
	carriers  []string
	bookmarks map[string]bool
	ancestors map[string]bool
	view      scopeView
	ancestry  string
	primary   string
}

func (s *LandingScope) Operation() string { return s.operation }
func (s *LandingScope) Candidate() string { return s.candidate }
func (s *LandingScope) primaryName() string {
	if s.primary == "" {
		return "trunk"
	}
	return s.primary
}

// A bounded history never turns missing evidence into permission. A caller that
// exceeds this window must capture a new scope and repeat qualification.
const scopeOperationLimit = 1024

const scopeOperationsTemplate = `"{\"id\":" ++ json(id) ++ ",\"parents\":" ++ json(parents.map(|p| p.id())) ++ "}\n"`
const scopeWorkspacesTemplate = `"{\"name\":" ++ json(name) ++ ",\"target\":" ++ json(target.commit_id()) ++ "}\n"`

// Workspace membership is filled from the operation-pinned registry after decoding.
const scopeCommitsTemplate = `"{\"id\":" ++ json(commit_id) ++ ",\"bookmarks\":" ++ json(local_bookmarks.map(|b| b.name())) ++ ",\"workspaces\":" ++ "[]" ++ "}\n"`

type scopeQuery interface {
	Query(context.Context, string, string, ...string) ([]byte, error)
}

type scopeOperation struct {
	ID      string   `json:"id"`
	Parents []string `json:"parents"`
}
type scopeWorkspace struct {
	Name   string `json:"name"`
	Target string `json:"target"`
}
type scopeCommit struct {
	ID         string   `json:"id"`
	Bookmarks  []string `json:"bookmarks"`
	Workspaces []string `json:"workspaces"`
}
type scopeBookmark struct {
	Name                      string   `json:"name"`
	Remote                    string   `json:"remote,omitempty"`
	Target                    []string `json:"target"`
	TrackingTarget            []string `json:"tracking_target,omitempty"`
	TargetHasNullTerm         bool     `json:"target_has_null_term,omitempty"`
	TrackingTargetHasNullTerm bool     `json:"tracking_target_has_null_term,omitempty"`
}
type scopeView struct {
	Workspaces map[string]string
	Commits    map[string]scopeCommit
	Bookmarks  map[string]scopeBookmark
}

// CaptureLandingScope reads only exact operation views with working-copy
// snapshotting and divergent-operation reconciliation disabled.
func (r Reader) CaptureLandingScope(ctx context.Context, root string, refs LandingRefs) (*LandingScope, error) {
	return captureLandingScope(ctx, r, root, refs)
}

// CaptureLandingScopeAt derives a fresh private scope from a retained operation.
// No serialized reference projection is accepted as a constructor input.
func (r Reader) CaptureLandingScopeAt(ctx context.Context, root string, refs LandingRefs, operation string) (*LandingScope, error) {
	if !scopeHex(operation, 128) {
		return nil, fmt.Errorf("%w: invalid retained operation", ErrScopeEvidence)
	}
	return captureLandingScopeAt(ctx, r, root, refs, operation)
}

type LandingScopeEvidence struct {
	Operation        string          `json:"operation"`
	CallerWorkspace  string          `json:"caller_workspace"`
	Carriers         []string        `json:"carriers"`
	Projection       json.RawMessage `json:"projection"`
	ProjectionSHA256 string          `json:"projection_sha256"`
	AncestrySHA256   string          `json:"ancestry_sha256"`
}

// Evidence is detached canonical data; only CaptureLandingScopeAt can recreate
// the private scope, after independently reading the retained operation.
func (s *LandingScope) Evidence() (LandingScopeEvidence, error) {
	if s == nil || !scopeHex(s.operation, 128) || !scopeHex(s.ancestry, 64) {
		return LandingScopeEvidence{}, ErrScopeEvidence
	}
	raw, err := json.Marshal(s.view)
	if err != nil {
		return LandingScopeEvidence{}, err
	}

	carriers := append([]string{}, s.carriers...)
	return LandingScopeEvidence{s.operation, s.caller, carriers, raw, scopeDigest(raw), s.ancestry}, nil
}

func scopeDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// CanonicalScopeProjection checks the complete closed scopeView shape, including
// map values, without treating it as a captured scope.
func CanonicalScopeProjection(raw []byte) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var v scopeView
	if err := decoder.Decode(&v); err != nil || v.Workspaces == nil || v.Commits == nil || v.Bookmarks == nil {
		return nil, ErrScopeEvidence
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, ErrScopeEvidence
	}
	return canonical, nil
}

func captureLandingScope(ctx context.Context, q scopeQuery, root string, refs LandingRefs) (*LandingScope, error) {
	if !scopeRefsValid(root, refs) {
		return nil, fmt.Errorf("%w: invalid candidate, caller, repository or carrier", ErrScopeEvidence)
	}
	op, err := scopeHead(ctx, q, root)
	if err != nil {
		return nil, err
	}
	return captureLandingScopeAt(ctx, q, root, refs, op)
}

func captureLandingScopeAt(ctx context.Context, q scopeQuery, root string, refs LandingRefs, op string) (*LandingScope, error) {
	if !scopeRefsValid(root, refs) {
		return nil, fmt.Errorf("%w: invalid candidate, caller, or repository", ErrScopeEvidence)
	}
	commits := map[string]bool{refs.Candidate: true}
	for _, id := range refs.Carriers {
		commits[id] = true
	}
	graph, err := scopeHistory(ctx, q, root, op)
	if err != nil {
		return nil, err
	}
	primary := refs.Primary
	if primary == "" {
		primary = "trunk"
	}
	names := map[string]bool{primary: true}
	if refs.HistoricalMain == nil || *refs.HistoricalMain {
		names["main"] = true
	}
	s := &LandingScope{operation: op, candidate: refs.Candidate, root: root, caller: refs.CallerWorkspace, carriers: append([]string{}, refs.Carriers...), bookmarks: names, ancestors: map[string]bool{}, primary: primary}
	sort.Strings(s.carriers)
	rows := make([]scopeOperation, 0, len(graph))
	for _, row := range graph {
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	ancestryRaw, err := json.Marshal(rows)
	if err != nil {
		return nil, ErrScopeEvidence
	}
	s.ancestry = scopeDigest(ancestryRaw)
	for id := range graph {
		s.ancestors[id] = true
	}
	view, err := s.readView(ctx, q, op, commits)
	if err != nil {
		return nil, err
	}
	for id := range view.Commits {
		s.commits = append(s.commits, id)
	}
	sort.Strings(s.commits)
	prevBookmarks := len(s.bookmarks)
	for _, commit := range view.Commits {
		for _, name := range commit.Bookmarks {
			s.bookmarks[name] = true
		}
	}

	if len(s.bookmarks) != prevBookmarks {
		bookmarks, err := s.readBookmarks(ctx, q, op)
		if err != nil {
			return nil, err
		}
		for _, remote := range []string{"", "git"} {
			bookmark := bookmarks[s.primaryName()+"\x00"+remote]
			if len(bookmark.Target) != 1 || bookmark.TargetHasNullTerm || !scopeHex(bookmark.Target[0], 40) {
				return nil, fmt.Errorf("%w: trunk projection unavailable", ErrScopeEvidence)
			}
		}
		view.Bookmarks = bookmarks
	}
	s.view = view
	return s, nil
}

func scopeRefsValid(root string, refs LandingRefs) bool {
	if refs.Primary != "" {
		if _, err := profile.ProtectedReference(refs.Primary); err != nil {
			return false
		}
	}
	if root == "" || !scopeName(refs.CallerWorkspace) || refs.CallerWorkspace == "default" || !scopeHex(refs.Candidate, 40) {
		return false
	}
	seen := map[string]bool{refs.Candidate: true}
	for _, id := range refs.Carriers {
		if !scopeHex(id, 40) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

// RecheckLandingScope accepts unrelated operation-log movement. Every new
// operation view must retain the captured governed projection, so moving an
// owned ref away and then restoring it cannot pass an endpoint-only comparison.
// Unknown lineage, truncated history, read errors and malformed rows refuse.
// The returned operation is a sampled head, not exclusion of a later writer.
func (r Reader) RecheckLandingScope(ctx context.Context, s *LandingScope) (string, error) {
	return recheckLandingScope(ctx, r, s)
}

func recheckLandingScope(ctx context.Context, q scopeQuery, s *LandingScope) (string, error) {
	defer timing.Start(ctx, "scope.recheck")()
	if s == nil || !scopeHex(s.operation, 128) || len(s.commits) == 0 || len(s.ancestors) == 0 {
		return "", fmt.Errorf("%w: no captured scope", ErrScopeEvidence)
	}
	op, err := scopeHead(ctx, q, s.root)
	if err != nil {
		return "", err
	}
	graph, err := scopeHistory(ctx, q, s.root, op)
	if err != nil {
		return "", err
	}
	if _, ok := graph[s.operation]; !ok {
		return "", fmt.Errorf("%w: captured operation is not in current history window", ErrScopeEvidence)
	}
	seen := map[string]bool{}
	var visit func(string) error
	visit = func(id string) error {
		if seen[id] || s.ancestors[id] {
			return nil
		}
		seen[id] = true
		row, ok := graph[id]
		if !ok {
			return fmt.Errorf("%w: operation history is incomplete", ErrScopeEvidence)
		}
		view, err := s.readView(ctx, q, id, nil)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(view, s.view) {
			return fmt.Errorf("%w at operation %s", ErrGovernedRefMoved, id)
		}
		for _, parent := range row.Parents {
			if err := visit(parent); err != nil {
				return err
			}
		}
		return nil
	}
	if err := visit(op); err != nil {
		return "", err
	}

	if op == s.operation {
		view, err := s.readView(ctx, q, op, nil)
		if err != nil {
			return "", err
		}
		if !reflect.DeepEqual(view, s.view) {
			return "", fmt.Errorf("%w at captured operation", ErrGovernedRefMoved)
		}
	}
	return op, nil
}

func scopeHead(ctx context.Context, q scopeQuery, root string) (string, error) {
	raw, err := q.Query(ctx, root, "@", "op", "log", "--no-graph", "-n", "1", "-T", `id ++ "\n"`)
	if err != nil {
		return "", fmt.Errorf("%w: current operation: %v", ErrScopeEvidence, err)
	}
	if len(raw) != 129 || raw[128] != '\n' || !scopeHex(string(raw[:128]), 128) {
		return "", fmt.Errorf("%w: current operation shape", ErrScopeEvidence)
	}
	return string(raw[:128]), nil
}

func scopeHistory(ctx context.Context, q scopeQuery, root, operation string) (map[string]scopeOperation, error) {
	raw, err := q.Query(ctx, root, operation, "op", "log", "--no-graph", "-n", "1024", "-T", scopeOperationsTemplate)
	if err != nil {
		return nil, fmt.Errorf("%w: operation history: %v", ErrScopeEvidence, err)
	}
	rows, err := scopeRows[scopeOperation](raw, []string{"id", "parents"}, nil)
	if err != nil || len(rows) == 0 || len(rows) > scopeOperationLimit || rows[0].ID != operation {
		return nil, fmt.Errorf("%w: operation history shape", ErrScopeEvidence)
	}
	graph := map[string]scopeOperation{}
	for _, row := range rows {
		if !scopeHex(row.ID, 128) || graph[row.ID].ID != "" || row.Parents == nil || !scopeIDs(row.Parents, 128) || len(row.Parents) == 0 && row.ID != strings.Repeat("0", 128) {
			return nil, fmt.Errorf("%w: operation identity or parents", ErrScopeEvidence)
		}
		graph[row.ID] = row
	}
	state := map[string]uint8{}
	var visit func(string) error
	visit = func(id string) error {
		if state[id] == 1 {
			return fmt.Errorf("%w: operation cycle", ErrScopeEvidence)
		}
		if state[id] == 2 {
			return nil
		}
		row, ok := graph[id]
		if !ok {
			if len(rows) == scopeOperationLimit {
				return nil
			}
			return fmt.Errorf("%w: missing operation parent", ErrScopeEvidence)
		}
		state[id] = 1
		for _, parent := range row.Parents {
			if err := visit(parent); err != nil {
				return err
			}
		}
		state[id] = 2
		return nil
	}
	if err := visit(operation); err != nil {
		return nil, err
	}
	if len(state) != len(graph) {
		return nil, fmt.Errorf("%w: disconnected operation rows", ErrScopeEvidence)
	}
	return graph, nil
}

func (s *LandingScope) readView(ctx context.Context, q scopeQuery, op string, discover map[string]bool, allowedMissing ...map[string]bool) (scopeView, error) {
	v := scopeView{Workspaces: map[string]string{}, Commits: map[string]scopeCommit{}, Bookmarks: map[string]scopeBookmark{}}
	query := func(args ...string) ([]byte, error) {
		raw, err := q.Query(ctx, s.root, op, args...)
		if err != nil {
			return nil, fmt.Errorf("%w: pinned reference read: %v", ErrScopeEvidence, err)
		}
		return raw, nil
	}
	raw, err := query("workspace", "list", "-T", scopeWorkspacesTemplate)
	if err != nil {
		return v, err
	}
	rooms, err := scopeRows[scopeWorkspace](raw, []string{"name", "target"}, nil)
	if err != nil {
		return v, err
	}
	names := map[string]bool{}
	for _, room := range rooms {
		if !scopeName(room.Name) || !scopeHex(room.Target, 40) || names[room.Name] {
			return v, fmt.Errorf("%w: workspace row", ErrScopeEvidence)
		}
		names[room.Name] = true
		if room.Name == "default" || room.Name == s.caller {
			v.Workspaces[room.Name] = room.Target
		}
	}
	if len(v.Workspaces) != 2 {
		return v, fmt.Errorf("%w: governed room unavailable", ErrScopeEvidence)
	}
	bookmarks, err := s.readBookmarks(ctx, q, op)
	if err != nil {
		return v, err
	}
	v.Bookmarks = bookmarks
	for _, remote := range []string{"", "git"} {
		bookmark := v.Bookmarks[s.primaryName()+"\x00"+remote]
		if len(bookmark.Target) != 1 || bookmark.TargetHasNullTerm || !scopeHex(bookmark.Target[0], 40) {
			return v, fmt.Errorf("%w: trunk projection unavailable", ErrScopeEvidence)
		}
	}
	ids := s.commits
	if discover != nil {
		for _, id := range v.Workspaces {
			discover[id] = true
		}
		ids = nil
		for id := range discover {
			ids = append(ids, id)
		}
		sort.Strings(ids)
	}
	revsets := make([]string, 0, len(ids))
	for _, id := range ids {
		revsets = append(revsets, "present(commit_id("+id+"))")
	}
	raw, err = query("log", "--no-graph", "-r", strings.Join(revsets, " | "), "-T", scopeCommitsTemplate)
	if err != nil {
		return v, err
	}
	commits, err := scopeRows[scopeCommit](raw, []string{"id", "bookmarks", "workspaces"}, nil)
	if err != nil {
		return v, err
	}
	for _, commit := range commits {
		if !scopeHex(commit.ID, 40) || v.Commits[commit.ID].ID != "" || !scopeNames(commit.Bookmarks) || !scopeNames(commit.Workspaces) {
			return v, fmt.Errorf("%w: protected commit row", ErrScopeEvidence)
		}
		commit.Workspaces = []string{}
		for _, room := range rooms {
			if room.Target == commit.ID {
				commit.Workspaces = append(commit.Workspaces, room.Name)
			}
		}
		sort.Strings(commit.Bookmarks)
		sort.Strings(commit.Workspaces)
		v.Commits[commit.ID] = commit
	}
	if len(v.Commits) > len(ids) {
		return v, fmt.Errorf("%w: protected revision unavailable", ErrScopeEvidence)
	}
	for _, id := range ids {
		if v.Commits[id].ID == "" {
			if len(allowedMissing) == 1 && allowedMissing[0][id] {
				continue
			}
			return v, fmt.Errorf("%w: protected revision substituted", ErrScopeEvidence)
		}
	}
	return v, nil
}

// Every template emits one flat JSON object per line. Check duplicate, missing,
// unknown and null fields before typed decoding; encoding/json alone would
// silently accept duplicate keys and null booleans/strings.
func scopeRows[T any](raw []byte, required, optional []string) ([]T, error) {
	rows := []T{}
	if len(raw) == 0 {
		return rows, nil
	}
	if raw[len(raw)-1] != '\n' {
		return nil, fmt.Errorf("%w: unterminated row", ErrScopeEvidence)
	}
	for _, line := range bytes.Split(raw[:len(raw)-1], []byte{'\n'}) {
		decoder := json.NewDecoder(bytes.NewReader(line))
		token, err := decoder.Token()
		if err != nil || token != json.Delim('{') {
			return nil, fmt.Errorf("%w: JSON object required", ErrScopeEvidence)
		}
		allowed, seen := map[string]bool{}, map[string]bool{}
		for _, key := range append(append([]string{}, required...), optional...) {
			allowed[key] = true
		}
		for decoder.More() {
			keyToken, err := decoder.Token()
			key, ok := keyToken.(string)
			if err != nil || !ok || !allowed[key] || seen[key] {
				return nil, fmt.Errorf("%w: JSON field", ErrScopeEvidence)
			}
			seen[key] = true
			var value json.RawMessage
			if err := decoder.Decode(&value); err != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return nil, fmt.Errorf("%w: JSON value", ErrScopeEvidence)
			}
		}
		if token, err = decoder.Token(); err != nil || token != json.Delim('}') {
			return nil, fmt.Errorf("%w: JSON end", ErrScopeEvidence)
		}
		if _, err = decoder.Token(); err != io.EOF {
			return nil, fmt.Errorf("%w: JSON trailing data", ErrScopeEvidence)
		}
		for _, key := range required {
			if !seen[key] {
				return nil, fmt.Errorf("%w: JSON field missing", ErrScopeEvidence)
			}
		}
		var row T
		if err := json.Unmarshal(line, &row); err != nil {
			return nil, fmt.Errorf("%w: JSON field type", ErrScopeEvidence)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func scopeHex(value string, size int) bool {
	if len(value) != size {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func scopeIDs(ids []string, size int) bool {
	seen := map[string]bool{}
	for _, id := range ids {
		if !scopeHex(id, size) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}
func scopeName(name string) bool { return name != "" && !strings.ContainsAny(name, "\x00\n\r") }
func scopeNames(names []string) bool {
	if names == nil {
		return false
	}
	seen := map[string]bool{}
	for _, name := range names {
		if !scopeName(name) || seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}
