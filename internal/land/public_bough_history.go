package land

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/profile"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
)

const PublicBoughNativeMaxOperations = 1024
const publicBoughNativeReadBytes = 16 << 20
const publicBoughNativeHistoryTime = 10 * time.Second
const publicBoughOperationTemplate = `"{\"id\":" ++ json(id) ++ ",\"parents\":" ++ json(parents.map(|p| p.id())) ++ ",\"user\":" ++ json(user) ++ "}\n"`
const publicBoughWorkspaceTemplate = `"{\"target\":" ++ json(commit_id) ++ ",\"parents\":" ++ json(parents.map(|p| p.commit_id())) ++ ",\"state\":" ++ json(if(empty, "empty", "changes")) ++ ",\"conflict\":" ++ json(if(conflict, "conflict", "clean")) ++ ",\"bookmarks\":" ++ json(local_bookmarks.map(|b| b.name())) ++ ",\"workspaces\":[],\"descendants\":[]}\n"`
const publicBoughBookmarksTemplate = `"{\"name\":" ++ json(name) ++ ",\"remote\":" ++ if(remote, json(remote), "null") ++ ",\"present\":" ++ json(present) ++ ",\"conflict\":" ++ json(conflict) ++ ",\"normal_target\":" ++ if(normal_target, json(normal_target.commit_id()), "null") ++ ",\"removed_targets\":" ++ json(removed_targets.map(|c| c.commit_id())) ++ ",\"added_targets\":" ++ json(added_targets.map(|c| c.commit_id())) ++ ",\"tracked\":" ++ json(tracked) ++ "}\n"`

type publicBoughQuery interface {
	Query(context.Context, string, string, ...string) ([]byte, error)
}

type publicBoughOperation struct {
	ID      string   `json:"id"`
	Parents []string `json:"parents"`
	User    string   `json:"user"`
}

// PublicBoughHistory independently reads actual operation metadata and every
// relevant view. Its output is not constructed from public receipt assertions.
type PublicBoughHistory struct {
	query      publicBoughQuery
	repository string
	caller     string
	policy     receipt.ValidationPolicy
	skipMain   bool
	tree       func(context.Context, string, string) (string, error)
	boughName  string
	boughHead  string
}

func NewPublicBoughHistory(reader jj.Reader, repository, caller string, policy receipt.ValidationPolicy) (*PublicBoughHistory, error) {
	if reader.Executable == "" || !publicBoughPath(reader.Dir) || !publicBoughPath(repository) || !publicBoughPath(caller) || policy.RepositoryRoot != repository {
		return nil, ErrPublicBoughNative
	}
	if _, _, err := policy.PrimaryBinding(); err != nil {
		return nil, err
	}
	return &PublicBoughHistory{query: publicBoughBoundQuery{reader}, repository: repository, caller: caller, policy: policy}, nil
}

func publicBoughRows[T any](raw []byte, limit int) ([]T, error) {
	if len(raw) == 0 || len(raw) > publicBoughNativeReadBytes || raw[len(raw)-1] != '\n' {
		return nil, ErrPublicBoughNative
	}
	lines := bytes.Split(raw[:len(raw)-1], []byte{'\n'})
	if len(lines) > limit {
		return nil, ErrPublicBoughNative
	}
	rows := make([]T, 0, len(lines))
	for _, line := range lines {
		var row T
		if err := state.Decode(line, &row); err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func (h *PublicBoughHistory) interval(ctx context.Context, from, to string) (map[string]publicBoughOperation, error) {
	if h == nil || ctx == nil || !state.Hex(from, 128) || !state.Hex(to, 128) {
		return nil, ErrPublicBoughNative
	}
	if from == to {
		return map[string]publicBoughOperation{from: {ID: from}}, nil
	}
	raw, err := h.query.Query(ctx, h.repository, to, "op", "log", "--no-graph", "-n", strconv.Itoa(PublicBoughNativeMaxOperations+1), "-T", publicBoughOperationTemplate)
	if err != nil {
		return nil, err
	}
	rows, err := publicBoughRows[publicBoughOperation](raw, PublicBoughNativeMaxOperations+1)
	if err != nil || len(rows) == 0 || rows[0].ID != to {
		return nil, errors.Join(ErrPublicBoughNative, err)
	}
	// Descendant-before-ancestor order plus this colored frontier proves the
	// complete new interval, including all merged branches. Old ancestry is a
	// boundary, never interpreted as an unobserved effect-free interval.
	const current, shared = uint8(2), uint8(3)
	frontier := map[string]uint8{to: current}
	seen := map[string]bool{}
	result := map[string]publicBoughOperation{}
	found, unshared := false, 1
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !state.Hex(row.ID, 128) || seen[row.ID] || row.Parents == nil || len(row.Parents) > 64 || len(row.Parents) == 0 && row.ID != strings.Repeat("0", 128) {
			return nil, ErrPublicBoughNative
		}
		seen[row.ID] = true
		parents := map[string]bool{}
		for _, parent := range row.Parents {
			if !state.Hex(parent, 128) || seen[parent] || parents[parent] {
				return nil, ErrPublicBoughNative
			}
			parents[parent] = true
		}
		color := frontier[row.ID]
		if color == 0 {
			return nil, ErrPublicBoughNative
		}
		delete(frontier, row.ID)
		if color == current {
			unshared--
		}
		if row.ID == from {
			color, found = shared, true
			result[from] = publicBoughOperation{ID: from}
		} else if color == current {
			result[row.ID] = row
		}
		for _, parent := range row.Parents {
			prior := frontier[parent]
			frontier[parent] |= color
			if prior == 0 && frontier[parent] == current {
				unshared++
			} else if prior == current && frontier[parent] == shared {
				unshared--
			}
		}
		if found && unshared == 0 {
			if len(result) > PublicBoughNativeMaxOperations {
				return nil, ErrPublicBoughNative
			}
			return result, nil
		}
	}
	return nil, errors.Join(ErrPublicBoughNative, errors.New("operation interval missing, incomparable or beyond bounded history"))
}

func publicBoughNativeUser(sha string) string { return "kuku-native-" + sha + "@kuku-native" }

// Read proves a first-parent effect and checks every reconciled branch against
// its fork view. A pre-capture branch, changed branch, missing edge, repeated tag
// or ABA is a HOLD, not permission to choose a more convenient history path.
func (h *PublicBoughHistory) Read(ctx context.Context, request NonProjectingRequest, from, to string) ([]receipt.GenerationStep, error) {
	if ctx == nil || request.raw == "" {
		return nil, ErrPublicBoughNative
	}
	bounded, cancel := context.WithTimeout(ctx, publicBoughNativeHistoryTime)
	defer cancel()
	native, err := receipt.DecodeNativeRequest(request.Bytes())
	if err != nil || native.Repository != h.repository {
		return nil, errors.Join(ErrPublicBoughNative, err)
	}
	graph, err := h.interval(bounded, from, to)
	if err != nil {
		return nil, err
	}
	chain := []string{}
	for at := to; ; {
		chain = append(chain, at)
		if at == from {
			break
		}
		row, ok := graph[at]
		if !ok || len(row.Parents) == 0 || len(chain) >= PublicBoughNativeMaxOperations {
			return nil, ErrPublicBoughNative
		}
		at = row.Parents[0]
	}
	for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
		chain[i], chain[j] = chain[j], chain[i]
	}
	views := map[string]TransactionSnapshot{}
	for id := range graph {
		view, err := h.snapshotAt(bounded, id, native.Candidate)
		if err != nil {
			return nil, err
		}
		views[id] = view
	}
	anchors := map[string]string{}
	for _, id := range chain {
		anchors[id] = id
	}
	visiting := map[string]bool{}
	var branch func(string) (string, error)
	branch = func(id string) (string, error) {
		if anchor, ok := anchors[id]; ok {
			return anchor, nil
		}
		row, ok := graph[id]
		if !ok || len(row.Parents) == 0 || visiting[id] {
			return "", errors.Join(ErrPublicBoughNative, errors.New("branch predates original capture or has an unknown edge"))
		}
		visiting[id] = true
		anchor, err := branch(row.Parents[0])
		if err != nil {
			return "", err
		}
		for _, parent := range row.Parents[1:] {
			other, err := branch(parent)
			if err != nil || !publicBoughEqualView(views[other], views[anchor]) {
				return "", errors.Join(ErrPublicBoughNative, err)
			}
		}
		if row.User == publicBoughNativeUser(request.SHA256()) || !publicBoughEqualView(views[id], views[anchor]) {
			return "", errors.Join(ErrPublicBoughNative, errors.New("reconciled branch changes native custody or carries the original effect tag"))
		}
		anchors[id], visiting[id] = anchor, false
		return anchor, nil
	}
	for _, id := range chain[1:] {
		for _, parent := range graph[id].Parents[1:] {
			anchor, err := branch(parent)
			first := graph[id].Parents[0]
			if err != nil || !publicBoughEqualView(views[anchor], views[first]) {
				return nil, errors.Join(ErrPublicBoughNative, errors.New("merge combines different native stages"), err)
			}
		}
	}
	steps := make([]receipt.GenerationStep, 0, len(chain))
	baseline := views[from]
	for _, id := range chain {
		view := views[id]
		if view.Alias != view.Trunk || view.AliasConfig != baseline.AliasConfig || view.Main != baseline.Main || view.MainGit != baseline.MainGit || !view.NetworkTrackingAbsent || !view.HistoricalMainAccepted || view.CandidateTree != native.Tree || !reflect.DeepEqual(view.CandidateParents, baseline.CandidateParents) || !view.CandidateClean || len(view.CandidateWorkspaces) != 0 {
			return nil, ErrPublicBoughNative
		}
		bookmarks := append([]string(nil), baseline.CandidateBookmarks...)
		if view.Trunk == native.Candidate {
			bookmarks = append(bookmarks, native.Primary)
		}
		if !exactBookmarkSet(view.CandidateBookmarks, bookmarks) || view.CandidateOwnChanges != baseline.CandidateOwnChanges {
			return nil, errors.Join(ErrPublicBoughNative, errors.New("candidate custody changed beyond the exact primary effect"))
		}
		tag := ""
		if id != from && graph[id].User == publicBoughNativeUser(request.SHA256()) {
			tag = request.SHA256()
		}
		steps = append(steps, receipt.GenerationStep{Operation: id, Primary: view.Trunk, Git: view.Git, Workspaces: cloneGenerationWorkspaces(view.Workspaces), NativeRequestSHA256: tag, Default: workspaceState(view.Default), Caller: workspaceState(view.Caller)})
	}
	binding := receipt.NonProjectingBinding{Mode: receipt.PreserveWorkspaces, NativeRequest: string(request.Bytes()), NativeRequestSHA256: request.SHA256(), Workspaces: cloneGenerationWorkspaces(baseline.Workspaces), Default: workspaceState(baseline.Default), Caller: workspaceState(baseline.Caller), CallerRoot: h.caller, Main: baseline.Main, MainGit: baseline.MainGit}
	moved := steps[len(steps)-1].Primary == native.Candidate
	if err := receipt.ValidateNonProjectingChronology(binding, from, to, steps, moved); err != nil {
		return nil, errors.Join(ErrPublicBoughNative, err)
	}
	return steps, nil
}

func publicBoughEqualView(left, right TransactionSnapshot) bool {
	left.Operation, right.Operation = "", ""
	return reflect.DeepEqual(left, right)
}

func (h *PublicBoughHistory) queryOne(ctx context.Context, op string, result any, args ...string) error {
	raw, err := h.query.Query(ctx, h.repository, op, args...)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(result); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return ErrPublicBoughNative
	}
	return nil
}

func (h *PublicBoughHistory) reference(ctx context.Context, op, revision string) (string, error) {
	raw, err := h.query.Query(ctx, h.repository, op, "log", "--no-graph", "-r", "present("+revision+")", "-T", commitTemplate)
	if err != nil {
		return "", err
	}
	ids, err := publicBoughIDs(raw)
	if err != nil {
		return "", err
	}
	if len(ids) == 0 {
		return "none", nil
	}
	if len(ids) != 1 {
		return "conflict", nil
	}
	return ids[0], nil
}

func publicBoughIDs(raw []byte) ([]string, error) {
	ids := []string{}
	if len(raw) == 0 {
		return ids, nil
	}
	if raw[len(raw)-1] != '\n' || len(raw) > publicBoughNativeReadBytes {
		return nil, ErrPublicBoughNative
	}
	seen := map[string]bool{}
	for _, id := range strings.Split(string(raw[:len(raw)-1]), "\n") {
		if !state.Hex(id, 40) || seen[id] {
			return nil, ErrPublicBoughNative
		}
		ids, seen[id] = append(ids, id), true
	}
	sort.Strings(ids)
	return ids, nil
}

func (h *PublicBoughHistory) workspace(ctx context.Context, op, id string, rows []receipt.GenerationWorkspace, descendants bool) (TransactionWorkspace, error) {
	var workspace TransactionWorkspace
	if !state.Hex(id, 40) {
		return workspace, ErrPublicBoughNative
	}
	if err := h.queryOne(ctx, op, &workspace, "log", "--no-graph", "-r", "commit_id("+id+")", "-T", publicBoughWorkspaceTemplate); err != nil {
		return workspace, err
	}
	if workspace.Target != id || workspace.Parents == nil || workspace.Bookmarks == nil || workspace.Workspaces == nil || workspace.Descendants == nil || workspace.Conflict != "clean" || workspace.State != "empty" && workspace.State != "changes" {
		return workspace, ErrPublicBoughNative
	}
	for _, parent := range workspace.Parents {
		if !state.Hex(parent, 40) {
			return workspace, ErrPublicBoughNative
		}
	}
	for _, row := range rows {
		if row.Target == id {
			workspace.Workspaces = append(workspace.Workspaces, row.Name)
		}
	}
	sort.Strings(workspace.Bookmarks)
	if descendants {
		raw, err := h.query.Query(ctx, h.repository, op, "log", "--no-graph", "-r", "descendants(commit_id("+id+")) ~ commit_id("+id+")", "-T", commitTemplate)
		if err != nil {
			return workspace, err
		}
		workspace.Descendants, err = publicBoughIDs(raw)
		if err != nil {
			return workspace, err
		}
	}
	return workspace, nil
}

func (h *PublicBoughHistory) snapshotAt(ctx context.Context, op, candidate string) (TransactionSnapshot, error) {
	s := TransactionSnapshot{Operation: op}
	primary, alias, err := h.policy.PrimaryBinding()
	if err != nil || !state.Hex(op, 128) || !state.Hex(candidate, 40) {
		return s, errors.Join(ErrPublicBoughNative, err)
	}
	for _, read := range []struct {
		rev string
		dst *string
	}{{primary, &s.Trunk}, {primary + "@git", &s.Git}, {"trunk()", &s.Alias}} {
		*read.dst, err = h.reference(ctx, op, read.rev)
		if err != nil {
			return s, err
		}
	}
	if h.boughName != "" {
		if _, err := profile.ProtectedReference(h.boughName); err != nil || !state.Hex(h.boughHead, 40) {
			return s, errors.Join(ErrPublicBoughNative, err)
		}
		for _, name := range []string{h.boughName, h.boughName + "@git"} {
			value, err := h.reference(ctx, op, name)
			if err != nil || value != h.boughHead {
				return s, errors.Join(ErrPublicBoughNative, errors.New("original bough parent changed during the native phase"), err)
			}
		}
	}
	config, err := h.query.Query(ctx, h.repository, op, "config", "get", `revset-aliases."trunk()"`)
	if err != nil || string(bytes.TrimSuffix(config, []byte{'\n'})) != alias {
		return s, errors.Join(ErrPublicBoughNative, errors.New("protected alias configuration changed"), err)
	}
	s.AliasConfig = alias
	if h.skipMain {
		s.Main, s.MainGit = "none", "none"
	} else {
		s.Main, err = h.reference(ctx, op, "main")
		if err != nil {
			return s, err
		}
		s.MainGit, err = h.reference(ctx, op, "main@git")
		if err != nil {
			return s, err
		}
	}
	s.HistoricalMainAccepted = s.Main != "conflict" && s.MainGit != "conflict" && (h.policy.CanonicalRepository == "" || h.repository != h.policy.CanonicalRepository || h.policy.HistoricalMain == "" || s.Main == h.policy.HistoricalMain)
	raw, err := h.query.Query(ctx, h.repository, op, "workspace", "list", "-T", jj.RegisteredRoomsTemplate)
	if err != nil {
		return s, err
	}
	rooms, err := publicBoughRows[jj.RegisteredRoom](raw, 100000)
	if err != nil {
		return s, err
	}
	s.Workspaces = []receipt.GenerationWorkspace{}
	for _, room := range rooms {
		if room.Root == nil {
			return s, ErrPublicBoughNative
		}
		s.Workspaces = append(s.Workspaces, receipt.GenerationWorkspace{Name: room.Name, Root: *room.Root, Target: room.Target, Parents: room.Parents, Empty: room.Empty, Conflict: room.Conflict})
	}
	sort.Slice(s.Workspaces, func(i, j int) bool { return s.Workspaces[i].Name < s.Workspaces[j].Name })
	if err := receipt.ValidateGenerationWorkspaces(s.Workspaces); err != nil {
		return s, err
	}
	defaultID, callerID := "", ""
	for _, row := range s.Workspaces {
		if row.Name == "default" && row.Root == h.repository {
			defaultID = row.Target
		}
		if row.Root == h.caller {
			callerID = row.Target
		}
	}
	s.Default, err = h.workspace(ctx, op, defaultID, s.Workspaces, true)
	if err != nil {
		return s, err
	}
	s.Caller, err = h.workspace(ctx, op, callerID, s.Workspaces, true)
	if err != nil {
		return s, err
	}
	c, err := h.workspace(ctx, op, candidate, s.Workspaces, false)
	if err != nil {
		return s, err
	}
	s.CandidateParents, s.CandidateBookmarks, s.CandidateWorkspaces = c.Parents, c.Bookmarks, c.Workspaces
	s.CandidateClean, s.CandidateOwnChanges = c.Conflict == "clean", c.State == "changes"
	if h.tree != nil {
		s.CandidateTree, err = h.tree(ctx, op, candidate)
	} else {
		objects, openErr := gitobject.Open(filepath.Join(h.repository, ".git"))
		if openErr != nil {
			return s, openErr
		}
		commit, readErr := objects.Commit(ctx, candidate)
		err = errors.Join(readErr, objects.Close())
		s.CandidateTree = commit.Tree
	}
	if err != nil || !state.Hex(s.CandidateTree, 40) {
		return s, errors.Join(ErrPublicBoughNative, err)
	}

	raw, err = h.query.Query(ctx, h.repository, op, "bookmark", "list", "--all-remotes", "--sort", "name", "-T", publicBoughBookmarksTemplate)
	if err != nil {
		return s, err
	}
	bookmarks, err := publicBoughRows[jj.BookmarkBinding](raw, 100000)
	if err != nil {
		return s, err
	}
	seen, local, git := map[string]bool{}, false, false
	boughLocal, boughGit := h.boughName == "", h.boughName == ""
	s.NetworkTrackingAbsent = true
	for _, bookmark := range bookmarks {
		remote := ""
		if bookmark.Remote != nil {
			remote = *bookmark.Remote
		}
		key := bookmark.Name + "\x00" + remote
		if bookmark.Name == "" || seen[key] || bookmark.Removed == nil || bookmark.Added == nil {
			return s, ErrPublicBoughNative
		}
		seen[key] = true
		if bookmark.Name != primary && bookmark.Name != h.boughName && (h.skipMain || bookmark.Name != "main") {
			continue
		}
		if remote != "" && remote != "git" {
			if bookmark.Tracked {
				s.NetworkTrackingAbsent = false
			}
			continue
		}
		if !bookmark.Present || bookmark.Conflict || bookmark.Normal == nil || !state.Hex(*bookmark.Normal, 40) || len(bookmark.Removed) != 0 || len(bookmark.Added) != 1 || bookmark.Added[0] != *bookmark.Normal {
			return s, ErrPublicBoughNative
		}
		if bookmark.Name == primary {
			if remote == "" {
				local = *bookmark.Normal == s.Trunk
			} else {
				git = *bookmark.Normal == s.Git
			}
		}
		if bookmark.Name == h.boughName {
			if remote == "" {
				boughLocal = *bookmark.Normal == h.boughHead
			} else {
				boughGit = *bookmark.Normal == h.boughHead
			}
		}
	}
	if !local || !git || !boughLocal || !boughGit {
		return s, ErrPublicBoughNative
	}
	return s, nil
}
