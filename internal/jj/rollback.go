package jj

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/prismyard/kukunochi/internal/rawtree"
)

// PrepareRollback creates a new detached child with the full restored tree.
// Every write ignores working copies; no existing commit, workspace or
// bookmark is rewritten. The caller must hold the guard's generation lease.
func (m Mutator) PrepareRollback(ctx context.Context, root, expected, good string) (string, error) {
	if !scopeHex(expected, 40) || !scopeHex(good, 40) || expected == good {
		return "", errors.New("rollback requires distinct full expected and restore commit IDs")
	}
	r := Reader{Executable: m.Executable, Env: m.Env, Dir: m.Dir}
	op, err := r.CaptureOperation(ctx, root)
	if err != nil {
		return "", err
	}
	raw, err := r.Query(ctx, root, op, "log", "--no-graph", "-r", "commit_id("+good+") & ancestors(commit_id("+expected+"))", "-T", `commit_id ++ "\n"`)
	if err != nil || string(raw) != good+"\n" {
		return "", errors.New("rollback restore commit is not an ancestor of the expected tip")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	description := "kuku rollback " + hex.EncodeToString(nonce[:]) + " restore " + good

	if _, err := m.run(ctx, root, "--ignore-working-copy", "--config", `revset-aliases."immutable_heads()"="none()"`, "new", "--no-edit", "-m", description, "commit_id("+expected+")"); err != nil {
		return "", err
	}
	created, err := r.CaptureOperation(ctx, root)
	if err != nil {
		return "", err
	}
	resolve := func(operation string) (string, error) {
		quoted, _ := json.Marshal(description)
		raw, err := r.Query(ctx, root, operation, "log", "--no-graph", "-r", "description(substring:"+string(quoted)+")", "-T", `commit_id ++ "\n"`)
		if err != nil || len(raw) != 41 || raw[40] != '\n' || !scopeHex(string(raw[:40]), 40) {
			return "", fmt.Errorf("rollback detached identity is not singular: %w", ErrScopeEvidence)
		}
		return string(raw[:40]), nil
	}
	candidate, err := resolve(created)
	if err != nil {
		return "", err
	}
	if _, err := m.run(ctx, root, "--ignore-working-copy", "--config", `revset-aliases."immutable_heads()"="none()"`, "restore", "--from", "commit_id("+good+")", "--to", "commit_id("+candidate+")"); err != nil {
		return "", err
	}
	restored, err := r.CaptureOperation(ctx, root)
	if err != nil {
		return "", err
	}
	candidate, err = resolve(restored)
	if err != nil {
		return "", err
	}
	raw, err = r.Query(ctx, root, restored, "log", "--no-graph", "-r", "commit_id("+candidate+")", "-T", `parents.map(|p| p.commit_id()).join(",") ++ "\n" ++ if(conflict, "conflict", "clean") ++ "\n"`)
	fields := strings.Split(string(raw), "\n")
	if err != nil || len(fields) != 3 || fields[0] != expected || fields[1] != "clean" || fields[2] != "" {
		return "", errors.New("rollback candidate is not a detached clean child of the expected tip")
	}
	names, err := r.WorkspacesForCommit(ctx, root, restored, candidate)
	if err != nil || len(names) != 0 {
		return "", errors.New("rollback candidate is not detached from registered workspaces")
	}
	tree, err := rawtree.ResolveTree(ctx, filepath.Join(root, ".git"), candidate)
	goodTree, goodErr := rawtree.ResolveTree(ctx, filepath.Join(root, ".git"), good)
	if err != nil || goodErr != nil || tree != goodTree {
		return "", errors.New("rollback candidate does not restore the complete target tree")
	}
	return candidate, nil
}

// DiscardRollback abandons a restoring commit that PrepareRollback created and
// that was never landed. It first proves the commit is exactly such a leftover:
// its description, sole parent and tree match the preparation, and no
// workspace, bookmark or descendant refers to it. Anything else is left alone
// and reported. The caller must hold the guard's generation lease.
func (m Mutator) DiscardRollback(ctx context.Context, root, expected, good, candidate string) error {
	if !scopeHex(expected, 40) || !scopeHex(good, 40) || !scopeHex(candidate, 40) || candidate == expected || candidate == good {
		return errors.New("rollback discard requires distinct full expected, restore and candidate commit IDs")
	}
	r := Reader{Executable: m.Executable, Env: m.Env, Dir: m.Dir}
	op, err := r.CaptureOperation(ctx, root)
	if err != nil {
		return err
	}
	exact := "commit_id(" + candidate + ")"
	raw, err := r.Query(ctx, root, op, "log", "--no-graph", "-r", exact, "-T", `description ++ "\x1f" ++ parents.map(|p| p.commit_id()).join(",") ++ "\x1f" ++ local_bookmarks.len() ++ "\x1f" ++ remote_bookmarks.len()`)
	if err != nil {
		return err
	}
	fields := strings.Split(string(raw), "\x1f")
	description, restored, found := "", "", false
	if len(fields) == 4 {
		description, restored, found = strings.Cut(strings.TrimSuffix(fields[0], "\n"), " restore ")
	}
	nonce, prefixed := strings.CutPrefix(description, "kuku rollback ")
	if !found || !prefixed || !scopeHex(nonce, 32) || restored != good || fields[1] != expected || fields[2] != "0" || fields[3] != "0" {
		return errors.New("rollback discard target is not an unreferenced restoring commit of this preparation")
	}
	raw, err = r.Query(ctx, root, op, "log", "--no-graph", "-r", "children("+exact+")", "-T", `commit_id ++ "\n"`)
	if err != nil || len(raw) != 0 {
		return errors.Join(err, errors.New("rollback discard target has descendants"))
	}
	names, err := r.WorkspacesForCommit(ctx, root, op, candidate)
	if err != nil || len(names) != 0 {
		return errors.Join(err, errors.New("rollback discard target is a workspace target"))
	}
	tree, err := rawtree.ResolveTree(ctx, filepath.Join(root, ".git"), candidate)
	goodTree, goodErr := rawtree.ResolveTree(ctx, filepath.Join(root, ".git"), good)
	if err != nil || goodErr != nil || tree != goodTree {
		return errors.New("rollback discard target does not hold the restored tree")
	}

	if _, err := m.run(ctx, root, "--ignore-working-copy", "--config", `revset-aliases."immutable_heads()"="none()"`, "abandon", exact); err != nil {
		return err
	}
	after, err := r.CaptureOperation(ctx, root)
	if err != nil {
		return err
	}
	raw, err = r.Query(ctx, root, after, "log", "--no-graph", "-r", "::visible_heads() & "+exact, "-T", `commit_id ++ "\n"`)
	if err != nil || len(raw) != 0 {
		return errors.Join(err, errors.New("rollback discard did not hide the restoring commit"))
	}
	return nil
}
