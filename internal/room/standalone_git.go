package room

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"

	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/state"
)

func (b *Standalone) gitRead(ctx context.Context, args ...string) ([]byte, error) {
	store, err := gitobject.Open(b.profile.GitDirectory)
	if err != nil {
		return nil, err
	}
	raw, err := store.Query(ctx, args...)
	err = errors.Join(err, store.Close())
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// The object reader does not interpret Git configuration. Admit only the
// unambiguous extension declaration, with no per-worktree policy to apply.
// Keep the existing conservative token refusals even in comments and values.
func checkRawGitConfig(config []byte) (bool, error) {
	lower := strings.ToLower(string(config))
	for _, token := range []string{"include", "promisor", "partialclone"} {
		if strings.Contains(lower, token) {
			return false, errors.New("external Git configuration refused")
		}
	}
	if !strings.Contains(lower, "worktreeconfig") {
		return false, nil
	}
	refused := errors.New("ambiguous Git worktree configuration")
	if strings.Count(lower, "worktree") != 1 || strings.ContainsAny(lower, "\x00\r") || strings.Contains(lower, "\\\n") {
		return false, refused
	}

	token := func(s, want string) bool { return len(s) == len(want) && strings.EqualFold(s, want) }
	inExtensions, declared, enabled := false, false, false
	for raw := range strings.Lines(string(config)) {
		line := strings.Trim(strings.TrimSuffix(raw, "\n"), " \t")
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			inExtensions = token(line, "[extensions]")
			if inExtensions {
				if declared {
					return false, refused
				}
				declared = true
			} else if strings.HasPrefix(strings.ToLower(line), "[extensions") {
				return false, refused
			}
			continue
		}
		if inExtensions {
			key, value, ok := strings.Cut(line, "=")
			if !ok || enabled || !token(strings.TrimRight(key, " \t"), "worktreeConfig") ||
				!token(strings.TrimLeft(value, " \t"), "true") {
				return false, refused
			}
			enabled = true
		}
	}
	if !enabled {
		return false, refused
	}
	return true, nil
}

func requireNoWorktreePolicy(root *os.Root) error {
	for _, name := range []string{"config.worktree", "commondir", "worktrees"} {
		if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return errors.New("Git worktree policy present or unverifiable")
		}
	}
	return nil
}

func (b *Standalone) rawTree(ctx context.Context, commit string, parents []string) (string, map[string]Tracked, error) {
	if _, _, err := b.retain(b.profile.GitDirectory + "/objects"); err != nil {
		return "", nil, err
	}
	root, _, err := b.retain(b.profile.GitDirectory)
	if err != nil {
		return "", nil, err
	}
	for _, path := range []string{"objects/info/alternates", "objects/info/http-alternates", "shallow"} {
		if _, err := root.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return "", nil, errors.New("external/partial Git dependency refused")
		}
	}
	config, _, err := b.retainLeaf(root, "config", 1<<20)
	if err != nil {
		return "", nil, err
	}
	worktree, err := checkRawGitConfig(config)
	if err != nil {
		return "", nil, err
	}
	if worktree {
		if err := requireNoWorktreePolicy(root); err != nil {
			return "", nil, err
		}
	}
	if !state.Hex(commit, 40) {
		return "", nil, errors.New("raw commit id unavailable")
	}
	raw, err := b.gitRead(ctx, "cat-file", "-p", commit)
	if err != nil {
		return "", nil, err
	}
	headers, _, ok := bytes.Cut(raw, []byte("\n\n"))
	if !ok {
		return "", nil, errors.New("malformed Git commit")
	}
	tree := ""
	gotParents := []string{}
	for _, line := range strings.Split(string(headers), "\n") {
		if strings.HasPrefix(line, "tree ") {
			if tree != "" {
				return "", nil, errors.New("duplicate tree")
			}
			tree = strings.TrimPrefix(line, "tree ")
		}
		if strings.HasPrefix(line, "parent ") {
			gotParents = append(gotParents, strings.TrimPrefix(line, "parent "))
		}
	}
	if !state.Hex(tree, 40) || strings.Join(gotParents, "\x00") != strings.Join(parents, "\x00") {
		return "", nil, errors.New("Git/JJ parent/tree mismatch")
	}
	raw, err = b.gitRead(ctx, "ls-tree", "-r", "-z", "--full-tree", tree)
	if err != nil {
		return "", nil, err
	}
	entries := map[string]Tracked{}
	if len(raw) > 0 && !bytes.HasSuffix(raw, []byte{0}) {
		return "", nil, errors.New("truncated raw tree")
	}
	for _, row := range bytes.Split(bytes.TrimSuffix(raw, []byte{0}), []byte{0}) {
		if len(row) == 0 {
			continue
		}
		header, path, ok := bytes.Cut(row, []byte{'\t'})
		fields := strings.Split(string(header), " ")
		if !ok || len(fields) != 3 || len(path) == 0 || fields[1] != "blob" || !state.Hex(fields[2], 40) {
			return "", nil, errors.New("raw tree type/record refused (gitlinks held)")
		}
		name := string(path)
		if _, exists := entries[name]; exists {
			return "", nil, errors.New("duplicate raw tree path")
		}
		entries[name] = Tracked{Mode: fields[0], Blob: fields[2]}
	}
	if err = validateTracked(entries); err != nil {
		return "", nil, err
	}

	if worktree {
		if err := requireNoWorktreePolicy(root); err != nil {
			return "", nil, err
		}
		b.worktreeRoot = root
	}
	return tree, entries, nil
}
