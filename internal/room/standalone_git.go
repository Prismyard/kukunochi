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

	lower := strings.ToLower(string(config))
	for _, token := range []string{"include", "promisor", "partialclone", "worktreeconfig"} {
		if strings.Contains(lower, token) {
			return "", nil, errors.New("external Git configuration refused")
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
	return tree, entries, nil
}

