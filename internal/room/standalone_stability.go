package room

import (
	"bytes"
	"context"
	"errors"
	"github.com/prismyard/kukunochi/internal/state"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type inspectedLeaf struct {
	root *os.Root
	name string
	raw  []byte
	info os.FileInfo
	max  int64
}

func (b *Standalone) retainLeaf(root *os.Root, name string, max int64) ([]byte, os.FileInfo, error) {
	raw, info, err := readBoundRegular(root, name, max)
	if err == nil {
		b.leaves = append(b.leaves, inspectedLeaf{root, name, raw, info, max})
	}
	return raw, info, err
}
func (b *Standalone) recheckLeaves() error {
	for _, leaf := range b.leaves {
		raw, info, err := readBoundRegular(leaf.root, leaf.name, leaf.max)
		if err != nil || !bytes.Equal(raw, leaf.raw) || !sameMetadata(info, leaf.info) {
			return errors.New("inspection leaf bytes/ctime/identity changed: " + leaf.name)
		}
	}
	return nil
}
func reconciliationClear(cards *os.Root, name string) error {
	_, err := cards.Lstat(name + ".hold")
	if !errors.Is(err, os.ErrNotExist) {
		return errors.New("reconciliation hold present or lookup uncertain")
	}
	return nil
}
func resolveLocator(root string, raw []byte) string {
	literal := string(raw)
	if literal == "" || strings.ContainsAny(literal, "\x00\r\n") {
		return ""
	}
	if !filepath.IsAbs(literal) {
		literal = filepath.Join(root, ".jj", literal)
	}
	return filepath.Clean(literal)
}
func (b *Standalone) bindAnchor(ctx context.Context) error {
	p := b.profile
	control, _, err := b.retain(filepath.Join(p.RepositoryRoot, ".jj"))
	if err != nil {
		return err
	}
	info, err := control.Lstat("repo")
	if err != nil {
		return err
	}
	if info.IsDir() {
		if filepath.Join(p.RepositoryRoot, ".jj", "repo") != p.Repository {
			return errors.New("anchor shared repository mismatch")
		}
	} else {
		raw, _, err := b.retainLeaf(control, "repo", 4096)
		if err != nil {
			return err
		}
		if resolveLocator(p.RepositoryRoot, raw) != p.Repository {
			return errors.New("anchor locator shared repository mismatch")
		}
	}

	if _, _, err = b.retain(p.Repository); err != nil {
		return err
	}
	if _, _, err = b.retain(p.GitDirectory); err != nil {
		return err
	}
	store, _, err := b.retain(filepath.Join(p.Repository, "store"))
	if err != nil {
		return err
	}
	kind, _, err := b.retainLeaf(store, "type", 4096)
	if err != nil || string(kind) != "git" {
		return errors.New("anchor backing store is not exact Git type")
	}
	target, _, err := b.retainLeaf(store, "git_target", 4096)
	if err != nil {
		return err
	}
	literal := string(target)
	if literal == "" || strings.ContainsAny(literal, "\x00\r\n") {
		return errors.New("Git store locator invalid")
	}
	if !filepath.IsAbs(literal) {
		literal = filepath.Join(p.Repository, "store", literal)
	}
	if filepath.Clean(literal) != p.GitDirectory {
		return errors.New("anchor store Git locator mismatch")
	}
	for _, read := range []struct {
		args []string
		want string
	}{{[]string{"root"}, p.RepositoryRoot}, {[]string{"git", "root"}, p.GitDirectory}} {
		raw, diag, err := p.Reader.QueryWithDiagnostics(ctx, p.RepositoryRoot, "@", read.args...)
		if err != nil {
			return err
		}
		if len(diag) > 0 || string(raw) != read.want+"\n" {
			return errors.New("anchor root/Git physical association mismatch")
		}
	}
	return nil
}

func leafStateSHA(leaves []inspectedLeaf) (string, error) {
	type row struct {
		Path     string       `json:"path"`
		SHA256   string       `json:"sha256"`
		Identity FileIdentity `json:"identity"`
	}
	rows := map[string]row{}
	for _, leaf := range leaves {
		id, err := fileIdentity(leaf.info)
		if err != nil {
			return "", err
		}
		path := filepath.Join(leaf.root.Name(), leaf.name)
		rows[path] = row{path, state.Digest(leaf.raw), id}
	}
	paths := make([]string, 0, len(rows))
	for path := range rows {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	ordered := make([]row, 0, len(paths))
	for _, path := range paths {
		ordered = append(ordered, rows[path])
	}
	raw, err := state.Encode(ordered)
	if err != nil {
		return "", err
	}
	return state.Digest(raw), nil
}
func (b *Standalone) repositoryStateSHA() (string, error) {
	leaves := []inspectedLeaf{}
	for _, leaf := range b.leaves {
		root := leaf.root.Name()
		if root == filepath.Join(b.profile.Repository, "store") || root == b.profile.GitDirectory || (root == filepath.Join(b.profile.RepositoryRoot, ".jj") && leaf.name == "repo") {
			leaves = append(leaves, leaf)
		}
	}
	return leafStateSHA(leaves)
}

