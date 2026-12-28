package gitobject

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
)

// Query is a closed compatibility vocabulary for the retained raw-reader ports.
// Arguments describe object operations, never a process or executable fallback.
func (s *Store) Query(ctx context.Context, args ...string) ([]byte, error) {
	if len(args) == 0 {
		return nil, errors.New("missing object query")
	}
	switch args[0] {
	case "cat-file":
		if len(args) != 3 {
			break
		}
		id := args[2]
		if args[1] == "-e" && strings.HasSuffix(id, "^{commit}") {
			_, err := s.Commit(ctx, strings.TrimSuffix(id, "^{commit}"))
			return nil, err
		}
		object, err := s.Read(ctx, id)
		if err != nil {
			return nil, err
		}
		if args[1] == "blob" && object.Kind == "blob" || args[1] == "-p" && object.Kind != "tree" {
			return object.Data, nil
		}
	case "rev-parse":
		if len(args) == 3 && args[1] == "--verify" && strings.HasSuffix(args[2], "^{tree}") {
			commit, err := s.Commit(ctx, strings.TrimSuffix(args[2], "^{tree}"))
			if err != nil {
				return nil, err
			}
			return []byte(commit.Tree + "\n"), nil
		}
	case "rev-list":
		if len(args) == 5 && args[1] == "--parents" && args[2] == "-n" && args[3] == "1" {
			commit, err := s.Commit(ctx, args[4])
			if err != nil {
				return nil, err
			}
			return []byte(strings.Join(append([]string{args[4]}, commit.Parents...), " ") + "\n"), nil
		}
	case "ls-tree":
		if len(args) < 2 {
			break
		}
		id := args[len(args)-1]
		object, err := s.Read(ctx, id)
		if err != nil {
			return nil, err
		}
		if object.Kind == "commit" {
			commit, err := s.Commit(ctx, id)
			if err != nil {
				return nil, err
			}
			id = commit.Tree
		} else if object.Kind != "tree" {
			return nil, errors.New("expected commit or tree")
		}
		long := false
		for _, flag := range args[1 : len(args)-1] {
			switch flag {
			case "-r", "-z", "--full-tree":
			case "-l":
				long = true
			default:
				return nil, errors.New("unknown tree query flag")
			}
		}
		entries, err := s.Entries(ctx, id)
		if err != nil {
			return nil, err
		}
		var out bytes.Buffer
		for _, entry := range entries {
			if long {
				blob, err := s.Read(ctx, entry.ID)
				if err != nil {
					return nil, err
				}
				_, _ = fmt.Fprintf(&out, "%s %s %s %d\t%s\x00", entry.Mode, entry.Kind, entry.ID, len(blob.Data), entry.Path)
			} else {
				_, _ = fmt.Fprintf(&out, "%s %s %s\t%s\x00", entry.Mode, entry.Kind, entry.ID, entry.Path)
			}
		}
		return out.Bytes(), nil
	}

	if len(args) == 7 && args[0] == "diff-tree" && strings.Join(args[1:5], " ") == "--no-commit-id --name-status -r -z" {
		before, err := s.Commit(ctx, args[5])
		if err != nil {
			return nil, err
		}
		after, err := s.Commit(ctx, args[6])
		if err != nil {
			return nil, err
		}
		old, err := s.Entries(ctx, before.Tree)
		if err != nil {
			return nil, err
		}
		current, err := s.Entries(ctx, after.Tree)
		if err != nil {
			return nil, err
		}
		oldMap := map[string]Entry{}
		newMap := map[string]Entry{}
		for _, entry := range old {
			oldMap[entry.Path] = entry
		}
		for _, entry := range current {
			newMap[entry.Path] = entry
		}
		var out bytes.Buffer
		for _, entry := range old {
			if _, exists := newMap[entry.Path]; !exists {
				_, _ = fmt.Fprintf(&out, "D\x00%s\x00", entry.Path)
			}
		}
		for _, entry := range current {
			previous, exists := oldMap[entry.Path]
			if !exists {
				_, _ = fmt.Fprintf(&out, "A\x00%s\x00", entry.Path)
			} else if previous.Mode != entry.Mode || previous.ID != entry.ID {
				_, _ = fmt.Fprintf(&out, "M\x00%s\x00", entry.Path)
			}
		}
		return out.Bytes(), nil
	}
	return nil, errors.New("unsupported native object query")
}
