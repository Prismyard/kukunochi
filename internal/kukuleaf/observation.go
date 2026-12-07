package kukuleaf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/room"
	"github.com/prismyard/kukunochi/internal/state"
)

type rootIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

type observation struct {
	Operation       string                  `json:"operation"`
	Root            string                  `json:"root"`
	Identity        rootIdentity            `json:"root_identity"`
	ControlIdentity rootIdentity            `json:"control_identity"`
	Primary         string                  `json:"primary"`
	Target          jj.RoomCommitFacts      `json:"target"`
	Rooms           []jj.RegisteredRoom     `json:"rooms"`
	Bookmarks       string                  `json:"bookmarks"`
	OwnCandidate    string                  `json:"own_candidate,omitempty"`
	Tree            string                  `json:"tree"`
	Patterns        []string                `json:"patterns"`
	WorkingCopy     string                  `json:"working_copy_sha256"`
	Physical        room.Physical           `json:"physical"`
	Tracked         map[string]room.Tracked `json:"tracked"`
	Card            state.Reference         `json:"card"`
	CardBytes       []byte                  `json:"card_bytes"`
	CreationName    string                  `json:"creation_name,omitempty"`
	CreationBytes   []byte                  `json:"creation_bytes,omitempty"`
}

func identify(info os.FileInfo) (rootIdentity, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0022 != 0 {
		return rootIdentity{}, errors.New("leaf root must be a physical caller-owned directory not writable by others")
	}
	return rootIdentity{Device: uint64(stat.Dev), Inode: stat.Ino}, nil
}

func query(ctx context.Context, bound *kukulocal.Binding, root, op string, args ...string) ([]byte, error) {
	raw, diagnostics, err := bound.Reader.QueryWithDiagnostics(ctx, root, op, args...)
	if err != nil || len(diagnostics) != 0 {
		return nil, errors.Join(err, errors.New("leaf read failed or emitted diagnostics"))
	}
	return raw, nil
}

func selected(ctx context.Context, bound *kukulocal.Binding, op, expression string, optional bool) (string, error) {
	raw, err := query(ctx, bound, bound.Configuration.View().Roots.Repository, op, "log", "--no-graph", "-r", expression, "-T", `commit_id ++ "\n"`)
	if err != nil {
		return "", err
	}
	if optional && len(raw) == 0 {
		return "", nil
	}
	id := strings.TrimSuffix(string(raw), "\n")
	if !state.Hex(id, 40) || string(raw) != id+"\n" {
		return "", errors.New("reference does not resolve to exactly one commit")
	}
	return id, nil
}

func bookmarkCensus(ctx context.Context, bound *kukulocal.Binding, op string) (string, error) {
	bindings, err := bound.Reader.BookmarkBindings(ctx, bound.Configuration.View().Roots.Repository, op)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(bindings)
	return string(raw), err
}

func bindLeafStore(root, repository string) error {
	control, _, err := state.OpenReadRoot(filepath.Join(root, ".jj"))
	if err != nil {
		return err
	}
	defer control.Close()
	info, err := control.Lstat("repo")
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 4096 {
		return errors.New("leaf shared-store locator must be a bounded regular file")
	}
	raw, err := control.ReadFile("repo")
	if err != nil || strings.ContainsAny(string(raw), "\x00\r\n") {
		return errors.New("leaf shared-store locator is unreadable or malformed")
	}
	named := string(raw)
	if !filepath.IsAbs(named) {
		named = filepath.Join(root, ".jj", named)
	}
	if filepath.Clean(named) != filepath.Join(repository, ".jj", "repo") {
		return errors.New("leaf locator does not name the configured shared store")
	}
	store, _, err := state.OpenReadRoot(named)
	if err == nil {
		err = store.Close()
	}
	return err
}

func observe(ctx context.Context, bound *kukulocal.Binding, name string) (out observation, err error) {
	d := bound.Configuration.View()
	out.Root = filepath.Join(d.Roots.Workspaces, name)
	root, info, err := state.OpenReadRoot(out.Root)
	if err != nil {
		return out, err
	}
	out.Identity, err = identify(info)
	root.Close()
	if err != nil {
		return out, err
	}
	if err := bindLeafStore(out.Root, d.Roots.Repository); err != nil {
		return out, err
	}
	control, controlInfo, err := state.OpenReadRoot(filepath.Join(out.Root, ".jj"))
	if err != nil {
		return out, err
	}
	out.ControlIdentity, err = identify(controlInfo)
	control.Close()
	if err != nil {
		return out, err
	}
	op, err := bound.Reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil {
		return out, err
	}
	out.Operation = op
	out.Rooms, err = bound.Reader.RegisteredRooms(ctx, d.Roots.Repository, op)
	if err != nil {
		return out, err
	}
	var registered *jj.RegisteredRoom
	for i := range out.Rooms {
		if out.Rooms[i].Name == name {
			registered = &out.Rooms[i]
		}
	}
	if registered == nil || registered.Root == nil || *registered.Root != out.Root {
		return out, errors.New("leaf name/root is not exactly registered in the selected repository")
	}
	out.Target, err = bound.Reader.RoomCommit(ctx, d.Roots.Repository, op, registered.Target)
	if err != nil {
		return out, err
	}
	if !out.Target.Empty || out.Target.Conflict || len(out.Target.Parents) == 0 || len(out.Target.Bookmarks) != 0 || !slices.Equal(out.Target.Workspaces, []string{name}) {
		return out, errors.New("leaf target must be an empty clean unbookmarked head checked out only here")
	}
	current, err := bound.Reader.RoomCurrent(ctx, out.Root, op)
	if err != nil || !reflect.DeepEqual(current, out.Target) {
		return out, errors.Join(err, errors.New("physical leaf target differs from its registry binding"))
	}
	descendants, err := query(ctx, bound, d.Roots.Repository, op, "log", "--no-graph", "-r", "descendants(commit_id("+out.Target.Commit+")) ~ commit_id("+out.Target.Commit+")", "-T", `commit_id ++ "\n"`)
	if err != nil || len(descendants) != 0 {
		return out, errors.Join(err, errors.New("leaf target has descendants or unreadable descendant custody"))
	}
	out.Primary, err = selected(ctx, bound, op, "bookmarks(exact:"+strconv.Quote(d.Lines().Primary)+")", false)
	if err != nil {
		return out, err
	}
	git, err := selected(ctx, bound, op, "remote_bookmarks(exact:"+strconv.Quote(d.Lines().Primary)+", exact:\"git\")", true)
	if err != nil || git != "" && git != out.Primary {
		return out, errors.Join(err, errors.New("selected protected line has split local/Git projections"))
	}
	for _, parent := range out.Target.Parents {
		if _, err := bound.Reader.RoomAncestry(ctx, d.Roots.Repository, op, out.Primary, parent, 1024); err != nil {
			return out, fmt.Errorf("leaf parent is not proven landed in the selected protected line: %w", err)
		}
	}
	out.OwnCandidate, err = selected(ctx, bound, op, "bookmarks(exact:"+strconv.Quote("candidate/"+name)+")", true)
	if err != nil {
		return out, err
	}
	if out.OwnCandidate != "" {
		if _, err := bound.Reader.RoomAncestry(ctx, d.Roots.Repository, op, out.Primary, out.OwnCandidate, 1024); err != nil {
			return out, errors.New("the leaf's candidate bookmark is not proven landed")
		}
	}
	cards := filepath.Join(d.Roots.Workspaces, ".cards")
	for _, suffix := range []string{".hold", ".retired"} {
		if _, err := os.Lstat(filepath.Join(cards, name+suffix)); !errors.Is(err, os.ErrNotExist) {
			return out, errors.New("leaf has a reconciliation hold, retirement, or unreadable disposition")
		}
	}
	out.CardBytes, err = state.Read(cards, name+".json", 1<<20)
	if err != nil {
		return out, err
	}
	card, gate := room.AdmitCard(out.CardBytes, name, out.Root)
	if gate != "" {
		return out, fmt.Errorf("leaf creation card gate %s", gate)
	}
	if _, err := bound.Reader.RoomAncestry(ctx, d.Roots.Repository, op, out.Target.Commit, card.Source, 1024); err != nil {
		return out, errors.New("leaf source is not proven an ancestor of its target")
	}
	out.Card = state.Reference{Path: filepath.Join(cards, name+".json"), SHA256: state.Digest(out.CardBytes)}
	out.CreationName = name + ".creation-op"
	out.CreationBytes, err = state.Read(cards, out.CreationName, 4<<20)
	if errors.Is(err, os.ErrNotExist) {
		out.CreationName, out.CreationBytes, err = "", nil, nil
	}
	if err != nil {
		return out, err
	}
	working, err := bound.Reader.RoomWorkingCopy(ctx, out.Root, op)
	if err != nil || !(len(working.Patterns) == 0 || slices.Equal(working.Patterns, []string{"."})) {
		return out, errors.Join(err, errors.New("leaf custom sparse state is held"))
	}
	out.Patterns, out.WorkingCopy = working.Patterns, state.Digest(working.Raw)
	objects, err := gitobject.Open(filepath.Join(d.Roots.Repository, ".git"))
	if err != nil {
		return out, err
	}
	defer func() {
		if closeErr := objects.Close(); closeErr != nil {
			out = observation{}
			err = errors.Join(err, closeErr)
		}
	}()
	commit, err := objects.Commit(ctx, out.Target.Commit)
	if err != nil || commit.Tree != working.Tree {
		return out, errors.Join(err, errors.New("leaf recorded checkout tree differs from its committed tree"))
	}
	out.Tree = commit.Tree
	entries, err := objects.Entries(ctx, commit.Tree)
	if err != nil {
		return out, err
	}
	out.Tracked = make(map[string]room.Tracked, len(entries))
	for _, entry := range entries {
		out.Tracked[entry.Path] = room.Tracked{Mode: entry.Mode, Blob: entry.ID}
	}
	out.Physical, err = room.InspectPhysical(out.Root, out.Tracked, len(out.Patterns) == 0)
	if err != nil {
		return out, fmt.Errorf("leaf has modified, ignored, untracked or unsupported physical content: %w", err)
	}
	bindings, err := bound.Reader.BookmarkBindings(ctx, d.Roots.Repository, op)
	if err != nil {
		return out, err
	}
	if err := jj.RequireSettledGitBookmarks(bindings); err != nil {
		return out, err
	}
	census, err := json.Marshal(bindings)
	if err != nil {
		return out, err
	}
	out.Bookmarks = string(census)
	fresh, err := bound.Reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil || fresh != op {
		return out, errors.Join(err, errors.New("repository operation changed during leaf classification"))
	}
	freshCard, err := state.Read(cards, name+".json", 1<<20)
	if err != nil || !bytes.Equal(freshCard, out.CardBytes) {
		return out, errors.Join(err, errors.New("leaf card changed during classification"))
	}
	return out, nil
}

