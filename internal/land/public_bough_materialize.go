package land

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

type foldImportRef struct{ Target, Symbolic string }
type PublicBoughGitTool struct{ Path, SHA256 string }
type foldImportView struct {
	Snapshot        TransactionSnapshot
	Bookmarks, Tags []string
	HEAD            string
	Refs            map[string]foldImportRef
}

// MaterializeFold copies the checked private object closure and indexes it via
// native import. It never lands or projects. The transient tag protocol is the
// same bounded admission used by the native replica owner, not a raw ref move.
func (b *PublicBoughBackend) MaterializeFold(ctx context.Context, fold *PreparedFold, git PublicBoughGitTool) (err error) {
	if b == nil || ctx == nil || fold == nil || fold.candidate == nil || !state.Hex(git.SHA256, 64) {
		return ErrPublicBoughNative
	}
	if err := b.verify(ctx); err != nil {
		return err
	}
	release, err := b.store.Acquire(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, release()) }()
	if err := b.observer.Hooks.RecheckConfig(ctx, "materialize", ""); err != nil {
		return err
	}
	before, err := b.foldImportView(ctx, fold.intent.ExpectedMain, git)
	if err != nil {
		return err
	}
	if before.Snapshot.Trunk != fold.intent.ExpectedMain || before.Snapshot.Git != fold.intent.ExpectedMain {
		return errors.Join(ErrPublicBoughNative, errors.New("primary changed before object admission"))
	}
	if err := copyFoldObjects(ctx, fold.source, filepath.Join(b.observer.Repository, ".git"), fold.candidate); err != nil {
		return err
	}
	tag := "kukunochi-public-fold/" + fold.record.SHA256
	ref := "refs/tags/" + tag
	if _, exists := before.Refs[ref]; exists {
		return errors.New("fold import tag already exists; original custody is uncertain")
	}
	for _, row := range before.Tags {
		var value struct {
			Name string `json:"name"`
		}
		if json.Unmarshal([]byte(row), &value) != nil || value.Name == tag {
			return ErrPublicBoughNative
		}
	}
	keep := "refs/jj/keep/" + fold.intent.Candidate
	if value, exists := before.Refs[keep]; exists && value != (foldImportRef{Target: fold.intent.Candidate}) {
		return ErrPublicBoughNative
	}
	ready, err := b.foldImportView(ctx, fold.intent.ExpectedMain, git)
	if err != nil || !reflect.DeepEqual(before, ready) {
		return errors.Join(ErrPublicBoughNative, err)
	}
	raw, err := b.history.query.Query(ctx, b.observer.Repository, ready.Snapshot.Operation, "log", "--no-graph", "-r", "commit_id("+fold.intent.Candidate+")", "-T", `commit_id ++ "\n"`)
	if err != nil {
		return err
	}
	if bytes.Equal(raw, []byte(fold.intent.Candidate+"\n")) {
		return b.proveFoldImport(ctx, fold, git, before, false)
	}
	if len(raw) != 0 || foldImportSynced(before.Bookmarks, before.Refs) != nil {
		return ErrPublicBoughNative
	}
	input := []byte("start\ncreate " + ref + " " + fold.intent.Candidate + "\nprepare\ncommit\n")
	result, err := b.foldGit(ctx, git, input, "update-ref", "--no-deref", "--stdin")
	if err != nil || result.Exit != 0 || !bytes.Equal(result.Stdout, []byte("start: ok\nprepare: ok\ncommit: ok\n")) || len(result.Stderr) != 0 {
		return errors.Join(err, errors.New("fold import tag creation is uncertain; no cleanup or replacement import"))
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
		defer cancel()
		refs, readErr := b.foldGitRefs(cleanup, git)
		if readErr != nil || refs[ref] != (foldImportRef{Target: fold.intent.Candidate}) {
			err = errors.Join(err, readErr, ErrPublicBoughNative)
			return
		}
		result, removeErr := b.foldGit(cleanup, git, []byte("start\ndelete "+ref+" "+fold.intent.Candidate+"\nprepare\ncommit\n"), "update-ref", "--no-deref", "--stdin")
		if removeErr != nil || result.Exit != 0 || !bytes.Equal(result.Stdout, []byte("start: ok\nprepare: ok\ncommit: ok\n")) || len(result.Stderr) != 0 {
			err = errors.Join(err, removeErr, ErrPublicBoughNative)
			return
		}

		err = errors.Join(err, b.foldNativeImport(cleanup), b.proveFoldImport(cleanup, fold, git, before, true))
	}()
	return b.foldNativeImport(ctx)
}

func (b *PublicBoughBackend) foldGit(ctx context.Context, git PublicBoughGitTool, stdin []byte, args ...string) (PublicBoughProcessResult, error) {
	fd, err := b.store.HeldFile()
	if err != nil {
		return PublicBoughProcessResult{}, err
	}
	env := []string{"HOME=/nonexistent", "LC_ALL=C", "TZ=UTC", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0", "GIT_NO_LAZY_FETCH=1"}
	argv := append([]string{"--no-replace-objects", "-c", "core.hooksPath=/dev/null", "-C", b.observer.Repository}, args...)
	r, err := publicBoughRunProcess(ctx, b.process, PublicBoughProcessRequest{Executable: git.Path, SHA256: git.SHA256, Dir: b.reader.Dir, Args: argv, Env: env, Stdin: stdin, ExtraFiles: []*os.File{fd}, OutputLimit: publicBoughNativeReadBytes})
	if err == nil && r.Exit == 0 {
		b.confirmContainedExit(fd)
	}
	return r, err
}
func (b *PublicBoughBackend) foldGitRefs(ctx context.Context, git PublicBoughGitTool) (map[string]foldImportRef, error) {
	r, err := b.foldGit(ctx, git, nil, "for-each-ref", "--sort=refname", "--format=%(refname)%00%(objectname)%00%(symref)")
	if err != nil || r.Exit != 0 || len(r.Stderr) != 0 {
		return nil, errors.Join(err, ErrPublicBoughNative)
	}
	refs := map[string]foldImportRef{}
	if len(r.Stdout) == 0 {
		return refs, nil
	}
	if r.Stdout[len(r.Stdout)-1] != '\n' {
		return nil, ErrPublicBoughNative
	}
	for _, row := range bytes.Split(r.Stdout[:len(r.Stdout)-1], []byte{'\n'}) {
		fields := bytes.Split(row, []byte{0})
		if len(fields) != 3 || !strings.HasPrefix(string(fields[0]), "refs/") || !state.Hex(string(fields[1]), 40) {
			return nil, ErrPublicBoughNative
		}
		name := string(fields[0])
		if _, exists := refs[name]; exists {
			return nil, ErrPublicBoughNative
		}
		refs[name] = foldImportRef{string(fields[1]), string(fields[2])}
	}
	return refs, nil
}
func (b *PublicBoughBackend) foldNativeImport(ctx context.Context) error {
	fd, err := b.store.HeldFile()
	if err != nil {
		return err
	}
	args := []string{"-R", b.observer.Repository, "--ignore-working-copy", "--at-operation", "@", "--config", "git.abandon-unreachable-commits=false", "--config", "git.record-synthetic-predecessors=false", "git", "import"}
	r, err := publicBoughRunProcess(ctx, b.process, PublicBoughProcessRequest{Executable: b.reader.Executable, SHA256: b.executable, Dir: b.reader.Dir, Args: args, Env: b.reader.Env, ExtraFiles: []*os.File{fd}, OutputLimit: publicBoughNativeReadBytes})
	if err != nil || r.Exit != 0 {
		return errors.Join(err, errors.New("native fold import outcome is uncertain"))
	}
	b.confirmContainedExit(fd)
	return b.store.Recheck()
}
func (b *PublicBoughBackend) foldImportView(ctx context.Context, candidate string, git PublicBoughGitTool) (view foldImportView, err error) {
	op, err := b.operation(ctx)
	if err != nil {
		return view, err
	}
	view.Snapshot, err = b.historyCopy().snapshotAt(ctx, op, candidate)
	if err != nil {
		return view, err
	}
	for _, target := range []struct {
		kind string
		dst  *[]string
	}{{"bookmark", &view.Bookmarks}, {"tag", &view.Tags}} {
		raw, e := b.history.query.Query(ctx, b.observer.Repository, op, target.kind, "list", "--all-remotes", "--sort", "name", "-T", `json(self) ++ "\n"`)
		if e != nil {
			return view, e
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		rows := []string{}
		for {
			var row map[string]any
			e := decoder.Decode(&row)
			if e == io.EOF {
				break
			}
			if e != nil || row == nil {
				return view, ErrPublicBoughNative
			}
			encoded, e := json.Marshal(row)
			if e != nil {
				return view, e
			}
			rows = append(rows, string(encoded))
			if len(rows) > 100000 {
				return view, ErrPublicBoughNative
			}
		}
		sort.Strings(rows)
		for n := 1; n < len(rows); n++ {
			if rows[n] == rows[n-1] {
				return view, ErrPublicBoughNative
			}
		}
		*target.dst = rows
	}
	head, e := foldImportHEAD(b.observer.Repository)
	if e != nil || len(head) > 4096 {
		return view, errors.Join(e, ErrPublicBoughNative)
	}
	view.HEAD = string(head)
	view.Refs, err = b.foldGitRefs(ctx, git)
	if err != nil {
		return view, err
	}
	final, e := b.operation(ctx)
	if e != nil || final != op {
		return view, errors.Join(e, ErrPublicBoughNative)
	}
	return view, b.store.Recheck()
}
func (b *PublicBoughBackend) proveFoldImport(ctx context.Context, fold *PreparedFold, git PublicBoughGitTool, before foldImportView, imported bool) error {
	after, err := b.foldImportView(ctx, fold.intent.ExpectedMain, git)
	if err != nil {
		return err
	}
	keep := "refs/jj/keep/" + fold.intent.Candidate
	if _, exists := before.Refs[keep]; imported && !exists {
		if after.Refs[keep] != (foldImportRef{Target: fold.intent.Candidate}) {
			return ErrPublicBoughNative
		}
		delete(after.Refs, keep)
	}
	before.Snapshot.Operation, after.Snapshot.Operation = "", ""
	if !reflect.DeepEqual(before, after) {
		return errors.Join(ErrPublicBoughNative, errors.New("object admission changed protected refs, workspaces, HEAD or unrelated references"))
	}
	op, err := b.operation(ctx)
	if err != nil {
		return err
	}
	raw, err := b.history.query.Query(ctx, b.observer.Repository, op, "log", "--no-graph", "-r", "commit_id("+fold.intent.Candidate+")", "-T", `commit_id ++ "\n"`)
	if err != nil || !bytes.Equal(raw, []byte(fold.intent.Candidate+"\n")) {
		return errors.Join(err, ErrPublicBoughNative)
	}
	return b.verify(ctx)
}

func foldImportSynced(rows []string, refs map[string]foldImportRef) error {
	type bookmark struct {
		Name           string   `json:"name"`
		Remote         string   `json:"remote,omitempty"`
		Target         []string `json:"target"`
		TrackingTarget []string `json:"tracking_target,omitempty"`
	}
	bindings := map[string]bookmark{}
	for _, raw := range rows {
		var row bookmark
		decoder := json.NewDecoder(strings.NewReader(raw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&row) != nil || row.Name == "" || row.Target == nil || len(row.Target) > 1 || len(row.Target) == 1 && !state.Hex(row.Target[0], 40) {
			return ErrPublicBoughNative
		}
		key := row.Name + "\x00" + row.Remote
		if _, ok := bindings[key]; ok {
			return ErrPublicBoughNative
		}
		bindings[key] = row
	}
	matches := func(row bookmark, present bool, ref foldImportRef, exists bool) bool {
		if !present || len(row.Target) == 0 {
			return !exists
		}
		return exists && ref.Symbolic == "" && row.Target[0] == ref.Target
	}
	for _, row := range bindings {
		name := "refs/heads/" + row.Name
		if row.Remote != "" && row.Remote != "git" {
			name = "refs/remotes/" + row.Remote + "/" + row.Name
		}
		ref, exists := refs[name]
		if !matches(row, true, ref, exists) {
			return ErrPublicBoughNative
		}
	}
	for name, ref := range refs {
		if local, ok := strings.CutPrefix(name, "refs/heads/"); ok {
			for _, suffix := range []string{"\x00", "\x00git"} {
				row, present := bindings[local+suffix]
				if !matches(row, present, ref, true) {
					return ErrPublicBoughNative
				}
			}
		} else if remote, ok := strings.CutPrefix(name, "refs/remotes/"); ok {
			group, local, valid := strings.Cut(remote, "/")
			if !valid || group == "git" || local == "HEAD" {
				continue
			}
			row, present := bindings[local+"\x00"+group]
			if !matches(row, present, ref, true) {
				return ErrPublicBoughNative
			}
		}
	}
	return nil
}

// copyFoldObjects never follows or replaces an existing object. Only the exact
// verified private loose closure is admitted; source parent objects stay local.
func copyFoldObjects(ctx context.Context, source, destination string, candidate *bundle.PortableTree) (err error) {
	if ctx == nil || candidate == nil || source == destination {
		return ErrPublicBoughNative
	}
	objects, err := gitobject.Open(source)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, objects.Close()) }()
	root, _, err := state.OpenReadRoot(filepath.Join(source, "objects"))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	dst, _, err := state.OpenReadRoot(filepath.Join(destination, "objects"))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dst.Close()) }()
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	fans, err := dir.ReadDir(-1)
	err = errors.Join(err, dir.Close())
	if err != nil {
		return err
	}
	count, total := 0, int64(0)
	for _, fan := range fans {
		if !state.Hex(fan.Name(), 2) || !fan.IsDir() {
			return ErrPublicBoughNative
		}
		f, err := root.Open(fan.Name())
		if err != nil {
			return err
		}
		entries, err := f.ReadDir(-1)
		err = errors.Join(err, f.Close())
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			id := fan.Name() + entry.Name()
			if !state.Hex(id, 40) || !entry.Type().IsRegular() {
				return ErrPublicBoughNative
			}
			object, err := objects.Read(ctx, id)
			if err != nil {
				return err
			}
			total += int64(len(object.Data))
			count++
			if total > bundle.DefaultPortableMaxBytes+(16<<20) || count > 200000 {
				return ErrPublicBoughNative
			}
			if err := dst.Mkdir(fan.Name(), 0755); err != nil && !errors.Is(err, os.ErrExist) {
				return err
			}
			path := fan.Name() + "/" + entry.Name()
			in, err := root.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				return err
			}
			info, err := in.Stat()
			if err != nil || !info.Mode().IsRegular() || info.Size() > bundle.DefaultPortableMaxBytes {
				_ = in.Close()
				return ErrPublicBoughNative
			}
			out, err := dst.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0444)
			if errors.Is(err, os.ErrExist) {
				_ = in.Close()
				existing, e := gitobject.Open(destination)
				if e != nil {
					return e
				}
				other, e := existing.Read(ctx, id)
				e = errors.Join(e, existing.Close())
				if e != nil || object.Kind != other.Kind || !bytes.Equal(object.Data, other.Data) {
					return errors.Join(e, ErrPublicBoughNative)
				}
				continue
			}
			if err != nil {
				_ = in.Close()
				return err
			}
			_, copyErr := io.Copy(out, io.LimitReader(in, info.Size()+1))
			err = errors.Join(copyErr, out.Sync(), out.Close(), in.Close())
			if err != nil {
				return err
			}
		}
		parent, e := dst.Open(fan.Name())
		if e != nil {
			return e
		}
		if e = errors.Join(parent.Sync(), parent.Close()); e != nil {
			return e
		}
	}
	directory, e := dst.Open(".")
	if e != nil {
		return e
	}
	if e = errors.Join(directory.Sync(), directory.Close()); e != nil {
		return e
	}
	actual, err := bundle.BuildPortable(ctx, destination, candidate.Commit(), bundle.DefaultPortableMaxBytes)
	if err != nil || actual.Digest() != candidate.Digest() {
		return errors.Join(err, fmt.Errorf("exact imported object closure differs: %s", strconv.Quote(candidate.Commit())))
	}
	return nil
}

func foldImportHEAD(repository string) (raw []byte, err error) {
	root, _, err := state.OpenReadRoot(filepath.Join(repository, ".git"))
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	before, err := root.Lstat("HEAD")
	if err != nil || !before.Mode().IsRegular() || before.Size() > 4096 {
		return nil, errors.Join(err, ErrPublicBoughNative)
	}
	f, err := root.OpenFile("HEAD", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	opened, err := f.Stat()
	if err != nil || !publicBoughSameFile(before, opened) {
		return nil, errors.Join(err, ErrPublicBoughNative)
	}
	raw, err = io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(raw) == 0 || len(raw) > 4096 {
		return nil, errors.Join(err, ErrPublicBoughNative)
	}
	after, statErr := f.Stat()
	named, namedErr := root.Lstat("HEAD")
	if statErr != nil || namedErr != nil || !publicBoughSameFile(opened, after) || !publicBoughSameFile(after, named) || after.Size() != int64(len(raw)) {
		return nil, errors.Join(statErr, namedErr, ErrPublicBoughNative)
	}
	return raw, nil
}
func publicBoughSameFile(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Mode() != b.Mode() || a.Size() != b.Size() || a.ModTime() != b.ModTime() {
		return false
	}
	x, ok := a.Sys().(*syscall.Stat_t)
	y, other := b.Sys().(*syscall.Stat_t)
	return ok && other && x.Uid == y.Uid && x.Nlink == y.Nlink && sysport.Ctim(x) == sysport.Ctim(y)
}
