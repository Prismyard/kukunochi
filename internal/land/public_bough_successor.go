package land

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"sort"
	"time"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/profile"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
)

type foldSuccessorView struct {
	Snapshot  TransactionSnapshot
	Bough     string
	Bookmarks []jj.BookmarkBinding
	Tags      []string
}

func (b *PublicBoughBackend) successorOriginal(ctx context.Context, raw []byte) (receipt.FoldSuccessorRequest, boughpublic.Live, boughpublic.Event, error) {
	n, err := receipt.DecodeFoldSuccessorRequest(raw)
	if err != nil {
		return n, boughpublic.Live{}, boughpublic.Event{}, err
	}
	s, f := boughpublic.ReadSnapshot(ctx, b.attachments.roots, b.attachments.duties)
	if f != nil {
		return n, boughpublic.Live{}, boughpublic.Event{}, f
	}
	key := boughpublic.Generation{BoughID: n.BoughID, FormationSHA256: n.FormationSHA256}
	row, origin, f := boughpublic.ReadRetainedOperation(ctx, b.attachments.roots, s, key, n.IntentSHA256)
	if f != nil {
		return n, row, origin, f
	}
	i := row.Intent
	primary, _, policyErr := b.policy.PrimaryBinding()
	if policyErr != nil || i.Kind != "fold" || i.Epoch != n.Epoch || i.Candidate != n.Candidate || i.CheckedTree != n.Tree || i.ExpectedBough != n.Expected || row.Formation.Primary != n.Primary || row.Formation.Bookmark != n.Bough || n.Repository != b.observer.Repository || n.Primary != primary {
		return n, row, origin, ErrPublicBoughNative
	}
	return n, row, origin, b.verify(ctx)
}

func (b *PublicBoughBackend) successorView(ctx context.Context, n receipt.FoldSuccessorRequest, op string) (view foldSuccessorView, err error) {
	h := b.historyCopy()
	h.boughName, h.boughHead = "", ""
	view.Snapshot, err = h.snapshotAt(ctx, op, n.Candidate)
	if err != nil {
		return view, err
	}
	if view.Snapshot.Trunk != n.Candidate || view.Snapshot.Git != n.Candidate || view.Snapshot.Alias != n.Candidate || view.Snapshot.CandidateTree != n.Tree || !view.Snapshot.CandidateClean || len(view.Snapshot.CandidateWorkspaces) != 0 {
		return view, ErrPublicBoughNative
	}
	for _, name := range []string{n.Bough, n.Bough + "@git"} {
		tip, e := h.reference(ctx, op, name)
		if e != nil {
			return view, e
		}
		if view.Bough != "" && view.Bough != tip {
			return view, ErrPublicBoughNative
		}
		view.Bough = tip
	}
	if view.Bough != n.Expected && view.Bough != n.Candidate {
		return view, ErrPublicBoughNative
	}
	raw, err := h.query.Query(ctx, h.repository, op, "bookmark", "list", "--all-remotes", "--sort", "name", "-T", publicBoughBookmarksTemplate)
	if err != nil {
		return view, err
	}
	view.Bookmarks, err = publicBoughRows[jj.BookmarkBinding](raw, 100000)
	if err != nil {
		return view, err
	}
	seen := map[string]bool{}
	local, git := false, false
	for _, row := range view.Bookmarks {
		remote := ""
		if row.Remote != nil {
			remote = *row.Remote
		}
		key := row.Name + "\x00" + remote
		if seen[key] || row.Name == "" || row.Added == nil || row.Removed == nil {
			return view, ErrPublicBoughNative
		}
		seen[key] = true
		if row.Name != n.Bough {
			continue
		}
		if remote != "" && remote != "git" {
			if row.Tracked {
				return view, ErrPublicBoughNative
			}
			continue
		}
		if !row.Present || row.Conflict || row.Normal == nil || *row.Normal != view.Bough || len(row.Removed) != 0 || !reflect.DeepEqual(row.Added, []string{view.Bough}) {
			return view, ErrPublicBoughNative
		}
		if remote == "" {
			local = true
		} else {
			git = true
		}
	}
	if !local || !git {
		return view, ErrPublicBoughNative
	}
	raw, err = h.query.Query(ctx, h.repository, op, "tag", "list", "--all-remotes", "--sort", "name", "-T", `json(self) ++ "\n"`)
	if err != nil {
		return view, err
	}
	view.Tags = []string{}
	if len(raw) > 0 {
		if raw[len(raw)-1] != '\n' {
			return view, ErrPublicBoughNative
		}
		for _, row := range bytes.Split(raw[:len(raw)-1], []byte{'\n'}) {
			var value map[string]any
			if state.Decode(row, &value) != nil {
				return view, ErrPublicBoughNative
			}
			encoded, e := state.Encode(value)
			if e != nil {
				return view, e
			}
			view.Tags = append(view.Tags, string(encoded))
			if len(view.Tags) > 100000 {
				return view, ErrPublicBoughNative
			}
		}
		sort.Strings(view.Tags)
	}
	return view, nil
}

func successorViewDigest(view foldSuccessorView) string {
	raw, _ := state.Encode(view)
	return state.Digest(raw)
}
func normalizeSuccessorView(view foldSuccessorView, n receipt.FoldSuccessorRequest) foldSuccessorView {
	view.Snapshot.Operation = ""
	view.Bough = ""
	bookmarks := []string{}
	for _, name := range view.Snapshot.CandidateBookmarks {
		if name != n.Bough {
			bookmarks = append(bookmarks, name)
		}
	}
	view.Snapshot.CandidateBookmarks = bookmarks
	rows := []jj.BookmarkBinding{}
	for _, row := range view.Bookmarks {
		if row.Name == n.Bough && (row.Remote == nil || *row.Remote == "git") {
			continue
		}
		rows = append(rows, row)
	}
	view.Bookmarks = rows
	return view
}

// PrepareSuccessor fixes the exact native role before public initiation. It
// changes no line, receipt or workspace and is never usable as primary proof.
func (b *PublicBoughBackend) PrepareSuccessor(ctx context.Context, row boughpublic.Live) ([]byte, error) {
	if b == nil || ctx == nil || row.Intent.Kind != "fold" || row.Intent.ExpectedBough == row.Intent.Candidate {
		return nil, ErrPublicBoughNative
	}
	raw, err := state.Encode(row.Intent)
	if err != nil {
		return nil, err
	}
	n := receipt.FoldSuccessorRequest{Schema: "kuku.fold-successor-request.v1", IntentSHA256: state.Digest(raw), BoughID: row.Key.BoughID, FormationSHA256: row.Key.FormationSHA256, Epoch: row.Intent.Epoch, Repository: b.observer.Repository, Primary: row.Formation.Primary, Bough: row.Formation.Bookmark, Expected: row.Intent.ExpectedBough, Candidate: row.Intent.Candidate, Tree: row.Intent.CheckedTree}
	op, err := b.operation(ctx)
	if err != nil {
		return nil, err
	}
	n.Operation = op
	view, err := b.successorView(ctx, n, op)
	if err != nil || view.Bough != n.Expected {
		return nil, errors.Join(err, ErrPublicBoughNative)
	}
	if !reflect.DeepEqual(view.Snapshot.CandidateParents, []string{row.Intent.ExpectedMain, row.Intent.ExpectedBough}) {
		return nil, ErrPublicBoughNative
	}
	n.SnapshotSHA256 = successorViewDigest(view)
	raw, err = state.Encode(n)
	if err != nil {
		return nil, err
	}
	_, _, origin, err := b.successorOriginal(ctx, raw)
	if err != nil || origin.Phase != "epoch_closed" {
		return nil, errors.Join(err, ErrPublicBoughNative)
	}
	final, err := b.operation(ctx)
	if err != nil || final != op {
		return nil, errors.Join(err, ErrPublicBoughNative)
	}
	return raw, nil
}

// successorHistory validates every branch of the original operation interval.
// Only one request-tagged Bough transition is permitted; the real primary and
// every workspace/reference outside that exact Bough role remain unchanged.
func (b *PublicBoughBackend) successorHistory(ctx context.Context, n receipt.FoldSuccessorRequest, raw []byte, to string, moved bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	h := b.historyCopy()
	graph, err := h.interval(ctx, n.Operation, to)
	if err != nil {
		return nil, err
	}
	baseline, err := b.successorView(ctx, n, n.Operation)
	if err != nil || baseline.Bough != n.Expected || successorViewDigest(baseline) != n.SnapshotSHA256 {
		return nil, errors.Join(err, ErrPublicBoughNative)
	}
	normal := normalizeSuccessorView(baseline, n)

	observed := map[string]foldSuccessorView{n.Operation: baseline}
	viewAt := func(id string) (foldSuccessorView, error) {
		if v, ok := observed[id]; ok {
			return v, ctx.Err()
		}
		v, err := b.successorView(ctx, n, id)
		if err == nil {
			observed[id] = v
		}
		return v, err
	}
	views := map[string]foldSuccessorView{}
	tag := publicBoughNativeUser(state.Digest(raw))
	effects := 0
	for id, operation := range graph {
		view, err := viewAt(id)
		if err != nil || !reflect.DeepEqual(normalizeSuccessorView(view, n), normal) {
			return nil, errors.Join(err, ErrPublicBoughNative)
		}
		views[id] = view
		if id == n.Operation {
			continue
		}
		if len(operation.Parents) == 0 {
			return nil, ErrPublicBoughNative
		}
		parent, err := viewAt(operation.Parents[0])
		if err != nil {
			return nil, err
		}
		changed := parent.Bough != view.Bough
		if changed {
			if !moved || parent.Bough != n.Expected || view.Bough != n.Candidate || operation.User != tag {
				return nil, ErrPublicBoughNative
			}
			effects++
		} else if operation.User == tag {
			return nil, ErrPublicBoughNative
		}
		for _, other := range operation.Parents[1:] {
			branch, err := viewAt(other)
			if err != nil || !reflect.DeepEqual(normalizeSuccessorView(branch, n), normal) || branch.Bough != parent.Bough {
				return nil, errors.Join(err, ErrPublicBoughNative)
			}
		}
	}
	if (effects == 1) != moved || effects > 1 || views[to].Bough != map[bool]string{false: n.Expected, true: n.Candidate}[moved] {
		return nil, ErrPublicBoughNative
	}
	encoded, err := state.Encode(struct {
		Graph map[string]publicBoughOperation
		Views map[string]foldSuccessorView
	}{graph, views})
	if err != nil {
		return nil, err
	}
	return state.Encode(receipt.FoldSuccessorProof{Schema: "kuku.fold-successor-proof.v1", RequestSHA256: state.Digest(raw), From: n.Operation, To: to, DAGSHA256: state.Digest(encoded)})
}

func (b *PublicBoughBackend) ExecuteSuccessor(ctx context.Context, raw []byte) (proof []byte, err error) {
	n, row, origin, err := b.successorOriginal(ctx, raw)
	if err != nil || origin.Phase != "successor_initiated" {
		return nil, errors.Join(err, ErrPublicBoughNative)
	}
	retained, err := b.attachments.SuccessorRequest(ctx, row.Key, n.IntentSHA256)
	if err != nil || !bytes.Equal(raw, retained) {
		return nil, errors.Join(err, ErrPublicBoughNative)
	}
	release, err := b.store.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, release()) }()
	snapshot, err := b.store.Snapshot()
	if err != nil {
		return nil, err
	}
	report := receipt.ValidateSnapshot(snapshot, b.policy)
	if report.PairState != receipt.PairClear {
		return nil, errors.Join(report.Err, ErrPublicBoughNative)
	}
	primaryID := receipt.NativeTransactionID(n.IntentSHA256, "primary")
	primaryComplete := false
	for _, pair := range report.Pairs {
		if pair.Transaction == primaryID && pair.TerminalState == receipt.NonProjectingApplied {
			primaryComplete = true
		}
	}
	primaryRequest, err := b.attachments.NativeRequest(ctx, row.Key, n.IntentSHA256, "primary")
	if err != nil {
		return nil, err
	}
	primaryIntent, err := b.store.ReadRecord(primaryID + ".intent.json")
	if err != nil {
		return nil, err
	}
	binding, id, _, err := receipt.DecodeNonProjectingIntent(primaryIntent, b.policy)
	if err != nil || !primaryComplete || id != primaryID || binding.NativeRequest != string(primaryRequest) {
		return nil, errors.Join(err, ErrPublicBoughNative)
	}
	before, err := b.operation(ctx)
	if err != nil {
		return nil, err
	}
	if _, err = b.successorHistory(ctx, n, raw, before, false); err != nil {
		return nil, err
	}
	fd, err := b.store.HeldFile()
	if err != nil {
		return nil, err
	}
	ref, err := profile.ProtectedReference(n.Bough)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	if b.attempted {
		b.mu.Unlock()
		return nil, ErrPublicBoughNative
	}
	b.attempted = true
	b.mu.Unlock()
	args := []string{"-R", n.Repository, "--ignore-working-copy", "--config", `revset-aliases."immutable_heads()"="none()"`, "--config", "operation.username=kuku-native-" + state.Digest(raw), "--config", "operation.hostname=kuku-native", "bookmark", "move", ref.Value(), "--from", "commit_id(" + n.Expected + ")", "--to", "commit_id(" + n.Candidate + ")"}
	result, runErr := publicBoughRunProcess(ctx, b.process, PublicBoughProcessRequest{Executable: b.reader.Executable, SHA256: b.executable, Dir: b.reader.Dir, Args: args, Env: b.reader.Env, ExtraFiles: []*os.File{fd}, OutputLimit: publicBoughNativeReadBytes})
	if runErr != nil || result.Exit != 0 {
		return nil, errors.Join(runErr, errors.New("successor native effect is uncertain; never replay"))
	}
	b.confirmContainedExit(fd)
	final, err := b.operation(ctx)
	if err != nil {
		return nil, err
	}
	return b.successorHistory(ctx, n, raw, final, true)
}

// VerifySuccessor never attempts an effect. A retained proof pins its original
// endpoint; absent proof reconciliation reads the original initiation to now.
func (b *PublicBoughBackend) VerifySuccessor(ctx context.Context, raw, retainedProof []byte) ([]byte, error) {
	n, _, origin, err := b.successorOriginal(ctx, raw)
	if err != nil {
		return nil, err
	}
	if origin.Phase != "successor_initiated" && origin.Phase != "successor_proven" && origin.Phase != "complete" {
		return nil, ErrPublicBoughNative
	}
	to := ""
	if len(retainedProof) > 0 {
		actual, err := b.verifySuccessorHistoryProof(ctx, n, raw, retainedProof)
		return actual, errors.Join(err, b.verify(ctx))
	} else {
		to, err = b.operation(ctx)
		if err != nil {
			return nil, err
		}
	}
	actual, err := b.successorHistory(ctx, n, raw, to, true)
	if err != nil {
		return nil, err
	}
	if len(retainedProof) > 0 && !bytes.Equal(actual, retainedProof) {
		return nil, ErrPublicBoughNative
	}
	return actual, b.verify(ctx)
}

func (b *PublicBoughBackend) verifySuccessorHistoryProof(ctx context.Context, n receipt.FoldSuccessorRequest, raw, retained []byte) ([]byte, error) {
	p, err := receipt.DecodeFoldSuccessorProof(retained)
	if err != nil || p.RequestSHA256 != state.Digest(raw) || p.From != n.Operation {
		return nil, errors.Join(err, ErrPublicBoughNative)
	}
	actual, err := b.successorHistory(ctx, n, raw, p.To, true)
	if err != nil || !bytes.Equal(actual, retained) {
		return nil, errors.Join(err, ErrPublicBoughNative)
	}
	return actual, nil
}
