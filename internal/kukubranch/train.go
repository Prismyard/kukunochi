package kukubranch

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"

	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/refcas"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

// TrainOrder names the base and both original commits in submission order.
type TrainOrder struct {
	Expected, First, Second string
}

// TrainPair requires separate, exact consent to duplicate Second onto First.
// A pre-stacked pair must omit CopyConsent. Neither case permits reordering.
type TrainPair struct {
	Expected, First, Second string
	CopyConsent             *TrainOrder
}

// TrainStack preserves Second even if Applied is a new commit. The two
// candidates to qualify and independently admit are First and Applied.
type TrainStack struct {
	Expected, First, Second, Applied  string
	FirstTree, AppliedTree, Operation string
	Copied                            bool
}

// ErrTrainCopyUncertain requires retaining the ticket for reconciliation.
// Even a failed child may have created an object and an operation.
var ErrTrainCopyUncertain = errors.New("train copy attempted without complete proof")

func (p TrainPair) order() (TrainOrder, error) {
	o := TrainOrder{p.Expected, p.First, p.Second}
	if !state.Hex(o.Expected, 40) || !state.Hex(o.First, 40) || !state.Hex(o.Second, 40) ||
		o.Expected == o.First || o.First == o.Second || o.Expected == o.Second {
		return TrainOrder{}, errors.New("train requires three distinct full lowercase commit IDs")
	}
	if p.CopyConsent != nil && *p.CopyConsent != o {
		return TrainOrder{}, errors.New("copy consent differs from the exact train order")
	}
	return o, nil
}

func (o TrainOrder) checkParents(first, second string, copySecond bool) error {
	if first != o.Expected {
		return errors.New("first train submission must directly follow the expected tip")
	}
	if (copySecond && second == o.Expected) || (!copySecond && second == o.First) {
		return nil
	}
	return errors.New("second train submission must directly follow the first, or be an expressly approved sibling")
}

// Portable trees verify every blob and refuse unsupported entries and empty
// subtrees. Thus the complete leaf table binds directory structure, symlinks,
// executable bits and file contents without rename or line-based heuristics.
type trainLeaves map[string]bundle.Entry

func trainTree(ctx context.Context, gitDir, id, parent, tree string) (trainLeaves, error) {
	if parent != "" {
		store, err := gitobject.Open(gitDir)
		if err != nil {
			return nil, err
		}
		commit, err := store.Commit(ctx, id)
		if err = errors.Join(err, store.Close()); err != nil {
			return nil, err
		}
		if err = checkTrainCommit(commit, parent, tree); err != nil {
			return nil, err
		}
	}
	t, err := bundle.BuildPortable(ctx, gitDir, id, 0)
	if err != nil {
		return nil, err
	}
	var m bundle.Manifest
	if json.Unmarshal(t.CanonicalManifest(), &m) != nil || m.Entries == nil || m.Commit != id || m.Tree != t.Tree() || (tree != "" && m.Tree != tree) {
		return nil, errors.New("train tree manifest differs from observed commit")
	}
	leaves := make(trainLeaves, len(m.Entries))
	for _, e := range m.Entries {
		leaves[e.Path] = e
	}
	return leaves, nil
}

func checkTrainCommit(commit gitobject.Commit, parent, tree string) error {
	if len(commit.Parents) != 1 || commit.Parents[0] != parent || commit.Tree != tree {
		return errors.New("train commit object disagrees with the jj parent or tree")
	}
	return nil
}

type trainEdit struct{ before, after bundle.Entry }
type trainChanges map[string]trainEdit

func trainDelta(before, after trainLeaves) trainChanges {
	delta := make(trainChanges)
	for p, old := range before {
		if next := after[p]; old != next {
			delta[p] = trainEdit{old, next}
		}
	}
	for p, next := range after {
		if _, ok := before[p]; !ok {
			delta[p] = trainEdit{after: next}
		}
	}
	return delta
}

func (changes trainChanges) touches(p string) bool {
	for {
		if _, ok := changes[p]; ok {
			return true
		}
		i := strings.LastIndexByte(p, '/')
		if i < 0 {
			return false
		}
		p = p[:i]
	}
}

func trainSecondDelta(base, first, second trainLeaves, copySecond bool) (trainChanges, error) {
	left := trainDelta(base, first)
	parent := first
	if copySecond {
		parent = base
	}
	right := trainDelta(parent, second)
	if len(left) == 0 || len(right) == 0 {
		return nil, errors.New("empty train step")
	}
	if copySecond {

		for p := range left {
			if right.touches(p) {
				return nil, errors.New("train siblings have overlapping paths")
			}
		}
		for p := range right {
			if left.touches(p) {
				return nil, errors.New("train siblings have overlapping paths")
			}
		}
	}
	return right, nil
}

func (changes trainChanges) verify(first, applied trainLeaves) error {
	if len(changes) == 0 || !reflect.DeepEqual(changes, trainDelta(first, applied)) {
		return errors.New("train copy changed, lost or added an effect")
	}
	return nil
}

// trainInputs is bound to one generation and immutable operation. It never
// crosses a process boundary or supplies authority to land either candidate.
type trainInputs struct {
	backend       land.Backend
	lease         *receipt.GenerationLease
	reader        jj.Reader
	gitDir        string
	first, second land.BackendSnapshot
	before        branchTargets
	firstTree     trainLeaves
	changes       trainChanges
}

// PrepareTrainPair borrows the driver's live admission and generation lock.
// The driver reserves the ordered request before calling once, retains the
// returned identities, then admits both steps through ordinary exact landing.
// No bookmark, checkout, ticket or receipt is written here.
func PrepareTrainPair(ctx context.Context, binding *kukulocal.Binding, guard *receipt.Store, request TrainPair) (TrainStack, error) {
	var empty TrainStack
	order, err := request.order()
	if err != nil {
		return empty, err
	}
	if ctx == nil || guard == nil {
		return empty, receipt.ErrLockMissing
	}
	if err = ctx.Err(); err != nil {
		return empty, err
	}
	backend, err := kukulocal.NewJJBackend(binding)
	if err != nil {
		return empty, err
	}
	d := binding.Configuration.View()
	if d.Policy != "wild" || d.StonesMode() != settings.StonesOff || kukulocal.ReadOnlyObserver(binding.Configuration, binding.Reader).PhysicalGit == nil {
		return empty, errors.New("train requires a local project with Stones off and a pinned physical Git probe")
	}
	lease, err := guard.HeldLease()
	if err != nil || !lease.BoundToRoot(d.Roots.Receipts) {
		return empty, errors.Join(err, receipt.ErrLockMissing)
	}
	if err = clearReceipts(guard, d); err != nil {
		return empty, err
	}

	in := trainInputs{backend: backend, lease: lease, reader: binding.Reader, gitDir: d.RepositoryIdentity.GitDirectory.Path}
	copySecond := request.CopyConsent != nil
	if err = in.observe(ctx, order, copySecond); err != nil {
		return empty, err
	}
	if err = checkDefaultBeforeMutation(ctx, "compose", binding); err != nil {
		return empty, err
	}
	checked, err := backend.Recheck(ctx, lease, in.first)
	if err != nil || checked.JJ.Operation != in.first.JJ.Operation {
		return empty, errors.Join(err, errors.New("train preparation no longer at its initial operation"))
	}
	stack := TrainStack{
		Expected: order.Expected, First: order.First, Second: order.Second, Applied: order.Second,
		FirstTree: in.first.Tree, AppliedTree: in.second.Tree, Operation: checked.JJ.Operation,
	}
	if !copySecond {
		return stack, nil
	}

	guardFile, err := guard.HeldFile()
	if err != nil {
		return empty, err
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return empty, err
	}
	marker := "Kuku-Train: " + order.Expected + " " + order.First + " " + order.Second + " " + hex.EncodeToString(nonce[:])
	if err = lease.Recheck(); err != nil {
		return empty, err
	}
	if err = ctx.Err(); err != nil {
		return empty, err
	}
	stack.Applied = ""
	if err = in.duplicate(ctx, guardFile, order, marker, &stack); err != nil {

		return empty, fmt.Errorf("%w (%s, observed copy %q): %w", ErrTrainCopyUncertain, marker, stack.Applied, err)
	}
	return stack, nil
}

func (in *trainInputs) observe(ctx context.Context, order TrainOrder, copySecond bool) error {
	var err error
	in.first, err = in.backend.Observe(ctx, order.Expected, order.First)
	if err != nil {
		return err
	}
	in.second, err = in.backend.Observe(ctx, order.Expected, order.Second)
	if err != nil {
		return err
	}
	op := in.first.JJ.Operation
	if in.second.JJ.Operation != op {
		return errors.New("train inputs were observed at different operations")
	}
	if err = order.checkParents(in.first.Parent, in.second.Parent, copySecond); err != nil {
		return err
	}
	repo := in.backend.Identity().Repository
	base, err := in.reader.RoomCommit(ctx, repo, op, order.Expected)
	if err != nil || base.Conflict {
		return errors.Join(err, errors.New("train base unavailable or conflicted"))
	}
	in.before, err = captureWorkspaceTargets(ctx, in.reader, repo, op, nil)
	if err != nil {
		return err
	}
	if err = jj.RequireSettledGitBookmarks(in.before.Refs); err != nil {
		return err
	}

	m, err := trainTree(ctx, in.gitDir, order.Expected, "", "")
	if err != nil {
		return err
	}
	in.firstTree, err = trainTree(ctx, in.gitDir, order.First, in.first.Parent, in.first.Tree)
	if err != nil {
		return err
	}
	b, err := trainTree(ctx, in.gitDir, order.Second, in.second.Parent, in.second.Tree)
	if err != nil {
		return err
	}
	in.changes, err = trainSecondDelta(m, in.firstTree, b, copySecond)
	return err
}

func (in *trainInputs) duplicate(ctx context.Context, guardFile *os.File, order TrainOrder, marker string, stack *TrainStack) error {
	reader := in.reader
	repo := in.backend.Identity().Repository
	op := in.first.JJ.Operation
	mutator := refcas.Mutator{Executable: reader.Executable, Env: reader.Env, Dir: repo, ExtraFiles: []*os.File{guardFile}}
	if _, err := mutator.Run(ctx, repo, trainCopyArgs(order, op, marker)...); err != nil {
		return err
	}
	after, err := in.backend.Recheck(ctx, in.lease, in.first)
	if err != nil {
		return err
	}
	stack.Operation = after.JJ.Operation
	step, err := reader.ResolveArchivedOperation(ctx, repo, stack.Operation)
	if err != nil {
		return err
	}
	targets, err := captureWorkspaceTargets(ctx, reader, repo, stack.Operation, nil)
	if err != nil {
		return err
	}
	if err = checkTrainOperation(op, step, in.before, targets); err != nil {
		return err
	}
	stack.Applied, err = trainCopyID(ctx, reader, repo, op, stack.Operation, marker)
	if err != nil {
		return err
	}
	result, err := in.backend.Observe(ctx, order.Expected, stack.Applied)
	if err != nil {
		return err
	}
	if result.Parent != order.First || result.JJ.Operation != stack.Operation {
		return errors.New("train copy is not the observed direct child of the first submission")
	}
	applied, err := trainTree(ctx, in.gitDir, stack.Applied, result.Parent, result.Tree)
	if err != nil {
		return err
	}
	if err = in.changes.verify(in.firstTree, applied); err != nil {
		return err
	}
	last, err := in.backend.Recheck(ctx, in.lease, in.second)
	if err != nil || last.JJ.Operation != stack.Operation {
		return errors.Join(err, errors.New("train operation changed while checking the copy"))
	}
	stack.AppliedTree = result.Tree
	stack.Copied = true
	return nil
}

func checkTrainOperation(op string, step jj.ArchivedOperation, before, after branchTargets) error {
	if !state.Hex(op, 128) || !state.Hex(step.ID, 128) || len(step.Parents) != 1 || step.Parents[0] != op || step.ID == op {
		return errors.New("train copy did not produce one direct operation")
	}
	if !reflect.DeepEqual(before, after) {
		return errors.New("train copy changed workspaces or bookmarks")
	}
	return nil
}

// Use the workset duplicate template and marker, but pin the prior operation
// and copy only Second. First must remain the exact originally submitted ID.
func trainCopyArgs(order TrainOrder, op, marker string) []string {
	tpl := `if(description.trim_end(), description.trim_end() ++ "\n\n", "") ++ ` + quoteJJString(marker+"\n")
	return []string{"--ignore-working-copy", "--at-operation", op, "--config", "ui.paginate=never",
		"--config", "templates.duplicate_description=" + strconv.Quote(tpl), "duplicate",
		"-r", "commit_id(" + order.Second + ")", "-o", "commit_id(" + order.First + ")"}
}

func trainCopyID(ctx context.Context, reader jj.Reader, repo, before, after, marker string) (string, error) {
	raw, diag, err := reader.QueryWithDiagnostics(ctx, repo, after, "log", "--no-graph", "-r", "description(substring:"+quoteJJString(marker)+")", "-T", `commit_id ++ "\n"`)
	if err != nil || len(diag) != 0 || len(raw) != 41 || raw[40] != '\n' || !state.Hex(string(raw[:40]), 40) {
		return "", errors.Join(err, errors.New("train copy identity is not unique"))
	}
	id := string(raw[:40])
	old, diag, err := reader.QueryWithDiagnostics(ctx, repo, before, "log", "--no-graph", "-r", "present(commit_id("+id+"))", "-T", "commit_id")
	if err != nil || len(diag) != 0 || len(old) != 0 {
		return "", errors.Join(err, errors.New("train copy was not newly created"))
	}
	return id, nil
}
