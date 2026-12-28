package land

import (
	"context"
	"errors"
	"reflect"
	"slices"

	"github.com/prismyard/kukunochi/internal/profile"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
)

// Backend provides observations only. Neither a snapshot nor a successful
// recheck can move a reference or replace a landing's own admission.
type Backend interface {
	Identity() BackendIdentity
	Observe(ctx context.Context, expected, candidate string) (BackendSnapshot, error)
	Recheck(ctx context.Context, held *receipt.GenerationLease, before BackendSnapshot) (BackendSnapshot, error)
}

const (
	BackendJJ  = "jj"
	BackendGit = "git"
)

type BackendIdentity struct {
	Mode, Generation, Repository, Line, ReceiptRoot string
}

// BackendSnapshot is an in-process observation. The public fields are copies.
// A serialized observation can never be re-admitted. JJ is absent on Git.
type BackendSnapshot struct {
	Identity                          BackendIdentity
	Expected, Candidate, Tree, Parent string
	JJ                                *receipt.LocalObservation
	evidence                          *backendEvidence
}

type backendEvidence struct {
	owner    *observationBackend
	original BackendSnapshot
}

type observationBackend struct {
	id      BackendIdentity
	recheck func(context.Context) error
	observe func(context.Context, string, string) (BackendSnapshot, error)
	history func(context.Context, BackendSnapshot, BackendSnapshot) error
}

func (b *observationBackend) Identity() BackendIdentity { return b.id }

func (id BackendIdentity) valid() bool {
	_, err := profile.ProtectedReference(id.Line)
	return err == nil && state.Hex(id.Generation, 64) && localAbsolute(id.Repository) &&
		!profile.IsReservedRepository(id.Repository) && localAbsolute(id.ReceiptRoot) && id.Repository != id.ReceiptRoot
}

func newSnapshot(b *observationBackend, facts BackendSnapshot) BackendSnapshot {

	s := facts
	if facts.JJ != nil {
		o := *facts.JJ
		o.CandidateParents = slices.Clone(o.CandidateParents)
		o.RangeMerges = slices.Clone(o.RangeMerges)
		o.WorkspaceTargets = slices.Clone(o.WorkspaceTargets)
		s.JJ = &o
	}
	s.evidence = &backendEvidence{owner: b, original: facts}
	return s
}

// NewJJObserverBackend follows the same exact-tip, single-parent and linear
// range rules as an ordinary local land. A train can further require Parent
// == Expected. A history check here can never authorize a predecessor move.
func NewJJObserverBackend(id BackendIdentity, observer LocalObserver, recheck func(context.Context) error) (Backend, error) {
	if !id.valid() || id.Mode != BackendJJ || id.Repository != observer.Repository ||
		id.Line != observer.PrimaryReference || recheck == nil {
		return nil, errors.New("incomplete jj backend binding")
	}
	observer.Reader.Env = slices.Clone(observer.Reader.Env)
	b := &observationBackend{id: id, recheck: recheck}
	b.observe = func(ctx context.Context, expected, candidate string) (BackendSnapshot, error) {
		r := LocalRequest{Expected: expected, Candidate: candidate}
		o, err := observer.Observe(ctx, r)
		if err != nil {
			return BackendSnapshot{}, err
		}
		if err := localExpected(o, r); err != nil {
			return BackendSnapshot{}, err
		}
		return BackendSnapshot{JJ: &o, Tree: o.CandidateTree, Parent: o.CandidateParents[0]}, nil
	}
	b.history = func(ctx context.Context, before, after BackendSnapshot) error {
		if !localUnchanged(*before.JJ, *after.JJ) {
			return localFailure("workspace targets or committed check inputs changed during local qualification")
		}
		return observer.VerifyHistory(ctx, LocalRequest{Expected: before.Expected, Candidate: before.Candidate}, *before.JJ, *after.JJ, false)
	}
	return b, nil
}

// GitCandidate reads a direct child in an already bound Git generation.
// It must check the current physical authority tip against expected.
type GitCandidate func(ctx context.Context, expected, candidate string) (tree, parent string, err error)

func NewGitObserverBackend(id BackendIdentity, read GitCandidate, recheck func(context.Context) error) (Backend, error) {
	if !id.valid() || id.Mode != BackendGit || read == nil || recheck == nil {
		return nil, errors.New("incomplete Git backend binding")
	}
	b := &observationBackend{id: id, recheck: recheck}
	b.observe = func(ctx context.Context, expected, candidate string) (BackendSnapshot, error) {
		tree, parent, err := read(ctx, expected, candidate)
		if err != nil {
			return BackendSnapshot{}, err
		}
		if !state.Hex(tree, 40) || parent != expected {
			return BackendSnapshot{}, errors.New("Git requires an exact tree and sole direct parent")
		}
		return BackendSnapshot{Tree: tree, Parent: parent}, nil
	}

	b.history = func(_ context.Context, before, after BackendSnapshot) error {
		if before.Tree != after.Tree || before.Parent != after.Parent {
			return errors.New("Git candidate observation changed")
		}
		return nil
	}
	return b, nil
}

func (b *observationBackend) Observe(ctx context.Context, expected, candidate string) (BackendSnapshot, error) {
	if ctx == nil || !state.Hex(expected, 40) || !state.Hex(candidate, 40) || expected == candidate {
		return BackendSnapshot{}, errors.New("distinct exact expected and candidate commits required")
	}
	if err := ctx.Err(); err != nil {
		return BackendSnapshot{}, err
	}
	if err := b.recheck(ctx); err != nil {
		return BackendSnapshot{}, err
	}
	facts, err := b.observe(ctx, expected, candidate)
	if err != nil {
		return BackendSnapshot{}, err
	}
	if err := b.recheck(ctx); err != nil {
		return BackendSnapshot{}, err
	}
	if err := ctx.Err(); err != nil {
		return BackendSnapshot{}, err
	}
	facts.Identity, facts.Expected, facts.Candidate = b.id, expected, candidate
	return newSnapshot(b, facts), nil
}

func (b *observationBackend) Recheck(ctx context.Context, held *receipt.GenerationLease, before BackendSnapshot) (BackendSnapshot, error) {
	e := before.evidence
	before.evidence = nil
	if ctx == nil || e == nil || e.owner != b || !reflect.DeepEqual(before, e.original) {
		return BackendSnapshot{}, errors.New("foreign or changed backend observation")
	}
	if !held.BoundToRoot(b.id.ReceiptRoot) {
		return BackendSnapshot{}, receipt.ErrLockMissing
	}
	if err := held.Recheck(); err != nil {
		return BackendSnapshot{}, err
	}
	after, err := b.Observe(ctx, e.original.Expected, e.original.Candidate)
	if err != nil {
		return BackendSnapshot{}, err
	}
	if err := b.history(ctx, e.original, after.evidence.original); err != nil {
		return BackendSnapshot{}, err
	}
	if err := b.recheck(ctx); err != nil {
		return BackendSnapshot{}, err
	}
	if err := ctx.Err(); err != nil {
		return BackendSnapshot{}, err
	}
	if !held.BoundToRoot(b.id.ReceiptRoot) {
		return BackendSnapshot{}, receipt.ErrLockMissing
	}
	if err := held.Recheck(); err != nil {
		return BackendSnapshot{}, err
	}
	return after, nil
}
