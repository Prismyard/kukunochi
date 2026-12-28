package jj

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/prismyard/kukunochi/internal/profile"
	"github.com/prismyard/kukunochi/internal/refcas"
)

// Mutator exposes only the two graph writes used by trunk generation and
// default repair. A returned error never proves that the write had no effect.
type Mutator struct {
	Executable string
	Env        []string
	Dir        string
	ExtraFiles []*os.File
}

type MutationResult = refcas.Result
type MutationFailure = refcas.Failure

func (m Mutator) MoveTrunk(ctx context.Context, root, from, to string) (MutationResult, error) {
	return m.MoveProtected(ctx, root, profile.TrunkReference(), from, to)
}

func (m Mutator) MoveProtected(ctx context.Context, root string, ref profile.Reference, from, to string) (MutationResult, error) {
	if !scopeHex(from, 40) || !scopeHex(to, 40) || from == to {
		return MutationResult{}, errors.New("invalid conditional trunk move")
	}
	if _, err := profile.ProtectedReference(ref.Value()); err != nil {
		return MutationResult{}, err
	}

	if err := CheckMoveSeal(root); err != nil {
		return MutationResult{}, err
	}
	return (refcas.Mutator{Executable: m.Executable, Env: m.Env, Dir: m.Dir, ExtraFiles: m.ExtraFiles, IgnoreWorkingCopy: true}).Move(ctx, root, ref, from, to)
}

func (m Mutator) ProjectDefault(ctx context.Context, root, target, parent string) (MutationResult, error) {
	if !scopeHex(target, 40) || !scopeHex(parent, 40) || target == parent {
		return MutationResult{}, errors.New("invalid exact default projection")
	}
	return throughWorkingCopySeal(root, func() (MutationResult, error) {
		return m.run(ctx, root, "rebase", "-r", "commit_id("+target+")", "-o", "commit_id("+parent+")")
	})
}

// throughWorkingCopySeal opens a marked directory only for the exact default
// projection and closes it again on success or failure.
func throughWorkingCopySeal(root string, command func() (MutationResult, error)) (MutationResult, error) {
	marked, err := WorkingCopySealMarked(root)
	if err != nil {
		return MutationResult{}, err
	}
	if !marked {
		return command()
	}
	if err := openWorkingCopy(root); err != nil {
		return MutationResult{}, err
	}
	result, runErr := command()
	if err := closeWorkingCopy(root); err != nil {
		return result, errors.Join(runErr, fmt.Errorf("working copy seal was not restored: %w", err))
	}
	return result, runErr
}

func (m Mutator) run(ctx context.Context, root string, args ...string) (MutationResult, error) {
	return (refcas.Mutator{Executable: m.Executable, Env: m.Env, Dir: m.Dir, ExtraFiles: m.ExtraFiles}).Run(ctx, root, args...)
}
