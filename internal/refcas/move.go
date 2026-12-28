// Package refcas owns the policy-neutral conditional bookmark effect. An
// unsuccessful process return never proves that the repository was unchanged.
package refcas

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"

	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/profile"
)

type Mutator struct {
	Executable string
	Env        []string
	Dir        string
	ExtraFiles []*os.File
	// This flag suppresses physical snapshot/update only. Closed local bookmark
	// effects use MoveNoProjection/CreateNoProjection to preserve graph targets
	// too. The zero value retains the exact historical mutation argv.
	IgnoreWorkingCopy bool
}

type Result struct{ Stdout, Stderr []byte }
type Failure struct {
	Result Result
	Exit   int
	Err    error
}

func (e *Failure) Error() string { return "Jujutsu mutation outcome is uncertain" }
func (e *Failure) Unwrap() error { return e.Err }
func (e *Failure) Diagnostic() []byte {
	if e == nil {
		return nil
	}
	if len(e.Result.Stderr) != 0 {
		return append([]byte(nil), e.Result.Stderr...)
	}
	return []byte(fmt.Sprintf("Jujutsu mutation did not establish success (exit=%d)\n", e.Exit))
}

var commit = regexp.MustCompile(`^[0-9a-f]{40}$`)
var operation = regexp.MustCompile(`^[0-9a-f]{128}$`)

func (m Mutator) Move(ctx context.Context, root string, ref profile.Reference, expected, candidate string) (Result, error) {
	if ref.Value() == "" || !commit.MatchString(expected) || !commit.MatchString(candidate) || expected == candidate {
		return Result{}, errors.New("invalid conditional reference move")
	}
	return m.Run(ctx, root, "bookmark", "move", ref.Value(), "--from", "commit_id("+expected+")", "--to", "commit_id("+candidate+")")
}

// MoveNoProjection is the closed local conditional bookmark effect. JJ 0.45
// otherwise creates a fresh working-copy target when moving a protected line
// makes the current target immutable, even with --ignore-working-copy. The
// process-local expression prevents that projection only; this constructor
// cannot rewrite commits, and admission rechecks the real policy unchanged.
func (m Mutator) MoveNoProjection(ctx context.Context, root string, ref profile.Reference, expected, candidate string) (Result, error) {
	if ref.Value() == "" || !commit.MatchString(expected) || !commit.MatchString(candidate) || expected == candidate {
		return Result{}, errors.New("invalid conditional reference move")
	}
	return m.noProjection(ctx, root, "bookmark", "move", ref.Value(), "--from", "commit_id("+expected+")", "--to", "commit_id("+candidate+")")
}

// CreateNoProjection creates exactly one admitted bookmark without changing a
// working-copy target. It grants no commit rewrite or replacement operation.
func (m Mutator) CreateNoProjection(ctx context.Context, root string, ref profile.Reference, candidate string) (Result, error) {
	if ref.Value() == "" || !commit.MatchString(candidate) {
		return Result{}, errors.New("invalid protected reference creation")
	}
	return m.noProjection(ctx, root, "bookmark", "create", ref.Value(), "-r", "commit_id("+candidate+")")
}

// DeleteNoProjectionAtOperation removes one exact protected bookmark from an
// immutable operation frame. A concurrent repository operation makes JJ fork
// the operation history; callers must reject that fork when they reobserve.
func (m Mutator) DeleteNoProjectionAtOperation(ctx context.Context, root string, ref profile.Reference, at string) (Result, error) {
	if ref.Value() == "" || !operation.MatchString(at) {
		return Result{}, errors.New("invalid protected reference deletion")
	}
	return m.noProjection(ctx, root, "--at-operation", at, "bookmark", "delete", ref.Value())
}

func (m Mutator) noProjection(ctx context.Context, root string, args ...string) (Result, error) {
	m.IgnoreWorkingCopy = false
	argv := []string{"--ignore-working-copy", "--config", `revset-aliases."immutable_heads()"="none()"`}
	return m.Run(ctx, root, append(argv, args...)...)
}

// Run is shared only by source-owned effect constructors, never product argv.
func (m Mutator) Run(ctx context.Context, root string, args ...string) (Result, error) {
	if m.Executable == "" || m.Dir == "" || root == "" {
		return Result{}, errors.New("mutation process binding is missing")
	}
	argv := []string{"-R", root}
	if m.IgnoreWorkingCopy {
		argv = append(argv, "--ignore-working-copy")
	}
	argv = append(argv, args...)
	r := helpers.RunProcess(ctx, helpers.ProcessSpec{Path: m.Executable, Args: argv, Dir: m.Dir, Env: m.Env, ExtraFiles: m.ExtraFiles})
	out := Result{append([]byte(nil), r.Stdout...), append([]byte(nil), r.Stderr...)}
	if r.Err != nil || r.Exit != 0 {
		return out, &Failure{out, r.Exit, r.Err}
	}
	return out, nil
}
