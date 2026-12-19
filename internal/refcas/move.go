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

func (m Mutator) MoveNoProjection(ctx context.Context, root string, ref profile.Reference, expected, candidate string) (Result, error) {
	if ref.Value() == "" || !commit.MatchString(expected) || !commit.MatchString(candidate) || expected == candidate {
		return Result{}, errors.New("invalid conditional reference move")
	}
	return m.noProjection(ctx, root, "bookmark", "move", ref.Value(), "--from", "commit_id("+expected+")", "--to", "commit_id("+candidate+")")
}

func (m Mutator) CreateNoProjection(ctx context.Context, root string, ref profile.Reference, candidate string) (Result, error) {
	if ref.Value() == "" || !commit.MatchString(candidate) {
		return Result{}, errors.New("invalid protected reference creation")
	}
	return m.noProjection(ctx, root, "bookmark", "create", ref.Value(), "-r", "commit_id("+candidate+")")
}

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

