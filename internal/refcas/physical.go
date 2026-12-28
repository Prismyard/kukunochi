package refcas

import (
	"context"
	"errors"
	"time"

	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/profile"
)

// ObservePhysicalGitRef is the existing bough probe, with its executable
// supplied by the caller's custody policy. It never imports or exports refs.
// This is a point-in-time observation, not exclusion of raw concurrent writers.
func ObservePhysicalGitRef(ctx context.Context, executable, repository, reference string) (string, error) {
	if _, err := profile.ProtectedReference(reference); err != nil {
		return "", err
	}
	name := "refs/heads/" + reference
	environment := []string{"HOME=/nonexistent", "LC_ALL=C", "TZ=UTC", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0"}
	bound, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	probe := func(args ...string) helpers.ProcessResult {
		return helpers.RunProcess(bound, helpers.ProcessSpec{Path: executable, Args: append([]string{"-C", repository}, args...), Dir: repository, Env: environment, OutputLimit: 4096})
	}
	symbolic := probe("symbolic-ref", "--quiet", "--", name)
	if symbolic.Exit != 1 || symbolic.Err != nil || len(symbolic.Stderr) != 0 {
		return "", errors.New("physical reference is symbolic or unavailable")
	}
	resolved := probe("rev-parse", "--verify", "--quiet", "--end-of-options", name)
	raw := resolved.Stdout
	if resolved.Exit != 0 || resolved.Err != nil || len(resolved.Stderr) != 0 || len(raw) != 41 || raw[40] != '\n' || !commit.Match(raw[:40]) {
		return "", errors.New("physical reference target unavailable")
	}
	return string(raw[:40]), nil
}
