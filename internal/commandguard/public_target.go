package commandguard

import (
	"context"
	"errors"
	"path/filepath"
	"strings"

	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/nativehelperport"
)

// ObservePublicTarget identifies the selected physical repository for a
// direct command. The ordinary command guards still decide its effects.
func ObservePublicTarget(ctx context.Context, q Request, kind, executable string) (Target, error) {
	stockDefault := false
	switch kind {
	case "jj":
		invocation, err := parseJJ(q.Args)
		if err != nil {
			return Target{}, err
		}
		if !commandConfigSafe(invocation) {
			return Target{}, errors.New("unbound direct JJ configuration")
		}
		switch {
		case invocation.command != "":
			if !contains(jjBuiltins, invocation.command) {
				return Target{}, errors.New("direct JJ command is not a recognized built-in")
			}
		case invocation.help:
		case len(q.Args) == 0:
			stockDefault = true
		default:
			return Target{}, errors.New("implicit direct JJ dispatch is unverified")
		}
	case "git":
		globals, command, _, err := parseGitInvocation(q.Args)
		if err != nil {
			return Target{}, err
		}
		if gitConfigOverrides(globals) {
			return Target{}, errors.New("unbound direct Git configuration")
		}

		if command != "" {
			probe := helpers.RunProcess(ctx, helpers.ProcessSpec{
				Path: executable, Dir: "/", Args: []string{"--list-cmds=builtins"},
				Env:         observationEnvironment([]string{"LC_ALL=C", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}),
				OutputLimit: 64 << 10,
			})
			if probe.Err != nil || probe.Exit != 0 || len(probe.Stderr) != 0 || !contains(strings.Fields(string(probe.Stdout)), command) {
				return Target{}, errors.New("direct Git command is not a verified built-in")
			}
		}
	default:
		return Target{}, errors.New("unrecognized direct tool")
	}
	target, err := observeOverrideTarget(ctx, q, kind, executable, false)
	if err != nil {
		return Target{}, err
	}
	if stockDefault {
		lines := q.Settings.Lines()
		profile, err := nativehelperport.ProtectedProfile(lines.Primary, lines.BoughPrefix)
		if err != nil {
			return Target{}, err
		}
		source := nativehelperport.ConfigSource{Environment: q.Env}
		if err := source.CheckDefaultDispatch(target.Worktree, profile); err != nil {
			return Target{}, err
		}
	}

	if kind == "git" && target.Worktree != "" && !samePath(target.Worktree, q.Settings.Roots.Repository) {
		_, store, err := repoAt(target.Worktree, false)
		if err != nil || !samePath(store, filepath.Join(q.Settings.Roots.Repository, ".jj", "repo")) {
			return Target{}, errors.Join(err, errors.New("Git worktree is outside selected project"))
		}
	}
	return target, nil
}
