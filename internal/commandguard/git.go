package commandguard

import (
	"context"
	"errors"
	"path/filepath"
	"strings"

	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/linepolicy"
)

// Git discovery uses the same globals and environment as the forwarded command.
// It never fetches, imports refs or changes the index.
func CheckGit(ctx context.Context, q Request, executable string) (Result, error) {
	g := q.Settings.JJGuards
	result := status(g)
	if !g.Enabled() {
		return result, nil
	}
	if !g.GitDirectRefs && !g.GitHistoryRewrite && !g.Push && !g.PushRemoteAllowlist && !g.AliasAndAmbientConfig && !g.DefaultRoomSnapshot {
		if g.CommitMessageNeutral {
			result.Warnings = append(result.Warnings, messageWarnings(q.Args)...)
		}
		if g.ForeignWorkspaceCWD {
			result.Warnings = append(result.Warnings, "foreign_workspace_cwd: caller-relative path warning only; command effects not inspected")
		}
		return result, nil
	}
	globals, cmd, args, err := parseGitInvocation(q.Args)
	if err != nil {
		return result, refusal("GIT_SCOPE_UNPROVEN", err.Error(), "use separate unambiguous global options")
	}
	if g.AliasAndAmbientConfig && gitConfigOverrides(globals) {
		return result, refusal("AMBIENT_CONFIG_REFUSED", "Git configuration override can change command effects", "remove per-command configuration overrides")
	}
	if cmd == "" || cmd == "version" || cmd == "help" {
		return result, nil
	}
	query := func(prefix []string, argv ...string) (string, error) {
		r := helpers.RunProcess(ctx, helpers.ProcessSpec{Path: executable, Dir: q.CWD, Env: q.Env, Args: append(append([]string{}, prefix...), argv...), OutputLimit: 65536})
		if r.Err != nil || r.Exit != 0 || len(r.Stderr) > 0 {
			return "", errors.New("Git repository observation failed")
		}
		return strings.TrimSpace(string(r.Stdout)), nil
	}
	target, err := query(globals, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return result, refusal("GIT_SCOPE_UNPROVEN", err.Error(), "select a valid physical repository before routing Git")
	}

	selected := filepath.Join(q.Settings.Roots.Repository, ".git")
	if !samePath(target, selected) {
		result.Warnings = append(result.Warnings, "repository outside selected profile: not inspected")
		return result, nil
	}
	if g.GitDirectRefs && contains([]string{"blame", "shortlog", "show-branch", "remote", "stash", "config", "reflog", "worktree"}, cmd) && !gitReadOnly(cmd, args) {
		return result, refusal("GIT_DIRECT_REFS_REFUSED", "command variant is not a parsed read-only form", "use an explicit read-only subcommand with supported options")
	}
	if cmd == "send-pack" {
		if g.Push {
			return result, refusal("PUSH_REFUSED", "low-level send-pack is publication outside the sanctioned push form", "use the explicitly authorized publication route")
		}
		if g.PushRemoteAllowlist {
			return result, refusal("PUSH_REMOTE_REFUSED", "low-level send-pack destination is not parsed by the remote allowlist", "use the explicitly parsed allowlisted push route")
		}
	}

	if g.GitDirectRefs && !gitRefCommand(cmd) {
		return result, refusal("GIT_DIRECT_REFS_REFUSED", "command's reference effects are outside the closed classifier", "use a supported inspected command or the deliberate raw-tool emergency path")
	}
	builtins := strings.Fields("add am annotate apply archive bisect blame branch bundle cat-file check-attr check-ignore check-mailmap check-ref-format checkout cherry cherry-pick clean clone column commit commit-graph config count-objects describe diff diff-files diff-index diff-tree difftool fast-export fast-import fetch for-each-ref format-patch fsck gc grep hash-object help index-pack init interpret-trailers log ls-files ls-remote ls-tree maintenance merge merge-base merge-file merge-index merge-tree mktag mktree mv name-rev notes pack-objects pack-refs prune pull push range-diff read-tree rebase reflog refs remote repack replace rerere reset restore rev-list rev-parse revert rm send-pack shortlog show show-branch show-index show-ref sparse-checkout stash status stripspace submodule switch symbolic-ref tag unpack-file unpack-objects update-index update-ref update-server-info var verify-commit verify-pack verify-tag version whatchanged worktree write-tree")
	if !contains(builtins, cmd) {
		return result, refusal("COMMAND_ALIAS_UNPROVEN", "an enabled effect guard cannot prove Git alias/external command effects", "spell an explicit supported built-in; alias/config inspection remains independently configured")
	}
	if g.AliasAndAmbientConfig {
		for _, env := range q.Env {
			key, _, _ := strings.Cut(env, "=")
			if strings.HasPrefix(key, "GIT_CONFIG") || key == "GIT_REPLACE_REF_BASE" {
				return result, refusal("AMBIENT_CONFIG_REFUSED", "ambient Git config can alter effects", "remove ambient Git config overrides")
			}
		}
	}
	protected := func(name string) bool {
		name = strings.TrimPrefix(name, "+")
		name = strings.TrimPrefix(name, "refs/heads/")
		return q.protected(name)
	}
	if g.GitDirectRefs {
		switch cmd {
		case "branch":
			listing := contains(args, "--list") || contains(args, "--show-current") || len(args) == 0
			names := 0
			for _, a := range args {
				if !strings.HasPrefix(a, "-") {
					names++
					if !listing && protected(a) {
						return result, refusal("GIT_DIRECT_REFS_REFUSED", a, "move protected references only through land/fold")
					}
					continue
				}
				if !contains([]string{"--list", "--show-current", "-a", "--all", "-r", "--remotes", "-v", "-vv", "--verbose", "-f", "--force", "-D", "-d", "--delete", "-m", "-M", "--move", "-c", "-C", "--copy"}, a) {
					return result, refusal("GIT_DIRECT_REFS_REFUSED", "unparsed or clustered branch option", "use separate documented flags and explicit unprotected branch names")
				}
			}
			if !listing && names < 2 && (contains(args, "-m") || contains(args, "-M") || contains(args, "--move")) {
				return result, refusal("GIT_DIRECT_REFS_REFUSED", "implicit branch rename", "name both unprotected source and destination branches explicitly")
			}
		case "checkout", "switch":
			for _, a := range args {
				if strings.HasPrefix(a, "-B") || strings.HasPrefix(a, "-C") || strings.HasPrefix(a, "-b") || strings.HasPrefix(a, "-c") || strings.HasPrefix(a, "--create") || strings.HasPrefix(a, "--force-create") {
					return result, refusal("GIT_DIRECT_REFS_REFUSED", "branch reset through checkout/switch is not inspected", "create an unprotected branch explicitly without resetting protected refs")
				}
				if strings.HasPrefix(a, "-") && !contains([]string{"--", "-f", "--force", "--detach", "-q", "--quiet", "--progress", "--no-progress", "-m", "--merge", "--discard-changes"}, a) {
					return result, refusal("GIT_DIRECT_REFS_REFUSED", "unparsed checkout/switch option", "use separate documented non-creating flags or an explicit unprotected branch command")
				}
			}
		case "push":
			_, specs, e := gitPush(args)
			if e != nil || len(specs) == 0 {
				return result, refusal("GIT_DIRECT_REFS_REFUSED", "implicit or unparsed push references", "name explicit unprotected refspecs without wildcards")
			}
			for _, a := range specs {
				dest, e := gitRefspec(a)
				if e != nil || protected(dest) {
					return result, refusal("GIT_DIRECT_REFS_REFUSED", "push may update protected references", "publish only explicitly authorized unprotected references")
				}
			}
		}
		if contains([]string{"commit", "reset"}, cmd) {
			if _, err := gitHistoryOptions(cmd, args); err != nil {
				return result, refusal("GIT_DIRECT_REFS_REFUSED", err.Error(), "use exact supported commit/reset options; abbreviations and unknown forms are not inspected")
			}
			head, e := query(globals, "symbolic-ref", "--quiet", "HEAD")
			if e != nil || protected(head) {
				return result, refusal("GIT_DIRECT_REFS_REFUSED", "current branch is protected or unproven", "author on an unprotected branch; land/fold owns protected reference movement")
			}
		}
	}
	if cmd == "push" {
		if g.Push {
			return result, optionalRefusal("push", "PUSH_REFUSED", "direct Git push is disabled", "use the explicitly authorized publication route")
		}
		if g.PushRemoteAllowlist {
			remote, _, e := gitPush(args)
			if e != nil || remote == "" || !contains(g.AllowedRemotes, remote) {
				if e != nil {
					return result, refusal("PUSH_REMOTE_REFUSED", e.Error(), "use the explicit parsed push form")
				}
				return result, optionalRefusal("push_remote_allowlist", "PUSH_REMOTE_REFUSED", "push destination is absent or not allowlisted", "select one explicit configured remote; URLs/defaults are not allowlist matches")
			}
		}
	}
	if g.GitHistoryRewrite {
		top, e := query(globals, "rev-parse", "--show-toplevel")
		if e != nil {
			return result, refusal("GIT_SCOPE_UNPROVEN", "cannot bind Git work tree", "use a physical non-bare checkout for history commands")
		}
		inDefault := samePath(top, q.Settings.Roots.Repository)
		onProtected := false
		if !inDefault {
			if head, he := query(globals, "symbolic-ref", "--quiet", "HEAD"); he == nil && protected(head) {
				onProtected = true
			}
		}
		if inDefault || onProtected {
			rewrite, e := gitHistoryOptions(cmd, args)
			if e != nil {
				return result, refusal("GIT_HISTORY_REWRITE_REFUSED", "unproved rewrite option in the canonical default checkout or protected branch", "use exact supported options and preserve protected history")
			}
			if rewrite {
				return result, optionalRefusal("git_history_rewrite", "GIT_HISTORY_REWRITE_REFUSED", "history rewrite in the canonical default checkout or protected branch", "author through a separate workspace and preserve protected history")
			}
		}
	}
	if g.DefaultRoomSnapshot && contains([]string{"add", "rm", "mv", "restore", "apply", "read-tree", "update-index", "clean"}, cmd) {
		top, e := query(globals, "rev-parse", "--show-toplevel")
		if e != nil {
			return result, refusal("GIT_SCOPE_UNPROVEN", "cannot bind Git work tree", "use a physical non-bare checkout for index commands")
		}
		if samePath(top, q.Settings.Roots.Repository) {
			return result, optionalRefusal("default_room_snapshot", "DEFAULT_ROOM_SNAPSHOT", "Git index or working-tree mutation in the configured default checkout", "author only in a separate workspace; keep the default checkout untouched")
		}
	}
	if g.CommitMessageNeutral {
		result.Warnings = append(result.Warnings, messageWarnings(args)...)
	}
	if g.ForeignWorkspaceCWD && !inside(q.CWD, filepath.Dir(target)) {
		result.Warnings = append(result.Warnings, "foreign_workspace_cwd: Git paths are resolved from the supplied cwd/options")
	}
	return result, nil
}

func parseGitInvocation(argv []string) (globals []string, cmd string, args []string, err error) {
	args = argv
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		a := args[0]
		args = args[1:]
		key, _, joined := strings.Cut(a, "=")
		switch key {
		case "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env":
			globals = append(globals, a)
			if !joined {
				if len(args) == 0 {
					return nil, "", nil, errors.New("incomplete Git global option")
				}
				globals = append(globals, args[0])
				args = args[1:]
			}
		case "--no-pager", "--paginate", "--bare", "--no-replace-objects", "--literal-pathspecs", "--no-optional-locks":
			if joined {
				return nil, "", nil, errors.New("value on Git global flag")
			}
			globals = append(globals, a)
		case "--help", "-h":
			if joined {
				return nil, "", nil, errors.New("value on Git help flag")
			}
			return globals, "help", args, nil
		case "--version":
			if joined || len(args) != 0 {
				return nil, "", nil, errors.New("unparsed Git version arguments")
			}
			return globals, "version", nil, nil
		default:
			return nil, "", nil, errors.New("unrecognized Git global option")
		}
	}
	if len(args) == 0 {
		return globals, "", nil, nil
	}
	return globals, args[0], args[1:], nil
}

func gitConfigOverrides(globals []string) bool {
	for _, a := range globals {
		key, _, _ := strings.Cut(a, "=")
		if contains([]string{"-c", "--config-env", "--namespace"}, key) {
			return true
		}
	}
	return false
}

func gitPush(args []string) (string, []string, error) {
	optionRemote := ""
	operands := []string{}
	positional := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		key, value, joined := strings.Cut(a, "=")
		if a == "--" {
			positional = true
			continue
		}
		if !positional && strings.HasPrefix(a, "-") {
			switch key {
			case "-o", "--push-option", "--repo":
				if !joined {
					i++
					if i >= len(args) {
						return "", nil, errors.New("missing push option value")
					}
					value = args[i]
				}
				if key == "--repo" {
					if optionRemote != "" || value == "" {
						return "", nil, errors.New("multiple push remotes")
					}
					optionRemote = value
				}
			case "--dry-run", "-n", "--verbose", "-v", "--quiet", "-q", "--force", "-f", "--delete", "-d", "--set-upstream", "-u", "--atomic", "--porcelain", "--no-verify", "--no-follow-tags":
				if joined {
					return "", nil, errors.New("value on push flag")
				}
			default:
				return "", nil, errors.New("unparsed push option")
			}
			continue
		}
		operands = append(operands, a)
	}
	if optionRemote != "" {
		if len(operands) > 0 {
			return "", nil, errors.New("--repo and positional repository cannot be combined")
		}
		return optionRemote, nil, nil
	}
	if len(operands) == 0 {
		return "", nil, nil
	}
	return operands[0], operands[1:], nil
}

func gitRefCommand(cmd string) bool {

	return contains(strings.Fields("status log show diff diff-files diff-index diff-tree grep ls-files ls-tree ls-remote cat-file rev-list rev-parse for-each-ref show-ref help version describe merge-base name-rev check-ref-format check-attr check-ignore count-objects verify-commit verify-tag verify-pack branch checkout switch push commit reset add rm mv restore apply read-tree update-index blame shortlog show-branch remote stash config reflog worktree"), cmd)
}

// These variants read state; mutating siblings and unknown options do not gain
// the exemption merely because their command name is familiar.
func gitReadOnly(cmd string, args []string) bool {
	flags, values := "", ""
	switch cmd {
	case "remote":
		return len(args) == 0 || len(args) == 1 && contains([]string{"-v", "--verbose"}, args[0])
	case "stash", "reflog", "worktree":
		sub := "list"
		if cmd == "reflog" {
			sub = "show"
		}
		if len(args) == 0 || args[0] != sub {
			return false
		}
		args = args[1:]
		if cmd == "worktree" {
			return parsedOptions(args, "--porcelain -z -v --verbose", "--expire", false)
		}
		flags, values = "--oneline --all --date-order --reverse --no-decorate --decorate -p --patch --stat --no-patch -z", "--format --pretty --date --max-count -n"
	case "config":
		return len(args) >= 2 && len(args) <= 3 && args[0] == "--get" && !strings.HasPrefix(args[1], "-") && (len(args) < 3 || !strings.HasPrefix(args[2], "-"))
	case "blame":
		flags, values = "-b --root -l --long -t --raw-time -s --no-abbrev --line-porcelain --porcelain --incremental -w --show-email -e -f --show-name -n --show-number", "-L --date"
	case "shortlog":
		flags, values = "-n --numbered -s --summary -e --email -c --committer --all --no-merges", "--group --format"
	case "show-branch":
		flags, values = "-a --all -r --remotes --current --topo-order --date-order --sparse --no-name --sha1-name --topics --no-color --more --list", ""
	default:
		return false
	}
	return parsedOptions(args, flags, values, true)
}

func parsedOptions(args []string, flags, values string, operands bool) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return operands
		}
		if !strings.HasPrefix(a, "-") {
			if !operands {
				return false
			}
			continue
		}
		key, _, joined := strings.Cut(a, "=")
		if contains([]string{"--pretty", "--format", "--more", "--list"}, key) {
			if !contains(strings.Fields(flags+" "+values), key) || !joined && !contains(strings.Fields(flags), key) {
				return false
			}
			continue
		}
		if contains(strings.Fields(values), key) {
			if !joined {
				i++
				if i == len(args) || strings.HasPrefix(args[i], "-") {
					return false
				}
			}
			continue
		}
		if joined || !contains(strings.Fields(flags), a) {
			return false
		}
	}
	return true
}

func literalRef(name string) bool {
	if strings.HasPrefix(name, "refs/heads/") {
		name = strings.TrimPrefix(name, "refs/heads/")
	} else if strings.HasPrefix(name, "refs/") || strings.HasPrefix(name, "heads/") || strings.HasPrefix(name, "tags/") || strings.HasPrefix(name, "remotes/") {
		return false
	}
	_, err := linepolicy.ProtectedReference(name)
	return err == nil && name != "HEAD" && name != "@"
}

func gitRefspec(spec string) (string, error) {
	spec = strings.TrimPrefix(spec, "+")
	source, dest, explicit := strings.Cut(spec, ":")
	if !explicit {
		dest = source
	}
	if source == "" || dest == "" || strings.Contains(dest, ":") || !literalRef(dest) || !(literalRef(source) || explicit && (source == "HEAD" || source == "@")) {
		return "", errors.New("implicit, matching or nonliteral push refspec")
	}
	return dest, nil
}

func gitHistoryOptions(cmd string, args []string) (bool, error) {
	if cmd == "rebase" {
		return true, nil
	}
	if cmd != "commit" && cmd != "reset" {
		return false, nil
	}
	rewrite := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") {
			continue
		}
		key, value, joined := strings.Cut(a, "=")
		flags := []string{"--soft", "--mixed", "--hard", "--merge", "--keep", "--quiet", "-q", "--refresh", "--no-refresh"}
		values := []string{}
		if cmd == "commit" {
			flags = []string{"--all", "-a", "--amend", "--no-edit", "--allow-empty", "--allow-empty-message", "--reset-author", "--signoff", "-s", "--no-verify", "-n", "--quiet", "-q", "--verbose", "-v", "--dry-run", "--no-post-rewrite", "--no-gpg-sign"}
			values = []string{"-m", "--message", "-F", "--file", "--author", "--date", "--cleanup"}
		}
		if contains(values, key) {
			if !joined {
				i++
				if i >= len(args) {
					return false, errors.New("missing commit option value")
				}
				value = args[i]
			}
			if value == "" && key != "-m" && key != "--message" {
				return false, errors.New("empty option value")
			}
			continue
		}
		if joined || !contains(flags, key) {
			return false, errors.New("unknown, abbreviated or clustered history option")
		}
		if key == "--hard" || key == "--amend" {
			rewrite = true
		}
	}
	return rewrite, nil
}
