package commandguard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

type railRefusal struct {
	rail    string
	failure error
}

func (e *railRefusal) Error() string { return e.failure.Error() }
func (e *railRefusal) Unwrap() error { return e.failure }
func optionalRefusal(rail, code, message, fix string) error {
	return &railRefusal{rail, refusal(code, message, fix)}
}

// Target is an observation of the command's actual target, not an authority
// claim. A Git worktree without this profile's JJ store has no JJ operation.
type Target struct {
	Repository         string `json:"repository"`
	GitDirectory       string `json:"git_directory"`
	GitCommonDirectory string `json:"git_common_directory"`
	Worktree           string `json:"worktree"`
	JJOp               string `json:"jj_op"`
}

type OverrideAssessment struct {
	Result   Result
	Bypassed []string
	Target   Target
}

// CheckOverride first proves a closed command form and mandatory protected-line
// safety independently of every optional setting. Only a single typed optional
// refusal may then be waived. A second refusal is not hidden by the first one.
func CheckOverride(ctx context.Context, q Request, kind, executable string) (OverrideAssessment, error) {
	a := OverrideAssessment{Result: status(q.Settings.JJGuards), Bypassed: []string{}}
	if kind != "jj" && kind != "git" {
		return a, errors.New("unknown override tool kind")
	}
	var err error
	if kind == "jj" {
		var v invocation
		v, err = parseJJ(q.Args)
		if err == nil {
			err = classifyJJOverride(v)
		}
	} else {
		var globals, args []string
		var cmd string
		globals, cmd, args, err = parseGitInvocation(q.Args)
		if err == nil && gitConfigOverrides(globals) {
			err = errors.New("effect-changing Git configuration override")
		}
		if err == nil {
			err = q.classifyGitOverride(cmd, args)
		}
		if err == nil {
			err = gitOverrideEnvironmentSafe(q.Env)
		}
	}
	if err != nil {
		return a, refusal("OVERRIDE_SCOPE_UNPROVEN", err.Error(), "use a fully parsed built-in; opaque effects cannot use the override")
	}
	a.Target, err = observeOverrideTarget(ctx, q, kind, executable, false)
	if err != nil {
		return a, refusal("OVERRIDE_TARGET_UNPROVEN", err.Error(), "select the physical repository covered by the profile; unrelated targets are not overridable")
	}
	if kind == "git" {
		if err = gitOverrideExecutionSafe(ctx, q, executable, a.Target); err != nil {
			return a, refusal("OVERRIDE_SCOPE_UNPROVEN", err.Error(), "remove unproved execution extensions before using the override")
		}
	}
	proof := q
	proof.Settings.JJGuards = &settings.JJGuards{ProtectedBookmarks: kind == "jj", GitDirectRefs: kind == "git", AliasAndAmbientConfig: true}
	check := func(r Request) (Result, error) {
		if kind == "jj" {
			return CheckJJ(ctx, r)
		}
		return CheckGit(ctx, r, executable)
	}
	if _, err = check(proof); err != nil {
		return a, err
	}
	a.Target, err = ObserveOverrideTarget(ctx, q, kind, executable)
	if err != nil {
		return a, refusal("OVERRIDE_TARGET_UNPROVEN", err.Error(), "restore actual target observation before overriding")
	}
	r, err := check(q)
	if err == nil {
		a.Result = r
		return a, nil
	}
	var rail *railRefusal
	if !errors.As(err, &rail) {
		return a, err
	}
	g := *q.Settings.JJGuards
	switch rail.rail {
	case "default_room_snapshot":
		g.DefaultRoomSnapshot = false
	case "rewrite_with_descendants":
		g.RewriteWithDescendants = false
	case "git_history_rewrite":
		g.GitHistoryRewrite = false
	default:
		return a, err
	}
	q.Settings.JJGuards = &g
	r, err = check(q)
	if err != nil {
		return a, err
	}
	a.Result.Warnings = r.Warnings
	a.Bypassed = append(a.Bypassed, rail.rail)
	return a, nil
}

func classifyJJOverride(v invocation) error {
	facts := optionFlags(expandMessageArgs(v.args), "-m --message -r --revision --revisions -s --source -d --destination --from --into --to -T --template -n --limit")
	if !v.noPager {
		return errors.New("override requires explicit --no-pager; pager execution is not inspected")
	}
	if v.atOp && mutates(v) || v.ignoreImmutable {
		return errors.New("historical mutation or immutable bypass")
	}
	flags, values, operands := "", "", true
	switch v.command {
	case "version", "root":
		operands = false
	case "help":
	case "status":
		flags = "--no-pager"
	case "log", "show", "diff":
		if v.command != "log" && !facts["--git"] && !facts["--summary"] && !facts["--stat"] {
			return errors.New("diff formatter execution is unproved; use --git, --summary or --stat")
		}
		flags, values = "--no-graph --reversed --summary -s --stat --git --color-words --types --name-only --ignore-all-space --ignore-space-change --word-diff", "-r --revision --revisions -n --limit --from --to"
	case "new":
		flags, values = "--no-edit", "-m --message -r --revision"
	case "describe":
		if !facts["-m"] && !facts["--message"] && !facts["--no-edit"] {
			return errors.New("editor execution is outside the override")
		}
		flags, values = "--no-edit --reset-author", "-m --message -r --revision --revisions"
	case "abandon":
		values = "-r --revision --revisions"
	case "edit":
	case "rebase":
		values, operands = "-r --revision --revisions -s --source -d --destination", false
	case "squash":
		if !facts["-m"] && !facts["--message"] && !facts["--no-edit"] && !facts["--use-destination-message"] {
			return errors.New("editor execution is outside the override")
		}
		flags, values, operands = "--no-edit --use-destination-message --keep-emptied", "-m --message -r --revision --from --into", false
	case "bookmark":
		if len(v.args) == 0 {
			return nil
		}
		if contains([]string{"list", "l"}, v.args[0]) {
			if !parsedOptions(v.args[1:], "--all-remotes --tracked --conflicted --no-graph", "-r --revisions --remote", true) {
				return errors.New("unparsed bookmark listing")
			}
			return nil
		}
		if !contains([]string{"list", "l", "set", "create", "move", "delete", "forget", "rename", "track", "untrack", "advance"}, v.args[0]) {
			return errors.New("unparsed bookmark command")
		}
		return nil
	default:
		return errors.New("command is outside the closed override grammar")
	}
	if v.help {
		flags += " -h --help -V --version"
	}
	args := v.args
	if v.command == "new" || v.command == "describe" || v.command == "squash" {
		args = expandMessageArgs(args)
	}
	if !parsedOptions(args, flags, values, operands) {
		return errors.New("unparsed command option or missing value")
	}
	return nil
}

func expandMessageArgs(args []string) []string {
	result := []string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return append(result, args[i:]...)
		}
		if a == "-m" || a == "--message" {
			result = append(result, a)
			if i+1 < len(args) {
				i++
				result = append(result, args[i])
			}
			continue
		}
		if strings.HasPrefix(a, "-m") && len(a) > 2 {
			result = append(result, "--message="+a[2:])
		} else {
			result = append(result, a)
		}
	}
	return result
}

func (q Request) classifyGitOverride(cmd string, args []string) error {
	if contains([]string{"remote", "config", "worktree", "show-branch"}, cmd) && gitReadOnly(cmd, args) {
		return nil
	}
	flags, values, operands := "", "", true
	switch cmd {
	case "version":
		operands = false
	case "status":
		flags, values = "--short -s --branch -b --porcelain --long -z --ignored", "--untracked-files"
	case "log", "show", "diff":
		return errors.New("configured formatters, filters and signature verifiers are outside the override")
	case "commit", "reset":
		facts := optionFlags(args, "-m --message -F --file --author --date --cleanup")
		if cmd == "commit" {
			if !facts["--no-gpg-sign"] || !facts["-m"] && !facts["--message"] && !facts["-F"] && !facts["--file"] && !facts["--no-edit"] {
				return errors.New("commit requires no signing/editor execution")
			}
			if facts["-a"] || facts["--all"] {
				return errors.New("working-tree filters are outside the override")
			}
			for i := 0; i < len(args); i++ {
				key, _, joined := strings.Cut(args[i], "=")
				if contains([]string{"-m", "--message", "-F", "--file", "--author", "--date", "--cleanup"}, key) {
					if !joined {
						i++
					}
					continue
				}
				if !strings.HasPrefix(args[i], "-") || args[i] == "--" {
					return errors.New("partial-path commit filters are outside the override")
				}
			}
		} else if !facts["--soft"] {
			return errors.New("only reset --soft has no working-tree filter execution")
		}
		_, err := gitHistoryOptions(cmd, args)
		return err
	case "branch":

		listing, mutation, names := false, false, 0
		for _, arg := range args {
			if contains([]string{"--list", "--show-current", "-a", "--all", "-r", "--remotes", "-v", "-vv", "--verbose"}, arg) {
				listing = true
				continue
			}
			if contains([]string{"-f", "--force", "-D", "-d", "--delete", "-m", "-M", "--move", "-c", "-C", "--copy"}, arg) {
				mutation = true
				continue
			}
			if !literalRef(arg) {
				return errors.New("unparsed branch operand")
			}
			names++
		}
		if listing && mutation || names > 2 {
			return errors.New("mixed or unparsed branch modes")
		}
		return nil
	case "checkout", "switch":
		return errors.New("checkout filters and post-checkout effects are outside the override")
	case "push":
		return errors.New("remote transport executors are outside the override; recording grants no publication authority")
	default:
		return errors.New("command is outside the closed override grammar")
	}
	if !parsedOptions(args, flags, values, operands) {
		return errors.New("unparsed Git option or missing value")
	}
	return nil
}

// Only parser-consumed option tokens establish facts, never message values or
// operands after --. Callers still apply their command-specific closed grammar.
func optionFlags(args []string, values string) map[string]bool {
	facts := map[string]bool{}
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			break
		}
		key, _, joined := strings.Cut(args[i], "=")
		if !strings.HasPrefix(key, "-") {
			continue
		}
		facts[key] = true
		if contains(strings.Fields(values), key) && !joined {
			i++
		}
	}
	return facts
}

func commandQuery(ctx context.Context, q Request, executable string, prefix []string, argv ...string) (string, error) {
	r := helpers.RunProcess(ctx, helpers.ProcessSpec{Path: executable, Dir: q.CWD, Env: observationEnvironment(q.Env), Args: append(append([]string{}, prefix...), argv...), OutputLimit: 65536})
	if r.Err != nil || r.Exit != 0 || len(r.Stderr) > 0 {
		return "", errors.New("command target observation failed")
	}
	s := strings.TrimSuffix(string(r.Stdout), "\n")
	if s == "" || strings.ContainsAny(s, "\n\r\x00") {
		return "", errors.New("ambiguous command target observation")
	}
	return s, nil
}

func ObserveOverrideTarget(ctx context.Context, q Request, kind, executable string) (Target, error) {
	return observeOverrideTarget(ctx, q, kind, executable, true)
}

func observeOverrideTarget(ctx context.Context, q Request, kind, executable string, sampleOperation bool) (Target, error) {
	t := Target{JJOp: "not_applicable"}
	_, selectedStore, err := repoAt(q.Settings.Roots.Repository, false)
	if err != nil {
		return t, err
	}
	if kind == "jj" {
		v, e := parseJJ(q.Args)
		if e != nil {
			return t, e
		}
		path, walk := q.CWD, true
		if v.explicitRepo {
			path, walk = v.repository, false
			if !filepath.IsAbs(path) {
				path = filepath.Join(q.CWD, path)
			}
		}
		var store string
		t.Repository, store, err = repoAt(path, walk)
		if err != nil || !samePath(store, selectedStore) {
			return t, errors.New("JJ target does not share the selected profile store")
		}
		t.Worktree = t.Repository
	} else {
		if err := gitOverrideEnvironmentSafe(q.Env); err != nil {
			return t, err
		}
		globals, _, _, e := parseGitInvocation(q.Args)
		if e != nil {
			return t, e
		}
		t.GitDirectory, err = commandQuery(ctx, q, executable, globals, "rev-parse", "--absolute-git-dir")
		if err != nil {
			return t, err
		}
		t.GitCommonDirectory, err = commandQuery(ctx, q, executable, globals, "rev-parse", "--path-format=absolute", "--git-common-dir")
		if err != nil {
			return t, err
		}
		if !samePath(t.GitCommonDirectory, filepath.Join(q.Settings.Roots.Repository, ".git")) {
			return t, errors.New("Git target is outside selected profile")
		}
		bare, e := commandQuery(ctx, q, executable, globals, "rev-parse", "--is-bare-repository")
		if e != nil {
			return t, e
		}
		if bare == "false" {
			t.Worktree, err = commandQuery(ctx, q, executable, globals, "rev-parse", "--show-toplevel")
			if err != nil {
				return t, err
			}
		} else if bare != "true" {
			return t, errors.New("unbound Git worktree")
		}
		t.Repository = t.GitCommonDirectory
		if t.Worktree == "" {
			return t, nil
		}
		_, store, e := repoAt(t.Worktree, false)
		if e != nil {
			return t, e
		}
		if !samePath(store, selectedStore) {
			return t, nil
		}
	}
	if !sampleOperation {
		return t, nil
	}

	admission := q
	admission.Args = []string{"-R", t.Worktree, "--no-pager", "--ignore-working-copy", "status"}
	admission.Settings.JJGuards = &settings.JJGuards{AliasAndAmbientConfig: true, ProtectedBookmarks: true}
	if _, err := CheckJJ(ctx, admission); err != nil {
		return t, err
	}
	op, err := q.Reader.CaptureOperation(ctx, t.Worktree)
	if err != nil || !state.Hex(op, 128) {
		return t, errors.New("actual target JJ operation unavailable")
	}
	t.JJOp = op
	return t, nil
}

func gitOverrideEnvironmentSafe(env []string) error {
	for _, value := range env {
		key, val, _ := strings.Cut(value, "=")
		if val == "" {
			continue
		}
		if strings.HasPrefix(key, "GIT_TRACE") || contains([]string{"GIT_INDEX_FILE", "GIT_SHALLOW_FILE", "GIT_REPLACE_REF_BASE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE"}, key) {
			return errors.New("ambient Git trace or storage redirection is outside the override")
		}
	}
	return nil
}

// Probe-only trace suppression prevents a configured trace sink from turning a
// read into a write before it can be refused. Target/config inputs stay intact;
// the forwarded child still receives its original, unmodified environment.
func observationEnvironment(env []string) []string {
	result := []string{}
	for _, value := range env {
		if !strings.HasPrefix(value, "GIT_TRACE") {
			result = append(result, value)
		}
	}
	for _, key := range strings.Fields("GIT_TRACE GIT_TRACE_PACK_ACCESS GIT_TRACE_PACKET GIT_TRACE_PERFORMANCE GIT_TRACE_SETUP GIT_TRACE_SHALLOW GIT_TRACE2 GIT_TRACE2_EVENT GIT_TRACE2_PERF") {
		result = append(result, key+"=0")
	}
	return result
}

func gitOverrideExecutionSafe(ctx context.Context, q Request, executable string, target Target) error {
	globals, cmd, args, err := parseGitInvocation(q.Args)
	if err != nil {
		return err
	}
	facts := optionFlags(globals, "-C -c --git-dir --work-tree --namespace --config-env")
	if !facts["--no-pager"] || facts["--paginate"] {
		return errors.New("override requires explicit --no-pager")
	}
	probe := func(args ...string) helpers.ProcessResult {
		return helpers.RunProcess(ctx, helpers.ProcessSpec{Path: executable, Dir: q.CWD, Env: observationEnvironment(q.Env), Args: append(append([]string{}, globals...), args...), OutputLimit: 65536})
	}
	for _, key := range []string{"trace2.normalTarget", "trace2.perfTarget", "trace2.eventTarget"} {
		r := probe("config", "--get", key)
		if r.Err != nil || len(r.Stderr) != 0 || !(r.Exit == 1 && len(r.Stdout) == 0 || r.Exit == 0 && strings.TrimSpace(string(r.Stdout)) == "0") {
			return errors.New("configured or unobservable Git trace target")
		}
	}
	if contains([]string{"status", "commit", "reset"}, cmd) {
		r := probe("config", "--get", "core.fsmonitor")
		if r.Err != nil || r.Exit != 1 || len(r.Stdout) != 0 || len(r.Stderr) != 0 {
			return errors.New("configured or unobservable filesystem monitor")
		}
	}
	if !contains([]string{"commit", "reset", "branch"}, cmd) {
		return nil
	}
	if cmd == "branch" && !contains(args, "--list") && !contains(args, "--show-current") {
		for _, name := range args {
			if strings.HasPrefix(name, "-") {
				continue
			}
			r := probe("symbolic-ref", "--quiet", "refs/heads/"+strings.TrimPrefix(name, "refs/heads/"))
			if r.Err != nil || r.Exit != 1 || len(r.Stdout) != 0 || len(r.Stderr) != 0 {
				return errors.New("symbolic or unobservable branch destination")
			}
		}
	}

	r := probe("config", "--get", "core.hooksPath")
	if r.Err != nil || r.Exit != 1 || len(r.Stdout) != 0 || len(r.Stderr) != 0 {
		return errors.New("custom or unobservable Git hooks path")
	}
	hooks := filepath.Join(target.GitCommonDirectory, "hooks")
	info, err := os.Lstat(hooks)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.IsDir() {
		return errors.New("Git hook inventory unavailable")
	}
	entries, err := os.ReadDir(hooks)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".sample") {
			continue
		}
		info, e := os.Lstat(filepath.Join(target.GitCommonDirectory, "hooks", entry.Name()))
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 != 0 {
			return errors.New("executable or aliased Git hook makes protected effects opaque")
		}
	}
	return nil
}

// DeclaredActor is attribution text only. No configuration or identity string
// proves an authenticated being, permission or authorization to publish.
func DeclaredActor(ctx context.Context, q Request, kind, executable string, target Target) (string, string) {
	if kind == "git" {
		globals, _, _, err := parseGitInvocation(q.Args)
		if err == nil {
			if actor, e := commandQuery(ctx, q, executable, append(globals, "-c", "user.useConfigOnly=true"), "var", "GIT_AUTHOR_IDENT"); e == nil {
				return actor, "git_author_ident"
			}
		}
	} else {
		name, e := commandQuery(ctx, q, executable, []string{"-R", target.Worktree, "--ignore-working-copy", "--at-op=@"}, "config", "get", "user.name")
		email, f := commandQuery(ctx, q, executable, []string{"-R", target.Worktree, "--ignore-working-copy", "--at-op=@"}, "config", "get", "user.email")
		if e == nil && f == nil {
			return name + " <" + email + ">", "jj_user_config"
		}
	}
	return "", ""
}
