// Package commandguard checks explicitly routed commands. Its observations are
// cooperative, point-in-time guide rails; raw tools remain a visible bypass.
package commandguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/linepolicy"
	"github.com/prismyard/kukunochi/internal/nativehelperport"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

type Request struct {
	Settings  settings.DTO
	Args, Env []string
	CWD       string
	Reader    jj.Reader
	// Private installation adapters may add evidence or publication policy.
	Evidence       func(context.Context, settings.DTO) (map[string]bool, error)
	ProtectedName  func(string) bool
	PublishAllowed func([]string) bool
}

type Result struct {
	Warnings     []string
	NotInspected []string
}

func status(g *settings.JJGuards) Result {
	r := Result{}
	for _, s := range g.Switches() {
		if !s.On {
			r.NotInspected = append(r.NotInspected, s.Name)
		}
	}
	return r
}

func refusal(code, message, fix string) error {
	return &land.Failure{Message: code, Fix: land.Fix{Kind: "command", Command: fix},
		Stderr: []byte("kuku: " + code + ": " + strconv.QuoteToGraphic(message) + "\nfix: " + fix + "\n")}
}

type invocation struct {
	command                                                      string
	args                                                         []string
	repository                                                   string
	explicitRepo, ignoreWC, help, atOp, ignoreImmutable, noPager bool
	configs                                                      []string
	configFile                                                   bool
}

var jjBuiltins = strings.Fields("abandon absorb arrange bench bisect bookmark commit config converge debug describe diff diffedit duplicate edit evolog evolution-log file fix gerrit git help interdiff log metaedit new next op operation parallelize prev rebase redo resolve restore revert root run show sign simplify-parents sparse split squash status tag undo unsign util version workspace")

func contains(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}

// Globals are accepted only in measured unambiguous forms. Unfamiliar forms
// are held when inspection is enabled, never silently rewritten or expanded.
func parseJJ(args []string) (invocation, error) {
	v := invocation{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if v.command == "" {
				return v, errors.New("command after -- is unproven")
			}
			v.args = append(v.args, args[i:]...)
			break
		}
		key, value, joined := strings.Cut(a, "=")
		if strings.HasPrefix(a, "-R") && len(a) > 2 {
			key, value, joined = "-R", strings.TrimPrefix(a[2:], "="), true
		}
		switch key {
		case "-R", "--repository", "--at-operation", "--at-op", "--config", "--config-file", "--color":
			if !joined {
				i++
				if i >= len(args) || strings.HasPrefix(args[i], "-") && args[i] != "-" {
					return v, errors.New("incomplete global option")
				}
				value = args[i]
			}
			switch key {
			case "-R", "--repository":
				if v.explicitRepo {
					return v, errors.New("duplicate repository option")
				}
				v.repository, v.explicitRepo = value, true
			case "--at-operation", "--at-op":
				v.atOp = true
			case "--config":
				v.configs = append(v.configs, value)
			case "--config-file":
				v.configFile = true
			case "--color":
				if !contains([]string{"always", "never", "debug", "auto"}, value) {
					return v, errors.New("invalid color")
				}
			}
		case "--ignore-working-copy", "--ignore-immutable", "--no-pager", "--quiet", "-q", "--debug", "-h", "--help", "-V", "--version":
			if joined {
				return v, errors.New("value on flag")
			}
			switch key {
			case "--no-pager":
				v.noPager = true
			case "--ignore-working-copy":
				v.ignoreWC = true
			case "--ignore-immutable":
				v.ignoreImmutable = true
			case "-h", "--help", "-V", "--version":
				v.help = true
			}
		default:
			if v.command == "" {
				if strings.HasPrefix(a, "-") && a != "-" {
					return v, errors.New("unrecognized leading option")
				}
				v.command = a
			} else {
				if len(a) > 2 && a[0] == '-' && a[1] != '-' && !jjShortValueFlag(v.command, a[1]) && (a[1] == 'q' || strings.ContainsRune(a[1:], 'R')) {
					return v, errors.New("clustered short option cannot be proven safe against global options")
				}
				v.args = append(v.args, a)
			}
		}
	}
	return v, nil
}

func jjShortValueFlag(cmd string, ch byte) bool {
	switch ch {
	case 'm':
		return contains([]string{"new", "describe", "commit", "squash"}, cmd)
	case 'T':
		return contains([]string{"log", "show", "bookmark", "op", "operation", "workspace", "evolog", "evolution-log", "status", "tag"}, cmd)
	case 'r':
		return contains([]string{"log", "show", "diff", "describe", "abandon", "rebase", "squash", "new", "duplicate", "bookmark", "restore", "revert", "split", "metaedit", "sign", "unsign", "evolog", "evolution-log", "file", "fix", "absorb", "interdiff", "next", "prev", "edit"}, cmd)
	case 's':
		return cmd == "rebase"
	case 'd', 'o':
		return contains([]string{"rebase", "duplicate", "squash"}, cmd)
	case 'n':
		return contains([]string{"log", "evolog", "evolution-log", "op", "operation"}, cmd)
	case 'f':
		return contains([]string{"squash", "restore", "diffedit", "interdiff"}, cmd)
	case 't':
		return contains([]string{"squash", "restore", "interdiff"}, cmd)
	}
	return false
}

func repoAt(path string, walk bool) (string, string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", "", err
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return "", "", err
	}
	for {
		meta := filepath.Join(path, ".jj")
		info, err := os.Lstat(meta)
		if err == nil {
			if !info.IsDir() {
				return "", "", errors.New("workspace metadata is aliased or not a directory")
			}
			store := filepath.Join(meta, "repo")
			s, err := os.Lstat(store)
			if err != nil {
				return "", "", err
			}
			if s.Mode().IsRegular() {
				raw, err := os.ReadFile(store)
				if err != nil || len(raw) > 16384 {
					return "", "", errors.New("unreadable store pointer")
				}
				store = strings.TrimSuffix(string(raw), "\n")
				if !filepath.IsAbs(store) {
					store = filepath.Join(meta, store)
				}
			} else if !s.IsDir() {
				return "", "", errors.New("aliased repository store")
			}
			physical, err := filepath.EvalSymlinks(store)
			if err != nil {
				return "", "", err
			}
			if filepath.Clean(store) != physical {
				return "", "", errors.New("aliased store pointer")
			}
			wc, err := os.Lstat(filepath.Join(meta, "working_copy"))
			if err != nil || !wc.IsDir() {
				return "", "", errors.New("aliased working copy")
			}
			entries, err := os.ReadDir(filepath.Join(meta, "working_copy"))
			if err != nil {
				return "", "", err
			}
			for _, entry := range entries {
				info, err := os.Lstat(filepath.Join(meta, "working_copy", entry.Name()))
				if err != nil || info.Mode()&os.ModeSymlink != 0 {
					return "", "", errors.New("aliased working-copy member")
				}
			}
			return path, physical, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", "", err
		}
		if !walk || filepath.Dir(path) == path {
			return "", "", nil
		}
		path = filepath.Dir(path)
	}
}

func samePath(a, b string) bool {
	x, e := os.Stat(a)
	y, f := os.Stat(b)
	return e == nil && f == nil && os.SameFile(x, y)
}
func inside(path, root string) bool {
	rel, e := filepath.Rel(root, path)
	return e == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (q Request) protected(name string) bool {
	l := q.Settings.Lines()
	return name == l.Primary || q.Settings.ObservesHistoricalMain() && name == "main" || name == strings.TrimSuffix(l.BoughPrefix, "/") || strings.HasPrefix(name, l.BoughPrefix) || q.ProtectedName != nil && q.ProtectedName(name)
}

func (q Request) configSafe(v invocation) bool {
	for _, s := range q.Env {
		k, val, _ := strings.Cut(s, "=")
		if (k == "JJ_CONFIG" || strings.HasPrefix(k, "JJ_CONFIG_")) && val != "" {
			return false
		}
	}
	return commandConfigSafe(v)
}

func commandConfigSafe(v invocation) bool {
	if v.configFile {
		return false
	}
	for _, c := range v.configs {
		key, _, ok := strings.Cut(c, "=")
		key = strings.ReplaceAll(strings.TrimSpace(key), " ", "")
		if !ok || !contains([]string{"ui.color", "ui.paginate", "ui.graph.style"}, key) {
			return false
		}
	}
	return true
}

func mutates(v invocation) bool {
	if v.help {
		return false
	}
	switch v.command {
	case "help", "version", "root":
		return false
	case "config":
		return len(v.args) == 0 || !contains([]string{"list", "get", "path"}, v.args[0])
	case "workspace":
		if len(v.args) > 0 && v.args[0] == "root" {
			return false
		}
	case "util":
		if len(v.args) > 0 && contains([]string{"completion", "config-schema", "markdown-help"}, v.args[0]) {
			return false
		}
	}
	return !v.ignoreWC
}

func CheckJJ(ctx context.Context, q Request) (Result, error) {
	g := q.Settings.JJGuards
	result := status(g)
	if !g.Enabled() {
		return result, nil
	}
	if !g.OplogRewrite && !g.ProtectedBookmarks && !g.Push && !g.DefaultRoomSnapshot && !g.AliasAndAmbientConfig && !g.OwnOpRevert && !g.RewriteWithDescendants && !g.AbandonUnlandedEvidence && !g.PushRemoteAllowlist {
		if g.CommitMessageNeutral {
			result.Warnings = append(result.Warnings, messageWarnings(q.Args)...)
		}
		if g.ForeignWorkspaceCWD {
			result.Warnings = append(result.Warnings, "foreign_workspace_cwd: caller-relative path warning only; command effects not inspected")
		}
		return result, nil
	}
	v, err := parseJJ(q.Args)
	if err != nil {
		return result, refusal("COMMAND_SCOPE_UNPROVEN", err.Error(), "spell an explicit built-in command with unambiguous documented options")
	}
	root, store, err := repoAt(q.Settings.Roots.Repository, false)
	if err != nil || root == "" {
		return result, refusal("REPOSITORY_UNPROVEN", "configured repository metadata is unavailable", "inspect the configured repository before routing commands")
	}
	cwdRoot, cwdStore, err := repoAt(q.CWD, true)
	if err != nil {
		return result, refusal("REPOSITORY_UNPROVEN", err.Error(), "use the physical registered workspace without aliased metadata")
	}
	target, targetStore := cwdRoot, cwdStore
	if v.explicitRepo {
		p := v.repository
		if p == "" {
			p = q.CWD
		}
		if !filepath.IsAbs(p) {
			p = filepath.Join(q.CWD, p)
		}
		target, targetStore, err = repoAt(p, false)
		if err != nil {
			return result, refusal("REPOSITORY_UNPROVEN", err.Error(), "select the physical workspace with -R")
		}
	}
	guarded, cwdGuarded := samePath(store, targetStore), samePath(store, cwdStore)
	if !guarded && !cwdGuarded {
		result.Warnings = append(result.Warnings, "repository outside selected profile: not inspected")
		return result, nil
	}

	if !(v.command == "" && v.help) && !contains(jjBuiltins, v.command) {
		return result, refusal("COMMAND_ALIAS_UNPROVEN", "an enabled effect guard cannot prove expanded alias/default-command effects; alias/config inspection remains independently configured", "spell the built-in command explicitly, or turn off the relevant effect guards for deliberate raw-tool use")
	}

	if !guarded {
		if g.AliasAndAmbientConfig && cwdGuarded {
			for _, p := range []string{filepath.Join(cwdRoot, ".jj/workspace-config.toml"), filepath.Join(store, "config.toml")} {
				if _, e := os.Lstat(p); e == nil {
					return result, refusal("AMBIENT_CONFIG_REFUSED", "caller legacy configuration can migrate during dispatch", "inspect and migrate the caller's legacy configuration first")
				}
			}
		}
		result.Warnings = append(result.Warnings, "repository outside selected profile: not inspected")
		return result, nil
	}
	if g.AliasAndAmbientConfig {
		if !(v.command == "" && v.help) && !contains(jjBuiltins, v.command) {
			return result, refusal("COMMAND_ALIAS_UNPROVEN", "aliases/default commands are not inspected", "spell the built-in jj command explicitly")
		}
		if !q.configSafe(v) {
			return result, refusal("AMBIENT_CONFIG_REFUSED", "command/config environment can change dispatch or protection", "remove ambient JJ_CONFIG/config files and use only display overrides")
		}
		for _, p := range []string{filepath.Join(target, ".jj/workspace-config.toml"), filepath.Join(store, "config.toml"), filepath.Join(cwdRoot, ".jj/workspace-config.toml")} {
			if _, e := os.Lstat(p); e == nil {
				return result, refusal("AMBIENT_CONFIG_REFUSED", "legacy repository configuration can migrate on read", "migrate and inspect legacy config through the repository configuration instrument first")
			}
		}
		profile, err := nativehelperport.ProtectedProfile(q.Settings.Lines().Primary, q.Settings.Lines().BoughPrefix)
		if err != nil {
			return result, err
		}
		for _, workspace := range []string{target, cwdRoot} {
			if workspace == "" {
				continue
			}
			if _, err := (nativehelperport.ConfigSource{Environment: q.Env}).Check(workspace, profile); err != nil {
				return result, refusal("AMBIENT_CONFIG_REFUSED", err.Error(), "restore the inspected persistent protection configuration; effect-changing config is outside this route")
			}
		}
	}
	if !guarded || v.help {
		return result, nil
	}
	if (g.ProtectedBookmarks || g.RewriteWithDescendants || g.AbandonUnlandedEvidence) && !commandConfigSafe(v) {
		return result, refusal("REWRITE_SCOPE_UNPROVEN", "effect-changing command configuration is not bound to graph observations", "remove config files and non-display overrides before inspecting command effects")
	}
	if !samePath(target, root) {
		for _, base := range []string{".jj", ".jj/working_copy", ".jj/working_copy/checkout", ".jj/working_copy/tree_state", ".jj/working_copy/type"} {
			if samePath(filepath.Join(root, base), filepath.Join(target, base)) {
				return result, refusal("REPOSITORY_UNPROVEN", "secondary workspace aliases default metadata", "use a separately registered workspace with independent metadata")
			}
		}
	}
	if v.command == "util" && (len(v.args) == 0 || !contains([]string{"completion", "config-schema", "markdown-help"}, v.args[0])) || contains([]string{"run", "debug", "bench"}, v.command) {
		return result, refusal("COMMAND_SCOPE_UNPROVEN", "opaque built-in execution is outside the enabled effect guards' scope", "use a documented read-only built-in or the deliberate raw-tool emergency path")
	}
	if v.command == "gerrit" {
		if g.Push {
			return result, refusal("PUSH_REFUSED", "Gerrit upload is publication outside the sanctioned push form", "use the installation's explicitly authorized publication route")
		}
		if g.PushRemoteAllowlist {
			return result, refusal("PUSH_REMOTE_REFUSED", "Gerrit remote/SSH publication scope is not proved by the remote allowlist", "use the explicitly parsed allowlisted push route")
		}
		return result, refusal("COMMAND_SCOPE_UNPROVEN", "Gerrit effects are outside the enabled effect guards' parsed scope", "use the reviewed raw-tool emergency path")
	}
	if g.ForeignWorkspaceCWD && !inside(q.CWD, target) {
		result.Warnings = append(result.Warnings, "foreign_workspace_cwd: paths are relative to the caller, not the -R workspace")
	}
	if g.DefaultRoomSnapshot && samePath(target, root) && mutates(v) {
		return result, optionalRefusal("default_room_snapshot", "DEFAULT_ROOM_SNAPSHOT", "command would snapshot the configured default checkout", "use jj --ignore-working-copy for reads; author only in a separate workspace")
	}
	if v.command == "op" || v.command == "operation" {
		if len(v.args) > 0 && v.args[0] == "revert" && g.OwnOpRevert {
			return result, refusal("OWN_OP_REVERT_UNPROVEN", "workspace origin is not ownership of effects; no expected-head CAS is available", "read jj --ignore-working-copy --at-op=@ op log, then jj --ignore-working-copy --at-op=@ op show <id>; confirm only your own commits are affected, follow the manual owner-by-owner recovery procedure using the visible raw-jj path, and record it in your ledger")
		}
		if g.OplogRewrite && len(v.args) > 0 && contains([]string{"undo", "restore", "revert", "abandon", "integrate"}, v.args[0]) {
			return result, refusal("OPLOG_REWRITE_REFUSED", "repository operation history is shared", "inspect jj --ignore-working-copy --at-op=@ op log and repair by exact operation with affected owners")
		}
	}
	if g.OplogRewrite && contains([]string{"undo", "redo"}, v.command) {
		return result, refusal("OPLOG_REWRITE_REFUSED", "blind undo/redo may reverse another workspace's operation", "inspect jj --ignore-working-copy --at-op=@ op log and repair by exact operation with affected owners")
	}
	if g.ProtectedBookmarks && v.ignoreImmutable {
		return result, refusal("PROTECTED_BOOKMARK_REFUSED", "--ignore-immutable bypasses reference protection", "move protected lines only through land/fold")
	}
	if v.command == "bookmark" && g.ProtectedBookmarks {
		if err := q.bookmarks(v.args); err != nil {
			return result, err
		}
	}
	if v.command == "workspace" && len(v.args) > 0 && contains([]string{"forget", "rename"}, v.args[0]) {
		if g.OplogRewrite || g.AbandonUnlandedEvidence {
			return result, refusal("WORKSPACE_MUTATION_REFUSED", "workspace forget/rename alters the shared workspace registry or may orphan unlanded commits", "use the workspace lifecycle tool rather than direct jj workspace forget/rename")
		}
	}
	if v.command == "git" && len(v.args) > 0 {
		if v.args[0] == "push" {
			if err := q.push(v.args[1:], q.Args); err != nil {
				return result, err
			}
		}
		if v.args[0] == "remote" {
			readOnlyRemote := len(v.args) == 1 || v.args[1] == "list"
			if !readOnlyRemote && (g.Push || g.PushRemoteAllowlist || g.ProtectedBookmarks || g.AliasAndAmbientConfig) {
				return result, refusal("GIT_REMOTE_MUTATION_REFUSED", "git remote mutation can redirect configured remotes or fetch targets", "manage remotes only through explicitly reviewed repository configuration")
			}
		}
		if g.ProtectedBookmarks && contains([]string{"import", "export", "fetch"}, v.args[0]) {
			return result, refusal("PROTECTED_BOOKMARK_REFUSED", "bulk Git synchronization can move protected references", "use the configured reference transaction rather than bulk import/export")
		}
		if v.args[0] == "fetch" && (g.RewriteWithDescendants || g.AbandonUnlandedEvidence) {
			return result, refusal("REWRITE_SCOPE_UNPROVEN", "fetch can advance tracked bookmarks or abandon unreachable commits", "use a separately inspected fetch route that preserves retained graph evidence")
		}
	}
	if (g.ProtectedBookmarks || g.RewriteWithDescendants || g.AbandonUnlandedEvidence) && contains([]string{"new", "duplicate", "parallelize"}, v.command) {
		if v.command == "parallelize" {
			return result, refusal("REWRITE_SCOPE_UNPROVEN", "parallelize rewrites selected commits and existing descendants", "use explicit inspected revision rewrites or a fresh change")
		}
		for i := 0; i < len(v.args); i++ {
			a := v.args[i]
			if a == "--" {
				break
			}
			key, value, joined := strings.Cut(a, "=")
			if v.command == "duplicate" && len(a) > 2 && (strings.HasPrefix(a, "-o") || strings.HasPrefix(a, "-d")) {
				key, value, joined = a[:2], strings.TrimPrefix(a[2:], "="), true
			}
			if contains([]string{"--no-edit"}, a) {
				continue
			}
			if contains([]string{"-r", "--revision", "--onto"}, key) || v.command == "duplicate" && contains([]string{"-o", "-d", "--destination"}, key) || v.command == "new" && contains([]string{"-m", "--message"}, key) {
				if !joined {
					i++
					if i >= len(v.args) {
						return result, refusal("REWRITE_SCOPE_UNPROVEN", "missing creation option value", "supply the explicit revision or message")
					}
					value = v.args[i]
				}
				if v.command == "duplicate" && value == "" {
					return result, refusal("REWRITE_SCOPE_UNPROVEN", "empty duplicate destination or revision", "supply an explicit revision value")
				}
				continue
			}
			if v.command == "new" && strings.HasPrefix(a, "-m") && len(a) > 2 {
				continue
			}
			if strings.HasPrefix(a, "-") {
				return result, refusal("REWRITE_SCOPE_UNPROVEN", "insertion or unparsed creation option can rewrite existing descendants", "create a plain fresh change without insertion flags, or use the reviewed raw-tool emergency path")
			}
		}
	}
	if g.CommitMessageNeutral {
		result.Warnings = append(result.Warnings, messageWarnings(v.args)...)
	}
	if g.AliasAndAmbientConfig && v.command == "config" && len(v.args) > 0 && contains([]string{"set", "unset", "edit"}, v.args[0]) {
		return result, refusal("AMBIENT_CONFIG_REFUSED", "persistent configuration writes are not inspected", "change configuration through its explicit setup instrument")
	}
	if err := q.rewrites(ctx, v, target, &result); err != nil {
		return result, err
	}
	return result, nil
}

func (q Request) bookmarks(args []string) error {
	if len(args) == 0 || contains([]string{"list", "l"}, args[0]) {
		return nil
	}
	if !contains([]string{"set", "create", "move", "delete", "forget", "rename", "track", "untrack", "advance"}, args[0]) {
		return refusal("PROTECTED_BOOKMARK_REFUSED", "unrecognized bookmark mutation", "use a literal unprotected bookmark name")
	}
	names := 0
	for i := 1; i < len(args); i++ {
		a := args[i]
		if contains([]string{"-r", "--revision", "--to", "--from"}, a) {
			i++
			if i >= len(args) || args[i] == "" || strings.HasPrefix(args[i], "-") {
				return refusal("PROTECTED_BOOKMARK_REFUSED", "missing bookmark revision value", "supply each explicit revision value")
			}
			continue
		}
		if strings.HasPrefix(a, "--revision=") || strings.HasPrefix(a, "--to=") || strings.HasPrefix(a, "--from=") {
			_, value, _ := strings.Cut(a, "=")
			if value == "" {
				return refusal("PROTECTED_BOOKMARK_REFUSED", "empty bookmark revision", "supply an explicit revision")
			}
			continue
		}
		if a == "--allow-backwards" {
			continue
		}
		a = strings.TrimPrefix(a, "exact:")
		var remote string
		var hasRemote bool
		a, remote, hasRemote = strings.Cut(a, "@")
		_, literalErr := linepolicy.ProtectedReference(a)
		if literalErr != nil || hasRemote && !literalRef(remote) {
			return refusal("PROTECTED_BOOKMARK_REFUSED", "bookmark pattern or option cannot be proved disjoint from protected names", "use literal unprotected names; land/fold owns protected references")
		}
		if q.protected(a) {
			return refusal("PROTECTED_BOOKMARK_REFUSED", a, "move protected references only through land/fold")
		}
		names++
	}
	if names == 0 {
		return refusal("PROTECTED_BOOKMARK_REFUSED", "implicit bookmark mutation may include protected lines", "name each unprotected bookmark explicitly")
	}
	return nil
}

func (q Request) push(args, original []string) error {
	g := q.Settings.JJGuards
	if g.Push && (q.PublishAllowed == nil || !q.PublishAllowed(original)) {
		return optionalRefusal("push", "PUSH_REFUSED", "direct push is disabled", "use the installation's explicitly authorized publication route")
	}
	if g.PushRemoteAllowlist {
		remote := ""
		for i := 0; i < len(args); i++ {
			if args[i] == "--remote" && i+1 < len(args) {
				i++
				remote = args[i]
			} else if strings.HasPrefix(args[i], "--remote=") {
				remote = strings.TrimPrefix(args[i], "--remote=")
			}
		}
		if !contains(g.AllowedRemotes, remote) || remote == "" {
			return optionalRefusal("push_remote_allowlist", "PUSH_REMOTE_REFUSED", "push remote is absent or not allowlisted", "select one explicit configured allowlisted remote; an empty allowlist permits none")
		}
	}
	return nil
}

func messageWarnings(args []string) []string {
	for i, a := range args {
		if (a == "-m" || a == "--message") && i+1 < len(args) {
			a = args[i+1]
		} else if strings.HasPrefix(a, "--message=") {
			a = strings.TrimPrefix(a, "--message=")
		} else if strings.HasPrefix(a, "-m") && len(a) > 2 {
			a = a[2:]
		} else {
			continue
		}
		if strings.Contains(a, "candidate/") || strings.Contains(a, "train-") || strings.Contains(a, "job=") || strings.Contains(a, "room=") {
			return []string{"commit_message_neutral (advisory only): message contains coordination identifiers; prefer product terms"}
		}
	}
	return nil
}

var commitTemplate = `"{\"commit\":" ++ json(commit_id) ++ ",\"parents\":" ++ json(parents.map(|p| p.commit_id())) ++ ",\"empty\":" ++ json(empty) ++ ",\"conflict\":" ++ json(conflict) ++ ",\"bookmarks\":" ++ json(local_bookmarks.map(|b| b.name())) ++ ",\"workspaces\":" ++ json(working_copies.map(|w| w.name())) ++ "}\n"`

func (q Request) commits(ctx context.Context, root, op, expression string) ([]jj.RoomCommitFacts, error) {
	raw, diag, err := q.Reader.QueryWithDiagnostics(ctx, root, op, "log", "--no-graph", "-r", expression, "-T", commitTemplate)
	if err != nil || len(diag) > 0 || len(raw) > 4<<20 {
		return nil, errors.New("commit scope query failed or exceeded bound")
	}
	rows := []jj.RoomCommitFacts{}
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		var row jj.RoomCommitFacts
		if json.Unmarshal(line, &row) != nil || !state.Hex(row.Commit, 40) || row.Workspaces == nil || row.Bookmarks == nil {
			return nil, errors.New("unbound commit scope")
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// descendantBatch bounds how many exact commit IDs one descendant census names,
// keeping the revision argument far below the kernel's single-argument limit.
const descendantBatch = 512

// descendantClosures reads the descendants of every target in one query and
// returns, for each target, exactly the rows `descendants(commit_id(target))`
// would report, in the same relative order. The union is closed under
// descendants and every row carries its parents, so each closure is the part
// of the union reachable from its target over those parent edges.
func (q Request) descendantClosures(ctx context.Context, root, op string, targets []jj.RoomCommitFacts) ([][]jj.RoomCommitFacts, error) {
	if len(targets) == 0 || len(targets) > descendantBatch {
		return nil, errors.New("descendant census batch is out of bounds")
	}
	terms := make([]string, len(targets))
	for i, target := range targets {
		if !state.Hex(target.Commit, 40) {
			return nil, errors.New("unbound commit scope")
		}
		terms[i] = "commit_id(" + target.Commit + ")"
	}
	union, err := q.commits(ctx, root, op, "descendants("+strings.Join(terms, " | ")+")")
	if err != nil {
		return nil, err
	}
	position := make(map[string]int, len(union))
	children := make(map[string][]int, len(union))
	for i, row := range union {
		if _, duplicate := position[row.Commit]; duplicate {
			return nil, errors.New("descendant census repeated a commit")
		}
		position[row.Commit] = i
	}
	for i, row := range union {
		for _, parent := range row.Parents {
			children[parent] = append(children[parent], i)
		}
	}
	closures := make([][]jj.RoomCommitFacts, len(targets))
	for t, target := range targets {
		start, present := position[target.Commit]
		if !present {
			return nil, errors.New("descendant census omitted its own target")
		}
		reached := map[int]bool{start: true}
		for queue := []int{start}; len(queue) > 0; queue = queue[1:] {
			for _, child := range children[union[queue[0]].Commit] {
				if !reached[child] {
					reached[child] = true
					queue = append(queue, child)
				}
			}
		}
		order := make([]int, 0, len(reached))
		for i := range reached {
			order = append(order, i)
		}
		sort.Ints(order)
		closures[t] = make([]jj.RoomCommitFacts, len(order))
		for i, at := range order {
			closures[t][i] = union[at]
		}
	}
	return closures, nil
}

func (q Request) rewrites(ctx context.Context, v invocation, root string, result *Result) error {
	g := q.Settings.JJGuards
	direct := contains([]string{"describe", "edit", "commit", "squash", "abandon", "rebase", "absorb", "arrange", "diffedit", "file", "fix", "metaedit", "resolve", "restore", "revert", "sign", "simplify-parents", "split", "unsign"}, v.command)
	evidenceNeeded := (v.command == "abandon" || v.command == "squash") && g.AbandonUnlandedEvidence
	if !direct && !mutates(v) || !g.ProtectedBookmarks && !g.RewriteWithDescendants && !evidenceNeeded {
		return nil
	}
	targets := []string{}
	if !v.ignoreWC {
		targets = append(targets, "@")
	}
	if direct {
		if contains([]string{"absorb", "arrange", "fix", "simplify-parents"}, v.command) {
			return refusal("REWRITE_SCOPE_UNPROVEN", "automatic rewrite targets are not established", "use explicit simple revision operations or the reviewed raw-tool emergency path")
		}
		if v.atOp {
			return refusal("REWRITE_SCOPE_UNPROVEN", "historical operation mutation needs independent scope review", "use a current workspace and explicit revisions, or the visible manual emergency path")
		}
		positional := contains([]string{"describe", "edit", "abandon", "metaedit", "sign", "unsign"}, v.command)
		explicitTargets := []string{}
		squashSources, squashDest := []string{}, []string{}
		for i := 0; i < len(v.args); i++ {
			a := v.args[i]
			key, val, joined := strings.Cut(a, "=")
			if a == "--" {
				if positional {
					explicitTargets = append(explicitTargets, v.args[i+1:]...)
				}
				break
			}
			if key == "-b" || key == "--branch" {
				return refusal("REWRITE_SCOPE_UNPROVEN", "branch rebase can rewrite unnamed ancestors", "name exact source revisions instead of branch-wide rebase")
			}
			if contains([]string{"-r", "--revision", "--revisions", "-s", "--source", "-d", "--destination", "--from", "--into", "--to"}, key) {
				if !joined {
					i++
					if i >= len(v.args) {
						return refusal("REWRITE_SCOPE_UNPROVEN", "missing revision", "supply explicit revision values")
					}
					val = v.args[i]
				}
				switch v.command {
				case "rebase":
					if key != "-d" && key != "--destination" {
						explicitTargets = append(explicitTargets, val)
					}
				case "squash":
					if key == "--into" {
						squashDest = append(squashDest, val)
					} else {
						squashSources = append(squashSources, val)
					}
				case "restore", "diffedit":
					if key != "--from" {
						explicitTargets = append(explicitTargets, val)
					}
				default:
					explicitTargets = append(explicitTargets, val)
				}
				continue
			}
			if key == "-m" || key == "--message" {
				if !joined {
					i++
				}
				continue
			}
			if strings.HasPrefix(a, "-m") && len(a) > 2 || contains([]string{"--no-edit", "--edit", "--reset-author", "--use-destination-message", "--allow-empty", "--keep-emptied", "--interactive", "-i"}, a) {
				continue
			}
			if strings.HasPrefix(a, "-") {
				return refusal("REWRITE_SCOPE_UNPROVEN", "unrecognized rewrite option: "+a, "use explicit revisions and documented simple options, or review through the manual emergency path")
			}
			if positional {
				explicitTargets = append(explicitTargets, a)
			} else if !contains([]string{"file", "restore", "diffedit"}, v.command) {
				return refusal("REWRITE_SCOPE_UNPROVEN", "implicit command scope is not established", "supply explicit revision options")
			}
		}
		if v.command == "squash" {
			if len(squashSources) == 0 {
				squashSources = []string{"@"}
			}
			explicitTargets = append(explicitTargets, squashSources...)
			if len(squashDest) == 0 {
				for _, source := range squashSources {
					squashDest = append(squashDest, "parents("+source+")")
				}
			}
			explicitTargets = append(explicitTargets, squashDest...)
		}
		if v.command == "rebase" && len(explicitTargets) == 0 {
			return refusal("REWRITE_SCOPE_UNPROVEN", "implicit rebase scope", "name source and destination revisions explicitly")
		}
		if len(explicitTargets) == 0 {
			explicitTargets = append(explicitTargets, "@")
		}
		targets = append(targets, explicitTargets...)
	}
	if len(targets) == 0 {
		return nil
	}

	if !commandConfigSafe(v) {
		return refusal("REWRITE_SCOPE_UNPROVEN", "effect-changing command configuration is not bound to graph observations", "remove config files and non-display overrides before inspecting rewrite effects")
	}
	op, err := q.Reader.CaptureOperation(ctx, root)
	if err != nil {
		return refusal("REWRITE_SCOPE_UNPROVEN", "current operation cannot be captured", "inspect jj --ignore-working-copy --at-op=@ op log")
	}
	current, err := q.Reader.RoomCurrent(ctx, root, op)
	if err != nil {
		return refusal("REWRITE_SCOPE_UNPROVEN", "caller workspace cannot be observed", "inspect the caller's registered workspace at the current operation")
	}
	var evidence map[string]bool
	if evidenceNeeded {
		if q.Evidence == nil {
			return refusal("EVIDENCE_COVERAGE_UNAVAILABLE", "retained evidence census is unavailable", "retain the commits; use an installation with its receipt/train evidence adapter")
		}
		evidence, err = q.Evidence(ctx, q.Settings)
		if err != nil {
			return refusal("EVIDENCE_COVERAGE_UNAVAILABLE", err.Error(), "retain the commits and reconcile the named evidence custody before retrying")
		}
	}

	seenExpression, inspected := map[string]bool{}, map[string]bool{}
	for _, expr := range targets {
		if seenExpression[expr] {
			continue
		}
		seenExpression[expr] = true
		rows, err := q.commits(ctx, root, op, expr)
		if err != nil || len(rows) == 0 {
			return refusal("REWRITE_SCOPE_UNPROVEN", "target expression cannot be resolved: "+expr, "inspect exact target revisions with jj --ignore-working-copy log")
		}
		pending := make([]jj.RoomCommitFacts, 0, len(rows))
		for _, target := range rows {
			if !inspected[target.Commit] {
				inspected[target.Commit] = true
				pending = append(pending, target)
			}
		}
		for len(pending) > 0 {
			batch := pending
			if len(batch) > descendantBatch {
				batch = batch[:descendantBatch]
			}
			pending = pending[len(batch):]
			closures, err := q.descendantClosures(ctx, root, op, batch)
			if err != nil {
				return refusal("REWRITE_SCOPE_UNPROVEN", "descendant census failed", "inspect exact descendants before rewriting")
			}
			for index, target := range batch {
				for _, c := range closures[index] {
					if g.ProtectedBookmarks {
						for _, b := range c.Bookmarks {
							if q.protected(b) {
								return refusal("PROTECTED_BOOKMARK_REFUSED", "rewrite would carry protected reference "+b, "leave the protected ancestry intact; use a fresh descendant and land/fold")
							}
						}
					}
					if evidence[c.Commit] {
						return refusal("UNLANDED_EVIDENCE_REFUSED", "commit is retained by receipt or train evidence: "+c.Commit, "retain or bury evidence; do not abandon its carrier")
					}
					if g.RewriteWithDescendants {
						foreign := len(c.Workspaces) > 1
						for _, w := range c.Workspaces {
							if !contains(current.Workspaces, w) {
								foreign = true
							}
						}
						child := c.Commit == current.Commit && c.Empty && !c.Conflict && len(c.Bookmarks) == 0 && len(c.Workspaces) == 1 && len(current.Workspaces) == 1 && len(c.Parents) == 1 && c.Parents[0] == target.Commit
						if foreign || c.Commit != target.Commit && !child {
							return optionalRefusal("rewrite_with_descendants", "DESCENDANT_REWRITE_REFUSED", "target/descendant ownership is not established: "+c.Commit, "make a fresh change; coordinate any explicit descendant rewrite with affected owners")
						}
					}
				}
			}
		}
	}
	now, err := q.Reader.CaptureOperation(ctx, root)
	if err != nil || now != op {
		return refusal("COMMAND_OBSERVATION_STALE", "operation changed during inspection", "inspect the new operation and retry; preflight is not a repository lock")
	}
	result.Warnings = append(result.Warnings, fmt.Sprintf("command scope sampled at operation %s; concurrent/raw tool use is not serialized", op))
	return nil
}
