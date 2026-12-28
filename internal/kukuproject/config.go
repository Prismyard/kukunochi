// Package kukuproject is the editable project front end to immutable settings.
// It reuses setup and the private state store; a project file grants no trust.
package kukuproject

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/kukupolicy"
	"github.com/prismyard/kukunochi/internal/kukusetup"
	"github.com/prismyard/kukunochi/internal/kukustate"
	"github.com/prismyard/kukunochi/internal/linepolicy"
	"github.com/prismyard/kukunochi/internal/nativehelperport"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

const Name = "kuku.toml"

type Config struct {
	Schema           string                           `json:"schema"`
	Line             string                           `json:"line"`
	CheckTool        string                           `json:"check_tool"`
	CheckArgs        []string                         `json:"check_args"`
	CheckArgsPrivate bool                             `json:"check_args_private,omitempty"`
	GreenReuse       bool                             `json:"green_reuse"`
	JJGuards         bool                             `json:"jj_guards"`
	JJGuardProfile   *settings.JJGuards               `json:"jj_guard_profile,omitempty"`
	DirectMode       string                           `json:"direct_mode,omitempty"`
	Isolation        *kukupolicy.CheckIsolationPolicy `json:"isolation,omitempty"`
	CheckUser        *kukupolicy.CheckUserPolicy      `json:"check_user,omitempty"`
}

func FromRequest(r kukusetup.Request) Config {
	selector := r.CheckName
	if selector == "" {
		selector = r.CheckTool
	}
	if selector == "~" || strings.HasPrefix(selector, "~/") {
		selector = r.CheckTool
	}
	if filepath.IsAbs(selector) {
		if relative, err := filepath.Rel(r.Repository, selector); err == nil && relative != ".." && !strings.HasPrefix(relative, "../") {
			selector = "./" + relative
		} else {
			selector = filepath.Base(selector)
		}
	}
	args := append([]string{}, r.CheckArgs...)
	private := r.CheckTool == "/usr/bin/env" || r.CheckTool == "/bin/env"
	for _, arg := range args {
		private = private || filepath.IsAbs(arg) || strings.Contains(arg, "=")
	}
	if private {
		args = nil
	}
	jjGuards := r.JJGuards
	directMode := r.DirectMode
	var guardProfile *settings.JJGuards
	if r.JJGuardProfile != nil {
		guardProfile = r.JJGuardProfile.Clone()
		guardProfile.Git = nil
		if directMode == "" && guardProfile.DirectMode != "" {
			directMode = guardProfile.DirectMode
		}
		guardProfile.DirectMode = ""
		jjGuards = guardProfile.Enabled()
	}
	var isolation *kukupolicy.CheckIsolationPolicy
	if r.Isolation != nil {
		isolation = r.Isolation.Clone()
		isolation.LauncherPath = ""
		isolation.LauncherSHA256 = ""
	}
	var checkUser *kukupolicy.CheckUserPolicy
	if r.CheckUser != nil {
		checkUser = r.CheckUser.Clone()
		checkUser.Home = ""
		checkUser.Socket = ""
		checkUser.SetuidSocket = ""
	}
	line := r.PrimaryLine
	if line == "" {
		line = "main"
	}
	return Config{Schema: "kuku.project.v1", Line: line, CheckTool: selector, CheckArgs: args, CheckArgsPrivate: private, GreenReuse: r.GreenReuse, JJGuards: jjGuards, JJGuardProfile: guardProfile, DirectMode: directMode, Isolation: isolation, CheckUser: checkUser}
}
func (c Config) Request(repo string) kukusetup.Request {
	args := c.CheckArgs
	if c.CheckArgsPrivate {
		args = nil
	}
	var guardProfile *settings.JJGuards
	if c.JJGuardProfile != nil {
		guardProfile = c.JJGuardProfile.Clone()
		guardProfile.Git = nil
		guardProfile.DirectMode = ""
	}
	line := c.Line
	if line == "" {
		line = "main"
	}
	return kukusetup.Request{Repository: repo, PrimaryLine: line, JJ: "jj", Git: "git", CheckTool: c.CheckTool, CheckName: c.CheckTool, CheckArgs: args, GreenReuse: c.GreenReuse, JJGuards: c.JJGuards, JJGuardProfile: guardProfile, DirectMode: c.DirectMode, Isolation: c.Isolation.Clone(), CheckUser: c.CheckUser.Clone()}
}
func (c Config) Command() string {
	parts := []string{strconv.QuoteToGraphic(c.CheckTool)}
	if c.CheckArgsPrivate {
		return strings.Join(parts, " ") + " [private machine arguments; bind explicitly on each machine]"
	}
	for _, arg := range c.CheckArgs {
		parts = append(parts, strconv.QuoteToGraphic(arg))
	}
	return strings.Join(parts, " ")
}
func Encode(c Config) []byte {
	if c.Line == "" {
		c.Line = "main"
	}
	if c.validate() != nil {
		return nil
	}
	var b strings.Builder
	b.WriteString("# Kukunochi project settings. Data only; commands are never sourced.\n# Checks run as you in private committed copies. Review before trusting.\n# Use kuku config export/import to carry these settings to another project.\n")
	for _, row := range [][2]string{{"schema", c.Schema}, {"line", c.Line}, {"check_tool", c.CheckTool}} {
		fmt.Fprintf(&b, "%s = %s\n", row[0], tomlString(row[1]))
	}
	b.WriteString("# Exact argv; no shell expansion. For a shell command, select the shell explicitly.\ncheck_args = [")
	for i, arg := range c.CheckArgs {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(tomlString(arg))
	}
	b.WriteString("]\n")
	if c.CheckArgsPrivate {
		b.WriteString("# Exact arguments stay private. Bind with kuku init --check-tool and --check-arg.\ncheck_args_private = true\n")
	}
	if c.DirectMode != "" {
		fmt.Fprintf(&b, "# Direct command routing posture: routed or shim.\ndirect_mode = %s\n", tomlString(c.DirectMode))
	}
	if c.JJGuardProfile == nil {
		fmt.Fprintf(&b, "# Reuse exact green content only when explicitly enabled.\ngreen_reuse = %t\n# Everyday jj guide rails; raw tools remain a bypass.\njj_guards = %t\n", c.GreenReuse, c.JJGuards)
	} else {
		fmt.Fprintf(&b, "# Reuse exact green content only when explicitly enabled.\ngreen_reuse = %t\n# Granular everyday jj/git guide rails; each guard is an explicit setting.\n[jj_guards]\n", c.GreenReuse)
		for _, sw := range c.JJGuardProfile.Switches() {
			fmt.Fprintf(&b, "%s = %t\n", sw.Name, sw.On)
		}
		if len(c.JJGuardProfile.AllowedRemotes) > 0 {
			b.WriteString("allowed_remotes = [")
			for i, remote := range c.JJGuardProfile.AllowedRemotes {
				if i > 0 {
					b.WriteString(", ")
				}
				b.WriteString(tomlString(remote))
			}
			b.WriteString("]\n")
		}
	}
	if c.Isolation != nil {
		b.WriteString("# Check isolation boundary: off, env, unshare, or bwrap.\n[isolation]\n")
		fmt.Fprintf(&b, "mode = %s\n", tomlString(c.Isolation.Mode))
		if c.Isolation.Network != "" {
			fmt.Fprintf(&b, "network = %s\n", tomlString(c.Isolation.Network))
		}
		if c.Isolation.ROTree {
			b.WriteString("ro_tree = true\n")
		}
		if c.Isolation.LauncherVerification != "" {
			fmt.Fprintf(&b, "launcher_verification = %s\n", tomlString(c.Isolation.LauncherVerification))
		}
		if len(c.Isolation.ExtraROPaths) > 0 {
			b.WriteString("extra_ro_paths = [")
			for i, ro := range c.Isolation.ExtraROPaths {
				if i > 0 {
					b.WriteString(", ")
				}
				b.WriteString(tomlString(ro))
			}
			b.WriteString("]\n")
		}
	}
	if c.CheckUser != nil {
		b.WriteString("# Optional dedicated OS check user (off by default). Per-check setuid exceptions stay explicit.\n[check_user]\n")
		fmt.Fprintf(&b, "user = %s\n", tomlString(c.CheckUser.User))
		if c.CheckUser.Group != "" {
			fmt.Fprintf(&b, "group = %s\n", tomlString(c.CheckUser.Group))
		}
		if len(c.CheckUser.SetuidChecks) > 0 {
			b.WriteString("setuid_checks = [")
			for i, id := range c.CheckUser.SetuidChecks {
				if i > 0 {
					b.WriteString(", ")
				}
				b.WriteString(tomlString(id))
			}
			b.WriteString("]\n")
		}
	}
	return []byte(b.String())
}

// JSON's string escapes are also valid TOML basic-string escapes; Go's \a,
// \v and \xHH escapes are not. Encode validates UTF-8 before calling this.
func tomlString(value string) string {
	var b bytes.Buffer
	encoder := json.NewEncoder(&b)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(value)
	return strings.ReplaceAll(strings.TrimSuffix(b.String(), "\n"), "\x7f", `\u007f`)
}
func Decode(raw []byte) (Config, error) {
	var c Config
	if !utf8.Valid(raw) {
		return c, errors.New("project TOML must be valid UTF-8")
	}
	object, ok := nativehelperport.DecodeTOML(raw)
	if !ok {
		return c, errors.New("invalid, duplicate, or oversized project TOML")
	}
	// Check native TOML types before JSON can coerce dates into strings.
	var guardProfile *settings.JJGuards
	var isolation *kukupolicy.CheckIsolationPolicy
	var checkUser *kukupolicy.CheckUserPolicy
	for key, value := range object {
		switch key {
		case "schema", "line", "check_tool", "direct_mode":
			if _, ok := value.(string); !ok {
				return c, errors.New("project string setting has a non-string TOML value")
			}
		case "check_args":
			values, ok := value.([]any)
			if !ok {
				return c, errors.New("check_args must be a TOML string array")
			}
			for _, value := range values {
				if _, ok := value.(string); !ok {
					return c, errors.New("check_args must contain only TOML strings")
				}
			}
		case "green_reuse", "check_args_private":
			if _, ok := value.(bool); !ok {
				return c, errors.New("project flag must be a TOML boolean")
			}
		case "jj_guard_profile":
			return c, errors.New("use jj_guards boolean or [jj_guards] table rather than jj_guard_profile")
		case "isolation":
			table, ok := value.(map[string]any)
			if !ok {
				return c, errors.New("isolation must be a TOML table")
			}
			parsed, err := decodeIsolationTable(table)
			if err != nil {
				return c, err
			}
			isolation = parsed
			delete(object, "isolation")
		case "check_user":
			table, ok := value.(map[string]any)
			if !ok {
				return c, errors.New("check_user must be a TOML table")
			}
			parsed, err := decodeCheckUserTable(table)
			if err != nil {
				return c, err
			}
			checkUser = parsed
			delete(object, "check_user")
		case "jj_guards":
			switch rawGuards := value.(type) {
			case bool:
			case map[string]any:
				parsed, err := decodeJJGuardsTable(rawGuards)
				if err != nil {
					return c, err
				}
				guardProfile = parsed
				object["jj_guards"] = parsed.Enabled()
			default:
				return c, errors.New("jj_guards must be a TOML boolean or table")
			}
		}
	}
	encoded, err := json.Marshal(object)
	if err != nil {
		return c, err
	}
	if err = state.Decode(encoded, &c); err != nil {
		return c, err
	}
	if guardProfile != nil {
		if guardProfile.DirectMode != "" {
			if c.DirectMode != "" && c.DirectMode != guardProfile.DirectMode {
				return c, errors.New("conflicting direct_mode values in project TOML")
			}
			c.DirectMode = guardProfile.DirectMode
			guardProfile.DirectMode = ""
		}
		c.JJGuardProfile = guardProfile
		c.JJGuards = guardProfile.Enabled()
	}
	if isolation != nil {
		c.Isolation = isolation
	}
	if checkUser != nil {
		c.CheckUser = checkUser
	}
	if c.Line == "" {
		c.Line = "main"
	}
	return c, c.validate()
}

func decodeIsolationTable(table map[string]any) (*kukupolicy.CheckIsolationPolicy, error) {
	iso := &kukupolicy.CheckIsolationPolicy{}
	for key, value := range table {
		switch key {
		case "mode":
			s, ok := value.(string)
			if !ok {
				return nil, errors.New("isolation.mode must be a TOML string")
			}
			iso.Mode = s
		case "network":
			s, ok := value.(string)
			if !ok {
				return nil, errors.New("isolation.network must be a TOML string")
			}
			iso.Network = s
		case "ro_tree":
			b, ok := value.(bool)
			if !ok {
				return nil, errors.New("isolation.ro_tree must be a TOML boolean")
			}
			iso.ROTree = b
		case "launcher_verification":
			s, ok := value.(string)
			if !ok {
				return nil, errors.New("isolation.launcher_verification must be a TOML string")
			}
			iso.LauncherVerification = s
		case "extra_ro_paths":
			items, ok := value.([]any)
			if !ok {
				return nil, errors.New("isolation.extra_ro_paths must be a TOML string array")
			}
			paths := make([]string, 0, len(items))
			for _, item := range items {
				s, ok := item.(string)
				if !ok {
					return nil, errors.New("isolation.extra_ro_paths must contain only TOML strings")
				}
				paths = append(paths, s)
			}
			iso.ExtraROPaths = paths
		default:
			return nil, fmt.Errorf("unknown or non-portable isolation setting: %s", key)
		}
	}
	if err := iso.Validate(true); err != nil {
		return nil, err
	}
	return iso, nil
}

func decodeCheckUserTable(table map[string]any) (*kukupolicy.CheckUserPolicy, error) {
	cu := &kukupolicy.CheckUserPolicy{}
	for key, value := range table {
		switch key {
		case "user":
			s, ok := value.(string)
			if !ok {
				return nil, errors.New("check_user.user must be a TOML string")
			}
			cu.User = s
		case "group":
			s, ok := value.(string)
			if !ok {
				return nil, errors.New("check_user.group must be a TOML string")
			}
			cu.Group = s
		case "setuid_checks":
			items, ok := value.([]any)
			if !ok {
				return nil, errors.New("check_user.setuid_checks must be a TOML string array")
			}
			ids := make([]string, 0, len(items))
			for _, item := range items {
				s, ok := item.(string)
				if !ok {
					return nil, errors.New("check_user.setuid_checks must contain only TOML strings")
				}
				ids = append(ids, s)
			}
			cu.SetuidChecks = ids
		default:
			return nil, fmt.Errorf("unknown or non-portable check_user setting: %s", key)
		}
	}
	if err := cu.Validate(true); err != nil {
		return nil, err
	}
	return cu, nil
}

func decodeJJGuardsTable(table map[string]any) (*settings.JJGuards, error) {
	g := &settings.JJGuards{}
	for key, value := range table {
		switch key {
		case "allowed_remotes":
			items, ok := value.([]any)
			if !ok {
				return nil, errors.New("jj_guards.allowed_remotes must be a TOML string array")
			}
			remotes := make([]string, 0, len(items))
			for _, item := range items {
				s, ok := item.(string)
				if !ok {
					return nil, errors.New("jj_guards.allowed_remotes must contain only TOML strings")
				}
				remotes = append(remotes, s)
			}
			g.AllowedRemotes = remotes
		case "direct_mode":
			s, ok := value.(string)
			if !ok {
				return nil, errors.New("jj_guards.direct_mode must be a TOML string")
			}
			g.DirectMode = s
		default:
			flag, ok := value.(bool)
			if !ok {
				return nil, fmt.Errorf("jj_guards.%s must be a TOML boolean", key)
			}
			switch key {
			case "oplog_rewrite":
				g.OplogRewrite = flag
			case "protected_bookmarks":
				g.ProtectedBookmarks = flag
			case "push":
				g.Push = flag
			case "default_room_snapshot":
				g.DefaultRoomSnapshot = flag
			case "alias_and_ambient_config":
				g.AliasAndAmbientConfig = flag
			case "foreign_workspace_cwd":
				g.ForeignWorkspaceCWD = flag
			case "own_op_revert":
				g.OwnOpRevert = flag
			case "rewrite_with_descendants":
				g.RewriteWithDescendants = flag
			case "abandon_unlanded_evidence":
				g.AbandonUnlandedEvidence = flag
			case "git_direct_refs":
				g.GitDirectRefs = flag
			case "git_history_rewrite":
				g.GitHistoryRewrite = flag
			case "push_remote_allowlist":
				g.PushRemoteAllowlist = flag
			case "commit_message_neutral":
				g.CommitMessageNeutral = flag
			default:
				return nil, fmt.Errorf("unknown jj_guards setting: %s", key)
			}
		}
	}
	if err := g.Validate(); err != nil {
		return nil, err
	}
	return g, nil
}

func (c Config) validate() error {
	if c.CheckArgsPrivate && len(c.CheckArgs) != 0 {
		return errors.New("private check arguments must not appear in project TOML; bind them with kuku init --check-tool and --check-arg")
	}
	line := c.Line
	if line == "" {
		line = "main"
	}
	if err := (linepolicy.Lines{Primary: line, BoughPrefix: "bough/"}).Validate(); err != nil {
		return fmt.Errorf("invalid protected line %q: %w", c.Line, err)
	}
	if c.DirectMode != "" && c.DirectMode != "routed" && c.DirectMode != "shim" {
		return errors.New("direct_mode must be empty, routed, or shim")
	}
	if c.JJGuardProfile != nil {
		if c.JJGuardProfile.Git != nil {
			return errors.New("machine Git executable pin must not appear in portable project TOML")
		}
		if err := c.JJGuardProfile.Validate(); err != nil {
			return err
		}
	}
	if c.Isolation != nil {
		if err := c.Isolation.Validate(true); err != nil {
			return err
		}
	}
	if c.CheckUser != nil {
		if err := c.CheckUser.Validate(true); err != nil {
			return err
		}
	}
	selector := strings.TrimPrefix(c.CheckTool, "./")
	if c.Schema != "kuku.project.v1" || selector == "" || selector == "." || filepath.IsAbs(c.CheckTool) || filepath.Clean(selector) != selector || selector == ".." || strings.HasPrefix(selector, "../") || strings.ContainsAny(selector, "\x00\r\n") || !utf8.ValidString(selector) || len(c.CheckArgs) > 255 {
		return errors.New("project config requires a portable PATH command or project-relative check selector")
	}
	for _, arg := range c.CheckArgs {
		if !utf8.ValidString(arg) || strings.ContainsRune(arg, 0) || len(arg) > 1<<20 {
			return errors.New("check arguments must be bounded UTF-8 without NUL")
		}
	}
	return nil
}
func Read(path string) (Config, []byte, error) {
	var c Config
	root, _, err := state.OpenReadRoot(filepath.Dir(path))
	if err != nil {
		return c, nil, err
	}
	defer root.Close()
	raw, _, err := readAt(root, filepath.Base(path))
	if err != nil {
		return c, nil, err
	}
	c, err = Decode(raw)
	return c, raw, err
}

func sameConfigFile(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.Mode() == b.Mode() && a.ModTime().Equal(b.ModTime())
}

func readAt(root *os.Root, name string) (raw []byte, info os.FileInfo, err error) {
	info, err = root.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > 1<<20 {
		return nil, nil, errors.New("project config must be a regular file up to 1 MiB")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	opened, err := f.Stat()
	if err != nil || !sameConfigFile(info, opened) {
		return nil, nil, errors.New("project config changed while opening")
	}
	raw, err = io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil {
		return nil, nil, err
	}
	after, e := f.Stat()
	named, ne := root.Lstat(name)
	if e != nil || ne != nil || int64(len(raw)) != info.Size() || !sameConfigFile(opened, after) || !sameConfigFile(after, named) {
		return nil, nil, errors.New("project config changed while reading")
	}
	return raw, info, nil
}

// Write atomically publishes a new file and never replaces an existing name.
func Write(repo string, raw []byte) error {
	return publish(repo, nil, raw)
}

// Replace requires the exact bytes read by the caller and rechecks that file's
// identity immediately before replacement. Arbitrary same-UID writers remain
// outside this cooperative check; rename is not a kernel compare-and-swap.
func Replace(repo string, expectedRaw, replacementRaw []byte) error {
	if expectedRaw == nil {
		return errors.New("replacement requires explicit expected project bytes")
	}
	return publish(repo, expectedRaw, replacementRaw)
}

func publish(repo string, expectedRaw, raw []byte) (err error) {
	if _, err := Decode(raw); err != nil {
		return err
	}
	root, _, err := state.OpenReadRoot(repo)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	return publishAt(root, expectedRaw, raw, nil)
}

func publishAt(root *os.Root, expectedRaw, raw []byte, beforePublish func() error) (err error) {
	stage, lock, err := privateStaging(root)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Close(), stage.Close()) }()
	if err = reconcileAt(root, stage); err != nil {
		return err
	}
	var expected os.FileInfo
	if expectedRaw == nil {
		if _, err := root.Lstat(Name); !errors.Is(err, os.ErrNotExist) {
			if err == nil {
				return os.ErrExist
			}
			return err
		}
	} else {
		current, info, err := readAt(root, Name)
		if err != nil {
			return err
		}
		if !bytes.Equal(current, expectedRaw) {
			return errors.New("project config differs from expected bytes")
		}
		expected = info
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	id := make([]byte, 16)
	if _, err = rand.Read(id); err != nil {
		return err
	}
	temp := stagingDirectory + "/.kuku.toml-" + hex.EncodeToString(id) + ".tmp"
	f, err := root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if temp != "" {
			named, ne := root.Lstat(temp)
			if ne == nil {
				opened, oe := f.Stat()
				if oe == nil && os.SameFile(named, opened) {
					err = errors.Join(err, root.Remove(temp), dir.Sync())
				} else {
					err = errors.Join(err, errors.New("project temporary identity changed; foreign bytes retained"), oe)
				}
			} else if !errors.Is(ne, os.ErrNotExist) {
				err = errors.Join(err, ne)
			}
		}
		err = errors.Join(err, f.Close())
		if err != nil {
			err = &state.PublicationError{Name: Name, Published: published, Err: err}
		}
	}()
	n, err := f.Write(raw)
	if err != nil {
		return err
	}
	if n != len(raw) {
		return io.ErrShortWrite
	}
	if err = f.Sync(); err != nil {
		return err
	}
	stageDir, err := stage.Open(".")
	if err != nil {
		return err
	}
	if err = errors.Join(stageDir.Sync(), stageDir.Close()); err != nil {
		return err
	}
	if beforePublish != nil {
		if err = beforePublish(); err != nil {
			return err
		}
	}
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	named, err := root.Lstat(temp)
	if err != nil || !sameConfigFile(opened, named) {
		return errors.Join(errors.New("project temporary identity changed"), err)
	}
	if expectedRaw == nil {
		if err = root.Link(temp, Name); err != nil {
			return err
		}
		published = true
		if err = root.Remove(temp); err != nil {
			return err
		}
	} else {
		current, info, err := readAt(root, Name)
		if err != nil {
			return err
		}
		if !bytes.Equal(current, expectedRaw) || !sameConfigFile(expected, info) {
			return errors.New("project config changed before replacement")
		}
		if err = root.Rename(temp, Name); err != nil {
			return err
		}
		published = true
	}
	temp = ""
	if err = dir.Sync(); err != nil {
		return err
	}
	final, err := root.Lstat(Name)
	if err != nil || !sameConfigFile(opened, final) {
		return errors.Join(errors.New("published project config identity changed"), err)
	}
	return nil
}

type binding struct{ Schema, Repository, IdentitySHA256, ConfigSHA256 string }

func trustLocation(repo string, raw []byte) (string, string, binding, error) {
	var b binding
	identity, err := settings.CaptureRepositoryIdentity(repo)
	if err != nil {
		return "", "", b, err
	}
	encoded, err := state.Encode(identity)
	if err != nil {
		return "", "", b, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", b, err
	}
	b = binding{Schema: "kuku.project-trust.v1", Repository: repo, IdentitySHA256: state.Digest(encoded), ConfigSHA256: state.Digest(raw)}
	key := state.Digest([]byte(repo + "\x00" + b.IdentitySHA256))
	return filepath.Join(home, ".local/state/kukunochi/config-trust", key, b.ConfigSHA256), "binding.json", b, nil
}

// CheckHome keeps local reconfiguration from erasing this repository's guard
// history. The anchor is private and never travels with an exported config.
func CheckHome(repo, home string) error {
	retained, err := anchoredHome(repo)
	if err != nil {
		return err
	}
	if retained != "" && retained != home {
		return fmt.Errorf("project execution home differs from its retained guard history at %q; restore and preserve that same home and its receipts, then run kuku init --home %q; moving the anchor is not supported", retained, retained)
	}
	return nil
}

// CheckHomeHistory also fences initialization in a room whose revision has no
// project file. Removing that file must not make retained guard history reset.
func CheckHomeHistory(repo, home string) error {
	if err := CheckHome(repo, home); err != nil {
		return err
	}
	anchor, err := anchoredHome(repo)
	if err != nil || anchor == "" {
		return err
	}
	if _, err := kukusetup.ExistingProfile(repo, anchor); err != nil {
		return fmt.Errorf("retained execution-home history is unavailable at %q; restore that same physical home, immutable profiles and receipts, then run kuku init --home %q; init will not reset its history: %w", anchor, anchor, err)
	}
	return nil
}

func anchoredHome(repo string) (string, error) {
	raw := []byte{}
	root, _, _, err := trustLocation(repo, raw)
	if err != nil {
		return "", err
	}
	store, err := state.OpenExistingWriter(filepath.Dir(root), nil)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer store.Close()
	retained, err := store.Read("execution-home.json", 16<<10)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var home string
	if err = json.Unmarshal(retained, &home); err != nil || !filepath.IsAbs(home) || filepath.Clean(home) != home || home == "/" {
		return "", errors.New("private execution-home anchor is invalid; preserve it and restore the original private state")
	}
	canonical, err := state.Encode(home)
	if err != nil || !bytes.Equal(retained, canonical) {
		return "", errors.New("private execution-home anchor differs from its canonical retained bytes; restore the original private state")
	}
	return home, store.Recheck()
}

// AnchoredProfile resolves the current retained profile for repo from its
// private execution-home anchor when kuku.toml is absent from the workspace.
func AnchoredProfile(repo string) (string, error) {
	anchor, err := anchoredHome(repo)
	if err != nil {
		return "", err
	}
	if anchor == "" {
		return "", os.ErrNotExist
	}
	current, err := kukusetup.ExistingProfile(repo, anchor)
	if err != nil {
		return "", err
	}
	return current.ProfileReference, nil
}

// Trusted is bound to private home custody, repository identity and exact file bytes.
// Config never selects the trust directory, and export never carries trust.
func Trusted(repo string, raw []byte) (string, error) {
	root, name, want, err := trustLocation(repo, raw)
	if err != nil {
		return "", err
	}
	store, err := state.OpenExistingWriter(root, nil)
	if err != nil {
		return "", err
	}
	defer store.Close()
	data, err := store.Read(name, 16<<10)
	if err != nil {
		return "", err
	}
	var got binding
	if err = state.Decode(data, &got); err != nil {
		return "", err
	}
	if got != want {
		return "", errors.New("project trust binding differs")
	}
	current, err := kukustate.ReadCurrentProfile(root)
	if err != nil {
		return "", err
	}
	ref, err := state.ParseReference(current.ProfileReference)
	if err != nil {
		return "", err
	}
	c, err := settings.Load(ref)
	if err != nil {
		return "", err
	}
	if c.View().Roots.Repository != repo {
		return "", errors.New("trusted profile belongs to another repository")
	}
	config, err := Decode(raw)
	if err != nil {
		return "", err
	}
	if strings.ContainsRune(config.CheckTool, '/') {
		checks := c.View().Qualification.CheckSets
		if len(checks) != 1 || len(checks[0].Checks) != 1 || len(checks[0].Checks[0].Argv) == 0 || !strings.HasPrefix(checks[0].Checks[0].Argv[0], filepath.Join(c.View().Roots.Install, "tools", "check-")) {
			return "", fmt.Errorf("%w: legacy project runner requires renewed consent to retain its exact bytes independently of its room", os.ErrNotExist)
		}
	}
	return current.ProfileReference, store.Recheck()
}
func Trust(repo string, raw []byte, reference string) error {
	root, name, b, err := trustLocation(repo, raw)
	if err != nil {
		return err
	}
	if err = settings.EnsurePrivateRoot(root, []string{repo}); err != nil {
		return err
	}
	config, err := Decode(raw)
	if err != nil {
		return err
	}
	ref, err := state.ParseReference(reference)
	if err != nil {
		return err
	}
	c, err := settings.Load(ref)
	if err != nil {
		return err
	}
	if c.View().Roots.Repository != repo {
		return errors.New("trust profile repository differs")
	}
	if err = CheckHome(repo, c.View().ConfigHome); err != nil {
		return err
	}
	anchor, err := state.Encode(c.View().ConfigHome)
	if err != nil {
		return err
	}
	history, err := state.OpenExistingWriter(filepath.Dir(root), []string{repo})
	if err != nil {
		return err
	}
	err = errors.Join(history.PublishContent("execution-home.json", anchor), history.Close())
	if err != nil {
		return err
	}
	data, err := state.Encode(b)
	if err != nil {
		return err
	}
	store, err := state.OpenExistingWriter(root, []string{repo})
	if err != nil {
		return err
	}
	defer store.Close()
	if err = store.PublishContent(name, data); err != nil {
		return err
	}
	current, err := kukustate.ReadCurrentProfile(c.View().Roots.State)
	if err != nil {
		return err
	}
	if config.CheckArgsPrivate {
		checks := c.View().Qualification.CheckSets
		if len(checks) != 1 || len(checks[0].Checks) != 1 || len(checks[0].Checks[0].Argv) == 0 {
			return errors.New("private argument binding requires one exact setup check")
		}
	}
	if err = kukustate.WriteCurrentProfileBinding(root, reference, current.InitMain, current.InitOperation, current.SourceTools, config.CheckTool, config.CheckArgsPrivate); err != nil {
		return err
	}
	return kukustate.WriteCurrentProfileBinding(filepath.Dir(root), reference, current.InitMain, current.InitOperation, current.SourceTools, config.CheckTool, config.CheckArgsPrivate)
}

// LocalRequest combines portable settings with only this machine's private
// bindings. Project-relative selectors are always rooted at this workspace,
// never the caller's subdirectory or another machine's checkout.
func LocalRequest(repo, workspace string, config Config, explicitHome ...string) (kukusetup.Request, error) {
	request := config.Request(repo)
	request.CheckWorkspace = workspace
	request.ProjectCheck = strings.ContainsRune(config.CheckTool, '/')
	if len(explicitHome) > 1 {
		return request, errors.New("at most one explicit execution home is supported")
	}
	if len(explicitHome) == 1 {
		request.Home = explicitHome[0]
		if err := CheckHome(repo, request.Home); err != nil {
			return request, err
		}
	}
	root, _, _, err := trustLocation(repo, nil)
	if err != nil {
		return request, err
	}
	current, err := kukustate.ReadCurrentProfile(filepath.Dir(root))
	if err == nil {
		ref, parseErr := state.ParseReference(current.ProfileReference)
		if parseErr != nil {
			return request, parseErr
		}
		profile, loadErr := settings.Load(ref)
		if loadErr != nil {
			return request, loadErr
		}
		if profile.View().Roots.Repository != repo {
			return request, errors.New("private machine binding belongs to another repository")
		}
		if request.Home == "" {
			request.Home = profile.View().ConfigHome
		}
		if current.SourceTools != nil {
			request.JJ, request.Git = current.SourceTools.JJ.Path, current.SourceTools.Git.Path
			if current.CheckSelector == config.CheckTool {
				request.CheckTool = current.SourceTools.CheckTool.Path
			}
		}
		checks := profile.View().Qualification.CheckSets
		if current.CheckSelector == config.CheckTool && len(checks) == 1 && len(checks[0].Checks) == 1 {
			argv := checks[0].Checks[0].Argv
			if config.CheckArgsPrivate && current.CheckArgsPrivate && len(argv) != 0 {
				request.CheckArgs = append([]string{}, argv[1:]...)
			}
			prefix := filepath.Join(profile.View().Roots.Install, "tools", "check-")
			for _, arg := range argv {
				request.RetainedCheck = request.RetainedCheck || strings.HasPrefix(arg, prefix)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return request, err
	}
	if strings.ContainsRune(config.CheckTool, '/') {
		request.CheckTool = filepath.Join(workspace, config.CheckTool)
	}
	if config.CheckArgsPrivate && request.CheckArgs == nil {
		return request, errors.New("project requires private check arguments on this machine; run kuku init --check-tool <executable> with the complete --check-arg values; no substitute check was selected")
	}
	anchor, err := anchoredHome(repo)
	if err != nil {
		return request, err
	}
	if anchor != "" {
		if request.Home == "" {
			request.Home = anchor
		}
		if err := CheckHomeHistory(repo, request.Home); err != nil {
			return request, err
		}
	}
	if request.Home == "" {
		data := os.Getenv("XDG_DATA_HOME")
		if data == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return request, err
			}
			data = filepath.Join(home, ".local/share")
		}
		if !filepath.IsAbs(data) || !utf8.ValidString(data) {
			return request, errors.New("XDG_DATA_HOME must be an absolute UTF-8 path")
		}
		request.Home = filepath.Join(data, "kukunochi/home")
	}
	return request, CheckHome(repo, request.Home)
}

// TrustedSourceTools is a setup observation for refresh consent only. Trusted
// still verifies the private binding and immutable profile independently.
func TrustedSourceTools(repo string, raw []byte) (*kukustate.SourceTools, error) {
	if _, err := Trusted(repo, raw); err != nil {
		return nil, err
	}
	root, _, _, err := trustLocation(repo, raw)
	if err != nil {
		return nil, err
	}
	current, err := kukustate.ReadCurrentProfile(root)
	return current.SourceTools, err
}
