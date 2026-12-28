// Package kukupolicy admits the portable v0.1 kuku check policy subset: one
// protected line, named ordered check profiles, host or tree tools, argv,
// literal environment values, an optional relative working directory, and
// bounded execution limits. Other policy features refuse instead of being
// ignored. Admission is pure and never consults the filesystem or environment.
package kukupolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/prismyard/kukunochi/internal/state"
)

const (
	Schema                  = "kuku.policy.v1"
	CurrentVersion          = "0.1.0"
	MaxPolicyBytes          = 1 << 20
	MaxChecks               = 64
	MaxProfiles             = 8
	MaxArgs                 = 255
	MaxEnvironmentEntries   = 256
	DefaultOutputBytes      = 1 << 20
	DefaultTimeoutSeconds   = 300
	DefaultWorkBytes        = 256 << 20
	MaxOutputBytes          = 16 << 20
	MaxTimeoutSeconds       = 3600
	LocalLandTimeoutSeconds = 24 * 60 * 60
	MaxWorkBytes            = 1 << 30
	PolicyInvalid           = "POLICY_INVALID"
	PolicyVersionStale      = "POLICY_VERSION_STALE"
	KukuTooOld              = "KUKU_TOO_OLD"
	PolicyArgsLimit         = "POLICY_ARGS_LIMIT"
	PolicyEnvLimit          = "POLICY_ENV_LIMIT"
)

type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Fix     string `json:"fix"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

type Policy struct {
	Schema        string                `json:"schema"`
	Kuku          string                `json:"kuku"`
	Line          Line                  `json:"line"`
	CheckProfiles map[string][]string   `json:"check_profiles"`
	Checks        map[string]Check      `json:"checks"`
	Limits        Limits                `json:"limits,omitempty"`
	Isolation     *CheckIsolationPolicy `json:"isolation,omitempty"`
	CheckUser     *CheckUserPolicy      `json:"check_user,omitempty"`
	Review        *ReviewPolicy         `json:"review,omitempty"`
	raw           []byte
	digest        string
}

// ReviewPolicy configures an optional human-review gate on landing.
// Omitted or empty required_for leaves human review off by default for agents.
type ReviewPolicy struct {
	RequiredFor []string `json:"required_for,omitempty"`
}

func (r *ReviewPolicy) Clone() *ReviewPolicy {
	if r == nil {
		return nil
	}
	out := &ReviewPolicy{}
	if len(r.RequiredFor) > 0 {
		out.RequiredFor = append([]string(nil), r.RequiredFor...)
	}
	return out
}

func (r *ReviewPolicy) Validate() error {
	if r == nil {
		return nil
	}
	if len(r.RequiredFor) > 32 {
		return errors.New("review.required_for exceeds limit")
	}
	seen := make(map[string]bool, len(r.RequiredFor))
	for _, rule := range r.RequiredFor {
		if len(rule) == 0 || len(rule) > 128 || strings.ContainsAny(rule, " \t\r\n\x00") || seen[rule] {
			return errors.New("review.required_for entries must be unique non-empty tokens without whitespace or control characters")
		}
		seen[rule] = true
	}
	return nil
}

// Match reports whether landing for actor and classes requires human review,
// returning the first matching rule.
func (r *ReviewPolicy) Match(actor string, classes []string) (string, bool) {
	if r == nil || len(r.RequiredFor) == 0 {
		return "", false
	}
	for _, rule := range r.RequiredFor {
		if rule == "*" {
			return rule, true
		}
		if actor != "" && rule == actor {
			return rule, true
		}
		for _, class := range classes {
			if class != "" && rule == class {
				return rule, true
			}
		}
	}
	return "", false
}

type Line struct {
	Bookmark string `json:"bookmark"`
	Checks   string `json:"checks"`
}

type Check struct {
	Tool   Tool              `json:"tool"`
	Args   []string          `json:"args"`
	Env    map[string]string `json:"env,omitempty"`
	Params Params            `json:"params,omitempty"`
}

// Tool contains exactly one of Host (a name resolved by the runner) or Tree
// (a clean relative path in the checked tree).
type Tool struct {
	Host string
	Tree string
}

func (t Tool) MarshalJSON() ([]byte, error) {
	if t.Host != "" && t.Tree == "" {
		return json.Marshal(t.Host)
	}
	if t.Host == "" && t.Tree != "" {
		return json.Marshal(struct {
			Tree string `json:"tree"`
		}{t.Tree})
	}
	return nil, invalid("tool must name exactly one host or tree executable")
}

type Params struct {
	Dir string `json:"dir,omitempty"`
}

type Limits struct {
	OutputBytes    int64 `json:"output_bytes,omitempty"`
	TimeoutSeconds int   `json:"timeout_seconds,omitempty"`
	WorkBytes      int64 `json:"work_bytes,omitempty"`
}

type wirePolicy struct {
	Schema        string                `json:"schema"`
	Kuku          string                `json:"kuku"`
	Line          Line                  `json:"line"`
	CheckProfiles map[string][]string   `json:"check_profiles"`
	Checks        map[string]wireCheck  `json:"checks"`
	Limits        wireLimits            `json:"limits,omitempty"`
	Isolation     *CheckIsolationPolicy `json:"isolation,omitempty"`
	CheckUser     *CheckUserPolicy      `json:"check_user,omitempty"`
	Review        *ReviewPolicy         `json:"review,omitempty"`
}

type wireCheck struct {
	Tool   json.RawMessage   `json:"tool"`
	Args   []string          `json:"args"`
	Env    map[string]string `json:"env,omitempty"`
	Params wireParams        `json:"params,omitempty"`
}

type wireParams struct {
	Dir json.RawMessage `json:"dir,omitempty"`
}

// Raw numbers distinguish an omitted limit (default) from explicit zero/null.
type wireLimits struct {
	OutputBytes    json.RawMessage `json:"output_bytes,omitempty"`
	TimeoutSeconds json.RawMessage `json:"timeout_seconds,omitempty"`
	WorkBytes      json.RawMessage `json:"work_bytes,omitempty"`
}

var (
	namePattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	hostPattern    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+-]{0,127}$`)
	envPattern     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	versionPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
)

// Decode admits only this package's supported policy subset and binds the exact
// validated input bytes, including whitespace, to Digest.
func Decode(raw []byte) (Policy, error) {
	var p Policy
	if len(raw) == 0 || len(raw) > MaxPolicyBytes {
		return p, invalid("policy must contain between 1 and 1048576 bytes")
	}
	var wire wirePolicy
	if err := state.Decode(raw, &wire); err != nil {
		return p, invalid("policy JSON: " + err.Error())
	}
	if wire.Schema != Schema {
		return p, &Error{PolicyVersionStale, "unsupported policy schema: " + wire.Schema, "use schema " + Schema + " and only its supported fields"}
	}
	if !versionPattern.MatchString(wire.Kuku) {
		return p, invalid("kuku must be a minimum version in MAJOR.MINOR.PATCH form")
	}
	if compareVersions(wire.Kuku, CurrentVersion) > 0 {
		return p, &Error{KukuTooOld, "policy requires kuku " + wire.Kuku + "; this kuku is " + CurrentVersion, "upgrade kuku to the policy's minimum version"}
	}
	if !ValidBookmark(wire.Line.Bookmark) || !namePattern.MatchString(wire.Line.Checks) {
		return p, invalid("line must name a portable bookmark and check profile")
	}
	if len(wire.CheckProfiles) == 0 || len(wire.CheckProfiles) > MaxProfiles || len(wire.Checks) == 0 || len(wire.Checks) > MaxChecks {
		return p, invalid("policy requires 1-8 profiles and 1-64 checks")
	}
	if _, ok := wire.CheckProfiles[wire.Line.Checks]; !ok {
		return p, invalid("line.checks must name an existing nonempty profile")
	}
	for _, id := range sortedKeys(wire.Checks) {
		if !namePattern.MatchString(id) {
			return p, invalid("invalid check id: " + id)
		}
	}
	for _, name := range sortedKeys(wire.CheckProfiles) {
		ids := wire.CheckProfiles[name]
		if !namePattern.MatchString(name) || len(ids) == 0 || len(ids) > MaxChecks {
			return p, invalid("profile names and their nonempty check lists must be bounded")
		}
		seen := make(map[string]bool, len(ids))
		for _, id := range ids {
			if _, exists := wire.Checks[id]; !exists || seen[id] {
				return p, invalid("profile " + name + " has an unknown or repeated check: " + id)
			}
			seen[id] = true
		}
	}
	limits, err := decodeLimits(wire.Limits)
	if err != nil {
		return p, err
	}
	if wire.Isolation != nil {
		if err := wire.Isolation.Validate(true); err != nil {
			return p, invalid(err.Error())
		}
	}
	if wire.CheckUser != nil {
		if err := wire.CheckUser.Validate(true); err != nil {
			return p, invalid(err.Error())
		}
		for _, id := range wire.CheckUser.SetuidChecks {
			if _, exists := wire.Checks[id]; !exists {
				return p, invalid("check_user.setuid_checks names unknown check: " + id)
			}
		}
	}
	if wire.Review != nil {
		if err := wire.Review.Validate(); err != nil {
			return p, invalid(err.Error())
		}
	}
	p = Policy{Schema: wire.Schema, Kuku: wire.Kuku, Line: wire.Line, CheckProfiles: wire.CheckProfiles, Checks: make(map[string]Check, len(wire.Checks)), Limits: limits, Isolation: wire.Isolation.Clone(), CheckUser: wire.CheckUser.Clone(), Review: wire.Review.Clone()}
	for _, id := range sortedKeys(wire.Checks) {
		w := wire.Checks[id]
		if len(w.Args) > MaxArgs {
			return Policy{}, &Error{PolicyArgsLimit, fmt.Sprintf("check %s has %d arguments; at most %d fit beside the executable", id, len(w.Args), MaxArgs), "reduce the check's args to at most 255 entries; the executable occupies the remaining runner argument"}
		}
		tool, err := decodeTool(w.Tool)
		if err != nil {
			return Policy{}, invalid("check " + id + ": " + err.Error())
		}
		var dir string
		if w.Params.Dir != nil {
			if json.Unmarshal(w.Params.Dir, &dir) != nil || !relativePath(dir, true) {
				return Policy{}, invalid("check " + id + " params.dir must be a clean relative path")
			}
		}
		for _, arg := range w.Args {
			if !portableValue(arg) {
				return Policy{}, invalid("check " + id + " args must not contain absolute or escaping paths")
			}
		}
		for _, key := range sortedKeys(w.Env) {
			if !envPattern.MatchString(key) || reservedEnv(key) || !portableValue(w.Env[key]) {
				return Policy{}, invalid("check " + id + " has an invalid, reserved, or nonportable environment value: " + key)
			}
			if err := toolchainOverride(key, w.Env[key]); err != nil {
				return Policy{}, err
			}
		}
		if count := len(ExecutionEnvironment(w.Env, "", "", "")); count > MaxEnvironmentEntries {
			return Policy{}, &Error{PolicyEnvLimit, fmt.Sprintf("check %s needs %d environment entries including private defaults; at most %d are supported", id, count, MaxEnvironmentEntries), "remove check env entries until at most 256 remain including private defaults; overriding an allowed default does not add an entry"}
		}
		p.Checks[id] = Check{Tool: tool, Args: w.Args, Env: w.Env, Params: Params{Dir: dir}}
	}
	p.raw = append([]byte(nil), raw...)
	sum := sha256.Sum256(raw)
	p.digest = hex.EncodeToString(sum[:])
	return p, nil
}

// ExecutableBinding identifies the concrete absolute executable path and
// SHA-256 bytes pinned by a local profile check.
type ExecutableBinding struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// LocalProfileBinding captures the concrete machine-local identity folded into
// a synthesized local-profile Policy digest so distinct executables, bytes, or
// immutable profile generations never collide on Policy.Digest().
type LocalProfileBinding struct {
	ProfileSHA256 string                       `json:"profile_sha256,omitempty"`
	Executables   map[string]ExecutableBinding `json:"executables,omitempty"`
}

// LocalLandEnvDefaults returns the Go-offline environment defaults applied to
// every local land and local-profile check execution (beyond ExecutionEnvironment).
func LocalLandEnvDefaults() map[string]string {
	return map[string]string{
		"GOENV":   "off",
		"GOPROXY": "off",
		"GOSUMDB": "off",
		"GOWORK":  "off",
		"GOFLAGS": "-mod=readonly",
	}
}

// FromLocalProfile constructs an advice-only Policy from an already-consented
// immutable local profile. Unlike Decode (which validates portable committed
// .kuku/policy.json files), it accepts the local profile's literal consented
// argv while preserving every line, bound, environment, toolchain, isolation,
// and check-user invariant.
func FromLocalProfile(line string, checks map[string]Check, selected []string, limits Limits, isolation *CheckIsolationPolicy, checkUser *CheckUserPolicy, binding ...LocalProfileBinding) (Policy, error) {
	var p Policy
	if !ValidBookmark(line) {
		return p, invalid("line must name a portable bookmark")
	}
	if len(selected) == 0 || len(selected) > MaxChecks || len(checks) != len(selected) {
		return p, invalid("local profile policy requires 1-64 selected checks")
	}
	if limits.OutputBytes == 0 {
		limits.OutputBytes = DefaultOutputBytes
	}
	if limits.TimeoutSeconds == 0 {
		limits.TimeoutSeconds = LocalLandTimeoutSeconds
	}
	if limits.WorkBytes == 0 {
		limits.WorkBytes = DefaultWorkBytes
	}
	if limits.OutputBytes <= 0 || limits.OutputBytes > MaxOutputBytes {
		return p, invalid("limits.output_bytes must be a positive bounded integer")
	}
	if limits.TimeoutSeconds <= 0 || limits.TimeoutSeconds > LocalLandTimeoutSeconds {
		return p, invalid("limits.timeout_seconds must be an integer between 1 and 86400")
	}
	if limits.WorkBytes <= 0 || limits.WorkBytes > MaxWorkBytes {
		return p, invalid("limits.work_bytes must be a positive bounded integer")
	}
	if isolation != nil {
		if err := isolation.Validate(true); err != nil {
			return p, invalid(err.Error())
		}
	}
	if checkUser != nil {
		if err := checkUser.Validate(true); err != nil {
			return p, invalid(err.Error())
		}
		for _, id := range checkUser.SetuidChecks {
			if _, exists := checks[id]; !exists {
				return p, invalid("check_user.setuid_checks names unknown check: " + id)
			}
		}
	}
	seen := make(map[string]bool, len(selected))
	admitted := make(map[string]Check, len(checks))
	for _, id := range selected {
		if !namePattern.MatchString(id) || seen[id] {
			return p, invalid("local profile has an invalid or repeated check id: " + id)
		}
		c, exists := checks[id]
		if !exists {
			return p, invalid("local profile is missing selected check: " + id)
		}
		seen[id] = true
		if len(c.Args) > MaxArgs {
			return p, &Error{PolicyArgsLimit, fmt.Sprintf("check %s has %d arguments; at most %d fit beside the executable", id, len(c.Args), MaxArgs), "reduce the check's args to at most 255 entries; the executable occupies the remaining runner argument"}
		}
		if c.Tool.Host == "" || c.Tool.Tree != "" {
			return p, invalid("check " + id + ": local profile check must name a concrete host tool")
		}
		dir := c.Params.Dir
		if dir == "" {
			dir = "."
		}
		if !relativePath(dir, true) {
			return p, invalid("check " + id + " params.dir must be a clean relative path")
		}
		envCopy := make(map[string]string, len(c.Env))
		for _, key := range sortedKeys(c.Env) {
			if !envPattern.MatchString(key) || reservedEnv(key) || hasControl(c.Env[key]) {
				return p, invalid("check " + id + " has an invalid or reserved environment value: " + key)
			}
			if err := toolchainOverride(key, c.Env[key]); err != nil {
				return p, err
			}
			envCopy[key] = c.Env[key]
		}
		if count := len(ExecutionEnvironment(envCopy, "", "", "")); count > MaxEnvironmentEntries {
			return p, &Error{PolicyEnvLimit, fmt.Sprintf("check %s needs %d environment entries including private defaults; at most %d are supported", id, count, MaxEnvironmentEntries), "remove check env entries until at most 256 remain including private defaults; overriding an allowed default does not add an entry"}
		}
		argsCopy := append([]string(nil), c.Args...)
		if argsCopy == nil {
			argsCopy = []string{}
		}
		if len(envCopy) == 0 {
			envCopy = nil
		}
		admitted[id] = Check{Tool: Tool{Host: c.Tool.Host}, Args: argsCopy, Env: envCopy, Params: Params{Dir: dir}}
	}
	p = Policy{
		Schema:        Schema,
		Kuku:          CurrentVersion,
		Line:          Line{Bookmark: line, Checks: "full"},
		CheckProfiles: map[string][]string{"full": append([]string(nil), selected...)},
		Checks:        admitted,
		Limits:        limits,
		Isolation:     isolation.Clone(),
		CheckUser:     checkUser.Clone(),
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return Policy{}, invalid("local profile policy JSON: " + err.Error())
	}
	p.raw = raw
	digestBytes := raw
	if len(binding) > 0 && (binding[0].ProfileSHA256 != "" || len(binding[0].Executables) > 0) {
		digestBytes, err = json.Marshal(struct {
			Policy  Policy              `json:"policy"`
			Binding LocalProfileBinding `json:"binding"`
		}{Policy: p, Binding: binding[0]})
		if err != nil {
			return Policy{}, invalid("local profile binding JSON: " + err.Error())
		}
	}
	sum := sha256.Sum256(digestBytes)
	p.digest = hex.EncodeToString(sum[:])
	return p, nil
}

// compareVersions compares strictly validated decimal MAJOR.MINOR.PATCH values
// without converting components to integers, so their size cannot overflow.
func compareVersions(a, b string) int {
	left, right := strings.Split(a, "."), strings.Split(b, ".")
	for i := range left {
		if len(left[i]) < len(right[i]) {
			return -1
		}
		if len(left[i]) > len(right[i]) {
			return 1
		}
		if order := strings.Compare(left[i], right[i]); order != 0 {
			return order
		}
	}
	return 0
}

func toolchainOverride(key, value string) error {
	if key == "GOTOOLCHAIN" && value != "local" || key == "RUSTUP_AUTO_INSTALL" && value != "0" {
		return &Error{Code: "CHECK_TOOLCHAIN_UNAVAILABLE", Message: "automatic compiler selection is unavailable. Use GOTOOLCHAIN=local and RUSTUP_AUTO_INSTALL=0", Fix: "use a concrete installed compiler and remove toolchain download overrides"}
	}
	return nil
}

// ExecutionEnvironment is shared by admission and staging so the runner's
// environment bound includes exactly the private defaults actually supplied.
// It reads no host environment and never changes the caller's overrides.
func ExecutionEnvironment(overrides map[string]string, pathValue, home, tmp string) []string {
	env := map[string]string{"PATH": pathValue, "HOME": home, "TMPDIR": tmp, "TMP": tmp, "TEMP": tmp, "LC_ALL": "C", "TZ": "UTC", "GOTOOLCHAIN": "local", "RUSTUP_AUTO_INSTALL": "0", "XDG_CONFIG_HOME": filepath.Join(home, ".config"), "XDG_CACHE_HOME": filepath.Join(home, ".cache"), "XDG_DATA_HOME": filepath.Join(home, ".local", "share")}
	for key, value := range overrides {
		env[key] = value
	}
	result := make([]string, 0, len(env))
	for _, key := range sortedKeys(env) {
		result = append(result, key+"="+env[key])
	}
	return result
}

func (p Policy) SelectedIDs() []string {
	return append([]string(nil), p.CheckProfiles[p.Line.Checks]...)
}

// UnselectedIDs returns the sorted check IDs configured in p.Checks that are
// not in p.SelectedIDs().
func (p Policy) UnselectedIDs() []string {
	selected := make(map[string]bool, len(p.CheckProfiles[p.Line.Checks]))
	for _, id := range p.CheckProfiles[p.Line.Checks] {
		selected[id] = true
	}
	var unselected []string
	for id := range p.Checks {
		if !selected[id] {
			unselected = append(unselected, id)
		}
	}
	sort.Strings(unselected)
	return unselected
}

func (p Policy) Raw() []byte    { return append([]byte(nil), p.raw...) }
func (p Policy) Digest() string { return p.digest }

func decodeTool(raw json.RawMessage) (Tool, error) {
	var host string
	if json.Unmarshal(raw, &host) == nil && hostPattern.MatchString(host) && host != "." && host != ".." {
		return Tool{Host: host}, nil
	}
	var tree struct {
		Tree string `json:"tree"`
	}
	if err := state.Decode(raw, &tree); err != nil || !relativePath(tree.Tree, false) {
		return Tool{}, fmt.Errorf("tool must be a host executable name or {\"tree\":\"clean/relative/path\"}")
	}
	return Tool{Tree: tree.Tree}, nil
}

func decodeLimits(w wireLimits) (Limits, error) {
	l := Limits{DefaultOutputBytes, DefaultTimeoutSeconds, DefaultWorkBytes}
	for _, item := range []struct {
		name string
		raw  json.RawMessage
		dst  *int64
		max  int64
	}{{"output_bytes", w.OutputBytes, &l.OutputBytes, MaxOutputBytes}, {"work_bytes", w.WorkBytes, &l.WorkBytes, MaxWorkBytes}} {
		if item.raw == nil {
			continue
		}
		if string(item.raw) == "null" || json.Unmarshal(item.raw, item.dst) != nil || *item.dst <= 0 || *item.dst > item.max {
			return Limits{}, invalid("limits." + item.name + " must be a positive bounded integer")
		}
	}
	if w.TimeoutSeconds != nil {
		if string(w.TimeoutSeconds) == "null" || json.Unmarshal(w.TimeoutSeconds, &l.TimeoutSeconds) != nil || l.TimeoutSeconds <= 0 || l.TimeoutSeconds > MaxTimeoutSeconds {
			return Limits{}, invalid("limits.timeout_seconds must be an integer between 1 and 3600")
		}
	}
	return l, nil
}

// ValidBookmark is the shared portable protected-line validation. It admits no
// blank, control-bearing, absolute, escaping, or remote-shaped names.
func ValidBookmark(s string) bool {
	if s == "" || len(s) > 255 || strings.Contains(s, "@") || !relativePath(s, false) {
		return false
	}
	for _, part := range strings.Split(s, "/") {
		if !namePattern.MatchString(part) {
			return false
		}
	}
	return true
}

func relativePath(s string, allowDot bool) bool {
	if s == "" || (!allowDot && s == ".") || path.IsAbs(s) || path.Clean(s) != s || strings.ContainsAny(s, "\\:") || strings.HasPrefix(s, "~") || hasControl(s) {
		return false
	}
	for _, part := range strings.Split(s, "/") {
		if part == ".." {
			return false
		}
	}
	return true
}

// No shell parsing is performed. Path-valued options use a separate argv value
// or '='; ambiguous attached short-option paths are outside this first subset.
func portableValue(s string) bool {
	if strings.Contains(s, "\\") || hasControl(s) {
		return false
	}
	for _, value := range strings.FieldsFunc(s, func(r rune) bool { return r == '=' || r == ':' || r == ',' || r == ';' || unicode.IsSpace(r) }) {
		if strings.HasPrefix(value, "/") || strings.HasPrefix(value, "~") {
			return false
		}
		for _, part := range strings.Split(value, "/") {
			if part == ".." || strings.HasPrefix(part, "-") && strings.HasSuffix(part, "..") {
				return false
			}
		}
		if strings.HasPrefix(value, "-") {
			if i := strings.IndexByte(value, '/'); i >= 0 && !strings.ContainsAny(value[:i], ".0123456789_") {
				return false
			}
		}
	}
	return true
}

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// ReservedEnvironment identifies names owned by private execution staging.
// Profile-bound local execution uses the same loader and scratch boundaries.
func ReservedEnvironment(key string) bool { return reservedEnv(key) }

func reservedEnv(key string) bool {
	key = strings.ToUpper(key)
	if strings.HasPrefix(key, "LD_") || strings.HasPrefix(key, "DYLD_") || strings.HasPrefix(key, "_RLD") {
		return true
	}
	switch key {
	case "HOME", "PATH", "TMPDIR", "TMP", "TEMP", "ENV", "BASH_ENV", "LIBPATH", "SHLIB_PATH", "GCONV_PATH", "GLIBC_TUNABLES", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME":
		return true
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func invalid(message string) *Error {
	return &Error{PolicyInvalid, message, "edit .kuku/policy.json to use the supported portable kuku.policy.v1 subset"}
}

// CheckCommand resolves a configured check argv to the command that actually
// runs. A leading /usr/bin/env or /bin/env is never executed: its NAME=value
// assignments are applied to environment and the executable that follows them
// is the one that is measured, pinned and run. It is pure, so preparing a
// profile and admitting it resolve the same executable.
func CheckCommand(input, environment []string) ([]string, []string, error) {
	argv := append([]string{}, input...)
	if len(argv) == 0 {
		return nil, nil, errors.New("configured check has no executable")
	}
	if argv[0] == "/usr/bin/env" || argv[0] == "/bin/env" {
		index := 1
		for index < len(argv) {
			key, value, assignment := strings.Cut(argv[index], "=")
			if !assignment {
				break
			}
			if !checkEnvironmentKey(key) || strings.ContainsRune(value, 0) || reservedEnv(key) {
				return nil, nil, errors.New("configured env wrapper has an invalid assignment")
			}
			if err := toolchainOverride(key, value); err != nil {
				return nil, nil, err
			}
			replaced := false
			for i, row := range environment {
				if strings.HasPrefix(row, key+"=") {
					environment[i], replaced = argv[index], true
				}
			}
			if !replaced {
				environment = append(environment, argv[index])
			}
			index++
		}
		argv = argv[index:]
	}
	if len(argv) == 0 || !filepath.IsAbs(argv[0]) || filepath.Clean(argv[0]) != argv[0] {
		return nil, nil, errors.New("configured check requires an absolute executable after its closed environment assignments")
	}
	return argv, environment, nil
}

// ShellProgramArgument identifies only the leading -c program slot of known
// shells. After a script/operand or --, later -c words are ordinary arguments.
// Options that consume operands are deliberately outside this small grammar.
func ShellProgramArgument(argv []string) int {
	if len(argv) == 0 {
		return -1
	}
	switch filepath.Base(argv[0]) {
	case "sh", "bash", "dash", "zsh", "ksh", "mksh":
	default:
		return -1
	}
	for i := 1; i < len(argv); i++ {
		option := argv[i]
		if len(option) < 2 || option[0] != '-' || option == "--" {
			return -1
		}
		command := false
		for _, flag := range option[1:] {
			if flag == 'c' {
				command = true
			} else if !strings.ContainsRune("adefhklmnprstuvxBCEHPT", flag) {
				return -1
			}
		}
		if command {
			if i+1 < len(argv) {
				return i + 1
			}
			return -1
		}
	}
	return -1
}

// ValidateCommittedCheckArgv fences standalone path arguments, not shell
// programs or environment values. The measured executable has its own pin.
func ValidateCommittedCheckArgv(input []string) error {
	argv, _, err := CheckCommand(input, []string{})
	if err != nil {
		return err
	}
	program := ShellProgramArgument(argv)
	for i, arg := range argv[1:] {
		if i+1 == program {
			continue
		}
		clean := filepath.Clean(arg)
		if filepath.IsAbs(arg) || clean == ".." || strings.HasPrefix(clean, "../") {
			fix := "run kuku init with a committed ./repository-relative script or input argument; external absolute arguments and .. escapes are unsupported; checks and green reuse remain refused until reconfigured"
			return &Error{Code: "CHECK_ARGUMENT_OUTSIDE_COMMITTED_TREE", Message: fmt.Sprintf("standalone argument %q can read outside the staged committed tree; %s", arg, fix), Fix: fix}
		}
	}
	return nil
}

func checkEnvironmentKey(key string) bool {
	if key == "" {
		return false
	}
	for i, r := range key {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r == '_' || i > 0 && r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}
