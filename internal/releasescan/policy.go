// Package releasescan implements Kukunochi's 0.2.0 release-publishing secret
// and leak scanning gate using opt-in adapters to external scanners and a
// default-on, toggleable human-review checkpoint.
package releasescan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"
)

const (
	// PolicySchema identifies the release-scan policy configuration file.
	PolicySchema = "kuku.release-scan-policy.v1"
	// ReportSchema identifies the canonical redacted scan report written before signing.
	ReportSchema = "kuku.release-scan-report.v1"
	// ReportFile is the default filename written inside a release directory.
	ReportFile = "SCAN_REPORT.json"

	// PresetRecommended enables license-clean external adapters, keeps human review ON
	// and API verification OFF, and runs every installed enabled scanner.
	PresetRecommended = "recommended"
	// PresetStrict requires every enabled scanner to be installed and passes fail-closed.
	PresetStrict = "strict"
	// PresetOffline forces strictly offline scanning and refuses api_verify=true.
	PresetOffline = "offline"
	// PresetCustom uses caller-specified scanner choices directly.
	PresetCustom = "custom"

	ScannerKingfisher  = "kingfisher"
	ScannerBetterleaks = "betterleaks"
	ScannerTitus       = "titus"
	ScannerGitleaks    = "gitleaks"
	ScannerTrufflehog  = "trufflehog"
	ScannerBuiltin     = "builtin"

	StatusPass            = "PASS"
	StatusReviewRequired  = "REVIEW_REQUIRED"
	StatusBlockedFindings = "BLOCKED_FINDINGS"
	StatusUnavailable     = "UNAVAILABLE"

	// FingerprintAlgorithmHMAC identifies the per-report ephemeral-key HMAC-SHA256
	// dedup fingerprint algorithm used so low-entropy secrets cannot be brute-forced.
	FingerprintAlgorithmHMAC = "hmac-sha256-per-report-ephemeral"

	DefaultTimeoutSeconds = 120
	maxTimeoutSeconds     = 1800
	maxPolicyBytes        = 1 << 20
	maxReportBytes        = 16 << 20
)

var (
	// ErrPolicyInvalid reports a malformed or contradictory scan policy.
	ErrPolicyInvalid = errors.New("RELEASE_SCAN_POLICY_INVALID")
	// ErrScannerUnavailable reports missing, unpinned, or failing required scanners.
	ErrScannerUnavailable = errors.New("RELEASE_SCANNER_UNAVAILABLE")
	// ErrFindingsBlocked reports one or more un-allowlisted secret/leak findings.
	ErrFindingsBlocked = errors.New("RELEASE_SCAN_FINDINGS")
	// ErrReviewRequired reports a clean scan awaiting explicit human review confirmation.
	ErrReviewRequired = errors.New("RELEASE_SCAN_REVIEW_REQUIRED")
	// ErrScanRequired reports an attempt to sign a release without a verified scan or explicit opt-out.
	ErrScanRequired = errors.New("RELEASE_SCAN_REQUIRED")
)

// ScannerConfig selects and optionally pins one external (or opt-in built-in) scanner.
type ScannerConfig struct {
	Name         string   `json:"name"`
	Enabled      bool     `json:"enabled"`
	BinaryPath   string   `json:"binary_path,omitempty"`
	BinarySHA256 string   `json:"binary_sha256,omitempty"`
	TemplatePath string   `json:"template_path,omitempty"`
	CustomTerms  []string `json:"custom_terms,omitempty"`
	ExtraArgs    []string `json:"extra_args,omitempty"`
}

// AllowlistEntry suppresses one reviewed false positive by file/rule location
// without storing any secret bytes or brute-forceable digests.
type AllowlistEntry struct {
	File   string `json:"file"`
	RuleID string `json:"rule_id"`
	Line   int    `json:"line,omitempty"`
}

// AllowlistPolicy suppresses reviewed false positives without storing raw secrets
// or unsalted secret hashes.
type AllowlistPolicy struct {
	Paths   []string         `json:"paths,omitempty"`
	RuleIDs []string         `json:"rule_ids,omitempty"`
	Entries []AllowlistEntry `json:"entries,omitempty"`
}

// Policy configures which scanners run, whether live API verification is opted in,
// and whether the default-on human review gate is active before release signing.
type Policy struct {
	Schema            string          `json:"schema"`
	Preset            string          `json:"preset"`
	HumanReview       *bool           `json:"human_review,omitempty"`
	APIVerify         bool            `json:"api_verify"`
	RequireAllEnabled bool            `json:"require_all_enabled"`
	TimeoutSeconds    int             `json:"timeout_seconds,omitempty"`
	Scanners          []ScannerConfig `json:"scanners"`
	Allowlist         AllowlistPolicy `json:"allowlist,omitempty"`
}

// DetectedScanner reports local availability and acknowledgment metadata for an external tool.
type DetectedScanner struct {
	Name        string `json:"name"`
	License     string `json:"license"`
	Installed   bool   `json:"installed"`
	Path        string `json:"path,omitempty"`
	InstallHint string `json:"install_hint"`
}

func boolPtr(v bool) *bool { return &v }

// EffectiveHumanReview returns true unless explicitly disabled (human review is ON by default).
func (p Policy) EffectiveHumanReview() bool {
	if p.HumanReview == nil {
		return true
	}
	return *p.HumanReview
}

// EffectiveTimeoutSeconds returns the bounded per-scanner timeout.
func (p Policy) EffectiveTimeoutSeconds() int {
	if p.TimeoutSeconds <= 0 {
		return DefaultTimeoutSeconds
	}
	return p.TimeoutSeconds
}

// PolicyForPreset returns a ready-to-use, non-expert release-scan policy.
// Built-in scanning and live API verification default OFF; human review defaults ON.
func PolicyForPreset(preset string) (Policy, error) {
	if preset == "" {
		preset = PresetRecommended
	}
	switch preset {
	case PresetRecommended:
		return Policy{
			Schema:            PolicySchema,
			Preset:            PresetRecommended,
			HumanReview:       boolPtr(true),
			APIVerify:         false,
			RequireAllEnabled: false,
			TimeoutSeconds:    DefaultTimeoutSeconds,
			Scanners: []ScannerConfig{
				{Name: ScannerKingfisher, Enabled: true},
				{Name: ScannerBetterleaks, Enabled: true},
				{Name: ScannerTitus, Enabled: true},
				{Name: ScannerGitleaks, Enabled: true},
				{Name: ScannerTrufflehog, Enabled: false},
				{Name: ScannerBuiltin, Enabled: false},
			},
		}, nil
	case PresetStrict:
		return Policy{
			Schema:            PolicySchema,
			Preset:            PresetStrict,
			HumanReview:       boolPtr(true),
			APIVerify:         false,
			RequireAllEnabled: true,
			TimeoutSeconds:    DefaultTimeoutSeconds,
			Scanners: []ScannerConfig{
				{Name: ScannerKingfisher, Enabled: true},
				{Name: ScannerBetterleaks, Enabled: true},
				{Name: ScannerTitus, Enabled: true},
				{Name: ScannerGitleaks, Enabled: true},
				{Name: ScannerTrufflehog, Enabled: false},
				{Name: ScannerBuiltin, Enabled: false},
			},
		}, nil
	case PresetOffline:
		return Policy{
			Schema:            PolicySchema,
			Preset:            PresetOffline,
			HumanReview:       boolPtr(true),
			APIVerify:         false,
			RequireAllEnabled: false,
			TimeoutSeconds:    DefaultTimeoutSeconds,
			Scanners: []ScannerConfig{
				{Name: ScannerKingfisher, Enabled: true},
				{Name: ScannerBetterleaks, Enabled: true},
				{Name: ScannerTitus, Enabled: true},
				{Name: ScannerGitleaks, Enabled: true},
				{Name: ScannerTrufflehog, Enabled: false},
				{Name: ScannerBuiltin, Enabled: false},
			},
		}, nil
	default:
		return Policy{}, fmt.Errorf("%w: unknown preset %q (use recommended, strict, or offline)", ErrPolicyInvalid, preset)
	}
}

func validatePreset(preset string, apiVerify bool) error {
	switch preset {
	case "", PresetRecommended, PresetStrict, PresetOffline, PresetCustom:
	default:
		return fmt.Errorf("%w: unknown preset %q", ErrPolicyInvalid, preset)
	}
	if preset == PresetOffline && apiVerify {
		return fmt.Errorf("%w: offline preset cannot enable api_verify", ErrPolicyInvalid)
	}
	return nil
}

// Validate enforces closed schema, valid scanner names, hash shapes, and offline invariants.
func (p Policy) Validate() error {
	if p.Schema != PolicySchema {
		return fmt.Errorf("%w: unexpected schema %q", ErrPolicyInvalid, p.Schema)
	}
	if err := validatePreset(p.Preset, p.APIVerify); err != nil {
		return err
	}
	if p.TimeoutSeconds < 0 || p.TimeoutSeconds > maxTimeoutSeconds {
		return fmt.Errorf("%w: timeout_seconds must be between 1 and %d", ErrPolicyInvalid, maxTimeoutSeconds)
	}
	if len(p.Scanners) == 0 {
		return fmt.Errorf("%w: at least one scanner must be configured", ErrPolicyInvalid)
	}
	seen := make(map[string]bool, len(p.Scanners))
	enabledCount := 0
	for _, sc := range p.Scanners {
		if !validScannerName(sc.Name) {
			return fmt.Errorf("%w: unsupported scanner %q", ErrPolicyInvalid, sc.Name)
		}
		if seen[sc.Name] {
			return fmt.Errorf("%w: duplicate scanner entry %q", ErrPolicyInvalid, sc.Name)
		}
		seen[sc.Name] = true
		if sc.Enabled {
			enabledCount++
		}
		if sc.BinaryPath != "" {
			if !filepath.IsAbs(sc.BinaryPath) || !validBoundedText(sc.BinaryPath, 4096) {
				return fmt.Errorf("%w: scanner %s binary_path must be an absolute path", ErrPolicyInvalid, sc.Name)
			}
		}
		if sc.BinarySHA256 != "" && !validLowerHex(sc.BinarySHA256, 64) {
			return fmt.Errorf("%w: scanner %s binary_sha256 must be 64 lowercase hex chars", ErrPolicyInvalid, sc.Name)
		}
		if sc.TemplatePath != "" && !validBoundedText(sc.TemplatePath, 4096) {
			return fmt.Errorf("%w: scanner %s template_path is invalid", ErrPolicyInvalid, sc.Name)
		}
		if len(sc.CustomTerms) > 256 {
			return fmt.Errorf("%w: scanner %s custom_terms exceeds 256 entries", ErrPolicyInvalid, sc.Name)
		}
		for _, term := range sc.CustomTerms {
			if strings.TrimSpace(term) == "" || !validBoundedText(term, 512) {
				return fmt.Errorf("%w: scanner %s contains empty or invalid custom term", ErrPolicyInvalid, sc.Name)
			}
		}
		if len(sc.ExtraArgs) > 32 {
			return fmt.Errorf("%w: scanner %s extra_args exceeds 32 arguments", ErrPolicyInvalid, sc.Name)
		}
		for _, arg := range sc.ExtraArgs {
			if !validBoundedText(arg, 1024) {
				return fmt.Errorf("%w: scanner %s contains invalid extra_arg", ErrPolicyInvalid, sc.Name)
			}
		}
	}
	if enabledCount == 0 {
		return fmt.Errorf("%w: at least one scanner must be enabled", ErrPolicyInvalid)
	}
	for _, entry := range p.Allowlist.Entries {
		if strings.TrimSpace(entry.File) == "" || !validBoundedText(entry.File, 512) {
			return fmt.Errorf("%w: invalid allowlist entry file", ErrPolicyInvalid)
		}
		if strings.TrimSpace(entry.RuleID) == "" || !validBoundedText(entry.RuleID, 256) {
			return fmt.Errorf("%w: invalid allowlist entry rule_id", ErrPolicyInvalid)
		}
		if entry.Line < 0 {
			return fmt.Errorf("%w: invalid allowlist entry line", ErrPolicyInvalid)
		}
	}
	for _, pat := range p.Allowlist.Paths {
		if pat == "" || !validBoundedText(pat, 512) {
			return fmt.Errorf("%w: invalid allowlist path pattern", ErrPolicyInvalid)
		}
		if _, err := path.Match(pat, "sample"); err != nil {
			return fmt.Errorf("%w: bad allowlist path pattern %q: %v", ErrPolicyInvalid, pat, err)
		}
	}
	for _, rid := range p.Allowlist.RuleIDs {
		if strings.TrimSpace(rid) == "" || !validBoundedText(rid, 256) {
			return fmt.Errorf("%w: invalid allowlist rule_id", ErrPolicyInvalid)
		}
	}
	return nil
}

// DecodePolicy strictly decodes a JSON policy file.
func DecodePolicy(raw []byte) (Policy, error) {
	if len(raw) == 0 || len(raw) > maxPolicyBytes {
		return Policy{}, fmt.Errorf("%w: policy is empty or exceeds bound", ErrPolicyInvalid)
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("%w: %v", ErrPolicyInvalid, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return Policy{}, fmt.Errorf("%w: trailing content after policy JSON", ErrPolicyInvalid)
	}
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// LoadPolicyFile reads and strictly validates a regular JSON policy file.
func LoadPolicyFile(filePath string) (Policy, error) {
	raw, err := readRegularBounded(filePath, maxPolicyBytes)
	if err != nil {
		return Policy{}, fmt.Errorf("%w: read policy: %v", ErrPolicyInvalid, err)
	}
	return DecodePolicy(raw)
}

// EncodePolicy renders a canonical indented JSON policy suitable for starter configs.
func EncodePolicy(p Policy) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// DetectInstalled checks PATH for supported external secret-scanner dependencies
// without downloading or executing any third-party code.
func DetectInstalled() []DetectedScanner {
	specs := []struct {
		name, license, hint string
	}{
		{ScannerKingfisher, "Apache-2.0", "Install Kingfisher (MongoDB): https://github.com/mongodb/kingfisher"},
		{ScannerBetterleaks, "MIT", "Install Betterleaks: https://github.com/betterleaks/betterleaks"},
		{ScannerTitus, "Apache-2.0", "Install Titus (Praetorian): https://github.com/praetorian-inc/titus"},
		{ScannerGitleaks, "MIT", "Install Gitleaks: https://github.com/gitleaks/gitleaks"},
		{ScannerTrufflehog, "AGPL-3.0 (external user-installed CLI only)", "Optional external install: https://github.com/trufflesecurity/trufflehog"},
	}
	out := make([]DetectedScanner, 0, len(specs))
	for _, s := range specs {
		row := DetectedScanner{Name: s.name, License: s.license, InstallHint: s.hint}
		if resolved, err := exec.LookPath(s.name); err == nil {
			if realPath, err := filepath.EvalSymlinks(resolved); err == nil {
				resolved = realPath
			}
			row.Installed = true
			row.Path = resolved
		}
		out = append(out, row)
	}
	return out
}

// OverrideScanners narrows or enables specific named scanners on a Policy cleanly.
func OverrideScanners(p Policy, names []string) (Policy, error) {
	if len(names) == 0 {
		return p, nil
	}
	wanted := make(map[string]bool, len(names))
	for _, n := range names {
		n = strings.TrimSpace(strings.ToLower(n))
		if !validScannerName(n) {
			return Policy{}, fmt.Errorf("%w: unsupported scanner %q", ErrPolicyInvalid, n)
		}
		wanted[n] = true
	}
	existing := make(map[string]ScannerConfig, len(p.Scanners))
	for _, sc := range p.Scanners {
		sc.Enabled = wanted[sc.Name]
		existing[sc.Name] = sc
	}
	for n := range wanted {
		if _, ok := existing[n]; !ok {
			existing[n] = ScannerConfig{Name: n, Enabled: true}
		}
	}
	keys := make([]string, 0, len(existing))
	for k := range existing {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]ScannerConfig, 0, len(keys))
	for _, k := range keys {
		out = append(out, existing[k])
	}
	p.Scanners = out

	if p.Preset != PresetOffline {
		p.Preset = PresetCustom
	}
	return p, p.Validate()
}

func validScannerName(name string) bool {
	switch name {
	case ScannerKingfisher, ScannerBetterleaks, ScannerTitus, ScannerGitleaks, ScannerTrufflehog, ScannerBuiltin:
		return true
	default:
		return false
	}
}

func validBoundedText(s string, max int) bool {
	if len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] == 0 || s[i] == '\r' || s[i] == '\n' {
			return false
		}
	}
	return true
}

func validLowerHex(s string, length int) bool {
	if len(s) != length {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// readRegularBoundedBeforeOpen runs between the path check and the open. It is
// nil outside tests, which use it to swap the file in exactly that gap.
var readRegularBoundedBeforeOpen func(string)

// readRegularBounded reads a regular file of at most max bytes. The open never
// follows a symlink, and the opened file must be the very inode the path check
// saw, so a file swapped between the check and the open is refused, not read.
func readRegularBounded(filePath string, max int64) ([]byte, error) {
	info, err := os.Lstat(filePath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if info.Size() > max {
		return nil, errors.New("file exceeds size bound")
	}
	if readRegularBoundedBeforeOpen != nil {
		readRegularBoundedBeforeOpen(filePath)
	}
	f, err := os.OpenFile(filePath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, errors.New("file changed between check and open")
	}
	if opened.Size() > max {
		return nil, errors.New("file exceeds size bound")
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, errors.New("file grew beyond size bound")
	}
	return raw, nil
}
