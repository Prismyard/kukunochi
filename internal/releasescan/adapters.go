package releasescan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	maxAdapterOutputBytes = 16 << 20
	maxBuiltinFileBytes   = 2 << 20
	maxBuiltinTotalBytes  = 64 << 20
)

// Finding records one secret-safe finding. Zero characters of the secret are
// preserved; SecretFingerprint is a per-report ephemeral-key HMAC-SHA256 for
// intra-report deduplication only.
type Finding struct {
	Scanner           string `json:"scanner"`
	RuleID            string `json:"rule_id"`
	Severity          string `json:"severity"`
	File              string `json:"file"`
	Line              int    `json:"line,omitempty"`
	LengthClass       string `json:"length_class"`
	SnippetRedacted   string `json:"snippet_redacted"`
	SecretFingerprint string `json:"secret_fingerprint"`
	Verified          bool   `json:"verified,omitempty"`
	Description       string `json:"description,omitempty"`
}

// ScannerOutcome summarizes one adapter's execution inside a scan pass.
type ScannerOutcome struct {
	Name          string `json:"name"`
	Status        string `json:"status"`
	BinaryPath    string `json:"binary_path,omitempty"`
	BinarySHA256  string `json:"binary_sha256,omitempty"`
	FindingsCount int    `json:"findings_count"`
	Note          string `json:"note,omitempty"`
}

// Report is the canonical redacted output of a release-publishing scan.
type Report struct {
	Schema               string           `json:"schema"`
	Status               string           `json:"status"`
	Preset               string           `json:"preset"`
	HumanReviewRequired  bool             `json:"human_review_required"`
	APIVerify            bool             `json:"api_verify"`
	FingerprintAlgorithm string           `json:"fingerprint_algorithm"`
	ChecksumsSHA256      string           `json:"checksums_sha256,omitempty"`
	ScannersRun          []ScannerOutcome `json:"scanners_run"`
	ScannersMissing      []string         `json:"scanners_missing,omitempty"`
	ActiveFindings       []Finding        `json:"active_findings"`
	AllowlistedCount     int              `json:"allowlisted_count"`
}

// RunOptions carries runtime scan choices passed to each adapter.
type RunOptions struct {
	APIVerify      bool
	Timeout        time.Duration
	FingerprintKey []byte
}

// Scanner is the pluggable adapter boundary for external and opt-in scanners.
type Scanner interface {
	Name() string
	Scan(ctx context.Context, targetDir string, cfg ScannerConfig, opts RunOptions) ([]Finding, string, string, error)
}

func secretLengthClass(n int) string {
	switch {
	case n <= 0:
		return "empty"
	case n <= 8:
		return "short(<=8)"
	case n <= 32:
		return "medium(9-32)"
	case n <= 64:
		return "long(33-64)"
	default:
		return "very-long(>64)"
	}
}

var randReader io.Reader = rand.Reader

func newEphemeralReportKey() ([]byte, error) {
	if randReader == nil {
		return nil, errors.New("entropy source unavailable")
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(randReader, key); err != nil {
		return nil, err
	}
	return key, nil
}

// RedactSecret computes a keyed HMAC-SHA256 fingerprint using Go stdlib
// crypto/hmac with a per-report random key (never plain SHA-256, never a
// fallback key) and returns a redacted token containing zero characters of raw
// alongside its length class.
func RedactSecret(key []byte, raw string) (snippet, lengthClass, fingerprint string, err error) {
	if len(key) == 0 {
		key, err = newEphemeralReportKey()
		if err != nil {
			return "", "", "", fmt.Errorf("%w: generate report fingerprint key: %v", ErrScannerUnavailable, err)
		}
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(raw))
	fingerprint = hex.EncodeToString(mac.Sum(nil))
	lengthClass = secretLengthClass(len(strings.TrimSpace(raw)))
	snippet = "[REDACTED length_class=" + lengthClass + "]"
	return snippet, lengthClass, fingerprint, nil
}

func formatScannerExitError(name string, rc int, stderr []byte) error {
	lineCount := 0
	trimmed := bytes.TrimSpace(stderr)
	if len(trimmed) > 0 {
		lineCount = bytes.Count(trimmed, []byte{'\n'}) + 1
	}
	return fmt.Errorf("%s exited with code %d (stderr redacted: %d lines, %d bytes)", name, rc, lineCount, len(stderr))
}

// RunScan executes all enabled scanners according to policy against targetDir
// and returns the redacted Report, its canonical JSON bytes, and any gate error.
func RunScan(ctx context.Context, targetDir string, policy Policy) (Report, []byte, error) {
	if err := policy.Validate(); err != nil {
		return Report{}, nil, err
	}
	info, err := os.Lstat(targetDir)
	if err != nil || !info.IsDir() {
		return Report{}, nil, fmt.Errorf("%w: scan target is not an accessible directory", ErrPolicyInvalid)
	}
	absTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return Report{}, nil, err
	}
	var sumsSHA string
	if sumsRaw, err := readRegularBounded(filepath.Join(absTarget, "SHA256SUMS"), maxReportBytes); err == nil {
		h := sha256.Sum256(sumsRaw)
		sumsSHA = hex.EncodeToString(h[:])
	}

	reportKey, err := newEphemeralReportKey()
	if err != nil {
		return Report{}, nil, fmt.Errorf("%w: generate report fingerprint key: %v", ErrScannerUnavailable, err)
	}
	opts := RunOptions{
		APIVerify:      policy.APIVerify,
		Timeout:        time.Duration(policy.EffectiveTimeoutSeconds()) * time.Second,
		FingerprintKey: reportKey,
	}
	report := Report{
		Schema:               ReportSchema,
		Preset:               policy.Preset,
		HumanReviewRequired:  policy.EffectiveHumanReview(),
		APIVerify:            policy.APIVerify,
		FingerprintAlgorithm: FingerprintAlgorithmHMAC,
		ChecksumsSHA256:      sumsSHA,
		ScannersRun:          []ScannerOutcome{},
		ActiveFindings:       []Finding{},
	}

	var allFindings []Finding
	for _, sc := range policy.Scanners {
		if !sc.Enabled {
			continue
		}
		adapter, err := adapterFor(sc.Name)
		if err != nil {
			return Report{}, nil, err
		}
		findings, binPath, binSHA, runErr := adapter.Scan(ctx, absTarget, sc, opts)
		if errors.Is(runErr, errBinaryNotFound) {
			report.ScannersMissing = append(report.ScannersMissing, sc.Name)
			continue
		}
		if runErr != nil {
			report.Status = StatusUnavailable
			report.ScannersRun = append(report.ScannersRun, ScannerOutcome{
				Name:         sc.Name,
				Status:       StatusUnavailable,
				BinaryPath:   binPath,
				BinarySHA256: binSHA,
				Note:         runErr.Error(),
			})
			raw, _ := encodeReport(report)
			return report, raw, fmt.Errorf("%w: scanner %s: %v", ErrScannerUnavailable, sc.Name, runErr)
		}
		report.ScannersRun = append(report.ScannersRun, ScannerOutcome{
			Name:          sc.Name,
			Status:        "OK",
			BinaryPath:    binPath,
			BinarySHA256:  binSHA,
			FindingsCount: len(findings),
		})
		allFindings = append(allFindings, findings...)
	}

	sort.Strings(report.ScannersMissing)
	if (policy.RequireAllEnabled && len(report.ScannersMissing) > 0) || len(report.ScannersRun) == 0 {
		report.Status = StatusUnavailable
		raw, _ := encodeReport(report)
		return report, raw, fmt.Errorf("%w: required external scanner(s) unavailable (missing: %s); run 'kuku scan --detect' for install hints", ErrScannerUnavailable, strings.Join(report.ScannersMissing, ", "))
	}

	for _, f := range allFindings {
		f.File = normalizeReportPath(absTarget, f.File)
		if isAllowlisted(f, policy.Allowlist) {
			report.AllowlistedCount++
			continue
		}
		report.ActiveFindings = append(report.ActiveFindings, f)
	}
	sort.Slice(report.ActiveFindings, func(i, j int) bool {
		a, b := report.ActiveFindings[i], report.ActiveFindings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Scanner != b.Scanner {
			return a.Scanner < b.Scanner
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.SecretFingerprint < b.SecretFingerprint
	})

	switch {
	case len(report.ActiveFindings) > 0:
		report.Status = StatusBlockedFindings
		raw, err := encodeReport(report)
		if err != nil {
			return report, nil, err
		}
		return report, raw, fmt.Errorf("%w: %d un-allowlisted finding(s) detected", ErrFindingsBlocked, len(report.ActiveFindings))
	case report.HumanReviewRequired:
		report.Status = StatusReviewRequired
		raw, err := encodeReport(report)
		if err != nil {
			return report, nil, err
		}
		return report, raw, nil
	default:
		report.Status = StatusPass
		raw, err := encodeReport(report)
		if err != nil {
			return report, nil, err
		}
		return report, raw, nil
	}
}

// DecodeReport strictly parses a canonical SCAN_REPORT.json payload.
func DecodeReport(raw []byte) (Report, error) {
	if len(raw) == 0 || len(raw) > maxReportBytes {
		return Report{}, fmt.Errorf("%w: scan report empty or oversized", ErrPolicyInvalid)
	}
	var r Report
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Report{}, fmt.Errorf("%w: decode scan report: %v", ErrPolicyInvalid, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return Report{}, fmt.Errorf("%w: trailing content after scan report", ErrPolicyInvalid)
	}
	if r.Schema != ReportSchema {
		return Report{}, fmt.Errorf("%w: unexpected scan report schema %q", ErrPolicyInvalid, r.Schema)
	}
	return r, nil
}

// ReportDigest returns the lowercase SHA-256 hex digest of canonical report bytes.
func ReportDigest(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// VerifyReportForSigning enforces the release-publishing scan gate right before signing:
// the scan report must bind the exact SHA256SUMS bytes in dir, report zero active findings,
// and—when human_review is active—carry an exact --review-ack matching SHA256(reportRaw).
func VerifyReportForSigning(dir string, reportRaw []byte, reviewAck string) (Report, error) {
	report, err := DecodeReport(reportRaw)
	if err != nil {
		return Report{}, err
	}

	canonical, err := encodeReport(report)
	if err != nil || !bytes.Equal(reportRaw, canonical) || report.ActiveFindings == nil {
		return Report{}, fmt.Errorf("%w: use the original scan report or run scan again", ErrPolicyInvalid)
	}
	if err := validatePreset(report.Preset, report.APIVerify); err != nil {
		return Report{}, err
	}
	sumsRaw, err := readRegularBounded(filepath.Join(dir, "SHA256SUMS"), maxReportBytes)
	if err != nil {
		return Report{}, fmt.Errorf("%w: read SHA256SUMS: %v", ErrPolicyInvalid, err)
	}
	sum := sha256.Sum256(sumsRaw)
	wantSums := hex.EncodeToString(sum[:])
	if report.ChecksumsSHA256 != wantSums {
		return Report{}, fmt.Errorf("%w: SCAN_REPORT.json checksums_sha256 differs from current SHA256SUMS; re-run scan", ErrPolicyInvalid)
	}
	if len(report.ScannersRun) == 0 || report.Status == StatusUnavailable {
		return Report{}, fmt.Errorf("%w: scan report did not complete with an available scanner", ErrScannerUnavailable)
	}
	if len(report.ActiveFindings) > 0 || report.Status == StatusBlockedFindings {
		return Report{}, fmt.Errorf("%w: %d unresolved finding(s) in SCAN_REPORT.json", ErrFindingsBlocked, len(report.ActiveFindings))
	}

	if err := report.checkCleanOutcomes(); err != nil {
		return Report{}, err
	}
	if report.HumanReviewRequired {
		wantAck := ReportDigest(reportRaw)
		if reviewAck == "" || reviewAck != wantAck {
			return report, fmt.Errorf("%w: human review is enabled; inspect %s and re-run with --review-ack %s (or set human_review=false in scan policy)", ErrReviewRequired, ReportFile, wantAck)
		}
	}
	return report, nil
}

func (r Report) checkCleanOutcomes() error {
	want := StatusPass
	if r.HumanReviewRequired {
		want = StatusReviewRequired
	}
	if r.Status != want || r.FingerprintAlgorithm != FingerprintAlgorithmHMAC || r.AllowlistedCount < 0 {
		return fmt.Errorf("%w: inconsistent clean scan report", ErrPolicyInvalid)
	}
	seen := make(map[string]bool)
	for _, name := range r.ScannersMissing {
		if seen[name] || !validScannerName(name) {
			return fmt.Errorf("%w: inconsistent unavailable scanner list", ErrPolicyInvalid)
		}
		seen[name] = true
	}
	remaining := r.AllowlistedCount
	for _, run := range r.ScannersRun {
		if seen[run.Name] || !validScannerName(run.Name) || run.Status != "OK" ||
			run.FindingsCount < 0 || run.FindingsCount > remaining {
			return fmt.Errorf("%w: inconsistent scanner outcome", ErrPolicyInvalid)
		}
		seen[run.Name] = true
		remaining -= run.FindingsCount
	}
	if remaining != 0 {
		return fmt.Errorf("%w: inconsistent allowlisted finding count", ErrPolicyInvalid)
	}
	return nil
}

func encodeReport(r Report) ([]byte, error) {
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func normalizeReportPath(baseDir, rawPath string) string {
	cleaned := filepath.Clean(rawPath)
	if filepath.IsAbs(cleaned) {
		if rel, err := filepath.Rel(baseDir, cleaned); err == nil && !strings.HasPrefix(rel, "..") {
			cleaned = rel
		}
	}
	return filepath.ToSlash(strings.TrimPrefix(cleaned, "./"))
}

func isAllowlisted(f Finding, a AllowlistPolicy) bool {
	for _, entry := range a.Entries {
		if entry.File == f.File && strings.EqualFold(entry.RuleID, f.RuleID) && (entry.Line == 0 || entry.Line == f.Line) {
			return true
		}
	}
	for _, rid := range a.RuleIDs {
		if strings.EqualFold(f.RuleID, rid) {
			return true
		}
	}
	for _, pat := range a.Paths {
		if matched, err := path.Match(pat, f.File); err == nil && matched {
			return true
		}
		if matched, err := path.Match(pat, path.Base(f.File)); err == nil && matched {
			return true
		}
	}
	return false
}

var errBinaryNotFound = errors.New("external scanner binary not found")

func adapterFor(name string) (Scanner, error) {
	switch name {
	case ScannerKingfisher:
		return kingfisherAdapter{}, nil
	case ScannerBetterleaks:
		return betterleaksAdapter{}, nil
	case ScannerTitus:
		return titusAdapter{}, nil
	case ScannerGitleaks:
		return gitleaksAdapter{}, nil
	case ScannerTrufflehog:
		return trufflehogAdapter{}, nil
	case ScannerBuiltin:
		return builtinAdapter{}, nil
	default:
		return nil, fmt.Errorf("%w: unknown scanner %q", ErrPolicyInvalid, name)
	}
}

func resolveAndVerifyBinary(cfg ScannerConfig) (string, string, error) {
	candidate := cfg.BinaryPath
	if candidate == "" {
		found, err := exec.LookPath(cfg.Name)
		if err != nil {
			return "", "", errBinaryNotFound
		}
		candidate = found
	}
	realPath, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		if os.IsNotExist(err) && cfg.BinaryPath == "" {
			return "", "", errBinaryNotFound
		}
		return "", "", fmt.Errorf("resolve binary %s: %w", candidate, err)
	}
	info, err := os.Lstat(realPath)
	if err != nil || !info.Mode().IsRegular() {
		return "", "", fmt.Errorf("scanner binary %s is not a regular file", realPath)
	}
	f, err := os.Open(realPath)
	if err != nil {
		return "", "", err
	}
	h := sha256.New()
	_, copyErr := io.Copy(h, f)
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		return "", "", errors.Join(copyErr, closeErr)
	}
	gotSHA := hex.EncodeToString(h.Sum(nil))
	if cfg.BinarySHA256 != "" && gotSHA != cfg.BinarySHA256 {
		return realPath, gotSHA, fmt.Errorf("scanner %s binary SHA-256 mismatch: got %s want %s", cfg.Name, gotSHA, cfg.BinarySHA256)
	}
	return realPath, gotSHA, nil
}

func runExternal(ctx context.Context, bin string, args []string, timeout time.Duration) ([]byte, []byte, int, error) {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &stdout, max: maxAdapterOutputBytes}
	cmd.Stderr = &limitedWriter{w: &stderr, max: 1 << 20}
	err := cmd.Run()
	if err == nil {
		return stdout.Bytes(), stderr.Bytes(), 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return stdout.Bytes(), stderr.Bytes(), exitErr.ExitCode(), nil
	}
	return stdout.Bytes(), stderr.Bytes(), -1, err
}

type limitedWriter struct {
	w   *bytes.Buffer
	max int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.w.Len()+len(p) > l.max {
		return 0, errors.New("scanner output exceeded bound")
	}
	return l.w.Write(p)
}

type kingfisherAdapter struct{}

func (kingfisherAdapter) Name() string { return ScannerKingfisher }

func (kingfisherAdapter) Scan(ctx context.Context, targetDir string, cfg ScannerConfig, opts RunOptions) ([]Finding, string, string, error) {
	bin, sha, err := resolveAndVerifyBinary(cfg)
	if err != nil {
		return nil, bin, sha, err
	}
	args := []string{"scan", targetDir, "--format", "json", "--quiet", "--no-update-check"}
	if !opts.APIVerify {
		args = append(args, "--no-validate")
	}
	args = append(args, cfg.ExtraArgs...)
	stdout, stderr, rc, err := runExternal(ctx, bin, args, opts.Timeout)
	if err != nil {
		return nil, bin, sha, err
	}

	if rc != 0 && rc != 200 && rc != 205 {
		return nil, bin, sha, formatScannerExitError(ScannerKingfisher, rc, stderr)
	}
	findings, err := parseKingfisherFindings(stdout, opts.FingerprintKey)
	if err == nil && (len(findings) != 0) != (rc != 0) {
		err = fmt.Errorf("%s exit code %d disagrees with %d reported findings", ScannerKingfisher, rc, len(findings))
	}
	if err != nil {
		return nil, bin, sha, err
	}
	return findings, bin, sha, nil
}

type betterleaksAdapter struct{}

func (betterleaksAdapter) Name() string { return ScannerBetterleaks }

func (betterleaksAdapter) Scan(ctx context.Context, targetDir string, cfg ScannerConfig, opts RunOptions) ([]Finding, string, string, error) {
	bin, sha, err := resolveAndVerifyBinary(cfg)
	if err != nil {
		return nil, bin, sha, err
	}
	tmpDir, err := os.MkdirTemp("", "kuku-betterleaks-*")
	if err != nil {
		return nil, bin, sha, err
	}
	defer os.RemoveAll(tmpDir)
	reportPath := filepath.Join(tmpDir, "report.json")
	args := []string{"dir", targetDir, "--report-format", "json", "--report-path", reportPath}
	if cfg.TemplatePath != "" {
		args = append(args, "--config", cfg.TemplatePath)
	}
	args = append(args, cfg.ExtraArgs...)
	stdout, stderr, rc, err := runExternal(ctx, bin, args, opts.Timeout)
	if err != nil {
		return nil, bin, sha, err
	}
	raw, readErr := readRegularBounded(reportPath, maxAdapterOutputBytes)
	if readErr != nil {
		if len(bytes.TrimSpace(stdout)) > 0 {
			raw = stdout
		} else if rc == 0 {
			return nil, bin, sha, nil
		} else {
			return nil, bin, sha, formatScannerExitError(ScannerBetterleaks, rc, stderr)
		}
	}
	findings, err := parseLeaksArray(ScannerBetterleaks, raw, opts.FingerprintKey)
	return findings, bin, sha, err
}

type titusAdapter struct{}

func (titusAdapter) Name() string { return ScannerTitus }

func (titusAdapter) Scan(ctx context.Context, targetDir string, cfg ScannerConfig, opts RunOptions) ([]Finding, string, string, error) {
	bin, sha, err := resolveAndVerifyBinary(cfg)
	if err != nil {
		return nil, bin, sha, err
	}
	tmpDir, err := os.MkdirTemp("", "kuku-titus-*")
	if err != nil {
		return nil, bin, sha, err
	}
	defer os.RemoveAll(tmpDir)

	args := []string{"scan", targetDir, "--format", "json", "--output", ":memory:"}
	if cfg.TemplatePath != "" {
		args = append(args, "--rules", cfg.TemplatePath)
	} else if len(cfg.CustomTerms) > 0 {
		tplPath := filepath.Join(tmpDir, "custom-terms.json")
		tplRaw, err := buildTitusWordTemplate(cfg.CustomTerms)
		if err != nil {
			return nil, bin, sha, err
		}
		if err := os.WriteFile(tplPath, tplRaw, 0600); err != nil {
			return nil, bin, sha, err
		}
		args = append(args, "--rules", tplPath)
	}
	args = append(args, cfg.ExtraArgs...)
	stdout, stderr, rc, err := runExternal(ctx, bin, args, opts.Timeout)
	if err != nil {
		return nil, bin, sha, err
	}
	if rc != 0 {
		return nil, bin, sha, formatScannerExitError(ScannerTitus, rc, stderr)
	}
	findings, err := parseTitusFindings(stdout, opts.FingerprintKey)
	return findings, bin, sha, err
}

func buildTitusWordTemplate(terms []string) ([]byte, error) {
	type rule struct {
		ID        string  `json:"id"`
		Name      string  `json:"name"`
		Pattern   string  `json:"pattern"`
		BaseScore float64 `json:"base_score"`
	}
	rules := make([]rule, 0, len(terms))
	for i, t := range terms {
		rules = append(rules, rule{
			ID:        fmt.Sprintf("custom-term-%03d", i+1),
			Name:      "Custom release filter term",
			Pattern:   "(?i)(" + regexp.QuoteMeta(strings.TrimSpace(t)) + ")",
			BaseScore: 1,
		})
	}
	return json.MarshalIndent(map[string]any{"rules": rules}, "", "  ")
}

type gitleaksAdapter struct{}

func (gitleaksAdapter) Name() string { return ScannerGitleaks }

func (gitleaksAdapter) Scan(ctx context.Context, targetDir string, cfg ScannerConfig, opts RunOptions) ([]Finding, string, string, error) {
	bin, sha, err := resolveAndVerifyBinary(cfg)
	if err != nil {
		return nil, bin, sha, err
	}
	tmpDir, err := os.MkdirTemp("", "kuku-gitleaks-*")
	if err != nil {
		return nil, bin, sha, err
	}
	defer os.RemoveAll(tmpDir)
	reportPath := filepath.Join(tmpDir, "report.json")
	args := []string{"detect", "--no-git", "--source", targetDir, "--report-format", "json", "--report-path", reportPath}
	if cfg.TemplatePath != "" {
		args = append(args, "--config", cfg.TemplatePath)
	}
	args = append(args, cfg.ExtraArgs...)
	stdout, stderr, rc, err := runExternal(ctx, bin, args, opts.Timeout)
	if err != nil {
		return nil, bin, sha, err
	}
	raw, readErr := readRegularBounded(reportPath, maxAdapterOutputBytes)
	if readErr != nil {
		if len(bytes.TrimSpace(stdout)) > 0 {
			raw = stdout
		} else if rc == 0 {
			return nil, bin, sha, nil
		} else {
			return nil, bin, sha, formatScannerExitError(ScannerGitleaks, rc, stderr)
		}
	}
	findings, err := parseLeaksArray(ScannerGitleaks, raw, opts.FingerprintKey)
	return findings, bin, sha, err
}

type trufflehogAdapter struct{}

func (trufflehogAdapter) Name() string { return ScannerTrufflehog }

func (trufflehogAdapter) Scan(ctx context.Context, targetDir string, cfg ScannerConfig, opts RunOptions) ([]Finding, string, string, error) {
	bin, sha, err := resolveAndVerifyBinary(cfg)
	if err != nil {
		return nil, bin, sha, err
	}
	args := []string{"filesystem", targetDir, "--json", "--no-update"}
	if !opts.APIVerify {
		args = append(args, "--no-verification")
	}
	args = append(args, cfg.ExtraArgs...)
	stdout, stderr, rc, err := runExternal(ctx, bin, args, opts.Timeout)
	if err != nil {
		return nil, bin, sha, err
	}
	if rc != 0 && rc != 183 && len(bytes.TrimSpace(stdout)) == 0 {
		return nil, bin, sha, formatScannerExitError(ScannerTrufflehog, rc, stderr)
	}
	var findings []Finding
	sc := bufio.NewScanner(bytes.NewReader(stdout))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var item struct {
			DetectorName   string `json:"DetectorName"`
			Raw            string `json:"Raw"`
			Redacted       string `json:"Redacted"`
			Verified       bool   `json:"Verified"`
			SourceMetadata struct {
				Data struct {
					Filesystem struct {
						File string `json:"file"`
						Line int    `json:"line"`
					} `json:"Filesystem"`
				} `json:"Data"`
			} `json:"SourceMetadata"`
		}
		if err := json.Unmarshal(line, &item); err != nil {
			continue
		}
		if item.DetectorName == "" && item.Raw == "" {
			continue
		}
		secret := item.Raw
		if secret == "" {
			secret = item.Redacted
		}
		redacted, lengthClass, fp, err := RedactSecret(opts.FingerprintKey, secret)
		if err != nil {
			return nil, bin, sha, err
		}
		findings = append(findings, Finding{
			Scanner:           ScannerTrufflehog,
			RuleID:            item.DetectorName,
			Severity:          severityForVerified(item.Verified),
			File:              item.SourceMetadata.Data.Filesystem.File,
			Line:              item.SourceMetadata.Data.Filesystem.Line,
			LengthClass:       lengthClass,
			SnippetRedacted:   redacted,
			SecretFingerprint: fp,
			Verified:          item.Verified,
		})
	}
	if err := sc.Err(); err != nil {
		return nil, bin, sha, err
	}
	return findings, bin, sha, nil
}

type builtinAdapter struct{}

func (builtinAdapter) Name() string { return ScannerBuiltin }

func (builtinAdapter) Scan(ctx context.Context, targetDir string, cfg ScannerConfig, opts RunOptions) ([]Finding, string, string, error) {
	type compiledRule struct {
		id, desc string
		re       *regexp.Regexp
	}
	builtinSpecs := []struct{ id, desc, expr string }{
		{"pem-private-key", "PEM private key block", `-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`},
		{"aws-access-key", "AWS access key ID", `\bAKIA[0-9A-Z]{16}\b`},
		{"github-token", "GitHub personal/app token", `\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b`},
	}
	rules := make([]compiledRule, 0, len(builtinSpecs)+len(cfg.CustomTerms))
	for _, s := range builtinSpecs {
		re, err := regexp.Compile(s.expr)
		if err != nil {
			return nil, "builtin", "", err
		}
		rules = append(rules, compiledRule{id: s.id, desc: s.desc, re: re})
	}
	for i, term := range cfg.CustomTerms {
		re, err := regexp.Compile(`(?i)` + regexp.QuoteMeta(strings.TrimSpace(term)))
		if err != nil {
			return nil, "builtin", "", err
		}
		rules = append(rules, compiledRule{id: fmt.Sprintf("custom-term-%03d", i+1), desc: "Configured custom filter term", re: re})
	}

	var findings []Finding
	var totalBytes int64
	err := filepath.WalkDir(targetDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if name == ".git" || name == ".jj" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		if name == ReportFile || name == "SHA256SUMS" || name == "SHA256SUMS.sig.json" {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() == 0 || info.Size() > maxBuiltinFileBytes {
			return nil
		}
		if totalBytes+info.Size() > maxBuiltinTotalBytes {
			return nil
		}
		raw, err := readRegularBounded(p, maxBuiltinFileBytes)
		if err != nil || bytes.IndexByte(raw, 0) >= 0 {
			return nil
		}
		totalBytes += int64(len(raw))
		rel, _ := filepath.Rel(targetDir, p)
		lines := strings.Split(string(raw), "\n")
		for lineNo, text := range lines {
			for _, r := range rules {
				for _, match := range r.re.FindAllString(text, -1) {
					redacted, lengthClass, fp, err := RedactSecret(opts.FingerprintKey, match)
					if err != nil {
						return err
					}
					findings = append(findings, Finding{
						Scanner:           ScannerBuiltin,
						RuleID:            r.id,
						Severity:          "high",
						File:              filepath.ToSlash(rel),
						Line:              lineNo + 1,
						LengthClass:       lengthClass,
						SnippetRedacted:   redacted,
						SecretFingerprint: fp,
						Description:       r.desc,
					})
				}
			}
		}
		return nil
	})
	return findings, "builtin", "", err
}

func severityForVerified(verified bool) string {
	if verified {
		return "critical"
	}
	return "high"
}

func parseLeaksArray(scannerName string, raw []byte, key []byte) ([]Finding, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var items []struct {
		RuleID      string `json:"RuleID"`
		Description string `json:"Description"`
		File        string `json:"File"`
		StartLine   int    `json:"StartLine"`
		Secret      string `json:"Secret"`
		Match       string `json:"Match"`
	}
	if err := json.Unmarshal(trimmed, &items); err != nil {
		return nil, fmt.Errorf("parse %s JSON report failed (%d bytes)", scannerName, len(trimmed))
	}
	out := make([]Finding, 0, len(items))
	for _, it := range items {
		secret := it.Secret
		if secret == "" {
			secret = it.Match
		}
		redacted, lengthClass, fp, err := RedactSecret(key, secret)
		if err != nil {
			return nil, err
		}
		out = append(out, Finding{
			Scanner:           scannerName,
			RuleID:            it.RuleID,
			Severity:          "high",
			File:              it.File,
			Line:              it.StartLine,
			LengthClass:       lengthClass,
			SnippetRedacted:   redacted,
			SecretFingerprint: fp,
			Description:       it.Description,
		})
	}
	return out, nil
}

// parseKingfisherFindings reads Kingfisher's report, {"findings":[{"rule":{...},
// "finding":{...}}]}. An answer in any other shape is an error: a scanner kuku
// cannot read must never count as clean.
func parseKingfisherFindings(raw, key []byte) ([]Finding, error) {
	var report struct {
		Findings *[]struct {
			Rule struct {
				ID string `json:"id"`
			} `json:"rule"`
			Finding struct {
				Path       string `json:"path"`
				Line       int    `json:"line"`
				Snippet    string `json:"snippet"`
				Validation struct {
					Outcome string `json:"outcome"`
				} `json:"validation"`
			} `json:"finding"`
		} `json:"findings"`
	}
	if json.Unmarshal(raw, &report) != nil || report.Findings == nil {
		return nil, fmt.Errorf("%s report is not in a known format (%d bytes)", ScannerKingfisher, len(raw))
	}
	var out []Finding
	for _, row := range *report.Findings {
		f, err := externalFinding(ScannerKingfisher, row.Rule.ID, row.Finding.Path, row.Finding.Line, row.Finding.Snippet, key)
		if err != nil {
			return nil, err
		}
		f.Verified = row.Finding.Validation.Outcome == "verified_active"
		f.Severity = severityForVerified(f.Verified)
		out = append(out, f)
	}
	return out, nil
}

// parseTitusFindings reads Titus's report, a list of matches whose snippets are
// base64 and whose places are in "locations".
func parseTitusFindings(raw, key []byte) ([]Finding, error) {
	var matches []struct {
		RuleID   string `json:"RuleID"`
		RuleName string `json:"RuleName"`
		Snippet  struct {
			Matching []byte `json:"Matching"`
		} `json:"Snippet"`
		Locations []struct {
			Path  string `json:"path"`
			Range struct {
				Start struct {
					Line int `json:"line"`
				} `json:"start"`
			} `json:"range"`
		} `json:"locations"`
	}
	if json.Unmarshal(raw, &matches) != nil {
		return nil, fmt.Errorf("%s report is not in a known format (%d bytes)", ScannerTitus, len(raw))
	}
	var out []Finding
	for _, match := range matches {
		if len(match.Locations) == 0 {
			return nil, fmt.Errorf("%s reported a finding without a file", ScannerTitus)
		}
		for _, at := range match.Locations {
			f, err := externalFinding(ScannerTitus, match.RuleID, at.Path, at.Range.Start.Line, string(match.Snippet.Matching), key)
			if err != nil {
				return nil, err
			}
			f.Description = match.RuleName
			out = append(out, f)
		}
	}
	return out, nil
}

func externalFinding(scanner, rule, file string, line int, secret string, key []byte) (Finding, error) {
	if rule == "" || file == "" || secret == "" {
		return Finding{}, fmt.Errorf("%s reported a finding without its rule, file or match", scanner)
	}
	redacted, lengthClass, fp, err := RedactSecret(key, secret)
	if err != nil {
		return Finding{}, err
	}
	return Finding{Scanner: scanner, RuleID: rule, Severity: severityForVerified(false), File: file, Line: line,
		LengthClass: lengthClass, SnippetRedacted: redacted, SecretFingerprint: fp}, nil
}
