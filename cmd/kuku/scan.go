package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/prismyard/kukunochi/internal/releasescan"
)

func runScan(ctx context.Context, args []string, out, diag io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("dir", ".", "directory to scan for secrets and leaks")
	configPath := fs.String("config", "", "release-scan policy JSON file")
	preset := fs.String("preset", releasescan.PresetRecommended, "scan preset: recommended, strict, or offline")
	scannersFlag := fs.String("scanners", "", "comma-separated scanners to enable (kingfisher,betterleaks,titus,gitleaks,trufflehog,builtin)")
	detect := fs.Bool("detect", false, "detect installed external scanners and print setup hints")
	initConfig := fs.String("init-config", "", "write a starter release-scan policy JSON file and exit")
	humanReview := fs.String("human-review", "", "override human review gate: true (default) or false")
	apiVerify := fs.Bool("api-verify", false, "opt in to live vendor API secret verification (off by default)")
	outFile := fs.String("out", "", "optional path to write redacted SCAN_REPORT.json")
	asJSON := fs.Bool("json", false, "write machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return writeHelp(out, diag, commandHelp("scan"))
		}
		return usageRefusal(diag, err.Error(), "run kuku scan --help and use only documented flags")
	}
	if fs.NArg() != 0 {
		return usageRefusal(diag, "scan accepts no positional arguments", "use --dir DIR to select the scan target")
	}

	if *detect {
		detected := releasescan.DetectInstalled()
		if *asJSON {
			if err := json.NewEncoder(out).Encode(map[string]any{
				"schema":   "kuku.scan-detect.v1",
				"scanners": detected,
			}); err != nil {
				return reportWriteFailure(diag, err)
			}
			return 0
		}
		for _, d := range detected {
			state := "missing"
			detail := d.InstallHint
			if d.Installed {
				state = "installed"
				detail = d.Path
			}
			fmt.Fprintf(out, "%-12s %-9s [%s] %s\n", d.Name, state, d.License, detail)
		}
		return 0
	}

	var policy releasescan.Policy
	var err error
	if *configPath != "" {
		policy, err = releasescan.LoadPolicyFile(*configPath)
	} else {
		policy, err = releasescan.PolicyForPreset(*preset)
	}
	if err != nil {
		return writeScanError(out, diag, *asJSON, "RELEASE_SCAN_POLICY_INVALID", err)
	}
	if *scannersFlag != "" {
		parts := strings.Split(*scannersFlag, ",")
		policy, err = releasescan.OverrideScanners(policy, parts)
		if err != nil {
			return writeScanError(out, diag, *asJSON, "RELEASE_SCAN_POLICY_INVALID", err)
		}
	}
	if *humanReview != "" {
		switch strings.ToLower(strings.TrimSpace(*humanReview)) {
		case "true", "on", "1":
			v := true
			policy.HumanReview = &v
		case "false", "off", "0":
			v := false
			policy.HumanReview = &v
		default:
			return usageRefusal(diag, "invalid --human-review value", "use --human-review=true or --human-review=false")
		}
	}
	if *apiVerify {
		policy.APIVerify = true
	}
	if err := policy.Validate(); err != nil {
		return writeScanError(out, diag, *asJSON, "RELEASE_SCAN_POLICY_INVALID", err)
	}

	if *initConfig != "" {
		encoded, err := releasescan.EncodePolicy(policy)
		if err != nil {
			return writeScanError(out, diag, *asJSON, "RELEASE_SCAN_POLICY_INVALID", err)
		}
		if _, err := os.Lstat(*initConfig); err == nil {
			return writeScanError(out, diag, *asJSON, "RELEASE_SCAN_CONFIG_EXISTS", fmt.Errorf("%s already exists; choose a fresh path", *initConfig))
		}
		if err := os.WriteFile(*initConfig, encoded, 0644); err != nil {
			return writeScanError(out, diag, *asJSON, "RELEASE_SCAN_WRITE_FAILED", err)
		}
		if *asJSON {
			_ = json.NewEncoder(out).Encode(map[string]any{"schema": "kuku.scan-init.v1", "ok": true, "path": *initConfig, "preset": policy.Preset})
			return 0
		}
		fmt.Fprintf(out, "Wrote starter scan policy (%s) to %s\n", policy.Preset, *initConfig)
		return 0
	}

	report, raw, runErr := releasescan.RunScan(ctx, *dir, policy)
	if *outFile != "" && len(raw) > 0 {
		if err := writeScanReportAtomic(*outFile, raw); err != nil {
			return writeScanError(out, diag, *asJSON, "RELEASE_SCAN_WRITE_FAILED", err)
		}
	}
	reportSHA := ""
	if len(raw) > 0 {
		reportSHA = releasescan.ReportDigest(raw)
	}
	if *asJSON {
		payload := map[string]any{
			"report":        report,
			"report_sha256": reportSHA,
		}
		if runErr != nil {
			payload["error"] = runErr.Error()
		}
		if err := json.NewEncoder(out).Encode(payload); err != nil {
			return reportWriteFailure(diag, err)
		}
	} else {
		fmt.Fprintf(out, "SCAN_STATUS=%s scanners_run=%d findings=%d allowlisted=%d human_review=%t report_sha256=%s\n",
			report.Status, len(report.ScannersRun), len(report.ActiveFindings), report.AllowlistedCount, report.HumanReviewRequired, reportSHA)
		for _, f := range report.ActiveFindings {
			fmt.Fprintf(diag, "FINDING [%s/%s] %s:%d %s (fingerprint=%s)\n", f.Scanner, f.RuleID, f.File, f.Line, f.SnippetRedacted, f.SecretFingerprint)
		}
		if report.Status == releasescan.StatusReviewRequired {
			fmt.Fprintf(out, "REVIEW_NEXT: inspect the report (digest %s) before publishing (or set \"human_review\": false / --human-review=false)\n", reportSHA)
		}
		if runErr != nil {
			fmt.Fprintf(diag, "%s\n", runErr.Error())
		}
	}

	switch {
	case errors.Is(runErr, releasescan.ErrFindingsBlocked):
		return 1
	case errors.Is(runErr, releasescan.ErrScannerUnavailable):
		return 4
	case runErr != nil:
		return 1
	case report.Status == releasescan.StatusReviewRequired:
		return 2
	default:
		return 0
	}
}

func writeScanError(out, diag io.Writer, asJSON bool, code string, err error) int {
	if asJSON {
		_ = json.NewEncoder(out).Encode(map[string]any{"ok": false, "code": code, "message": err.Error()})
		return 1
	}
	fmt.Fprintf(diag, "%s: %s\n", code, err.Error())
	return 1
}

func writeScanReportAtomic(dst string, raw []byte) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".kuku-scan-report-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0644); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

