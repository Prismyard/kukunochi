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

	provided := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { provided[f.Name] = true })
	for _, name := range []string{"config", "preset", "dir", "scanners", "out", "init-config", "human-review"} {
		if provided[name] && fs.Lookup(name).Value.String() == "" {
			return usageRefusal(diag, "empty --"+name, "supply the documented value or omit the option")
		}
		if *detect && provided[name] {
			return usageRefusal(diag, "--detect cannot run a second operation", "use kuku scan --detect [--json]")
		}
	}
	if *detect && provided["api-verify"] {
		return usageRefusal(diag, "--detect accepts no verification options", "use kuku scan --detect [--json]")
	}
	if provided["config"] && provided["preset"] {
		return usageRefusal(diag, "ambiguous scan policy", "choose either --config or --preset")
	}
	if *initConfig != "" && (provided["dir"] || provided["out"]) {
		return usageRefusal(diag, "--init-config writes only a policy", "scan the directory in a separate invocation")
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
			if _, err := fmt.Fprintf(out, "%-12s %-9s [%s] %s\n", d.Name, state, d.License, detail); err != nil {
				return reportWriteFailure(diag, err)
			}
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
	if provided["api-verify"] {
		policy.APIVerify = *apiVerify
	}
	if err := policy.Validate(); err != nil {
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

	if err := policy.Validate(); err != nil {
		return writeScanError(out, diag, *asJSON, "RELEASE_SCAN_POLICY_INVALID", err)
	}

	if *initConfig != "" {
		encoded, err := releasescan.EncodePolicy(policy)
		if err != nil {
			return writeScanError(out, diag, *asJSON, "RELEASE_SCAN_POLICY_INVALID", err)
		}
		file, e := os.OpenFile(*initConfig, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if os.IsExist(e) {
			return writeScanError(out, diag, *asJSON, "RELEASE_SCAN_CONFIG_EXISTS", fmt.Errorf("%s already exists. Choose a fresh path", *initConfig))
		}
		if e == nil {
			_, e = file.Write(encoded)
			e = errors.Join(e, file.Close())
		}
		if e != nil {
			return writeScanError(out, diag, *asJSON, "RELEASE_SCAN_WRITE_FAILED", e)
		}
		if *asJSON {
			if err := json.NewEncoder(out).Encode(map[string]any{"schema": "kuku.scan-init.v1", "ok": true, "path": *initConfig, "preset": policy.Preset}); err != nil {
				return reportWriteFailure(diag, err)
			}
			return 0
		}
		if _, err := fmt.Fprintf(out, "Wrote starter scan policy (%s) to %s\n", policy.Preset, *initConfig); err != nil {
			return reportWriteFailure(diag, err)
		}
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
		if _, err := fmt.Fprintf(out, "SCAN_STATUS=%s scanners_run=%d findings=%d allowlisted=%d human_review=%t report_sha256=%s\n",
			report.Status, len(report.ScannersRun), len(report.ActiveFindings), report.AllowlistedCount, report.HumanReviewRequired, reportSHA); err != nil {
			return reportWriteFailure(diag, err)
		}
		for _, f := range report.ActiveFindings {
			if _, e := fmt.Fprintf(diag, "FINDING [%s/%s] %s:%d %s (fingerprint=%s)\n", f.Scanner, f.RuleID, f.File, f.Line, f.SnippetRedacted, f.SecretFingerprint); e != nil {
				return 4
			}
		}
		if report.Status == releasescan.StatusReviewRequired {
			if _, err := fmt.Fprintf(out, "REVIEW_NEXT: inspect the report (digest %s) before publishing (or set \"human_review\": false / --human-review=false)\n", reportSHA); err != nil {
				return reportWriteFailure(diag, err)
			}
		}
		if runErr != nil {
			if _, e := fmt.Fprintf(diag, "%s\n", runErr.Error()); e != nil {
				return 4
			}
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
		if e := json.NewEncoder(out).Encode(map[string]any{"ok": false, "code": code, "message": err.Error()}); e != nil {
			return reportWriteFailure(diag, e)
		}
		return 1
	}
	if _, e := fmt.Fprintf(diag, "%s: %s\n", code, err.Error()); e != nil {
		return 4
	}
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

