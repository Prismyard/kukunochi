package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/prismyard/kukunochi/internal/receipt"
)

const (
	receiptExportSynopsis = "kuku receipt export --terminal FILE[@SHA256] [--qualification FILE] [--state-dir DIR] [--out FILE] [--json]"
	receiptVerifySynopsis = "kuku receipt verify --file FILE [--candidate SHA] [--tree SHA] [--line NAME] [--expected-operation OP] [--expected-platform OS/ARCH] [--policy-sha256 HEX] [--expected-state STATE] [--require-tool-sha256 NAME=SHA256 ...] [--require-member SHA ...] [--exact-members] [--forbid-omitted] [--json]"

	receiptExportUsage = "run " + receiptExportSynopsis
	receiptVerifyUsage = "run " + receiptVerifySynopsis

	receiptLocationsNote = `Where local receipts live:
  <receipt-root> is <kuku-home>/.local/state/kukunochi/<project-key>/receipts.
  <base> is the parent of <receipt-root>, the project's local state directory.
  kuku land, kuku rollback, kuku qualify and a trunk kuku workset promote print
    Receipt: FILE@SHA256 for <receipt-root>/<tx>.terminal.json.
  kuku bough fold prints Receipt: FILE@SHA256 for
    <receipt-root>/trunk-generation-native-<sha256>.terminal.json.
  For a Bough land, kuku land --bough NAME prints record="FILE@SHA256" under
    <base>/boughs/public-v1/requests/<intent_sha256>.json. Export verifies it against
    <base>/boughs/public-v1/history and <base>/state/public-bough-anchor.v1.json.
`
)

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }
func (s *stringListFlag) Set(v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("value must not be empty")
	}
	*s = append(*s, v)
	return nil
}

type receiptExportOutput struct {
	Schema          string                `json:"schema"`
	OK              bool                  `json:"ok"`
	Code            string                `json:"code"`
	ReceiptDigest   string                `json:"receipt_digest,omitempty"`
	Operation       string                `json:"operation,omitempty"`
	RollbackOf      string                `json:"rollback_of,omitempty"`
	Platform        string                `json:"platform,omitempty"`
	PlatformStatus  string                `json:"platform_status,omitempty"`
	Line            string                `json:"line,omitempty"`
	Candidate       string                `json:"candidate,omitempty"`
	Tree            string                `json:"tree,omitempty"`
	TerminalState   string                `json:"terminal_state,omitempty"`
	Trust           receipt.PortableTrust `json:"trust"`
	MembersStatus   string                `json:"members_status,omitempty"`
	PolicyStatus    string                `json:"policy_status,omitempty"`
	PolicySource    string                `json:"policy_source,omitempty"`
	ChecksRun       int                   `json:"checks_run"`
	ChecksOmitted   int                   `json:"checks_omitted"`
	OmissionsStatus string                `json:"omissions_status,omitempty"`
	Out             string                `json:"out,omitempty"`
	Message         string                `json:"message,omitempty"`
}

func runReceipt(args []string, out, diag io.Writer) int {
	if len(args) == 0 {
		return usageRefusal(diag, "receipt requires a subcommand (export or verify)", receiptExportUsage+"; or "+receiptVerifyUsage)
	}
	switch args[0] {
	case "export":
		return runReceiptExport(args[1:], out, diag)
	case "verify":
		return runReceiptVerify(args[1:], out, diag)
	default:
		return usageRefusal(diag, "unknown receipt subcommand: "+args[0], receiptExportUsage+"; or "+receiptVerifyUsage)
	}
}

func runReceiptExport(args []string, out, diag io.Writer) int {
	fs := flag.NewFlagSet("receipt export", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	terminal := fs.String("terminal", "", "local guard terminal receipt or bough land record (accepts FILE or FILE@SHA256)")
	qualification := fs.String("qualification", "", "optional kuku.check-report.v1, kuku.portable-qualification.v1, or matching BoughCheckRun JSON file")
	stateDir := fs.String("state-dir", "", "optional override for bough anchor state directory containing public-bough-anchor.v1.json")
	outFile := fs.String("out", "", "optional output file path for portable receipt JSON (must not overwrite guard receipts)")
	asJSON := fs.Bool("json", false, "write machine-readable JSON summary when --out is set (otherwise emits receipt JSON)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(out, "Usage: %s\n\n%s\n", receiptExportUsage, receiptLocationsNote)
			fs.SetOutput(out)
			fs.PrintDefaults()
			return 0
		}
		return usageRefusal(diag, err.Error(), receiptExportUsage)
	}
	if fs.NArg() != 0 || *terminal == "" {
		return usageRefusal(diag, "receipt export requires --terminal", receiptExportUsage)
	}

	terminalPath, expectedTerminalSHA := splitPathDigestRef(*terminal)
	if *outFile != "" {
		if err := validateSafeExportOut(*outFile, terminalPath, *qualification); err != nil {
			if *asJSON {
				_ = json.NewEncoder(out).Encode(receiptExportOutput{
					Schema:  "kuku.portable-receipt-export.v1",
					OK:      false,
					Code:    "PORTABLE_RECEIPT_OUT_REFUSED",
					Message: err.Error(),
				})
				return 1
			}
			fmt.Fprintf(diag, "PORTABLE_RECEIPT_OUT_REFUSED: %s\n", err.Error())
			return 1
		}
	}

	raw, rec, err := receipt.ExportPortableReceiptFromLocal(terminalPath, receipt.ExportOptions{
		QualificationPath:      *qualification,
		StateDir:               *stateDir,
		ExpectedTerminalSHA256: expectedTerminalSHA,
	})
	if err != nil {
		if *asJSON {
			_ = json.NewEncoder(out).Encode(receiptExportOutput{
				Schema:  "kuku.portable-receipt-export.v1",
				OK:      false,
				Code:    "PORTABLE_RECEIPT_EXPORT_FAILED",
				Message: err.Error(),
			})
			return 1
		}
		fmt.Fprintf(diag, "PORTABLE_RECEIPT_EXPORT_FAILED: %s\n", err.Error())
		return 1
	}

	if *outFile != "" {
		if err := writeFileAtomic(*outFile, raw, 0o644); err != nil {
			if *asJSON {
				_ = json.NewEncoder(out).Encode(receiptExportOutput{
					Schema:  "kuku.portable-receipt-export.v1",
					OK:      false,
					Code:    "PORTABLE_RECEIPT_WRITE_FAILED",
					Message: err.Error(),
				})
				return 1
			}
			fmt.Fprintf(diag, "PORTABLE_RECEIPT_WRITE_FAILED: %s\n", err.Error())
			return 1
		}
		if *asJSON {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			if err := enc.Encode(receiptExportOutput{
				Schema:          "kuku.portable-receipt-export.v1",
				OK:              true,
				Code:            "PORTABLE_RECEIPT_EXPORTED",
				ReceiptDigest:   rec.ReceiptDigest,
				Operation:       rec.Predicate.Operation,
				RollbackOf:      rec.Predicate.RollbackOf,
				Platform:        rec.Predicate.Platform,
				PlatformStatus:  rec.Predicate.PlatformStatus,
				Line:            rec.Predicate.Line,
				Candidate:       rec.Predicate.Candidate.Commit,
				Tree:            rec.Predicate.Candidate.Tree,
				TerminalState:   rec.Predicate.Terminal.State,
				Trust:           rec.Predicate.Trust,
				MembersStatus:   rec.Predicate.MembersStatus,
				PolicyStatus:    rec.Predicate.PolicyStatus,
				PolicySource:    rec.Predicate.PolicySource,
				ChecksRun:       len(rec.Predicate.ChecksRun),
				ChecksOmitted:   len(rec.Predicate.ChecksOmitted),
				OmissionsStatus: rec.Predicate.OmissionsStatus,
				Out:             *outFile,
			}); err != nil {
				return reportWriteFailure(diag, err)
			}
			return 0
		}
		opLabel := rec.Predicate.Operation
		if opLabel == "" {
			opLabel = "unknown"
		}
		extra := ""
		if rec.Predicate.RollbackOf != "" {
			extra = " rollback_of=" + rec.Predicate.RollbackOf
		}
		if _, err := fmt.Fprintf(out, "PORTABLE_RECEIPT_EXPORTED operation=%s%s line=%s candidate=%s state=%s omissions_status=%s digest=%s out=%s trust=%s\n",
			opLabel, extra, rec.Predicate.Line, rec.Predicate.Candidate.Commit, rec.Predicate.Terminal.State, rec.Predicate.OmissionsStatus, rec.ReceiptDigest, *outFile, rec.Predicate.Trust.TrustModel); err != nil {
			return reportWriteFailure(diag, err)
		}
		return 0
	}

	if _, err := out.Write(raw); err != nil {
		return reportWriteFailure(diag, err)
	}
	return 0
}

func runReceiptVerify(args []string, out, diag io.Writer) int {
	fs := flag.NewFlagSet("receipt verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	file := fs.String("file", "", "portable receipt JSON file")
	candidate := fs.String("candidate", "", "expected full lowercase SHA-1 candidate commit")
	tree := fs.String("tree", "", "expected full lowercase SHA-1 candidate tree")
	line := fs.String("line", "", "expected protected bookmark name")
	expectedOp := fs.String("expected-operation", "", "expected operation (e.g. rollback, bough_land, bough_fold)")
	expectedPlatform := fs.String("expected-platform", "", "expected lowercase os/arch platform label")
	policySHA := fs.String("policy-sha256", "", "expected 64-hex lowercase policy SHA-256")
	expectedState := fs.String("expected-state", "", "expected terminal state (e.g. LANDED, QUALIFIED, APPLIED_NON_PROJECTING)")
	forbidOmitted := fs.Bool("forbid-omitted", false, "fail verification if any checks_omitted or SKIPPED entries exist or omissions are unrecorded")
	exactMembers := fs.Bool("exact-members", false, "fail verification if receipt contains any member not listed via --require-member")
	asJSON := fs.Bool("json", false, "write machine-readable JSON verification result")
	var reqMembers stringListFlag
	fs.Var(&reqMembers, "require-member", "expected surviving member commit SHA (repeatable)")
	var reqToolPins stringListFlag
	fs.Var(&reqToolPins, "require-tool-sha256", "expected tool pin NAME=SHA256 (repeatable)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(out, "Usage: %s\n\nOffline verification of kuku.portable-receipt.v1 (unsigned content-addressed).\n\n", receiptVerifyUsage)
			fs.SetOutput(out)
			fs.PrintDefaults()
			return 0
		}
		return usageRefusal(diag, err.Error(), receiptVerifyUsage)
	}
	if fs.NArg() != 0 || *file == "" {
		return usageRefusal(diag, "receipt verify requires --file", receiptVerifyUsage)
	}
	toolPins, err := parseToolPinFlags(reqToolPins)
	if err != nil {
		return usageRefusal(diag, err.Error(), receiptVerifyUsage)
	}

	raw, err := readPortableReceiptFile(*file, 2<<20)
	if err != nil {
		res := receipt.VerifyResult{
			Schema:  receipt.PortableVerifySchema,
			OK:      false,
			Code:    "PORTABLE_RECEIPT_READ_FAILED",
			Message: err.Error(),
			Scope:   receipt.PortableReceiptFailureScope,
		}
		return writeReceiptVerifyResult(res, *asJSON, out, diag)
	}

	res, err := receipt.VerifyPortableReceipt(raw, receipt.VerifyExpectations{
		ExpectedCandidate:     *candidate,
		ExpectedTree:          *tree,
		ExpectedLine:          *line,
		ExpectedOperation:     *expectedOp,
		ExpectedPlatform:      *expectedPlatform,
		ExpectedPolicySHA256:  *policySHA,
		ExpectedTerminalState: *expectedState,
		RequiredMembers:       reqMembers,
		ExactMembers:          *exactMembers,
		RequiredToolPins:      toolPins,
		ForbidOmitted:         *forbidOmitted,
	})
	_ = err
	return writeReceiptVerifyResult(res, *asJSON, out, diag)
}

func writeReceiptVerifyResult(res receipt.VerifyResult, asJSON bool, out, diag io.Writer) int {
	code := 0
	if !res.OK {
		code = 1
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return reportWriteFailure(diag, err)
		}
		return code
	}
	if res.OK {
		opLabel := res.Operation
		if opLabel == "" {
			opLabel = "unknown"
		}
		extra := ""
		if res.RollbackOf != "" {
			extra = " rollback_of=" + res.RollbackOf
		}
		if _, err := fmt.Fprintf(out, "PORTABLE_RECEIPT_VERIFIED operation=%s%s line=%s candidate=%s tree=%s state=%s checks_run=%d checks_non_green=%d checks_skipped=%d checks_omitted=%d omissions_status=%s trust=%s digest=%s\n",
			opLabel, extra, res.Line, res.Candidate, res.Tree, res.TerminalState, res.ChecksRun, res.ChecksNonGreen, res.ChecksSkipped, res.ChecksOmitted, res.OmissionsStatus, res.Trust.TrustModel, res.ReceiptDigest); err != nil {
			return reportWriteFailure(diag, err)
		}
		return 0
	}
	fmt.Fprintf(diag, "%s: %s\n", res.Code, res.Message)
	return 1
}

func parseToolPinFlags(values []string) (map[string]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(values))
	for _, raw := range values {
		name, sha, ok := strings.Cut(raw, "=")
		name = strings.TrimSpace(name)
		sha = strings.TrimSpace(sha)
		if !ok || name == "" || sha == "" {
			return nil, fmt.Errorf("--require-tool-sha256 must be NAME=SHA256, got %q", raw)
		}
		if prev, exists := out[name]; exists && prev != sha {
			return nil, fmt.Errorf("--require-tool-sha256 specified conflicting digests for %q", name)
		}
		out[name] = sha
	}
	return out, nil
}

func splitPathDigestRef(spec string) (filePath, expectedSHA string) {
	if i := strings.LastIndexByte(spec, '@'); i > 0 {
		tail := spec[i+1:]
		if len(tail) == 64 && strings.Trim(tail, "0123456789abcdef") == "" {
			return spec[:i], tail
		}
	}
	return spec, ""
}

func validateSafeExportOut(outPath, terminalPath, qualPath string) error {
	base := strings.ToLower(filepath.Base(outPath))
	if strings.HasSuffix(base, ".terminal.json") || strings.HasSuffix(base, ".intent.json") {
		return fmt.Errorf("--out must not overwrite guard receipt files (.terminal.json or .intent.json)")
	}
	absOut, err := filepath.Abs(outPath)
	if err != nil {
		return err
	}
	absOut = filepath.Clean(absOut)
	outInfo, outErr := os.Stat(absOut)

	protected := []string{terminalPath}
	if strings.HasSuffix(terminalPath, ".terminal.json") {
		protected = append(protected, strings.TrimSuffix(terminalPath, ".terminal.json")+".intent.json")
	}
	if qualPath != "" {
		protected = append(protected, qualPath)
	}
	for _, p := range protected {
		if p == "" {
			continue
		}
		if absP, perr := filepath.Abs(p); perr == nil && filepath.Clean(absP) == absOut {
			return fmt.Errorf("--out must not point to input file %s", filepath.Base(p))
		}
		if outErr == nil {
			if pInfo, perr := os.Stat(p); perr == nil && os.SameFile(outInfo, pInfo) {
				return fmt.Errorf("--out resolves to the same file as input %s", filepath.Base(p))
			}
		}
	}
	return nil
}

func writeFileAtomic(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".kuku-portable-receipt-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func readPortableReceiptFile(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return nil, fmt.Errorf("expected regular file of 1..%d bytes", limit)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit || len(data) == 0 {
		return nil, fmt.Errorf("file size outside 1..%d bytes", limit)
	}
	return data, nil
}
