package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/releasesig"
)

const (
	receiptExportSynopsis = "kuku receipt export --terminal FILE[@SHA256] [--qualification FILE] [--state-dir DIR] [--out FILE] [--sign --key FILE --passphrase-stdin] [--json]"
	receiptVerifySynopsis = "kuku receipt verify --file FILE [--candidate SHA] [--tree SHA] [--line NAME] [--expected-operation OP] [--expected-platform OS/ARCH] [--policy-sha256 HEX] [--expected-state STATE] [--require-tool-sha256 NAME=SHA256 ...] [--require-member SHA ...] [--exact-members] [--forbid-omitted] [--pubkey FINGERPRINT_OR_FILE [--signature FILE] [--require-signed]] [--json]"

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
	Signature       string                `json:"signature,omitempty"`
	SignedBy        string                `json:"signed_by,omitempty"`
	SignatureSuite  string                `json:"signature_suite_id,omitempty"`
	SignatureClaim  string                `json:"signature_claim,omitempty"`
	Message         string                `json:"message,omitempty"`
	Fix             string                `json:"fix,omitempty"`
}

func runReceipt(args []string, out, diag io.Writer) int {
	return runReceiptWith(args, out, diag, receiptRuntime{stdin: os.Stdin, entropy: rand.Reader})
}

func runReceiptWith(args []string, out, diag io.Writer, rt receiptRuntime) int {
	every := receiptExportUsage + "; or " + receiptVerifyUsage + "; or " + receiptKeygenUsage + "; or " + receiptSignUsage
	if len(args) == 0 {
		return usageRefusal(diag, "receipt requires a subcommand (export, verify, keygen or sign)", every)
	}
	switch args[0] {
	case "export":
		return runReceiptExport(args[1:], out, diag, rt)
	case "verify":
		return runReceiptVerify(args[1:], out, diag)
	case "keygen":
		return runReceiptKeygen(args[1:], out, diag, rt)
	case "sign":
		return runReceiptSign(args[1:], out, diag, rt)
	default:
		return usageRefusal(diag, "unknown receipt subcommand: "+args[0], every)
	}
}

func runReceiptExport(args []string, out, diag io.Writer, rt receiptRuntime) int {
	fs := flag.NewFlagSet("receipt export", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	terminal := fs.String("terminal", "", "local guard terminal receipt or bough land record (accepts FILE or FILE@SHA256)")
	qualification := fs.String("qualification", "", "optional kuku.check-report.v1, kuku.portable-qualification.v1, or matching BoughCheckRun JSON file")
	stateDir := fs.String("state-dir", "", "optional override for bough anchor state directory containing public-bough-anchor.v1.json")
	outFile := receiptOption(fs, "out", "optional new path for the receipt. With --sign, FILE.sig.json must also be new")
	asJSON := fs.Bool("json", false, "write machine-readable JSON summary when --out is set (otherwise emits receipt JSON)")
	sign := fs.Bool("sign", false, "also write the signature file beside --out (needs --out, --key and --passphrase-stdin)")
	keyPath := receiptOption(fs, "key", "receipt key file for --sign (from kuku receipt keygen)")
	passphraseStdin := fs.Bool("passphrase-stdin", false, "read the receipt key's passphrase as one line from standard input")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(out, "Usage: %s\n\n%s\n%s\n", receiptExportUsage, receiptLocationsNote, receiptSigningNote)
			fs.SetOutput(out)
			fs.PrintDefaults()
			return 0
		}
		return usageRefusal(diag, err.Error(), receiptExportUsage)
	}
	if fs.NArg() != 0 || *terminal == "" {
		return usageRefusal(diag, "receipt export requires --terminal", receiptExportUsage)
	}

	signNamed := false
	fs.Visit(func(f *flag.Flag) {
		signNamed = signNamed || f.Name == "sign" || f.Name == "key" || f.Name == "passphrase-stdin"
	})
	if signNamed && (!*sign || *keyPath == "" || !*passphraseStdin || *outFile == "") {
		return usageRefusal(diag, "a signed export needs --sign, --out, --key and --passphrase-stdin together", receiptExportUsage)
	}

	terminalPath, expectedTerminalSHA := splitPathDigestRef(*terminal)
	refuse := func(code string, err error, fix string) int {
		return reportReceiptExportFailure(out, diag, *asJSON, signNamed, code, err, fix)
	}
	exists := func(err error) int {
		fix := "choose a fresh --out path; export never replaces an existing file"
		if signNamed {
			fix = "choose a fresh --out path with an unused FILE.sig.json beside it"
		}
		return refuse("PORTABLE_RECEIPT_OUT_EXISTS", err, fix)
	}

	// Check all names before asking for a passphrase. Each publication still
	// uses a no-replace link to arbitrate a race after these checks.
	var signer *receiptSigner
	if *outFile != "" {
		if err := validateSafeExportOut(*outFile, terminalPath, *qualification); err != nil {
			return refuse("PORTABLE_RECEIPT_OUT_REFUSED", err, "choose a writable --out path distinct from the input terminal and qualification files")
		}
		paths := []string{*outFile}
		sidecar := *outFile + releasesig.ReceiptSignatureSuffix
		if signNamed {
			for _, input := range []string{terminalPath, *qualification} {
				if input != "" && (sameReceiptPath(input, *keyPath) || sameReceiptPath(input, sidecar)) {
					return receiptExportRefusal(out, diag, *asJSON, "PORTABLE_RECEIPT_SIGN_REFUSED", fmt.Errorf("%w: the key file and the signature file must not be an input file", releasesig.ErrReceiptKey))
				}
			}
			if err := distinctSigningPaths(*keyPath, *outFile, sidecar); err != nil {
				return receiptExportRefusal(out, diag, *asJSON, "PORTABLE_RECEIPT_SIGN_REFUSED", err)
			}
			paths = append(paths, sidecar)
		}
		for _, path := range paths {
			if err := refuseExistingOutput(path); err != nil {
				if isExistingOutput(err) {
					return exists(err)
				}
				return refuse("PORTABLE_RECEIPT_WRITE_FAILED", err, "check the output directory and choose fresh paths")
			}
		}
		if signNamed {
			var err error
			signer, err = openReceiptSigner(*keyPath, rt.stdin, *outFile, sidecar)
			if err != nil {
				return receiptExportRefusal(out, diag, *asJSON, "PORTABLE_RECEIPT_SIGN_REFUSED", err)
			}
		}
	}

	raw, rec, err := receipt.ExportPortableReceiptFromLocal(terminalPath, receipt.ExportOptions{
		QualificationPath:      *qualification,
		StateDir:               *stateDir,
		ExpectedTerminalSHA256: expectedTerminalSHA,
	})
	if err != nil {
		return refuse("PORTABLE_RECEIPT_EXPORT_FAILED", err, "pass an intact local terminal receipt or bough land record with --terminal FILE[@SHA256] (and matching --state-dir for bough records)")
	}

	if *outFile != "" {
		var signature []byte
		if signer != nil {
			if signature, err = signer.sign(raw); err != nil {
				return receiptExportRefusal(out, diag, *asJSON, "PORTABLE_RECEIPT_SIGN_REFUSED", err)
			}
		}
		if err := writeFileNoReplace(*outFile, ".kuku-portable-receipt-", raw, 0o644); err != nil {
			if isExistingOutput(err) {
				return exists(err)
			}
			return refuse("PORTABLE_RECEIPT_WRITE_FAILED", err, "inspect --out and ensure its parent directory is writable and supports hard links")
		}
		if signer != nil {
			if err := writeFileNoReplace(signer.signaturePath, ".kuku-receipt-signature-", signature, 0o644); err != nil {
				return refuse("PORTABLE_RECEIPT_WRITE_FAILED",
					fmt.Errorf("receipt written to %s, signature publication failed at %s: %w", *outFile, signer.signaturePath, err),
					"inspect both paths and verify before use. To sign the saved receipt, use kuku receipt sign with a fresh --signature path")
			}
		}
		if *asJSON {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			summary := receiptExportOutput{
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
			}
			if signer != nil {
				summary.Schema = receiptSignedExportSchema
				summary.Signature, summary.SignedBy, summary.SignatureSuite, summary.SignatureClaim = signer.signaturePath, signer.fingerprint, signer.suite, releasesig.ReceiptSignatureClaim
			}
			if err := enc.Encode(summary); err != nil {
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
		if signer != nil {
			if _, err := fmt.Fprintln(out, signer.signedLine(rec.ReceiptDigest)); err != nil {
				return reportWriteFailure(diag, err)
			}
		}
		return 0
	}

	if _, err := out.Write(raw); err != nil {
		return reportWriteFailure(diag, err)
	}
	return 0
}

// A second trust or destination selector must never override the first.
func receiptOption(fs *flag.FlagSet, name, usage string) *string {
	var value string
	var set bool
	fs.Func(name, usage, func(arg string) error {
		if set {
			return fmt.Errorf("--%s may be given once", name)
		}
		if name == "signature" && arg == "" {
			return errors.New("--signature requires a path")
		}
		set, value = true, arg
		return nil
	})
	return &value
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
	pubSpec := receiptOption(fs, "pubkey", "trusted receipt key (its 64-character fingerprint or its public key file); when given, a valid signature is required")
	signaturePath := receiptOption(fs, "signature", "signature file for --pubkey (default: FILE.sig.json)")
	_ = fs.Bool("require-signed", false, "say that the receipt must be signed; needs --pubkey, which requires it already")
	var reqMembers stringListFlag
	fs.Var(&reqMembers, "require-member", "expected surviving member commit SHA (repeatable)")
	var reqToolPins stringListFlag
	fs.Var(&reqToolPins, "require-tool-sha256", "expected tool pin NAME=SHA256 (repeatable)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(out, "Usage: %s\n\nOffline verification of kuku.portable-receipt.v1 (unsigned content-addressed).\nWith --pubkey the receipt must also carry a valid signature under that key.\n\n%s\n", receiptVerifyUsage, receiptSigningNote)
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

	pubNamed, signatureNamed := false, false
	fs.Visit(func(f *flag.Flag) {
		pubNamed = pubNamed || f.Name == "pubkey"
		signatureNamed = signatureNamed || f.Name == "signature" || f.Name == "require-signed"
	})
	if signatureNamed && !pubNamed {
		return usageRefusal(diag, "a signature can be required only under a key you trust: pass --pubkey FINGERPRINT_OR_FILE", receiptVerifyUsage)
	}
	if pubNamed {
		return runReceiptVerifySigned(*file, *pubSpec, *signaturePath, receipt.VerifyExpectations{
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
		}, *asJSON, out, diag)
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

// existingOutputError reports that an output path already names an entry.
// Its text matches the --init-config refusal of kuku scan.
type existingOutputError struct{ path string }

func (e existingOutputError) Error() string {
	return e.path + " already exists. Choose a fresh path"
}

func isExistingOutput(err error) bool {
	var exists existingOutputError
	return errors.As(err, &exists)
}

// refuseExistingOutput fails early when target already names a file,
// directory or symlink (dangling or not). It is only a fast path: an entry
// created after this check is still refused by writeFileNoReplace.
func refuseExistingOutput(target string) error {
	if _, err := os.Lstat(target); err == nil {
		return existingOutputError{path: target}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// beforeNoReplaceLink, when set by a test, runs after the temporary file is
// complete and closed and immediately before it is linked to the target.
var beforeNoReplaceLink func(target string)

// writeFileNoReplace creates target with exactly data and mode perm, and
// never replaces an existing entry. The bytes are written, chmodded and
// synced in a fresh temporary file in the target's directory, which is then
// hard-linked to the target name. link(2) fails with EEXIST when the name
// exists in any form, atomically, so a file, directory or symlink that
// appears at the target at any moment before the link is left untouched, and
// the target never shows partial bytes. The temporary name is removed on
// every path. The error is an existingOutputError when target exists.
func writeFileNoReplace(target, tempPrefix string, data []byte, perm os.FileMode) error {
	dir, name := filepath.Split(target)
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("%s does not name a file", target)
	}
	if dir == "" {
		dir = "."
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	temp := tempPrefix + hex.EncodeToString(nonce[:]) + ".tmp"
	file, err := root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	written, err := file.Write(data)
	if err == nil && written != len(data) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = file.Chmod(perm)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		if hook := beforeNoReplaceLink; hook != nil {
			hook(target)
		}
		if err = root.Link(temp, name); errors.Is(err, fs.ErrExist) {
			err = existingOutputError{path: target}
		}
	}
	if removeErr := root.Remove(temp); removeErr != nil {
		err = errors.Join(err, fmt.Errorf("remove temporary file %s: %w", filepath.Join(dir, temp), removeErr))
	}
	return err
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
