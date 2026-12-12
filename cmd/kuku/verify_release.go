package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/prismyard/kukunochi/internal/releasesig"
)

type verifyReleaseFailure struct {
	Schema  string `json:"schema"`
	OK      bool   `json:"ok"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func runVerifyRelease(args []string, out, diag io.Writer) int {
	fs := flag.NewFlagSet("verify-release", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("dir", "", "release directory containing SHA256SUMS and SHA256SUMS.sig.json")
	pubSpec := fs.String("pubkey", "", "trusted Ed25519 public key (64 lowercase hex chars or file path)")
	tag := fs.String("tag", "", "optional expected release tag")
	asJSON := fs.Bool("json", false, "write machine-readable JSON report")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return writeHelp(out, diag, commandHelp("verify-release"))
		}
		return usageRefusal(diag, err.Error(), "run kuku verify-release --dir DIR --pubkey HEX_OR_FILE [--tag TAG] [--json]")
	}
	if fs.NArg() != 0 || *dir == "" || *pubSpec == "" {
		return usageRefusal(diag, "verify-release requires --dir and --pubkey", "run kuku verify-release --dir DIR --pubkey HEX_OR_FILE [--tag TAG] [--json]")
	}
	pub, err := releasesig.ParsePublicKey(*pubSpec)
	if err != nil {
		return writeVerifyReleaseError(out, diag, *asJSON, "RELEASE_SIGNATURE_INVALID", err)
	}
	report, err := releasesig.VerifyReleaseDir(*dir, pub, *tag)
	if err != nil {
		code := "RELEASE_VERIFY_FAILED"
		if errors.Is(err, releasesig.ErrInvalidSignature) {
			code = "RELEASE_SIGNATURE_INVALID"
		} else if errors.Is(err, releasesig.ErrArtifactMismatch) {
			code = "RELEASE_ARTIFACT_MISMATCH"
		}
		return writeVerifyReleaseError(out, diag, *asJSON, code, err)
	}
	if *asJSON {
		if err := json.NewEncoder(out).Encode(report); err != nil {
			return reportWriteFailure(diag, err)
		}
		return 0
	}
	if report.ScanBypassReason != "" {
		if _, err := fmt.Fprintf(out, "RELEASE_VERIFIED tag=%s key_id=%s files=%d checksums_sha256=%s scan_bypass_reason=%q\n", report.Tag, report.KeyID, report.FilesVerified, report.ChecksumsSHA256, report.ScanBypassReason); err != nil {
			return reportWriteFailure(diag, err)
		}
		return 0
	}
	if _, err := fmt.Fprintf(out, "RELEASE_VERIFIED tag=%s key_id=%s files=%d checksums_sha256=%s\n", report.Tag, report.KeyID, report.FilesVerified, report.ChecksumsSHA256); err != nil {
		return reportWriteFailure(diag, err)
	}
	return 0
}

func writeVerifyReleaseError(out, diag io.Writer, asJSON bool, code string, err error) int {
	if asJSON {
		_ = json.NewEncoder(out).Encode(verifyReleaseFailure{
			Schema:  "kuku.verify-release.v1",
			OK:      false,
			Code:    code,
			Message: err.Error(),
		})
		return 1
	}
	fmt.Fprintf(diag, "%s: %s\n", code, err.Error())
	return 1
}

