package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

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
	secondSpec := fs.String("second-key", "", "trusted second key (its 64-character fingerprint or its public key file); when given, both signatures are required")
	tag := fs.String("tag", "", "optional expected release tag")
	asJSON := fs.Bool("json", false, "write machine-readable JSON report")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return writeHelp(out, diag, commandHelp("verify-release"))
		}
		return usageRefusal(diag, err.Error(), "run kuku verify-release --dir DIR --pubkey HEX_OR_FILE [--second-key FINGERPRINT_OR_FILE] [--tag TAG] [--json]")
	}
	if fs.NArg() != 0 || *dir == "" || *pubSpec == "" {
		return usageRefusal(diag, "verify-release requires --dir and --pubkey", "run kuku verify-release --dir DIR --pubkey HEX_OR_FILE [--second-key FINGERPRINT_OR_FILE] [--tag TAG] [--json]")
	}

	bothKeys := false
	fs.Visit(func(f *flag.Flag) { bothKeys = bothKeys || f.Name == "second-key" })
	if bothKeys {
		return runVerifyReleaseBothKeys(out, diag, *dir, *pubSpec, *secondSpec, *tag, *asJSON)
	}
	pub, err := releasesig.ParsePublicKey(*pubSpec)
	if err != nil {
		return writeVerifyReleaseError(out, diag, *asJSON, "RELEASE_SIGNATURE_INVALID", err)
	}
	report, err := releasesig.VerifyReleaseDir(*dir, pub, *tag)
	if err == nil {

		err = releasesig.CheckKeyListListed(*dir, report.ChecksumsSHA256)
	}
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
		if _, err := fmt.Fprintf(out, "RELEASE_VERIFIED tag=%s key_id=%s files=%d checksums_sha256=%s%s scan_bypass_reason=%q\n", report.Tag, report.KeyID, report.FilesVerified, report.ChecksumsSHA256, releaseCommitFields(report.SourceCommit, report.PublicSourceCommit), report.ScanBypassReason); err != nil {
			return reportWriteFailure(diag, err)
		}
		return 0
	}
	if _, err := fmt.Fprintf(out, "RELEASE_VERIFIED tag=%s key_id=%s files=%d checksums_sha256=%s%s\n", report.Tag, report.KeyID, report.FilesVerified, report.ChecksumsSHA256, releaseCommitFields(report.SourceCommit, report.PublicSourceCommit)); err != nil {
		return reportWriteFailure(diag, err)
	}
	return 0
}

func releaseCommitFields(source, public string) string {
	if public == "" {
		return ""
	}
	if source == "" {
		return " public_source_commit=" + public
	}
	return " source_commit=" + source + " public_source_commit=" + public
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

// writeVerifyReleaseBothKeysFailure reports why a two-signature verification
// did not succeed and returns the exit status. A build that has no ML-DSA
// cannot check the second signature: that is status 4, not a verdict on the
// release. Each sentinel's text begins with its code, which is printed once.
func writeVerifyReleaseBothKeysFailure(out, diag io.Writer, asJSON bool, err error) int {
	code, rc := "RELEASE_VERIFY_FAILED", 1
	switch {
	case errors.Is(err, releasesig.ErrHybridUnavailable):
		code, rc = "RELEASE_HYBRID_UNAVAILABLE", 4
	case errors.Is(err, releasesig.ErrInvalidSignature):
		code = "RELEASE_SIGNATURE_INVALID"
	case errors.Is(err, releasesig.ErrArtifactMismatch):
		code = "RELEASE_ARTIFACT_MISMATCH"
	}
	if asJSON {
		_ = json.NewEncoder(out).Encode(verifyReleaseFailure{Schema: releasesig.HybridVerifySchema, OK: false, Code: code, Message: err.Error()})
		return rc
	}
	fmt.Fprintf(diag, "%s: %s\n", code, strings.TrimPrefix(err.Error(), code+": "))
	return rc
}

// runVerifyReleaseBothKeys verifies a release under the first key and the
// second key. It has no path that accepts one signature.
func runVerifyReleaseBothKeys(out, diag io.Writer, dir, pubSpec, secondSpec, tag string, asJSON bool) int {
	fail := func(err error) int { return writeVerifyReleaseBothKeysFailure(out, diag, asJSON, err) }
	pub, err := releasesig.ParsePublicKey(pubSpec)
	if err != nil {
		return fail(err)
	}
	trust, err := releasesig.ParseSecondKey(pub, secondSpec)
	if err != nil {
		return fail(err)
	}
	report, err := releasesig.VerifyReleaseDirHybrid(dir, trust, tag)
	if err != nil {
		return fail(err)
	}
	if asJSON {
		if err := json.NewEncoder(out).Encode(report); err != nil {
			return reportWriteFailure(diag, err)
		}
		return 0
	}
	keyList := "absent"
	if report.KeyListVerified {
		keyList = "verified"
	}
	line := fmt.Sprintf("RELEASE_VERIFIED_BOTH_KEYS tag=%s key_id=%s second_key=%s:%s key_list=%s files=%d checksums_sha256=%s", report.Tag, report.KeyID, report.MLDSAAlgorithm, report.MLDSAFingerprint, keyList, report.FilesVerified, report.ChecksumsSHA256)
	line += releaseCommitFields(report.SourceCommit, report.PublicSourceCommit)
	if report.ScanBypassReason != "" {
		line += fmt.Sprintf(" scan_bypass_reason=%q", report.ScanBypassReason)
	}
	if _, err := fmt.Fprintln(out, line); err != nil {
		return reportWriteFailure(diag, err)
	}
	return 0
}
