package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/releasesig"
)

const (
	receiptKeygenSynopsis = "kuku receipt keygen --suite SUITE --out FILE --passphrase-stdin [--pubkey-out FILE] [--json]"
	receiptSignSynopsis   = "kuku receipt sign --file FILE --key FILE --passphrase-stdin [--signature FILE] [--json]"

	receiptKeygenUsage = "run " + receiptKeygenSynopsis
	receiptSignUsage   = "run " + receiptSignSynopsis

	receiptSignedVerifySchema = "kuku.portable-receipt-verify.v2"
	receiptSignedExportSchema = "kuku.portable-receipt-export.v2"
	receiptSignSchema         = "kuku.portable-receipt-sign.v1"
	receiptKeygenSchema       = "kuku.receipt-keygen.v1"

	// receiptSignedScope documents what a verified signature establishes and
	// what it does not.
	receiptSignedScope = "The holder of the named key vouches for these exact receipt bytes, and the receipt matches its own digest with no known local path pattern. Nothing more is claimed: not that the checks ran honestly, not who the holder is, not the repository state, and no SLSA build level."

	receiptSigningNote = `A receipt signature is a separate file, FILE.sig.json. The receipt is not changed.
It says one thing: the holder of the receipt key vouches for these exact bytes.
It does not show that the checks ran honestly.

The key file is sealed with your passphrase and is never stored without it.
A check runs as you and can copy the sealed file, so the passphrase is what
protects the key. For more separation keep the key on another machine and
sign the exported receipt there with kuku receipt sign.

Choose new output paths. A signed export checks both names before signing
and writes the receipt first. On a failure inspect both paths before use.
Obtain the verification fingerprint through a trusted channel.

The fingerprint of a receipt key is the SHA-256 of its one-line public key
file, the final line feed included: sha256sum prints it.
`
)

// receiptRuntime carries the two inputs of the receipt commands that are not
// arguments: standard input for a passphrase and the source of new key bytes.
type receiptRuntime struct {
	stdin   io.Reader
	entropy io.Reader
}

// receiptSigner is an opened receipt key, ready to sign one receipt.
type receiptSigner struct {
	suite         string
	keys          releasesig.HybridPrivateKeys
	fingerprint   string
	signaturePath string
}

type receiptSignatureReport struct {
	SuiteID      string `json:"suite_id"`
	SignedBy     string `json:"signed_by"`
	Claim        string `json:"claim"`
	SignedSHA256 string `json:"signed_sha256"`
}

type receiptSignedVerifyOutput struct {
	Schema    string                  `json:"schema"`
	OK        bool                    `json:"ok"`
	Code      string                  `json:"code"`
	Message   string                  `json:"message"`
	Signature *receiptSignatureReport `json:"signature,omitempty"`
	Scope     string                  `json:"scope"`
	Receipt   *receipt.VerifyResult   `json:"receipt_result,omitempty"`
}

type receiptSignOutput struct {
	Schema        string `json:"schema"`
	OK            bool   `json:"ok"`
	Code          string `json:"code"`
	Message       string `json:"message,omitempty"`
	Signature     string `json:"signature,omitempty"`
	SuiteID       string `json:"suite_id,omitempty"`
	SignedBy      string `json:"signed_by,omitempty"`
	Claim         string `json:"claim,omitempty"`
	ReceiptDigest string `json:"receipt_digest,omitempty"`
	Fix           string `json:"fix,omitempty"`
}

type receiptKeygenOutput struct {
	Schema               string `json:"schema"`
	OK                   bool   `json:"ok"`
	Code                 string `json:"code"`
	Message              string `json:"message,omitempty"`
	SuiteID              string `json:"suite_id,omitempty"`
	PublicKeyFingerprint string `json:"public_key_fingerprint,omitempty"`
	Key                  string `json:"key,omitempty"`
	PublicKey            string `json:"pubkey,omitempty"`
	Fix                  string `json:"fix,omitempty"`
}

// receiptSigningFailure names a signing or signature failure for a report. A
// build without ML-DSA is not a verdict and has its own exit code.
func receiptSigningFailure(fallback string, err error) (code string, rc int, message string) {
	message = err.Error()
	for _, sentinel := range []error{releasesig.ErrReceiptSignatureUnavailable, releasesig.ErrReceiptSignature, releasesig.ErrReceiptKey} {
		if errors.Is(err, sentinel) {
			message = strings.TrimPrefix(message, sentinel.Error()+": ")
		}
	}
	if errors.Is(err, releasesig.ErrReceiptSignatureUnavailable) {
		return "PORTABLE_RECEIPT_SIGNATURE_UNAVAILABLE", 4, message
	}
	return fallback, 1, message
}

// readPassphraseLine reads one line of standard input as a passphrase,
// without its line end.
func readPassphraseLine(lines *bufio.Reader) ([]byte, error) {
	line, err := lines.ReadBytes('\n')
	if err != nil && (err != io.EOF || len(line) == 0) {
		return nil, fmt.Errorf("%w: standard input holds no passphrase line", releasesig.ErrReceiptKey)
	}
	line = bytes.TrimSuffix(line, []byte("\n"))
	return bytes.TrimSuffix(line, []byte("\r")), nil
}

func passphraseLines(stdin io.Reader) *bufio.Reader {
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	return bufio.NewReader(io.LimitReader(stdin, 8192))
}

// sameReceiptPath reports whether two names are one file, by name or by
// identity on disk.
func sameReceiptPath(a, b string) bool {
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	if errA == nil && errB == nil && filepath.Clean(absA) == filepath.Clean(absB) {
		return true
	}
	infoA, errA := os.Stat(a)
	infoB, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(infoA, infoB)
}

func distinctSigningPaths(keyPath, receiptPath, signaturePath string) error {
	if sameReceiptPath(keyPath, receiptPath) || sameReceiptPath(keyPath, signaturePath) || sameReceiptPath(receiptPath, signaturePath) {
		return fmt.Errorf("%w: the key file, the receipt and the signature file must be three files", releasesig.ErrReceiptKey)
	}
	return nil
}

// openReceiptSigner reads the key file, then one passphrase line, and opens
// the key. Nothing is written before it has succeeded.
func openReceiptSigner(keyPath string, stdin io.Reader, receiptPath, signaturePath string) (*receiptSigner, error) {
	if err := distinctSigningPaths(keyPath, receiptPath, signaturePath); err != nil {
		return nil, err
	}
	raw, err := releasesig.ReadReceiptKeyFile(keyPath)
	if err != nil {
		return nil, err
	}
	passphrase, err := readPassphraseLine(passphraseLines(stdin))
	if err != nil {
		return nil, err
	}
	suite, keys, pub, err := releasesig.OpenReceiptKey(raw, passphrase)
	if err != nil {
		return nil, err
	}
	fingerprint, err := releasesig.ReceiptKeyFingerprint(pub)
	if err != nil {
		return nil, err
	}
	return &receiptSigner{suite: suite, keys: keys, fingerprint: fingerprint, signaturePath: signaturePath}, nil
}

// sign returns the encoded signature file for the exact receipt bytes.
func (s *receiptSigner) sign(receiptRaw []byte) ([]byte, error) {
	signature, err := releasesig.SignReceipt(s.suite, s.keys, receiptRaw)
	if err != nil {
		return nil, err
	}
	return releasesig.EncodeReceiptSignature(signature)
}

func (s *receiptSigner) signedLine(receiptDigest string) string {
	return fmt.Sprintf("PORTABLE_RECEIPT_SIGNED signature=%s signed_by=%s suite=%s claim=%s digest=%s", s.signaturePath, s.fingerprint, s.suite, releasesig.ReceiptSignatureClaim, receiptDigest)
}

// receiptExportRefusal reports a refused signing step of receipt export.
func receiptExportRefusal(out, diag io.Writer, asJSON bool, fallback string, err error) int {
	return reportReceiptExportFailure(out, diag, asJSON, true, fallback, err, "check the input paths, key and signing options before exporting")
}

func reportReceiptExportFailure(out, diag io.Writer, asJSON, signed bool, fallback string, err error, fix string) int {
	code, rc, message := receiptSigningFailure(fallback, err)
	schema := "kuku.portable-receipt-export.v1"
	if signed {
		schema = receiptSignedExportSchema
	}
	if asJSON {
		if e := json.NewEncoder(out).Encode(receiptExportOutput{Schema: schema, OK: false, Code: code, Message: message, Fix: fix}); e != nil {
			return reportWriteFailure(diag, e)
		}
		return rc
	}
	fmt.Fprintf(diag, "%s: %s\nfix: %s\n", code, message, fix)
	return rc
}

func runReceiptSign(args []string, out, diag io.Writer, rt receiptRuntime) int {
	fs := flag.NewFlagSet("receipt sign", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	file := fs.String("file", "", "exported portable receipt JSON file to sign")
	keyPath := receiptOption(fs, "key", "receipt key file (from kuku receipt keygen)")
	passphraseStdin := fs.Bool("passphrase-stdin", false, "read the receipt key's passphrase as one line from standard input")
	signaturePath := receiptOption(fs, "signature", "signature file to write (default: FILE.sig.json)")
	asJSON := fs.Bool("json", false, "write a machine-readable JSON summary")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(out, "Usage: %s\n\n%s\n", receiptSignUsage, receiptSigningNote)
			fs.SetOutput(out)
			fs.PrintDefaults()
			return 0
		}
		return usageRefusal(diag, err.Error(), receiptSignUsage)
	}
	if fs.NArg() != 0 || *file == "" || *keyPath == "" || !*passphraseStdin {
		return usageRefusal(diag, "receipt sign requires --file, --key and --passphrase-stdin", receiptSignUsage)
	}
	target := *signaturePath
	if target == "" {
		target = *file + releasesig.ReceiptSignatureSuffix
	}
	fail := func(fallback string, err error) int {
		code, rc, message := receiptSigningFailure(fallback, err)
		const fix = "check the receipt and signing key, then choose a fresh --signature path"
		if *asJSON {
			_ = json.NewEncoder(out).Encode(receiptSignOutput{Schema: receiptSignSchema, OK: false, Code: code, Message: message, Fix: fix})
			return rc
		}
		fmt.Fprintf(diag, "%s: %s\nfix: %s\n", code, message, fix)
		return rc
	}
	if err := distinctSigningPaths(*keyPath, *file, target); err != nil {
		return fail("PORTABLE_RECEIPT_SIGN_REFUSED", err)
	}
	if err := validateSafeExportOut(target, *file, ""); err != nil {
		return fail("PORTABLE_RECEIPT_OUT_REFUSED", fmt.Errorf("--signature: %s", strings.ReplaceAll(err.Error(), "--out", "output")))
	}
	if err := refuseExistingOutput(target); err != nil {
		if isExistingOutput(err) {
			return fail("PORTABLE_RECEIPT_OUT_EXISTS", err)
		}
		return fail("PORTABLE_RECEIPT_WRITE_FAILED", err)
	}
	signer, err := openReceiptSigner(*keyPath, rt.stdin, *file, target)
	if err != nil {
		return fail("PORTABLE_RECEIPT_SIGN_REFUSED", err)
	}
	raw, err := readPortableReceiptFile(*file, 2<<20)
	if err != nil {
		return fail("PORTABLE_RECEIPT_READ_FAILED", err)
	}

	checked, _ := receipt.VerifyPortableReceipt(raw, receipt.VerifyExpectations{})
	if !checked.OK {
		return fail(checked.Code, errors.New(checked.Message))
	}
	signature, err := signer.sign(raw)
	if err != nil {
		return fail("PORTABLE_RECEIPT_SIGN_REFUSED", err)
	}
	if err := writeFileNoReplace(target, ".kuku-receipt-signature-", signature, 0o644); err != nil {
		if isExistingOutput(err) {
			return fail("PORTABLE_RECEIPT_OUT_EXISTS", err)
		}
		return fail("PORTABLE_RECEIPT_WRITE_FAILED", err)
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(receiptSignOutput{Schema: receiptSignSchema, OK: true, Code: "PORTABLE_RECEIPT_SIGNED", Signature: target, SuiteID: signer.suite, SignedBy: signer.fingerprint, Claim: releasesig.ReceiptSignatureClaim, ReceiptDigest: checked.ReceiptDigest}); err != nil {
			return reportWriteFailure(diag, err)
		}
		return 0
	}
	if _, err := fmt.Fprintln(out, signer.signedLine(checked.ReceiptDigest)); err != nil {
		return reportWriteFailure(diag, err)
	}
	return 0
}

func newReceiptKeyFileError(what, path string, err error) error {
	if isExistingOutput(err) || errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%w: the %s %s exists; an existing file is never replaced", releasesig.ErrReceiptKey, what, filepath.Base(path))
	}
	return fmt.Errorf("%w: write the %s: %v", releasesig.ErrReceiptKey, what, err)
}

func runReceiptKeygen(args []string, out, diag io.Writer, rt receiptRuntime) int {
	fs := flag.NewFlagSet("receipt keygen", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	suite := fs.String("suite", "", "signature suite of the new key; there is no default: "+releasesig.SuiteEd25519MLDSA44V1+", "+releasesig.SuiteEd25519MLDSA65V1+" or "+releasesig.SuiteEd25519MLDSA87V1)
	keyOut := receiptOption(fs, "out", "new receipt key file (mode 0600; an existing file is never replaced)")
	pubOut := receiptOption(fs, "pubkey-out", "new public key file (default: the key file's name plus .pub)")
	passphraseStdin := fs.Bool("passphrase-stdin", false, "read the new passphrase twice from standard input, one line each")
	asJSON := fs.Bool("json", false, "write a machine-readable JSON summary")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(out, "Usage: %s\n\n%s\n", receiptKeygenUsage, receiptSigningNote)
			fs.SetOutput(out)
			fs.PrintDefaults()
			return 0
		}
		return usageRefusal(diag, err.Error(), receiptKeygenUsage)
	}
	if fs.NArg() != 0 || *suite == "" || *keyOut == "" || !*passphraseStdin {
		return usageRefusal(diag, "receipt keygen requires --suite, --out and --passphrase-stdin", receiptKeygenUsage)
	}
	pubPath := *pubOut
	if pubPath == "" {
		pubPath = *keyOut + ".pub"
	}
	fail := func(err error) int {
		code, rc, message := receiptSigningFailure("RECEIPT_KEYGEN_REFUSED", err)
		const fix = "check the suite, passphrase input and two fresh output names"
		if *asJSON {
			_ = json.NewEncoder(out).Encode(receiptKeygenOutput{Schema: receiptKeygenSchema, OK: false, Code: code, Message: message, Fix: fix})
			return rc
		}
		fmt.Fprintf(diag, "%s: %s\nfix: %s\n", code, message, fix)
		return rc
	}
	if sameReceiptPath(*keyOut, pubPath) {
		return fail(fmt.Errorf("%w: the key file and the public key file must be two files", releasesig.ErrReceiptKey))
	}
	for _, dest := range []struct{ kind, path string }{{"key file", *keyOut}, {"public key file", pubPath}} {
		if err := validateSafeExportOut(dest.path, "", ""); err != nil {
			return fail(err)
		}
		if err := refuseExistingOutput(dest.path); err != nil {
			return fail(newReceiptKeyFileError(dest.kind, dest.path, err))
		}
	}
	lines := passphraseLines(rt.stdin)
	first, err := readPassphraseLine(lines)
	if err != nil {
		return fail(err)
	}
	second, err := readPassphraseLine(lines)
	if err != nil || !bytes.Equal(first, second) {
		return fail(fmt.Errorf("%w: standard input must hold the same passphrase twice, one line each", releasesig.ErrReceiptKey))
	}
	if rt.entropy == nil {
		return fail(fmt.Errorf("%w: no source of key bytes", releasesig.ErrReceiptKey))
	}
	keyFile, publicKeyFile, fingerprint, err := releasesig.GenerateReceiptKey(*suite, rt.entropy, first)
	if err != nil {
		return fail(err)
	}

	if err := writeFileNoReplace(pubPath, ".kuku-public-", publicKeyFile, 0o644); err != nil {
		return fail(newReceiptKeyFileError("public key file", pubPath, err))
	}
	if err := writeFileNoReplace(*keyOut, ".kuku-private-", keyFile, 0o600); err != nil {

		return fail(fmt.Errorf("%w (public key published at %s, inspect both paths)", newReceiptKeyFileError("key file", *keyOut, err), pubPath))
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(receiptKeygenOutput{Schema: receiptKeygenSchema, OK: true, Code: "RECEIPT_KEY_CREATED", SuiteID: *suite, PublicKeyFingerprint: fingerprint, Key: *keyOut, PublicKey: pubPath}); err != nil {
			return reportWriteFailure(diag, err)
		}
		return 0
	}
	if _, err := fmt.Fprintf(out, "RECEIPT_KEY_CREATED suite=%s fingerprint=%s key=%s pubkey=%s\n", *suite, fingerprint, *keyOut, pubPath); err != nil {
		return reportWriteFailure(diag, err)
	}
	return 0
}

// runReceiptVerifySigned verifies a receipt and its signature under the key
// the reader trusts. It has no path that accepts an unsigned receipt.
func runReceiptVerifySigned(file, pubSpec, signaturePath string, expect receipt.VerifyExpectations, asJSON bool, out, diag io.Writer) int {
	fail := func(fallback string, err error, checked *receipt.VerifyResult) int {
		code, rc, message := receiptSigningFailure(fallback, err)
		if asJSON {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			_ = enc.Encode(receiptSignedVerifyOutput{Schema: receiptSignedVerifySchema, OK: false, Code: code, Message: message, Scope: receipt.PortableReceiptFailureScope, Receipt: checked})
			return rc
		}
		fmt.Fprintf(diag, "%s: %s\n", code, message)
		return rc
	}
	trusted, err := releasesig.ParseReceiptTrust(pubSpec)
	if err != nil {
		return fail("PORTABLE_RECEIPT_SIGNATURE_INVALID", err, nil)
	}
	raw, err := readPortableReceiptFile(file, 2<<20)
	if err != nil {
		return fail("PORTABLE_RECEIPT_READ_FAILED", err, nil)
	}
	checked, _ := receipt.VerifyPortableReceipt(raw, expect)
	if !checked.OK {
		return fail(checked.Code, errors.New(checked.Message), &checked)
	}

	if signaturePath == "" {
		signaturePath = file + releasesig.ReceiptSignatureSuffix
	}
	signatureRaw, err := readPortableReceiptFile(signaturePath, 64<<10)
	if err != nil {
		return fail("PORTABLE_RECEIPT_SIGNATURE_MISSING", fmt.Errorf("no readable signature file %s, and a trusted key was given: %v", filepath.Base(signaturePath), err), nil)
	}
	signature, err := releasesig.DecodeReceiptSignature(signatureRaw)
	if err != nil {
		return fail("PORTABLE_RECEIPT_SIGNATURE_INVALID", err, nil)
	}
	if err := releasesig.VerifyReceiptSignature(signature, trusted, raw); err != nil {
		return fail("PORTABLE_RECEIPT_SIGNATURE_INVALID", err, nil)
	}
	report := receiptSignatureReport{SuiteID: signature.SuiteID, SignedBy: trusted, Claim: signature.Claim, SignedSHA256: signature.SignedSHA256}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(receiptSignedVerifyOutput{Schema: receiptSignedVerifySchema, OK: true, Code: "PORTABLE_RECEIPT_VERIFIED_SIGNED", Message: "receipt is intact and its signature verifies under the trusted key; check outcomes are reported, not judged", Signature: &report, Scope: receiptSignedScope, Receipt: &checked}); err != nil {
			return reportWriteFailure(diag, err)
		}
		return 0
	}
	opLabel := checked.Operation
	if opLabel == "" {
		opLabel = "unknown"
	}
	extra := ""
	if checked.RollbackOf != "" {
		extra = " rollback_of=" + checked.RollbackOf
	}
	if _, err := fmt.Fprintf(out, "PORTABLE_RECEIPT_VERIFIED_SIGNED operation=%s%s line=%s candidate=%s tree=%s state=%s checks_run=%d checks_non_green=%d checks_skipped=%d checks_omitted=%d omissions_status=%s signed_by=%s suite=%s claim=%s digest=%s\n",
		opLabel, extra, checked.Line, checked.Candidate, checked.Tree, checked.TerminalState, checked.ChecksRun, checked.ChecksNonGreen, checked.ChecksSkipped, checked.ChecksOmitted, checked.OmissionsStatus, report.SignedBy, report.SuiteID, report.Claim, checked.ReceiptDigest); err != nil {
		return reportWriteFailure(diag, err)
	}
	return 0
}
