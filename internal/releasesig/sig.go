// Package releasesig signs and verifies Kukunochi release SHA256SUMS envelopes
// using Ed25519 signatures over domain-separated canonical payloads.
package releasesig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	// Schema identifies the canonical release signature envelope.
	Schema = "kuku.release-signature.v1"
	// FormatVersion is the explicit schema format revision for crypto agility.
	FormatVersion = 1
	// SuiteEd25519V1 identifies the baseline Ed25519 signing suite.
	// The Ed25519 and ML-DSA suites sign a file of their own (hybrid.go);
	// secondary_signatures stays reserved and empty in this envelope.
	SuiteEd25519V1 = "kuku.sig-suite.ed25519.v1"
	// Algorithm names the primary signature algorithm for SuiteEd25519V1.
	Algorithm = "ed25519"
	// ChecksumsFile is the signed release digest table filename.
	ChecksumsFile = "SHA256SUMS"
	// SignatureFile is the detached signature envelope filename.
	SignatureFile = "SHA256SUMS.sig.json"

	domainPrefix    = "kuku.release-signature.v1\n"
	maxEnvelopeSize = 64 << 10
	maxSumsSize     = 16 << 20
	maxKeyFileSize  = 4096
	maxArtifactSize = 1 << 30
)

var (
	// ErrInvalidSignature reports a malformed, mismatched, or unverified release signature.
	ErrInvalidSignature = errors.New("RELEASE_SIGNATURE_INVALID")
	// ErrArtifactMismatch reports missing, tampered, or unsafe release files.
	ErrArtifactMismatch = errors.New("RELEASE_ARTIFACT_MISMATCH")
)

// SecondarySignature is a reserved field of this envelope. No suite fills it:
// the second signature of a release is a file of its own (hybrid.go).
type SecondarySignature struct {
	Algorithm    string `json:"algorithm"`
	KeyID        string `json:"key_id"`
	PublicKeyHex string `json:"public_key_hex"`
	SignatureHex string `json:"signature_hex"`
}

// SignOptions carries optional verified release metadata bound into the signature.
type SignOptions struct {
	ScanBypassReason string
}

// Signature is the detached crypto-agile release signature envelope written to SHA256SUMS.sig.json.
type Signature struct {
	Schema              string               `json:"schema"`
	FormatVersion       int                  `json:"format_version"`
	SuiteID             string               `json:"suite_id"`
	Algorithm           string               `json:"algorithm"`
	Tag                 string               `json:"tag"`
	SourceCommit        string               `json:"source_commit,omitempty"`
	ChecksumsFile       string               `json:"checksums_file"`
	ChecksumsSHA256     string               `json:"checksums_sha256"`
	ScanBypassReason    string               `json:"scan_bypass_reason,omitempty"`
	KeyID               string               `json:"key_id"`
	PublicKeyHex        string               `json:"public_key_hex"`
	SignatureHex        string               `json:"signature_hex"`
	SecondarySignatures []SecondarySignature `json:"secondary_signatures,omitempty"`
}

// VerifyReport summarizes a complete offline release verification pass.
type VerifyReport struct {
	Schema             string `json:"schema"`
	OK                 bool   `json:"ok"`
	FormatVersion      int    `json:"format_version"`
	SuiteID            string `json:"suite_id"`
	Tag                string `json:"tag"`
	SourceCommit       string `json:"source_commit,omitempty"`
	PublicSourceCommit string `json:"public_source_commit,omitempty"`
	ScanBypassReason   string `json:"scan_bypass_reason,omitempty"`
	KeyID              string `json:"key_id"`
	PublicKeyHex       string `json:"public_key_hex"`
	ChecksumsSHA256    string `json:"checksums_sha256"`
	FilesVerified      int    `json:"files_verified"`
}

// KeyID returns the deterministic 16-hex-character key fingerprint for pub.
func KeyID(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("%w: Ed25519 public key must be 32 bytes", ErrInvalidSignature)
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8]), nil
}

// CanonicalSigningPayload builds the unambiguous domain-separated message signed by the suite.
func CanonicalSigningPayload(formatVersion int, suiteID, tag, sourceCommit, checksumsSHA256, keyID, publicKeyHex string) []byte {
	return CanonicalSigningPayloadWithOptions(formatVersion, suiteID, tag, sourceCommit, checksumsSHA256, keyID, publicKeyHex, "")
}

// CanonicalSigningPayloadWithOptions builds the unambiguous domain-separated message
// signed by the suite, binding optional explicit scan-bypass metadata when present.
func CanonicalSigningPayloadWithOptions(formatVersion int, suiteID, tag, sourceCommit, checksumsSHA256, keyID, publicKeyHex, scanBypassReason string) []byte {
	var b strings.Builder
	b.WriteString(domainPrefix)
	fmt.Fprintf(&b, "format_version=%d\n", formatVersion)
	b.WriteString("suite_id=")
	b.WriteString(suiteID)
	b.WriteByte('\n')
	b.WriteString("tag=")
	b.WriteString(tag)
	b.WriteByte('\n')
	b.WriteString("source_commit=")
	b.WriteString(sourceCommit)
	b.WriteByte('\n')
	b.WriteString("checksums_file=")
	b.WriteString(ChecksumsFile)
	b.WriteByte('\n')
	b.WriteString("checksums_sha256=")
	b.WriteString(checksumsSHA256)
	b.WriteByte('\n')
	if scanBypassReason != "" {
		b.WriteString("scan_bypass_reason=")
		b.WriteString(scanBypassReason)
		b.WriteByte('\n')
	}
	b.WriteString("key_id=")
	b.WriteString(keyID)
	b.WriteByte('\n')
	b.WriteString("public_key_hex=")
	b.WriteString(publicKeyHex)
	b.WriteByte('\n')
	return []byte(b.String())
}

// Sign signs exact SHA256SUMS bytes with priv and produces a canonical Signature envelope.
func Sign(priv ed25519.PrivateKey, tag, sourceCommit string, checksumsRaw []byte) (Signature, error) {
	return SignWithOptions(priv, tag, sourceCommit, checksumsRaw, SignOptions{})
}

// SignWithOptions signs exact SHA256SUMS bytes with priv and binds optional signed metadata.
func SignWithOptions(priv ed25519.PrivateKey, tag, sourceCommit string, checksumsRaw []byte, opts SignOptions) (Signature, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Signature{}, fmt.Errorf("%w: Ed25519 private key must be 64 bytes", ErrInvalidSignature)
	}
	if !validTag(tag) {
		return Signature{}, fmt.Errorf("%w: release tag is empty or contains invalid characters", ErrInvalidSignature)
	}
	if sourceCommit != "" && !validLowerHex(sourceCommit, 40) {
		return Signature{}, fmt.Errorf("%w: source_commit must be 40 lowercase hex characters", ErrInvalidSignature)
	}
	if opts.ScanBypassReason != "" && !validScanBypassReason(opts.ScanBypassReason) {
		return Signature{}, fmt.Errorf("%w: scan_bypass_reason must be bounded single-line UTF-8 text", ErrInvalidSignature)
	}
	if len(checksumsRaw) == 0 || len(checksumsRaw) > maxSumsSize {
		return Signature{}, fmt.Errorf("%w: SHA256SUMS is empty or exceeds bound", ErrArtifactMismatch)
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return Signature{}, fmt.Errorf("%w: unable to derive Ed25519 public key", ErrInvalidSignature)
	}
	kid, err := KeyID(pub)
	if err != nil {
		return Signature{}, err
	}
	pubHex := hex.EncodeToString(pub)
	sum := sha256.Sum256(checksumsRaw)
	sumsHex := hex.EncodeToString(sum[:])
	payload := CanonicalSigningPayloadWithOptions(FormatVersion, SuiteEd25519V1, tag, sourceCommit, sumsHex, kid, pubHex, opts.ScanBypassReason)
	rawSig := ed25519.Sign(priv, payload)
	return Signature{
		Schema:           Schema,
		FormatVersion:    FormatVersion,
		SuiteID:          SuiteEd25519V1,
		Algorithm:        Algorithm,
		Tag:              tag,
		SourceCommit:     sourceCommit,
		ChecksumsFile:    ChecksumsFile,
		ChecksumsSHA256:  sumsHex,
		ScanBypassReason: opts.ScanBypassReason,
		KeyID:            kid,
		PublicKeyHex:     pubHex,
		SignatureHex:     hex.EncodeToString(rawSig),
	}, nil
}

// Encode serializes sig as deterministic indented JSON with trailing newline.
func Encode(sig Signature) ([]byte, error) {
	if err := validateShape(sig); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(sig, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// Decode strictly parses a SHA256SUMS.sig.json envelope.
func Decode(raw []byte) (Signature, error) {
	if len(raw) == 0 || len(raw) > maxEnvelopeSize {
		return Signature{}, fmt.Errorf("%w: signature envelope is empty or exceeds bound", ErrInvalidSignature)
	}
	var sig Signature
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sig); err != nil {
		return Signature{}, fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return Signature{}, fmt.Errorf("%w: trailing data after signature envelope", ErrInvalidSignature)
	}
	if err := validateShape(sig); err != nil {
		return Signature{}, err
	}
	return sig, nil
}

// Verify checks sig cryptographically against expectedPub, optional expectedTag, and checksumsRaw.
func Verify(sig Signature, expectedPub ed25519.PublicKey, expectedTag string, checksumsRaw []byte) error {
	if err := validateShape(sig); err != nil {
		return err
	}
	if len(expectedPub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: expected Ed25519 public key must be 32 bytes", ErrInvalidSignature)
	}
	wantPubHex := hex.EncodeToString(expectedPub)
	if sig.PublicKeyHex != wantPubHex {
		return fmt.Errorf("%w: signature public key does not match trusted key", ErrInvalidSignature)
	}
	wantKID, err := KeyID(expectedPub)
	if err != nil {
		return err
	}
	if sig.KeyID != wantKID {
		return fmt.Errorf("%w: signature key_id does not match public key", ErrInvalidSignature)
	}
	if expectedTag != "" && sig.Tag != expectedTag {
		return fmt.Errorf("%w: signature tag %q differs from expected %q", ErrInvalidSignature, sig.Tag, expectedTag)
	}
	sum := sha256.Sum256(checksumsRaw)
	gotSumsHex := hex.EncodeToString(sum[:])
	if sig.ChecksumsSHA256 != gotSumsHex {
		return fmt.Errorf("%w: SHA256SUMS digest differs from signed envelope", ErrInvalidSignature)
	}
	rawSig, err := hex.DecodeString(sig.SignatureHex)
	if err != nil || len(rawSig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: signature hex is invalid", ErrInvalidSignature)
	}
	payload := CanonicalSigningPayloadWithOptions(sig.FormatVersion, sig.SuiteID, sig.Tag, sig.SourceCommit, sig.ChecksumsSHA256, sig.KeyID, sig.PublicKeyHex, sig.ScanBypassReason)
	if !ed25519.Verify(expectedPub, payload, rawSig) {
		return fmt.Errorf("%w: Ed25519 verification failed", ErrInvalidSignature)
	}
	return nil
}

// ParsePublicKey parses either a 64-char lowercase hex Ed25519 public key directly
// or a file containing one (with surrounding whitespace ignored).
func ParsePublicKey(hexOrPath string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(hexOrPath)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: public key is empty", ErrInvalidSignature)
	}
	if validLowerHex(trimmed, 64) {
		raw, err := hex.DecodeString(trimmed)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: invalid Ed25519 public key hex", ErrInvalidSignature)
		}
		return ed25519.PublicKey(raw), nil
	}
	raw, err := readBoundedRegularFile(trimmed, maxKeyFileSize)
	if err != nil {
		return nil, fmt.Errorf("%w: read public key file: %v", ErrInvalidSignature, err)
	}
	text := strings.TrimSpace(string(raw))
	if !validLowerHex(text, 64) {
		return nil, fmt.Errorf("%w: public key file must contain 64 lowercase hex characters", ErrInvalidSignature)
	}
	decoded, err := hex.DecodeString(text)
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: invalid Ed25519 public key bytes", ErrInvalidSignature)
	}
	return ed25519.PublicKey(decoded), nil
}

// ParsePrivateKeySeed reads an Ed25519 private key file (32-byte seed as 64 hex chars
// or 64-byte full key as 128 hex chars) and refuses group/world-readable modes.
func ParsePrivateKeySeed(path string) (ed25519.PrivateKey, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: stat private key: %v", ErrInvalidSignature, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: private key must be a regular file", ErrInvalidSignature)
	}
	if info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("%w: private key file must not be group- or world-accessible (chmod 0600)", ErrInvalidSignature)
	}
	raw, err := readBoundedRegularFile(path, maxKeyFileSize)
	if err != nil {
		return nil, fmt.Errorf("%w: read private key: %v", ErrInvalidSignature, err)
	}
	text := strings.TrimSpace(string(raw))
	switch len(text) {
	case 64:
		if !validLowerHex(text, 64) {
			return nil, fmt.Errorf("%w: private key seed must be lowercase hex", ErrInvalidSignature)
		}
		seed, err := hex.DecodeString(text)
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("%w: invalid Ed25519 seed", ErrInvalidSignature)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	case 128:
		if !validLowerHex(text, 128) {
			return nil, fmt.Errorf("%w: private key must be lowercase hex", ErrInvalidSignature)
		}
		key, err := hex.DecodeString(text)
		if err != nil || len(key) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("%w: invalid Ed25519 private key", ErrInvalidSignature)
		}
		return ed25519.PrivateKey(key), nil
	default:
		return nil, fmt.Errorf("%w: private key file must contain 64 (seed) or 128 (full key) lowercase hex chars", ErrInvalidSignature)
	}
}

// ParseChecksums parses a canonical SHA256SUMS file into a sorted path->sha256 map.
func ParseChecksums(raw []byte) (map[string]string, []string, error) {
	if len(raw) == 0 || len(raw) > maxSumsSize {
		return nil, nil, fmt.Errorf("%w: SHA256SUMS is empty or exceeds bound", ErrArtifactMismatch)
	}
	lines := strings.Split(string(raw), "\n")
	if len(lines) == 0 || lines[len(lines)-1] != "" {
		return nil, nil, fmt.Errorf("%w: SHA256SUMS must end with a newline", ErrArtifactMismatch)
	}
	lines = lines[:len(lines)-1]
	if len(lines) == 0 {
		return nil, nil, fmt.Errorf("%w: SHA256SUMS contains no entries", ErrArtifactMismatch)
	}
	entries := make(map[string]string, len(lines))
	order := make([]string, 0, len(lines))
	for _, line := range lines {
		digest, rel, ok := strings.Cut(line, "  ")
		if !ok || !validLowerHex(digest, 64) || !validRelativeArtifact(rel) {
			return nil, nil, fmt.Errorf("%w: malformed SHA256SUMS entry %q", ErrArtifactMismatch, line)
		}
		if _, dup := entries[rel]; dup {
			return nil, nil, fmt.Errorf("%w: duplicate SHA256SUMS entry %q", ErrArtifactMismatch, rel)
		}
		entries[rel] = digest
		order = append(order, rel)
	}
	sort.Strings(order)
	return entries, order, nil
}

// VerifyReleaseDir verifies SHA256SUMS.sig.json against pub, verifies every
// listed artifact digest inside dir, and cross-checks BUILDINFO.json source commit when present.
func VerifyReleaseDir(dir string, pub ed25519.PublicKey, expectedTag string) (VerifyReport, error) {
	sumsRaw, err := readChecksums(dir)
	if err != nil {
		return VerifyReport{}, err
	}
	sigRaw, err := readBoundedRegularFile(filepath.Join(dir, SignatureFile), maxEnvelopeSize)
	if err != nil {
		return VerifyReport{}, fmt.Errorf("%w: read %s: %v", ErrInvalidSignature, SignatureFile, err)
	}
	sig, err := Decode(sigRaw)
	if err != nil {
		return VerifyReport{}, err
	}
	return verifyPayload(dir, sig, pub, expectedTag, sumsRaw)
}

// VerifyReleasePayload checks an in-memory signature against the current
// directory before the publisher writes the detached envelope. The reader
// and the publisher use exactly the same artifact and BUILDINFO checks.
func VerifyReleasePayload(dir string, sig Signature, pub ed25519.PublicKey, expectedTag string) (VerifyReport, error) {
	sumsRaw, err := readChecksums(dir)
	if err != nil {
		return VerifyReport{}, err
	}
	return verifyPayload(dir, sig, pub, expectedTag, sumsRaw)
}

func readChecksums(dir string) ([]byte, error) {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("%w: release directory is unreadable or not a directory", ErrArtifactMismatch)
	}
	sumsRaw, err := readBoundedRegularFile(filepath.Join(dir, ChecksumsFile), maxSumsSize)
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %v", ErrArtifactMismatch, ChecksumsFile, err)
	}
	return sumsRaw, nil
}

func verifyPayload(dir string, sig Signature, pub ed25519.PublicKey, expectedTag string, sumsRaw []byte) (VerifyReport, error) {
	if err := Verify(sig, pub, expectedTag, sumsRaw); err != nil {
		return VerifyReport{}, err
	}
	entries, order, err := ParseChecksums(sumsRaw)
	if err != nil {
		return VerifyReport{}, err
	}
	for _, rel := range order {
		target := filepath.Join(dir, filepath.FromSlash(rel))
		if err := verifyNoSymlinkPath(dir, rel); err != nil {
			return VerifyReport{}, err
		}
		got, err := fileSHA256(target)
		if err != nil {
			return VerifyReport{}, fmt.Errorf("%w: %s: %v", ErrArtifactMismatch, rel, err)
		}
		if got != entries[rel] {
			return VerifyReport{}, fmt.Errorf("%w: digest mismatch for %s", ErrArtifactMismatch, rel)
		}
	}
	var publicSourceCommit string
	if buildInfoDigest, hasBuildInfo := entries["BUILDINFO.json"]; hasBuildInfo {
		rawBI, err := readBoundedRegularFile(filepath.Join(dir, "BUILDINFO.json"), maxSumsSize)
		if err != nil {
			return VerifyReport{}, fmt.Errorf("%w: read BUILDINFO.json: %v", ErrArtifactMismatch, err)
		}
		buildInfoSum := sha256.Sum256(rawBI)
		if hex.EncodeToString(buildInfoSum[:]) != buildInfoDigest {
			return VerifyReport{}, fmt.Errorf("%w: digest mismatch for BUILDINFO.json", ErrArtifactMismatch)
		}
		var bi struct {
			SourceCommit        string          `json:"source_commit"`
			SourceOnlyGitCommit json.RawMessage `json:"source_only_git_commit"`
		}
		if err := json.Unmarshal(rawBI, &bi); err != nil {
			return VerifyReport{}, fmt.Errorf("%w: decode BUILDINFO.json: %v", ErrArtifactMismatch, err)
		}
		if len(bi.SourceOnlyGitCommit) != 0 {
			if json.Unmarshal(bi.SourceOnlyGitCommit, &publicSourceCommit) != nil || !validLowerHex(publicSourceCommit, 40) {
				return VerifyReport{}, fmt.Errorf("%w: invalid BUILDINFO.json public source commit", ErrArtifactMismatch)
			}
		}
		if sig.SourceCommit != "" && (bi.SourceCommit != "" || publicSourceCommit != "") &&
			bi.SourceCommit != sig.SourceCommit && publicSourceCommit != sig.SourceCommit {
			return VerifyReport{}, fmt.Errorf("%w: BUILDINFO.json commit differs from signed source_commit", ErrArtifactMismatch)
		}
	}
	return VerifyReport{
		Schema:             "kuku.verify-release.v1",
		OK:                 true,
		FormatVersion:      sig.FormatVersion,
		SuiteID:            sig.SuiteID,
		Tag:                sig.Tag,
		SourceCommit:       sig.SourceCommit,
		PublicSourceCommit: publicSourceCommit,
		ScanBypassReason:   sig.ScanBypassReason,
		KeyID:              sig.KeyID,
		PublicKeyHex:       sig.PublicKeyHex,
		ChecksumsSHA256:    sig.ChecksumsSHA256,
		FilesVerified:      len(order),
	}, nil
}

func validateShape(sig Signature) error {
	if sig.Schema != Schema {
		return fmt.Errorf("%w: unexpected schema %q", ErrInvalidSignature, sig.Schema)
	}
	if sig.FormatVersion != FormatVersion {
		return fmt.Errorf("%w: unsupported format_version %d", ErrInvalidSignature, sig.FormatVersion)
	}
	if sig.SuiteID != SuiteEd25519V1 {
		return fmt.Errorf("%w: unsupported suite_id %q", ErrInvalidSignature, sig.SuiteID)
	}
	if sig.Algorithm != Algorithm {
		return fmt.Errorf("%w: unsupported algorithm %q", ErrInvalidSignature, sig.Algorithm)
	}
	if len(sig.SecondarySignatures) != 0 {
		return fmt.Errorf("%w: suite %s does not accept secondary_signatures", ErrInvalidSignature, sig.SuiteID)
	}
	if !validTag(sig.Tag) {
		return fmt.Errorf("%w: invalid release tag", ErrInvalidSignature)
	}
	if sig.SourceCommit != "" && !validLowerHex(sig.SourceCommit, 40) {
		return fmt.Errorf("%w: invalid source_commit", ErrInvalidSignature)
	}
	if sig.ChecksumsFile != ChecksumsFile {
		return fmt.Errorf("%w: unexpected checksums_file %q", ErrInvalidSignature, sig.ChecksumsFile)
	}
	if !validLowerHex(sig.ChecksumsSHA256, 64) {
		return fmt.Errorf("%w: invalid checksums_sha256", ErrInvalidSignature)
	}
	if sig.ScanBypassReason != "" && !validScanBypassReason(sig.ScanBypassReason) {
		return fmt.Errorf("%w: invalid scan_bypass_reason", ErrInvalidSignature)
	}
	if !validLowerHex(sig.KeyID, 16) {
		return fmt.Errorf("%w: invalid key_id", ErrInvalidSignature)
	}
	if !validLowerHex(sig.PublicKeyHex, 64) {
		return fmt.Errorf("%w: invalid public_key_hex", ErrInvalidSignature)
	}
	if !validLowerHex(sig.SignatureHex, 128) {
		return fmt.Errorf("%w: invalid signature_hex", ErrInvalidSignature)
	}
	return nil
}

func validScanBypassReason(reason string) bool {
	if len(reason) == 0 || len(reason) > 512 || strings.TrimSpace(reason) != reason || !utf8.ValidString(reason) {
		return false
	}
	for i := 0; i < len(reason); i++ {
		if reason[i] < 0x20 || reason[i] == 0x7f {
			return false
		}
	}
	return true
}

func validTag(tag string) bool {
	if tag == "" || len(tag) > 128 || !utf8.ValidString(tag) {
		return false
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		if c <= 0x20 || c == 0x7f || c == '/' || c == '\\' {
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

func validRelativeArtifact(rel string) bool {
	if rel == "" || len(rel) > 4096 || !utf8.ValidString(rel) || strings.ContainsRune(rel, 0) {
		return false
	}
	if strings.HasPrefix(rel, "/") || strings.Contains(rel, "\\") {
		return false
	}
	cleaned := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
	if cleaned != rel || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return false
	}
	return true
}

func verifyNoSymlinkPath(root, rel string) error {
	parts := strings.Split(rel, "/")
	cur := root
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return fmt.Errorf("%w: %s: %v", ErrArtifactMismatch, rel, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink rejected in release path %s", ErrArtifactMismatch, rel)
		}
		if i < len(parts)-1 && !info.IsDir() {
			return fmt.Errorf("%w: non-directory parent in release path %s", ErrArtifactMismatch, rel)
		}
		if i == len(parts)-1 && !info.Mode().IsRegular() {
			return fmt.Errorf("%w: release artifact %s is not a regular file", ErrArtifactMismatch, rel)
		}
	}
	return nil
}

func readBoundedRegularFile(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if info.Size() > max {
		return nil, errors.New("file exceeds size bound")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, errors.New("file grew beyond size bound")
	}
	return raw, nil
}

func fileSHA256(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	if info.Size() > maxArtifactSize {
		return "", errors.New("artifact exceeds size bound")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxArtifactSize+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
