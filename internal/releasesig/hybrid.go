package releasesig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// HybridSchema identifies the two-signature release envelope.
	HybridSchema = "kuku.release-hybrid-signature.v1"
	// HybridFormatVersion is the explicit format revision of that envelope.
	HybridFormatVersion = 1
	// SuiteEd25519MLDSA44V1 pairs Ed25519 with ML-DSA-44. A hybrid suite id
	// names its ML-DSA parameter set, and no suite is a default: the signer
	// states the suite.
	SuiteEd25519MLDSA44V1 = "kuku.sig-suite.ed25519-mldsa44.v1"
	// SuiteEd25519MLDSA65V1 pairs Ed25519 with ML-DSA-65.
	SuiteEd25519MLDSA65V1 = "kuku.sig-suite.ed25519-mldsa65.v1"
	// SuiteEd25519MLDSA87V1 pairs Ed25519 with ML-DSA-87.
	SuiteEd25519MLDSA87V1 = "kuku.sig-suite.ed25519-mldsa87.v1"
	// AlgorithmMLDSA44 names the second signature's algorithm under SuiteEd25519MLDSA44V1.
	AlgorithmMLDSA44 = "ml-dsa-44"
	// AlgorithmMLDSA65 names the second signature's algorithm under SuiteEd25519MLDSA65V1.
	AlgorithmMLDSA65 = "ml-dsa-65"
	// AlgorithmMLDSA87 names the second signature's algorithm under SuiteEd25519MLDSA87V1.
	AlgorithmMLDSA87 = "ml-dsa-87"
	// HybridSignatureFile is the detached two-signature envelope. It sits beside
	// SHA256SUMS and SHA256SUMS.sig.json, is listed in neither, and leaves both
	// byte for byte as they are. A reader that holds a second trusted key
	// refuses a release without this file: its absence is never a fallback to
	// one signature.
	HybridSignatureFile = "SHA256SUMS.hybrid.sig.json"

	hybridDomainPrefix    = "kuku.release-hybrid-signature.v1\n"
	hybridMLDSAContext    = "kuku.release-hybrid-signature.v1"
	maxHybridEnvelopeSize = 64 << 10
)

// ErrHybridUnavailable reports a build that cannot use ML-DSA at all, such as
// one on the FIPS 140-3 module v1.0.0. It is not a verdict on any signature.
var ErrHybridUnavailable = errors.New("RELEASE_HYBRID_UNAVAILABLE")

// HybridPart is one of the two signatures of a hybrid envelope, with the
// public key it was made under.
type HybridPart struct {
	Algorithm    string `json:"algorithm"`
	PublicKeyHex string `json:"public_key_hex"`
	SignatureHex string `json:"signature_hex"`
}

// HybridSignature is the detached two-signature release envelope written to
// SHA256SUMS.hybrid.sig.json. Both parts sign one payload that names both
// public keys, and a reader accepts the envelope only when both verify.
type HybridSignature struct {
	Schema           string     `json:"schema"`
	FormatVersion    int        `json:"format_version"`
	SuiteID          string     `json:"suite_id"`
	Tag              string     `json:"tag"`
	SourceCommit     string     `json:"source_commit,omitempty"`
	ChecksumsFile    string     `json:"checksums_file"`
	ChecksumsSHA256  string     `json:"checksums_sha256"`
	ScanBypassReason string     `json:"scan_bypass_reason,omitempty"`
	Ed25519          HybridPart `json:"ed25519"`
	MLDSA            HybridPart `json:"mldsa"`
}

// HybridPrivateKeys carries the two signing keys of a hybrid suite. The ML-DSA
// key is its 32-byte seed; the suite id alone selects the parameter set.
type HybridPrivateKeys struct {
	Ed25519   ed25519.PrivateKey
	MLDSASeed []byte
}

// HybridPublicKeys carries the two trusted public keys of a hybrid suite. The
// second key is trusted for one named algorithm, and a reader refuses an
// envelope whose suite needs another.
type HybridPublicKeys struct {
	Ed25519        ed25519.PublicKey
	MLDSAAlgorithm string
	MLDSA          []byte
}

type hybridSigners struct {
	first  func(key ed25519.PrivateKey, payload []byte) []byte
	second func(key *mldsa.PrivateKey, payload []byte) ([]byte, error)
}

func hybridStandardSigners() hybridSigners {
	return hybridSigners{
		first: ed25519.Sign,
		second: func(key *mldsa.PrivateKey, payload []byte) ([]byte, error) {
			return key.SignDeterministic(payload, &mldsa.Options{Context: hybridMLDSAContext})
		},
	}
}

func hybridSuite(suiteID string) (mldsa.Parameters, string, bool) {
	switch suiteID {
	case SuiteEd25519MLDSA44V1:
		return mldsa.MLDSA44(), AlgorithmMLDSA44, true
	case SuiteEd25519MLDSA65V1:
		return mldsa.MLDSA65(), AlgorithmMLDSA65, true
	case SuiteEd25519MLDSA87V1:
		return mldsa.MLDSA87(), AlgorithmMLDSA87, true
	}
	return mldsa.Parameters{}, "", false
}

// hybridAvailable reports whether this build can use ML-DSA at all.
func hybridAvailable() bool {
	_, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), make([]byte, mldsa.PrivateKeySize))
	return err == nil
}

// hybridPlainText reports whether s is printable ASCII that no JSON writer
// escapes: no quote, backslash, angle bracket or ampersand. The tag and the
// bypass reason of a hybrid envelope are plain text, so the canonical bytes
// hold no escape and no character another tool could read as a line break.
func hybridPlainText(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' {
			return false
		}
	}
	return true
}

func validHybridTag(tag string) bool {
	return validTag(tag) && hybridPlainText(tag)
}

func validHybridReason(reason string) bool {
	return validScanBypassReason(reason) && hybridPlainText(reason)
}

func hybridAllZero(raw []byte) bool {
	for _, b := range raw {
		if b != 0 {
			return false
		}
	}
	return true
}

// hybridSigningPayload builds the one domain-separated message both parts
// sign. It names both public keys, so neither signature can be paired with
// another key. The caller has validated every field: none holds a newline.
func hybridSigningPayload(sig HybridSignature) []byte {
	var b strings.Builder
	b.WriteString(hybridDomainPrefix)
	fmt.Fprintf(&b, "format_version=%d\n", sig.FormatVersion)
	hybridPayloadLine(&b, "suite_id", sig.SuiteID)
	hybridPayloadLine(&b, "tag", sig.Tag)
	hybridPayloadLine(&b, "source_commit", sig.SourceCommit)
	hybridPayloadLine(&b, "checksums_file", sig.ChecksumsFile)
	hybridPayloadLine(&b, "checksums_sha256", sig.ChecksumsSHA256)
	if sig.ScanBypassReason != "" {
		hybridPayloadLine(&b, "scan_bypass_reason", sig.ScanBypassReason)
	}
	hybridPayloadLine(&b, "ed25519_public_key_hex", sig.Ed25519.PublicKeyHex)
	hybridPayloadLine(&b, "mldsa_public_key_hex", sig.MLDSA.PublicKeyHex)
	return []byte(b.String())
}

func hybridPayloadLine(b *strings.Builder, key, value string) {
	b.WriteString(key)
	b.WriteByte('=')
	b.WriteString(value)
	b.WriteByte('\n')
}

// hybridKeys is the checked key material of one suite.
type hybridKeys struct {
	algorithm string
	edPub     ed25519.PublicKey
	mlPriv    *mldsa.PrivateKey
	mlPub     []byte
}

// hybridDeriveKeys checks the two private keys of the named suite and derives
// their public keys. It refuses keys that cannot be two separate secrets.
func hybridDeriveKeys(suiteID string, keys HybridPrivateKeys) (hybridKeys, error) {
	params, algorithm, ok := hybridSuite(suiteID)
	if !ok {
		return hybridKeys{}, fmt.Errorf("%w: unsupported hybrid suite_id %q", ErrInvalidSignature, suiteID)
	}
	if !hybridAvailable() {
		return hybridKeys{}, fmt.Errorf("%w: this build has no ML-DSA", ErrHybridUnavailable)
	}
	if len(keys.Ed25519) != ed25519.PrivateKeySize {
		return hybridKeys{}, fmt.Errorf("%w: Ed25519 private key must be 64 bytes", ErrInvalidSignature)
	}
	if len(keys.MLDSASeed) != mldsa.PrivateKeySize {
		return hybridKeys{}, fmt.Errorf("%w: ML-DSA seed must be 32 bytes", ErrInvalidSignature)
	}
	edSeed := keys.Ed25519.Seed()
	if !bytes.Equal(ed25519.NewKeyFromSeed(edSeed), keys.Ed25519) {
		return hybridKeys{}, fmt.Errorf("%w: Ed25519 private key does not match its own seed", ErrInvalidSignature)
	}
	if hybridAllZero(edSeed) || hybridAllZero(keys.MLDSASeed) {
		return hybridKeys{}, fmt.Errorf("%w: a seed of all zero bytes is an unfilled buffer, not a key", ErrInvalidSignature)
	}
	if bytes.Equal(edSeed, keys.MLDSASeed) {
		return hybridKeys{}, fmt.Errorf("%w: the Ed25519 seed and the ML-DSA seed are the same bytes; each algorithm needs its own seed", ErrInvalidSignature)
	}
	edPub := append(ed25519.PublicKey{}, keys.Ed25519[ed25519.SeedSize:]...)
	if bytes.Equal(edPub, keys.MLDSASeed) {
		return hybridKeys{}, fmt.Errorf("%w: the ML-DSA seed is the Ed25519 public key, which is not secret", ErrInvalidSignature)
	}
	mlPriv, err := mldsa.NewPrivateKey(params, keys.MLDSASeed)
	if err != nil {
		return hybridKeys{}, fmt.Errorf("%w: ML-DSA private key: %v", ErrInvalidSignature, err)
	}
	return hybridKeys{algorithm: algorithm, edPub: edPub, mlPriv: mlPriv, mlPub: mlPriv.PublicKey().Bytes()}, nil
}

// SignHybrid signs exact SHA256SUMS bytes under both keys of the named suite
// and returns the envelope. There is no default suite. Signing is
// deterministic, so signing the same release again gives the same bytes, and
// the fresh envelope is verified under both keys before it is returned.
func SignHybrid(suiteID string, keys HybridPrivateKeys, tag, sourceCommit string, checksumsRaw []byte, opts SignOptions) (HybridSignature, error) {
	return signHybrid(suiteID, keys, tag, sourceCommit, checksumsRaw, opts, hybridStandardSigners())
}

func signHybrid(suiteID string, keys HybridPrivateKeys, tag, sourceCommit string, checksumsRaw []byte, opts SignOptions, signers hybridSigners) (HybridSignature, error) {
	derived, err := hybridDeriveKeys(suiteID, keys)
	if err != nil {
		return HybridSignature{}, err
	}
	if !validHybridTag(tag) {
		return HybridSignature{}, fmt.Errorf("%w: release tag is empty or is not plain printable ASCII", ErrInvalidSignature)
	}
	if sourceCommit != "" && !validLowerHex(sourceCommit, 40) {
		return HybridSignature{}, fmt.Errorf("%w: source_commit must be 40 lowercase hex characters", ErrInvalidSignature)
	}
	if opts.ScanBypassReason != "" && !validHybridReason(opts.ScanBypassReason) {
		return HybridSignature{}, fmt.Errorf("%w: scan_bypass_reason must be bounded single-line plain printable ASCII", ErrInvalidSignature)
	}
	if len(checksumsRaw) == 0 || len(checksumsRaw) > maxSumsSize {
		return HybridSignature{}, fmt.Errorf("%w: SHA256SUMS is empty or exceeds bound", ErrArtifactMismatch)
	}
	sum := sha256.Sum256(checksumsRaw)
	sig := HybridSignature{
		Schema:           HybridSchema,
		FormatVersion:    HybridFormatVersion,
		SuiteID:          suiteID,
		Tag:              tag,
		SourceCommit:     sourceCommit,
		ChecksumsFile:    ChecksumsFile,
		ChecksumsSHA256:  hex.EncodeToString(sum[:]),
		ScanBypassReason: opts.ScanBypassReason,
		Ed25519:          HybridPart{Algorithm: Algorithm, PublicKeyHex: hex.EncodeToString(derived.edPub)},
		MLDSA:            HybridPart{Algorithm: derived.algorithm, PublicKeyHex: hex.EncodeToString(derived.mlPub)},
	}
	payload := hybridSigningPayload(sig)
	sig.Ed25519.SignatureHex = hex.EncodeToString(signers.first(keys.Ed25519, payload))
	mlSig, err := signers.second(derived.mlPriv, payload)
	if err != nil {
		return HybridSignature{}, fmt.Errorf("%w: ML-DSA signing: %v", ErrInvalidSignature, err)
	}
	sig.MLDSA.SignatureHex = hex.EncodeToString(mlSig)
	trusted := HybridPublicKeys{Ed25519: derived.edPub, MLDSAAlgorithm: derived.algorithm, MLDSA: derived.mlPub}
	if err := VerifyHybrid(sig, trusted, tag, checksumsRaw); err != nil {
		return HybridSignature{}, fmt.Errorf("%w: fresh hybrid signature does not verify: %v", ErrInvalidSignature, err)
	}
	return sig, nil
}

// EncodeHybrid serializes sig as deterministic indented JSON with trailing
// newline. These bytes are the canonical form DecodeHybrid requires. Every
// string in them is plain text, so they hold no escape.
func EncodeHybrid(sig HybridSignature) ([]byte, error) {
	if err := validateHybridShape(sig); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(sig, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// DecodeHybrid strictly parses a SHA256SUMS.hybrid.sig.json envelope. It
// refuses unknown fields, trailing data and any bytes other than the canonical
// form EncodeHybrid writes.
func DecodeHybrid(raw []byte) (HybridSignature, error) {
	if len(raw) == 0 || len(raw) > maxHybridEnvelopeSize {
		return HybridSignature{}, fmt.Errorf("%w: hybrid signature envelope is empty or exceeds bound", ErrInvalidSignature)
	}
	var sig HybridSignature
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sig); err != nil {
		return HybridSignature{}, fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return HybridSignature{}, fmt.Errorf("%w: trailing data after hybrid signature envelope", ErrInvalidSignature)
	}
	canonical, err := EncodeHybrid(sig)
	if err != nil {
		return HybridSignature{}, err
	}
	if !bytes.Equal(canonical, raw) {
		return HybridSignature{}, fmt.Errorf("%w: hybrid signature envelope is not in canonical form", ErrInvalidSignature)
	}
	return sig, nil
}

// VerifyHybrid checks sig against both trusted public keys, the expected tag,
// and checksumsRaw. It needs both keys and the tag, and accepts only when the
// Ed25519 signature and the ML-DSA signature both verify. No path accepts one
// signature alone.
func VerifyHybrid(sig HybridSignature, trusted HybridPublicKeys, expectedTag string, checksumsRaw []byte) error {
	if !hybridAvailable() {
		return fmt.Errorf("%w: this build has no ML-DSA", ErrHybridUnavailable)
	}
	if err := validateHybridShape(sig); err != nil {
		return err
	}
	params, algorithm, ok := hybridSuite(sig.SuiteID)
	if !ok {
		return fmt.Errorf("%w: unsupported hybrid suite_id %q", ErrInvalidSignature, sig.SuiteID)
	}
	if len(trusted.Ed25519) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: hybrid verification needs the trusted Ed25519 public key (32 bytes)", ErrInvalidSignature)
	}
	if trusted.MLDSAAlgorithm != algorithm {
		return fmt.Errorf("%w: the suite needs a trusted %s key, the trusted second key is for %q", ErrInvalidSignature, algorithm, trusted.MLDSAAlgorithm)
	}
	if len(trusted.MLDSA) != params.PublicKeySize() {
		return fmt.Errorf("%w: hybrid verification needs the trusted %s public key (%d bytes)", ErrInvalidSignature, algorithm, params.PublicKeySize())
	}
	if hybridAllZero(trusted.Ed25519) || hybridAllZero(trusted.MLDSA) {
		return fmt.Errorf("%w: a trusted key of all zero bytes is an unfilled buffer, not a key", ErrInvalidSignature)
	}
	if sig.Ed25519.PublicKeyHex != hex.EncodeToString(trusted.Ed25519) {
		return fmt.Errorf("%w: hybrid Ed25519 public key does not match trusted key", ErrInvalidSignature)
	}
	if sig.MLDSA.PublicKeyHex != hex.EncodeToString(trusted.MLDSA) {
		return fmt.Errorf("%w: hybrid ML-DSA public key does not match trusted key", ErrInvalidSignature)
	}
	if expectedTag == "" {
		return fmt.Errorf("%w: hybrid verification needs the expected release tag", ErrInvalidSignature)
	}
	if sig.Tag != expectedTag {
		return fmt.Errorf("%w: signature tag %q differs from expected %q", ErrInvalidSignature, sig.Tag, expectedTag)
	}
	if len(checksumsRaw) == 0 || len(checksumsRaw) > maxSumsSize {
		return fmt.Errorf("%w: SHA256SUMS is empty or exceeds bound", ErrArtifactMismatch)
	}
	sum := sha256.Sum256(checksumsRaw)
	if sig.ChecksumsSHA256 != hex.EncodeToString(sum[:]) {
		return fmt.Errorf("%w: SHA256SUMS digest differs from signed envelope", ErrInvalidSignature)
	}
	mlPub, err := mldsa.NewPublicKey(params, trusted.MLDSA)
	if err != nil {
		return fmt.Errorf("%w: trusted ML-DSA public key: %v", ErrInvalidSignature, err)
	}
	edSig, edErr := hex.DecodeString(sig.Ed25519.SignatureHex)
	mlSig, mlErr := hex.DecodeString(sig.MLDSA.SignatureHex)
	if edErr != nil || mlErr != nil {
		return fmt.Errorf("%w: hybrid signature hex is invalid", ErrInvalidSignature)
	}
	payload := hybridSigningPayload(sig)
	edOK := ed25519.Verify(trusted.Ed25519, payload, edSig)
	mlOK := mldsa.Verify(mlPub, payload, mlSig, &mldsa.Options{Context: hybridMLDSAContext}) == nil
	switch {
	case !edOK && !mlOK:
		return fmt.Errorf("%w: Ed25519 verification failed and ML-DSA verification failed", ErrInvalidSignature)
	case !edOK:
		return fmt.Errorf("%w: Ed25519 verification failed", ErrInvalidSignature)
	case !mlOK:
		return fmt.Errorf("%w: ML-DSA verification failed", ErrInvalidSignature)
	}
	return nil
}

func validateHybridShape(sig HybridSignature) error {
	if sig.Schema != HybridSchema {
		return fmt.Errorf("%w: unexpected schema %q", ErrInvalidSignature, sig.Schema)
	}
	if sig.FormatVersion != HybridFormatVersion {
		return fmt.Errorf("%w: unsupported format_version %d", ErrInvalidSignature, sig.FormatVersion)
	}
	params, algorithm, ok := hybridSuite(sig.SuiteID)
	if !ok {
		return fmt.Errorf("%w: unsupported hybrid suite_id %q", ErrInvalidSignature, sig.SuiteID)
	}
	if !validHybridTag(sig.Tag) {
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
	if sig.ScanBypassReason != "" && !validHybridReason(sig.ScanBypassReason) {
		return fmt.Errorf("%w: invalid scan_bypass_reason", ErrInvalidSignature)
	}
	if err := validateHybridPart("ed25519", sig.Ed25519, Algorithm, ed25519.PublicKeySize, ed25519.SignatureSize); err != nil {
		return err
	}
	return validateHybridPart("mldsa", sig.MLDSA, algorithm, params.PublicKeySize(), params.SignatureSize())
}

func validateHybridPart(name string, part HybridPart, algorithm string, publicKeySize, signatureSize int) error {
	if part.Algorithm != algorithm {
		return fmt.Errorf("%w: %s part names algorithm %q, the suite needs %q", ErrInvalidSignature, name, part.Algorithm, algorithm)
	}
	if !validLowerHex(part.PublicKeyHex, 2*publicKeySize) {
		return fmt.Errorf("%w: invalid %s public_key_hex", ErrInvalidSignature, name)
	}
	if !validLowerHex(part.SignatureHex, 2*signatureSize) {
		return fmt.Errorf("%w: invalid %s signature_hex", ErrInvalidSignature, name)
	}
	return nil
}
