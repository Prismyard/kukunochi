package releasesig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// ReceiptSignatureSchema identifies the detached signature of an exported
	// receipt.
	ReceiptSignatureSchema = "kuku.receipt-signature.v1"
	// ReceiptSignatureFormatVersion is the explicit format revision of that
	// envelope.
	ReceiptSignatureFormatVersion = 1
	// ReceiptSignatureClaim is the whole claim of a receipt signature: the
	// holder of the key vouches for these exact bytes. It does not say that the
	// checks ran honestly, who the holder is, or what the repository holds.
	ReceiptSignatureClaim = "holder-vouches-for-these-bytes"
	// ReceiptSignatureSuffix is appended to the name of the receipt file to
	// name its signature file. The receipt file itself is not changed.
	ReceiptSignatureSuffix = ".sig.json"

	receiptDomainPrefix         = "kuku.receipt-signature.v1\n"
	receiptMLDSAContext         = "kuku.receipt-signature.v1"
	receiptPublicKeyLabel       = "kuku.receipt-public-key.v1"
	maxReceiptSignatureSize     = 64 << 10
	maxSignedReceiptSize        = 2 << 20
	maxReceiptPublicKeyFileSize = 16 << 10
)

var (
	// ErrReceiptSignature marks a receipt signature, a receipt public key or a
	// trusted fingerprint that is malformed or does not verify.
	ErrReceiptSignature = errors.New("RECEIPT_SIGNATURE_INVALID")
	// ErrReceiptSignatureUnavailable reports a build that cannot use ML-DSA at
	// all. It is not a verdict on any signature.
	ErrReceiptSignatureUnavailable = errors.New("RECEIPT_SIGNATURE_UNAVAILABLE")
)

// ReceiptSignature is the detached envelope written beside an exported
// receipt. It carries two signatures over one payload that names the exact
// bytes of the receipt file and both public keys. A reader accepts it only
// when both signatures verify under the key the reader trusts.
type ReceiptSignature struct {
	Schema        string     `json:"schema"`
	FormatVersion int        `json:"format_version"`
	SuiteID       string     `json:"suite_id"`
	Claim         string     `json:"claim"`
	SignedSHA256  string     `json:"signed_sha256"`
	SignedBytes   int        `json:"signed_bytes"`
	Ed25519       HybridPart `json:"ed25519"`
	MLDSA         HybridPart `json:"mldsa"`
}

// ReceiptPublicKey is the public half of a receipt key: one suite and its two
// public keys. Its fingerprint names all three.
type ReceiptPublicKey struct {
	SuiteID string
	Ed25519 ed25519.PublicKey
	MLDSA   []byte
}

type receiptSigners struct {
	first  func(key ed25519.PrivateKey, payload []byte) []byte
	second func(key *mldsa.PrivateKey, payload []byte) ([]byte, error)
}

func receiptStandardSigners() receiptSigners {
	return receiptSigners{
		first: ed25519.Sign,
		second: func(key *mldsa.PrivateKey, payload []byte) ([]byte, error) {
			return key.SignDeterministic(payload, &mldsa.Options{Context: receiptMLDSAContext})
		},
	}
}

// receiptDeriveKeys checks the two private keys of the named suite with the
// rules of the release suites and reports a refusal in receipt terms.
func receiptDeriveKeys(suiteID string, keys HybridPrivateKeys) (hybridKeys, error) {
	derived, err := hybridDeriveKeys(suiteID, keys)
	switch {
	case err == nil:
		return derived, nil
	case errors.Is(err, ErrHybridUnavailable):
		return hybridKeys{}, fmt.Errorf("%w: this build has no ML-DSA", ErrReceiptSignatureUnavailable)
	}
	return hybridKeys{}, fmt.Errorf("%w: %s", ErrReceiptSignature, strings.TrimPrefix(err.Error(), ErrInvalidSignature.Error()+": "))
}

// ReceiptPublicKeyOf derives the public half of a receipt key.
func ReceiptPublicKeyOf(suiteID string, keys HybridPrivateKeys) (ReceiptPublicKey, error) {
	derived, err := receiptDeriveKeys(suiteID, keys)
	if err != nil {
		return ReceiptPublicKey{}, err
	}
	return ReceiptPublicKey{SuiteID: suiteID, Ed25519: derived.edPub, MLDSA: derived.mlPub}, nil
}

// EncodeReceiptPublicKey writes the one-line public key file of a receipt key:
// a label, the suite id and both public keys in lowercase hex.
func EncodeReceiptPublicKey(pub ReceiptPublicKey) ([]byte, error) {
	params, _, ok := hybridSuite(pub.SuiteID)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported suite_id %q", ErrReceiptSignature, pub.SuiteID)
	}
	if len(pub.Ed25519) != ed25519.PublicKeySize || len(pub.MLDSA) != params.PublicKeySize() {
		return nil, fmt.Errorf("%w: a receipt public key under %s needs a %d-byte Ed25519 key and a %d-byte ML-DSA key", ErrReceiptSignature, pub.SuiteID, ed25519.PublicKeySize, params.PublicKeySize())
	}
	if hybridAllZero(pub.Ed25519) || hybridAllZero(pub.MLDSA) {
		return nil, fmt.Errorf("%w: a public key of all zero bytes is an unfilled buffer, not a key", ErrReceiptSignature)
	}
	return []byte(receiptPublicKeyLabel + " " + pub.SuiteID + " " + hex.EncodeToString(pub.Ed25519) + " " + hex.EncodeToString(pub.MLDSA) + "\n"), nil
}

// ReceiptKeyFingerprint is the SHA-256 of the one-line public key file, in
// lowercase hex. The whole file is hashed, its final line feed included, so
// sha256sum prints the same value for the file. It names the suite and both
// keys.
func ReceiptKeyFingerprint(pub ReceiptPublicKey) (string, error) {
	line, err := EncodeReceiptPublicKey(pub)
	if err != nil {
		return "", err
	}
	return sha256Hex(line), nil
}

// DecodeReceiptPublicKey strictly parses the one-line public key file.
func DecodeReceiptPublicKey(raw []byte) (ReceiptPublicKey, error) {
	if len(raw) == 0 || len(raw) > maxReceiptPublicKeyFileSize {
		return ReceiptPublicKey{}, fmt.Errorf("%w: receipt public key file is empty or exceeds bound", ErrReceiptSignature)
	}
	text := string(raw)
	fields := strings.Split(strings.TrimSuffix(text, "\n"), " ")
	if !strings.HasSuffix(text, "\n") || len(fields) != 4 || fields[0] != receiptPublicKeyLabel {
		return ReceiptPublicKey{}, fmt.Errorf("%w: receipt public key file must be one line: %s SUITE ED25519_HEX MLDSA_HEX", ErrReceiptSignature, receiptPublicKeyLabel)
	}
	edPub, edErr := hex.DecodeString(fields[2])
	mlPub, mlErr := hex.DecodeString(fields[3])
	if edErr != nil || mlErr != nil {
		return ReceiptPublicKey{}, fmt.Errorf("%w: receipt public key file holds invalid hex", ErrReceiptSignature)
	}
	pub := ReceiptPublicKey{SuiteID: fields[1], Ed25519: edPub, MLDSA: mlPub}
	canonical, err := EncodeReceiptPublicKey(pub)
	if err != nil {
		return ReceiptPublicKey{}, err
	}
	if !bytes.Equal(canonical, raw) {
		return ReceiptPublicKey{}, fmt.Errorf("%w: receipt public key file is not in canonical form", ErrReceiptSignature)
	}
	return pub, nil
}

// ParseReceiptTrust reads the key a verifier trusts and returns its
// fingerprint. The argument is the 64-character fingerprint itself, or the
// path of a receipt public key file.
func ParseReceiptTrust(fingerprintOrPath string) (string, error) {
	spec := strings.TrimSpace(fingerprintOrPath)
	if spec == "" {
		return "", fmt.Errorf("%w: the trusted receipt key is empty", ErrReceiptSignature)
	}
	if validLowerHex(spec, 64) {
		return spec, nil
	}
	raw, err := readBoundedRegularFile(spec, maxReceiptPublicKeyFileSize)
	if err != nil {
		return "", fmt.Errorf("%w: read receipt public key file: %v", ErrReceiptSignature, err)
	}
	pub, err := DecodeReceiptPublicKey(raw)
	if err != nil {
		return "", err
	}
	return ReceiptKeyFingerprint(pub)
}

// receiptSigningPayload builds the one domain-separated message both parts
// sign. The caller has validated every field: none holds a newline.
func receiptSigningPayload(sig ReceiptSignature) []byte {
	var b strings.Builder
	b.WriteString(receiptDomainPrefix)
	fmt.Fprintf(&b, "format_version=%d\n", sig.FormatVersion)
	hybridPayloadLine(&b, "suite_id", sig.SuiteID)
	hybridPayloadLine(&b, "claim", sig.Claim)
	hybridPayloadLine(&b, "signed_sha256", sig.SignedSHA256)
	fmt.Fprintf(&b, "signed_bytes=%d\n", sig.SignedBytes)
	hybridPayloadLine(&b, "ed25519_public_key_hex", sig.Ed25519.PublicKeyHex)
	hybridPayloadLine(&b, "mldsa_public_key_hex", sig.MLDSA.PublicKeyHex)
	return []byte(b.String())
}

// SignReceipt signs the exact bytes of an exported receipt file under both
// keys of the named suite. Signing is deterministic, and the fresh envelope is
// verified under its own key before it is returned.
func SignReceipt(suiteID string, keys HybridPrivateKeys, receiptRaw []byte) (ReceiptSignature, error) {
	return signReceipt(suiteID, keys, receiptRaw, receiptStandardSigners())
}

func signReceipt(suiteID string, keys HybridPrivateKeys, receiptRaw []byte, signers receiptSigners) (ReceiptSignature, error) {
	derived, err := receiptDeriveKeys(suiteID, keys)
	if err != nil {
		return ReceiptSignature{}, err
	}
	if len(receiptRaw) == 0 || len(receiptRaw) > maxSignedReceiptSize {
		return ReceiptSignature{}, fmt.Errorf("%w: the receipt is empty or exceeds %d bytes", ErrReceiptSignature, maxSignedReceiptSize)
	}
	sig := ReceiptSignature{
		Schema:        ReceiptSignatureSchema,
		FormatVersion: ReceiptSignatureFormatVersion,
		SuiteID:       suiteID,
		Claim:         ReceiptSignatureClaim,
		SignedSHA256:  sha256Hex(receiptRaw),
		SignedBytes:   len(receiptRaw),
		Ed25519:       HybridPart{Algorithm: Algorithm, PublicKeyHex: hex.EncodeToString(derived.edPub)},
		MLDSA:         HybridPart{Algorithm: derived.algorithm, PublicKeyHex: hex.EncodeToString(derived.mlPub)},
	}
	payload := receiptSigningPayload(sig)
	sig.Ed25519.SignatureHex = hex.EncodeToString(signers.first(keys.Ed25519, payload))
	mlSig, err := signers.second(derived.mlPriv, payload)
	if err != nil {
		return ReceiptSignature{}, fmt.Errorf("%w: ML-DSA signing: %v", ErrReceiptSignature, err)
	}
	sig.MLDSA.SignatureHex = hex.EncodeToString(mlSig)
	fingerprint, err := ReceiptKeyFingerprint(ReceiptPublicKey{SuiteID: suiteID, Ed25519: derived.edPub, MLDSA: derived.mlPub})
	if err != nil {
		return ReceiptSignature{}, err
	}
	if err := VerifyReceiptSignature(sig, fingerprint, receiptRaw); err != nil {
		return ReceiptSignature{}, fmt.Errorf("%w: fresh receipt signature does not verify: %v", ErrReceiptSignature, err)
	}
	return sig, nil
}

// EncodeReceiptSignature serializes sig as deterministic indented JSON with
// trailing newline. These bytes are the canonical form DecodeReceiptSignature
// requires, and they hold no escape.
func EncodeReceiptSignature(sig ReceiptSignature) ([]byte, error) {
	if err := validateReceiptSignatureShape(sig); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(sig, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// DecodeReceiptSignature strictly parses a receipt signature envelope. It
// refuses unknown fields, trailing data and any bytes other than the canonical
// form EncodeReceiptSignature writes.
func DecodeReceiptSignature(raw []byte) (ReceiptSignature, error) {
	if len(raw) == 0 || len(raw) > maxReceiptSignatureSize {
		return ReceiptSignature{}, fmt.Errorf("%w: receipt signature envelope is empty or exceeds bound", ErrReceiptSignature)
	}
	var sig ReceiptSignature
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sig); err != nil {
		return ReceiptSignature{}, fmt.Errorf("%w: %v", ErrReceiptSignature, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return ReceiptSignature{}, fmt.Errorf("%w: trailing data after receipt signature envelope", ErrReceiptSignature)
	}
	canonical, err := EncodeReceiptSignature(sig)
	if err != nil {
		return ReceiptSignature{}, err
	}
	if !bytes.Equal(canonical, raw) {
		return ReceiptSignature{}, fmt.Errorf("%w: receipt signature envelope is not in canonical form", ErrReceiptSignature)
	}
	return sig, nil
}

// VerifyReceiptSignature checks sig against the fingerprint of the key the
// reader trusts and against the exact receipt bytes. It accepts only when the
// envelope's suite and keys have that fingerprint and the Ed25519 signature
// and the ML-DSA signature both verify. No path accepts one signature alone.
func VerifyReceiptSignature(sig ReceiptSignature, trustedFingerprint string, receiptRaw []byte) error {
	if !hybridAvailable() {
		return fmt.Errorf("%w: this build has no ML-DSA", ErrReceiptSignatureUnavailable)
	}
	if err := validateReceiptSignatureShape(sig); err != nil {
		return err
	}
	if !validLowerHex(trustedFingerprint, 64) {
		return fmt.Errorf("%w: the trusted receipt key fingerprint must be 64 lowercase hex characters", ErrReceiptSignature)
	}
	params, _, _ := hybridSuite(sig.SuiteID)
	edPub, edKeyErr := hex.DecodeString(sig.Ed25519.PublicKeyHex)
	mlPubRaw, mlKeyErr := hex.DecodeString(sig.MLDSA.PublicKeyHex)
	if edKeyErr != nil || mlKeyErr != nil {
		return fmt.Errorf("%w: receipt signature public key hex is invalid", ErrReceiptSignature)
	}
	fingerprint, err := ReceiptKeyFingerprint(ReceiptPublicKey{SuiteID: sig.SuiteID, Ed25519: edPub, MLDSA: mlPubRaw})
	if err != nil {
		return err
	}
	if fingerprint != trustedFingerprint {
		return fmt.Errorf("%w: the receipt was signed by key %s, not by the trusted key %s", ErrReceiptSignature, fingerprint, trustedFingerprint)
	}
	if len(receiptRaw) == 0 || len(receiptRaw) > maxSignedReceiptSize {
		return fmt.Errorf("%w: the receipt is empty or exceeds %d bytes", ErrReceiptSignature, maxSignedReceiptSize)
	}
	if sig.SignedBytes != len(receiptRaw) || sig.SignedSHA256 != sha256Hex(receiptRaw) {
		return fmt.Errorf("%w: the receipt bytes are not the bytes that were signed", ErrReceiptSignature)
	}
	mlPub, err := mldsa.NewPublicKey(params, mlPubRaw)
	if err != nil {
		return fmt.Errorf("%w: ML-DSA public key: %v", ErrReceiptSignature, err)
	}
	edSig, edErr := hex.DecodeString(sig.Ed25519.SignatureHex)
	mlSig, mlErr := hex.DecodeString(sig.MLDSA.SignatureHex)
	if edErr != nil || mlErr != nil {
		return fmt.Errorf("%w: receipt signature hex is invalid", ErrReceiptSignature)
	}
	payload := receiptSigningPayload(sig)
	edOK := ed25519.Verify(edPub, payload, edSig)
	mlOK := mldsa.Verify(mlPub, payload, mlSig, &mldsa.Options{Context: receiptMLDSAContext}) == nil
	switch {
	case !edOK && !mlOK:
		return fmt.Errorf("%w: Ed25519 verification failed and ML-DSA verification failed", ErrReceiptSignature)
	case !edOK:
		return fmt.Errorf("%w: Ed25519 verification failed", ErrReceiptSignature)
	case !mlOK:
		return fmt.Errorf("%w: ML-DSA verification failed", ErrReceiptSignature)
	}
	return nil
}

func validateReceiptSignatureShape(sig ReceiptSignature) error {
	if sig.Schema != ReceiptSignatureSchema {
		return fmt.Errorf("%w: unexpected schema %q", ErrReceiptSignature, sig.Schema)
	}
	if sig.FormatVersion != ReceiptSignatureFormatVersion {
		return fmt.Errorf("%w: unsupported format_version %d", ErrReceiptSignature, sig.FormatVersion)
	}
	params, algorithm, ok := hybridSuite(sig.SuiteID)
	if !ok {
		return fmt.Errorf("%w: unsupported suite_id %q", ErrReceiptSignature, sig.SuiteID)
	}
	if sig.Claim != ReceiptSignatureClaim {
		return fmt.Errorf("%w: unexpected claim %q", ErrReceiptSignature, sig.Claim)
	}
	if !validLowerHex(sig.SignedSHA256, 64) {
		return fmt.Errorf("%w: invalid signed_sha256", ErrReceiptSignature)
	}
	if sig.SignedBytes <= 0 || sig.SignedBytes > maxSignedReceiptSize {
		return fmt.Errorf("%w: invalid signed_bytes", ErrReceiptSignature)
	}
	if err := validateReceiptSignaturePart("ed25519", sig.Ed25519, Algorithm, ed25519.PublicKeySize, ed25519.SignatureSize); err != nil {
		return err
	}
	return validateReceiptSignaturePart("mldsa", sig.MLDSA, algorithm, params.PublicKeySize(), params.SignatureSize())
}

func validateReceiptSignaturePart(name string, part HybridPart, algorithm string, publicKeySize, signatureSize int) error {
	if part.Algorithm != algorithm {
		return fmt.Errorf("%w: %s part names algorithm %q, the suite needs %q", ErrReceiptSignature, name, part.Algorithm, algorithm)
	}
	if !validLowerHex(part.PublicKeyHex, 2*publicKeySize) {
		return fmt.Errorf("%w: invalid %s public_key_hex", ErrReceiptSignature, name)
	}
	if !validLowerHex(part.SignatureHex, 2*signatureSize) {
		return fmt.Errorf("%w: invalid %s signature_hex", ErrReceiptSignature, name)
	}
	return nil
}
