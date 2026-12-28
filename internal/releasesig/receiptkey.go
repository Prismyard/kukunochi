package releasesig

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	// ReceiptKeySchema identifies a receipt key file: the two seeds of one
	// suite, sealed under a passphrase. A receipt key never exists on disk
	// without that seal.
	ReceiptKeySchema = "kuku.receipt-key.v1"
	// ReceiptKeyFormatVersion is the explicit format revision of that file.
	ReceiptKeyFormatVersion = 1
	// ReceiptKeyKDFIterations is the PBKDF2 iteration count a new key file is
	// written with. A reader refuses a file with fewer.
	ReceiptKeyKDFIterations = 600000
	// MinReceiptPassphraseBytes is the shortest passphrase a receipt key takes.
	MinReceiptPassphraseBytes = 12

	receiptKeyKDF                 = "pbkdf2-hmac-sha256"
	receiptKeyCipher              = "aes-256-gcm"
	receiptKeySaltSize            = 16
	receiptKeySealOverhead        = 28
	maxReceiptKeyKDFIterations    = 10000000
	maxReceiptPassphraseBytes     = 1024
	maxReceiptKeyFileSize         = 16 << 10
	receiptKeySeedsSize           = ed25519.SeedSize + mldsa.PrivateKeySize
	receiptKeyHeaderDomainPrefix  = "kuku.receipt-key.v1\n"
	receiptKeyWrongPassphraseText = "wrong passphrase, or the key file was changed"
)

// ErrReceiptKey marks a receipt key file or a passphrase that is malformed,
// too weak or does not open the key.
var ErrReceiptKey = errors.New("RECEIPT_KEY_INVALID")

// ReceiptKeyFile is the sealed receipt key as written to disk. Every field
// except the sealed seeds is bound into the seal, so no field can be changed
// without the passphrase.
type ReceiptKeyFile struct {
	Schema               string `json:"schema"`
	FormatVersion        int    `json:"format_version"`
	SuiteID              string `json:"suite_id"`
	PublicKeyFingerprint string `json:"public_key_fingerprint"`
	KDF                  string `json:"kdf"`
	KDFIterations        int    `json:"kdf_iterations"`
	KDFSaltHex           string `json:"kdf_salt_hex"`
	Cipher               string `json:"cipher"`
	SealedSeedsHex       string `json:"sealed_seeds_hex"`
}

// CheckReceiptPassphrase reports whether a passphrase can seal a receipt key:
// one line of 12 to 1024 bytes without control characters.
func CheckReceiptPassphrase(passphrase []byte) error {
	if len(passphrase) < MinReceiptPassphraseBytes || len(passphrase) > maxReceiptPassphraseBytes {
		return fmt.Errorf("%w: the passphrase must be %d to %d bytes long", ErrReceiptKey, MinReceiptPassphraseBytes, maxReceiptPassphraseBytes)
	}
	for _, c := range passphrase {
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("%w: the passphrase must be one line without control characters", ErrReceiptKey)
		}
	}
	return nil
}

// receiptKeyHeader is the data the seal is bound to: every field of the file
// except the sealed seeds. The caller has validated every field.
func receiptKeyHeader(file ReceiptKeyFile) []byte {
	var b strings.Builder
	b.WriteString(receiptKeyHeaderDomainPrefix)
	fmt.Fprintf(&b, "format_version=%d\n", file.FormatVersion)
	hybridPayloadLine(&b, "suite_id", file.SuiteID)
	hybridPayloadLine(&b, "public_key_fingerprint", file.PublicKeyFingerprint)
	hybridPayloadLine(&b, "kdf", file.KDF)
	fmt.Fprintf(&b, "kdf_iterations=%d\n", file.KDFIterations)
	hybridPayloadLine(&b, "kdf_salt_hex", file.KDFSaltHex)
	hybridPayloadLine(&b, "cipher", file.Cipher)
	return []byte(b.String())
}

func receiptKeySeal(passphrase, salt []byte, iterations int) (cipher.AEAD, error) {
	key, err := pbkdf2.Key(sha256.New, string(passphrase), salt, iterations, 32)
	if err != nil {
		return nil, fmt.Errorf("%w: derive the sealing key: %v", ErrReceiptKey, err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrReceiptKey, err)
	}
	seal, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrReceiptKey, err)
	}
	return seal, nil
}

// GenerateReceiptKey makes a new receipt key for the named suite from entropy
// and seals it under the passphrase. It returns the sealed key file, the
// one-line public key file and the fingerprint of the public key. There is no
// default suite.
func GenerateReceiptKey(suiteID string, entropy io.Reader, passphrase []byte) (keyFile, publicKeyFile []byte, fingerprint string, err error) {
	if _, _, ok := hybridSuite(suiteID); !ok {
		return nil, nil, "", fmt.Errorf("%w: unsupported suite_id %q", ErrReceiptKey, suiteID)
	}
	if err := CheckReceiptPassphrase(passphrase); err != nil {
		return nil, nil, "", err
	}
	material := make([]byte, receiptKeySeedsSize+receiptKeySaltSize)
	if _, err := io.ReadFull(entropy, material); err != nil {
		return nil, nil, "", fmt.Errorf("%w: read entropy: %v", ErrReceiptKey, err)
	}
	seeds, salt := material[:receiptKeySeedsSize], material[receiptKeySeedsSize:]
	return sealReceiptKey(suiteID, seeds, salt, passphrase, ReceiptKeyKDFIterations)
}

func sealReceiptKey(suiteID string, seeds, salt, passphrase []byte, iterations int) ([]byte, []byte, string, error) {
	keys := HybridPrivateKeys{Ed25519: ed25519.NewKeyFromSeed(seeds[:ed25519.SeedSize]), MLDSASeed: seeds[ed25519.SeedSize:]}
	pub, err := ReceiptPublicKeyOf(suiteID, keys)
	if err != nil {
		return nil, nil, "", err
	}
	publicKeyFile, err := EncodeReceiptPublicKey(pub)
	if err != nil {
		return nil, nil, "", err
	}
	file := ReceiptKeyFile{
		Schema:               ReceiptKeySchema,
		FormatVersion:        ReceiptKeyFormatVersion,
		SuiteID:              suiteID,
		PublicKeyFingerprint: sha256Hex(publicKeyFile),
		KDF:                  receiptKeyKDF,
		KDFIterations:        iterations,
		KDFSaltHex:           hex.EncodeToString(salt),
		Cipher:               receiptKeyCipher,
	}
	seal, err := receiptKeySeal(passphrase, salt, iterations)
	if err != nil {
		return nil, nil, "", err
	}
	file.SealedSeedsHex = hex.EncodeToString(seal.Seal(nil, nil, seeds, receiptKeyHeader(file)))
	keyFile, err := EncodeReceiptKeyFile(file)
	if err != nil {
		return nil, nil, "", err
	}

	if _, _, _, err := OpenReceiptKey(keyFile, passphrase); err != nil {
		return nil, nil, "", fmt.Errorf("%w: the fresh key file does not open to its own key: %v", ErrReceiptKey, err)
	}
	return keyFile, publicKeyFile, file.PublicKeyFingerprint, nil
}

// EncodeReceiptKeyFile serializes a sealed key file as deterministic indented
// JSON with trailing newline.
func EncodeReceiptKeyFile(file ReceiptKeyFile) ([]byte, error) {
	if err := validateReceiptKeyFile(file); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// DecodeReceiptKeyFile strictly parses a sealed key file. It refuses unknown
// fields, trailing data and any bytes other than the canonical form.
func DecodeReceiptKeyFile(raw []byte) (ReceiptKeyFile, error) {
	if len(raw) == 0 || len(raw) > maxReceiptKeyFileSize {
		return ReceiptKeyFile{}, fmt.Errorf("%w: receipt key file is empty or exceeds bound", ErrReceiptKey)
	}
	var file ReceiptKeyFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return ReceiptKeyFile{}, fmt.Errorf("%w: %v", ErrReceiptKey, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return ReceiptKeyFile{}, fmt.Errorf("%w: trailing data after receipt key file", ErrReceiptKey)
	}
	canonical, err := EncodeReceiptKeyFile(file)
	if err != nil {
		return ReceiptKeyFile{}, err
	}
	if !bytes.Equal(canonical, raw) {
		return ReceiptKeyFile{}, fmt.Errorf("%w: receipt key file is not in canonical form", ErrReceiptKey)
	}
	return file, nil
}

// OpenReceiptKey opens a sealed key file with its passphrase and returns the
// suite, the two private keys and the public key. A wrong passphrase and a
// changed file give the same refusal.
func OpenReceiptKey(raw, passphrase []byte) (string, HybridPrivateKeys, ReceiptPublicKey, error) {
	refuse := func(err error) (string, HybridPrivateKeys, ReceiptPublicKey, error) {
		return "", HybridPrivateKeys{}, ReceiptPublicKey{}, err
	}
	file, err := DecodeReceiptKeyFile(raw)
	if err != nil {
		return refuse(err)
	}
	if err := CheckReceiptPassphrase(passphrase); err != nil {
		return refuse(err)
	}
	salt, saltErr := hex.DecodeString(file.KDFSaltHex)
	sealed, sealedErr := hex.DecodeString(file.SealedSeedsHex)
	if saltErr != nil || sealedErr != nil {
		return refuse(fmt.Errorf("%w: receipt key file holds invalid hex", ErrReceiptKey))
	}
	seal, err := receiptKeySeal(passphrase, salt, file.KDFIterations)
	if err != nil {
		return refuse(err)
	}
	seeds, err := seal.Open(nil, nil, sealed, receiptKeyHeader(file))
	if err != nil || len(seeds) != receiptKeySeedsSize {
		return refuse(fmt.Errorf("%w: %s", ErrReceiptKey, receiptKeyWrongPassphraseText))
	}
	keys := HybridPrivateKeys{Ed25519: ed25519.NewKeyFromSeed(seeds[:ed25519.SeedSize]), MLDSASeed: seeds[ed25519.SeedSize:]}
	pub, err := ReceiptPublicKeyOf(file.SuiteID, keys)
	if err != nil {
		return refuse(err)
	}
	fingerprint, err := ReceiptKeyFingerprint(pub)
	if err != nil {
		return refuse(err)
	}
	if fingerprint != file.PublicKeyFingerprint {
		return refuse(fmt.Errorf("%w: the key file names fingerprint %s, its seeds give %s", ErrReceiptKey, file.PublicKeyFingerprint, fingerprint))
	}
	return file.SuiteID, keys, pub, nil
}

// ReadReceiptKeyFile reads a sealed key file from disk. The file must be a
// regular file that only its owner can read.
func ReadReceiptKeyFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: stat receipt key file: %v", ErrReceiptKey, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: receipt key must be a regular file", ErrReceiptKey)
	}
	if info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("%w: receipt key file must not be group- or world-accessible (chmod 0600)", ErrReceiptKey)
	}
	raw, err := readBoundedRegularFile(path, maxReceiptKeyFileSize)
	if err != nil {
		return nil, fmt.Errorf("%w: read receipt key file: %v", ErrReceiptKey, err)
	}
	return raw, nil
}

func validateReceiptKeyFile(file ReceiptKeyFile) error {
	if file.Schema != ReceiptKeySchema {
		return fmt.Errorf("%w: unexpected schema %q", ErrReceiptKey, file.Schema)
	}
	if file.FormatVersion != ReceiptKeyFormatVersion {
		return fmt.Errorf("%w: unsupported format_version %d", ErrReceiptKey, file.FormatVersion)
	}
	if _, _, ok := hybridSuite(file.SuiteID); !ok {
		return fmt.Errorf("%w: unsupported suite_id %q", ErrReceiptKey, file.SuiteID)
	}
	if !validLowerHex(file.PublicKeyFingerprint, 64) {
		return fmt.Errorf("%w: invalid public_key_fingerprint", ErrReceiptKey)
	}
	if file.KDF != receiptKeyKDF {
		return fmt.Errorf("%w: unsupported kdf %q", ErrReceiptKey, file.KDF)
	}
	if file.KDFIterations < ReceiptKeyKDFIterations || file.KDFIterations > maxReceiptKeyKDFIterations {
		return fmt.Errorf("%w: kdf_iterations must be %d to %d", ErrReceiptKey, ReceiptKeyKDFIterations, maxReceiptKeyKDFIterations)
	}
	if !validLowerHex(file.KDFSaltHex, 2*receiptKeySaltSize) {
		return fmt.Errorf("%w: invalid kdf_salt_hex", ErrReceiptKey)
	}
	if file.Cipher != receiptKeyCipher {
		return fmt.Errorf("%w: unsupported cipher %q", ErrReceiptKey, file.Cipher)
	}
	if !validLowerHex(file.SealedSeedsHex, 2*(receiptKeySeedsSize+receiptKeySealOverhead)) {
		return fmt.Errorf("%w: invalid sealed_seeds_hex", ErrReceiptKey)
	}
	return nil
}
