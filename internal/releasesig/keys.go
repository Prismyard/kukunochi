package releasesig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// KeyListSchema identifies the release key list.
	KeyListSchema = "kuku.release-keys.v1"
	// KeyListFormatVersion is the explicit format revision of the key list.
	KeyListFormatVersion = 1
	// KeyListFile is the key list's name inside a release. It is an ordinary
	// listed file: SHA256SUMS names it, so the signatures cover it. It is a
	// cross-check for a reader who already holds the keys, not a place to learn
	// them: a second key is pinned from the publisher's announcement, by a
	// route other than the release. A key list that lies in the folder without
	// a line in SHA256SUMS is covered by no signature and is refused.
	KeyListFile = "RELEASE_KEYS.json"
	// HybridVerifySchema identifies the report of a two-signature verification.
	HybridVerifySchema = "kuku.verify-release.v2"

	mldsaPublicKeyFileLabel = "kuku.mldsa-public-key.v1"
	mldsaSeedFileLabel      = "kuku.mldsa-seed.v1"
	maxMLDSAKeyFileSize     = 16 << 10
	maxKeyListSize          = 32 << 10
)

// KeyList names the two public keys of one hybrid suite. It carries no
// signature of its own: a release lists it in SHA256SUMS.
type KeyList struct {
	Schema              string `json:"schema"`
	FormatVersion       int    `json:"format_version"`
	SuiteID             string `json:"suite_id"`
	Ed25519PublicKeyHex string `json:"ed25519_public_key_hex"`
	MLDSAAlgorithm      string `json:"mldsa_algorithm"`
	MLDSAFingerprint    string `json:"mldsa_public_key_fingerprint"`
	MLDSAPublicKeyHex   string `json:"mldsa_public_key_hex"`
}

// HybridTrust is what a verifier or a signer holds about the two keys: the
// first public key, and the second either whole, with its algorithm, or as its
// fingerprint. Exactly one of the two forms is set.
type HybridTrust struct {
	Ed25519          ed25519.PublicKey
	MLDSAAlgorithm   string
	MLDSAPublicKey   []byte
	MLDSAFingerprint string
}

// HybridVerifyReport summarizes a complete offline two-signature verification.
type HybridVerifyReport struct {
	Schema             string `json:"schema"`
	OK                 bool   `json:"ok"`
	SuiteID            string `json:"suite_id"`
	HybridSuiteID      string `json:"hybrid_suite_id"`
	Tag                string `json:"tag"`
	SourceCommit       string `json:"source_commit,omitempty"`
	PublicSourceCommit string `json:"public_source_commit,omitempty"`
	ScanBypassReason   string `json:"scan_bypass_reason,omitempty"`
	KeyID              string `json:"key_id"`
	PublicKeyHex       string `json:"public_key_hex"`
	MLDSAAlgorithm     string `json:"mldsa_algorithm"`
	MLDSAFingerprint   string `json:"mldsa_public_key_fingerprint"`
	KeyListVerified    bool   `json:"key_list_verified"`
	ChecksumsSHA256    string `json:"checksums_sha256"`
	FilesVerified      int    `json:"files_verified"`
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func mldsaAlgorithm(name string) (mldsa.Parameters, bool) {
	switch name {
	case AlgorithmMLDSA44:
		return mldsa.MLDSA44(), true
	case AlgorithmMLDSA65:
		return mldsa.MLDSA65(), true
	case AlgorithmMLDSA87:
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

// EncodeMLDSAPublicKeyFile writes the one-line public key file of an ML-DSA
// key: a label, the algorithm and the key in lowercase hex.
func EncodeMLDSAPublicKeyFile(algorithm string, pub []byte) ([]byte, error) {
	params, ok := mldsaAlgorithm(algorithm)
	if !ok {
		return nil, fmt.Errorf("%w: unknown ML-DSA algorithm %q", ErrInvalidSignature, algorithm)
	}
	if len(pub) != params.PublicKeySize() {
		return nil, fmt.Errorf("%w: %s public key must be %d bytes", ErrInvalidSignature, algorithm, params.PublicKeySize())
	}
	return []byte(mldsaPublicKeyFileLabel + " " + algorithm + " " + hex.EncodeToString(pub) + "\n"), nil
}

// MLDSAFingerprint returns the fingerprint of an ML-DSA public key: the
// SHA-256, as 64 lowercase hex characters, of its one-line public key file.
// The whole file is hashed, its final line feed included, so sha256sum prints
// the same value for the file EncodeMLDSAPublicKeyFile writes. The fingerprint
// covers the algorithm name together with the key.
func MLDSAFingerprint(algorithm string, pub []byte) (string, error) {
	line, err := EncodeMLDSAPublicKeyFile(algorithm, pub)
	if err != nil {
		return "", err
	}
	return sha256Hex(line), nil
}

// HybridPublicKeysOf derives both public keys of the named suite from the
// private keys, without signing anything.
func HybridPublicKeysOf(suiteID string, keys HybridPrivateKeys) (HybridPublicKeys, error) {
	derived, err := hybridDeriveKeys(suiteID, keys)
	if err != nil {
		return HybridPublicKeys{}, err
	}
	return HybridPublicKeys{Ed25519: derived.edPub, MLDSAAlgorithm: derived.algorithm, MLDSA: derived.mlPub}, nil
}

// ExpectHybridKeys derives both public keys of the named suite and returns
// them only when they are the expected ones.
func ExpectHybridKeys(suiteID string, keys HybridPrivateKeys, expected HybridTrust) (HybridPublicKeys, error) {
	derived, err := HybridPublicKeysOf(suiteID, keys)
	if err != nil {
		return HybridPublicKeys{}, err
	}
	if err := validateHybridTrust(expected); err != nil {
		return HybridPublicKeys{}, err
	}
	if !bytes.Equal(derived.Ed25519, expected.Ed25519) {
		return HybridPublicKeys{}, fmt.Errorf("%w: the Ed25519 key file is not the expected key (its public key is %s)", ErrInvalidSignature, hex.EncodeToString(derived.Ed25519))
	}
	if !trustsSecondKey(expected, derived.MLDSAAlgorithm, derived.MLDSA) {
		fingerprint, err := MLDSAFingerprint(derived.MLDSAAlgorithm, derived.MLDSA)
		if err != nil {
			return HybridPublicKeys{}, err
		}
		return HybridPublicKeys{}, fmt.Errorf("%w: the ML-DSA seed file is not the expected key (its %s fingerprint is %s)", ErrInvalidSignature, derived.MLDSAAlgorithm, fingerprint)
	}
	return derived, nil
}

// SignHybridExpecting signs like SignHybrid, and only when both derived public
// keys are the expected ones. A seed file of the wrong key, or the two seed
// files exchanged, is refused before anything is signed.
func SignHybridExpecting(suiteID string, keys HybridPrivateKeys, expected HybridTrust, tag, sourceCommit string, checksumsRaw []byte, opts SignOptions) (HybridSignature, error) {
	if _, err := ExpectHybridKeys(suiteID, keys, expected); err != nil {
		return HybridSignature{}, err
	}
	return SignHybrid(suiteID, keys, tag, sourceCommit, checksumsRaw, opts)
}

// CheckHybridText reports whether a release tag and a scan bypass reason can
// be written into a hybrid envelope, where both are plain printable ASCII. A
// publisher asks before the first signature is written, because the first
// format takes text this one refuses.
func CheckHybridText(tag, scanBypassReason string) error {
	if !validHybridTag(tag) {
		return fmt.Errorf("%w: release tag is empty or is not plain printable ASCII", ErrInvalidSignature)
	}
	if scanBypassReason != "" && !validHybridReason(scanBypassReason) {
		return fmt.Errorf("%w: scan_bypass_reason must be bounded single-line plain printable ASCII", ErrInvalidSignature)
	}
	return nil
}

func validateHybridTrust(trust HybridTrust) error {
	if len(trust.Ed25519) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: both keys are needed: the first public key must be 32 bytes", ErrInvalidSignature)
	}
	whole := trust.MLDSAAlgorithm != "" || len(trust.MLDSAPublicKey) != 0
	if whole == (trust.MLDSAFingerprint != "") {
		return fmt.Errorf("%w: both keys are needed: give the second key either whole or as its fingerprint", ErrInvalidSignature)
	}
	if whole {
		_, err := EncodeMLDSAPublicKeyFile(trust.MLDSAAlgorithm, trust.MLDSAPublicKey)
		return err
	}
	if !validLowerHex(trust.MLDSAFingerprint, 64) {
		return fmt.Errorf("%w: second key fingerprint must be 64 lowercase hex characters", ErrInvalidSignature)
	}
	return nil
}

// trustsSecondKey reports whether trust names this key under this algorithm.
// Both forms cover the algorithm: the whole form names it, the fingerprint is
// taken over it.
func trustsSecondKey(trust HybridTrust, algorithm string, pub []byte) bool {
	if trust.MLDSAFingerprint != "" {
		fingerprint, err := MLDSAFingerprint(algorithm, pub)
		return err == nil && fingerprint == trust.MLDSAFingerprint
	}
	return algorithm == trust.MLDSAAlgorithm && len(pub) != 0 && bytes.Equal(pub, trust.MLDSAPublicKey)
}

// ParseSecondKey reads what a person gives for the second key, beside the
// first public key: its 64-character fingerprint, or the path of its one-line
// public key file.
func ParseSecondKey(first ed25519.PublicKey, fingerprintOrPath string) (HybridTrust, error) {
	spec := strings.TrimSpace(fingerprintOrPath)
	if spec == "" {
		return HybridTrust{}, fmt.Errorf("%w: the second key is empty: give its fingerprint or its public key file", ErrInvalidSignature)
	}
	trust := HybridTrust{Ed25519: first}
	if validLowerHex(spec, 64) {
		trust.MLDSAFingerprint = spec
	} else {
		algorithm, pub, err := ParseMLDSAPublicKeyFile(spec)
		if err != nil {
			return HybridTrust{}, err
		}
		trust.MLDSAAlgorithm, trust.MLDSAPublicKey = algorithm, pub
	}
	if err := validateHybridTrust(trust); err != nil {
		return HybridTrust{}, err
	}
	return trust, nil
}

// NewKeyList builds the key list of the named suite from its two public keys.
func NewKeyList(suiteID string, keys HybridPublicKeys) (KeyList, error) {
	_, algorithm, ok := hybridSuite(suiteID)
	if !ok {
		return KeyList{}, fmt.Errorf("%w: unsupported hybrid suite_id %q", ErrInvalidSignature, suiteID)
	}
	if keys.MLDSAAlgorithm != algorithm {
		return KeyList{}, fmt.Errorf("%w: the suite needs a %s key, the second key is for %q", ErrInvalidSignature, algorithm, keys.MLDSAAlgorithm)
	}
	fingerprint, err := MLDSAFingerprint(algorithm, keys.MLDSA)
	if err != nil {
		return KeyList{}, err
	}
	list := KeyList{
		Schema:              KeyListSchema,
		FormatVersion:       KeyListFormatVersion,
		SuiteID:             suiteID,
		Ed25519PublicKeyHex: hex.EncodeToString(keys.Ed25519),
		MLDSAAlgorithm:      algorithm,
		MLDSAFingerprint:    fingerprint,
		MLDSAPublicKeyHex:   hex.EncodeToString(keys.MLDSA),
	}
	if err := validateKeyList(list); err != nil {
		return KeyList{}, err
	}
	return list, nil
}

// PublicKeys returns the two public keys a validated key list names.
func (list KeyList) PublicKeys() (HybridPublicKeys, error) {
	if err := validateKeyList(list); err != nil {
		return HybridPublicKeys{}, err
	}
	edPub, edErr := hex.DecodeString(list.Ed25519PublicKeyHex)
	mlPub, mlErr := hex.DecodeString(list.MLDSAPublicKeyHex)
	if edErr != nil || mlErr != nil {
		return HybridPublicKeys{}, fmt.Errorf("%w: key list public key hex is invalid", ErrInvalidSignature)
	}
	return HybridPublicKeys{Ed25519: edPub, MLDSAAlgorithm: list.MLDSAAlgorithm, MLDSA: mlPub}, nil
}

// EncodeKeyList serializes list as deterministic indented JSON with trailing
// newline. These bytes are the canonical form DecodeKeyList requires.
func EncodeKeyList(list KeyList) ([]byte, error) {
	if err := validateKeyList(list); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// DecodeKeyList strictly parses a release key list. It refuses unknown fields,
// trailing data and any bytes other than the canonical form.
func DecodeKeyList(raw []byte) (KeyList, error) {
	if len(raw) == 0 || len(raw) > maxKeyListSize {
		return KeyList{}, fmt.Errorf("%w: key list is empty or exceeds bound", ErrInvalidSignature)
	}
	var list KeyList
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&list); err != nil {
		return KeyList{}, fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return KeyList{}, fmt.Errorf("%w: trailing data after key list", ErrInvalidSignature)
	}
	canonical, err := EncodeKeyList(list)
	if err != nil {
		return KeyList{}, err
	}
	if !bytes.Equal(canonical, raw) {
		return KeyList{}, fmt.Errorf("%w: key list is not in canonical form", ErrInvalidSignature)
	}
	return list, nil
}

func validateKeyList(list KeyList) error {
	if list.Schema != KeyListSchema {
		return fmt.Errorf("%w: unexpected key list schema %q", ErrInvalidSignature, list.Schema)
	}
	if list.FormatVersion != KeyListFormatVersion {
		return fmt.Errorf("%w: unsupported key list format_version %d", ErrInvalidSignature, list.FormatVersion)
	}
	params, algorithm, ok := hybridSuite(list.SuiteID)
	if !ok {
		return fmt.Errorf("%w: unsupported hybrid suite_id %q", ErrInvalidSignature, list.SuiteID)
	}
	if !validLowerHex(list.Ed25519PublicKeyHex, 2*ed25519.PublicKeySize) {
		return fmt.Errorf("%w: invalid key list ed25519_public_key_hex", ErrInvalidSignature)
	}
	if list.MLDSAAlgorithm != algorithm {
		return fmt.Errorf("%w: key list names algorithm %q, the suite needs %q", ErrInvalidSignature, list.MLDSAAlgorithm, algorithm)
	}
	if !validLowerHex(list.MLDSAPublicKeyHex, 2*params.PublicKeySize()) {
		return fmt.Errorf("%w: invalid key list mldsa_public_key_hex", ErrInvalidSignature)
	}
	mlPub, err := hex.DecodeString(list.MLDSAPublicKeyHex)
	if err != nil {
		return fmt.Errorf("%w: invalid key list mldsa_public_key_hex", ErrInvalidSignature)
	}
	fingerprint, err := MLDSAFingerprint(algorithm, mlPub)
	if err != nil {
		return err
	}
	if list.MLDSAFingerprint != fingerprint {
		return fmt.Errorf("%w: key list mldsa_public_key_fingerprint does not match its public key", ErrInvalidSignature)
	}
	return nil
}

// ParseMLDSAPublicKeyFile reads a one-line ML-DSA public key file and returns
// its algorithm name and key. The label keeps it apart from every other key file.
func ParseMLDSAPublicKeyFile(path string) (string, []byte, error) {
	raw, err := readBoundedRegularFile(path, maxMLDSAKeyFileSize)
	if err != nil {
		return "", nil, fmt.Errorf("%w: read ML-DSA public key file: %v", ErrInvalidSignature, err)
	}
	algorithm, value, err := parseLabelledKeyLine(raw, mldsaPublicKeyFileLabel)
	if err != nil {
		return "", nil, err
	}
	params, _ := mldsaAlgorithm(algorithm)
	if !validLowerHex(value, 2*params.PublicKeySize()) {
		return "", nil, fmt.Errorf("%w: ML-DSA public key file holds no %s public key", ErrInvalidSignature, algorithm)
	}
	pub, err := hex.DecodeString(value)
	if err != nil {
		return "", nil, fmt.Errorf("%w: invalid ML-DSA public key hex", ErrInvalidSignature)
	}
	return algorithm, pub, nil
}

// ParseMLDSASeedFile reads a one-line ML-DSA seed file and refuses
// group/world-accessible modes. The label and the algorithm name keep it apart
// from an Ed25519 seed file, which is 64 hex characters and nothing else.
func ParseMLDSASeedFile(path string) (string, []byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", nil, fmt.Errorf("%w: stat ML-DSA seed file: %v", ErrInvalidSignature, err)
	}
	if !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("%w: ML-DSA seed must be a regular file", ErrInvalidSignature)
	}
	if info.Mode().Perm()&0077 != 0 {
		return "", nil, fmt.Errorf("%w: ML-DSA seed file must not be group- or world-accessible (chmod 0600)", ErrInvalidSignature)
	}
	raw, err := readBoundedRegularFile(path, maxMLDSAKeyFileSize)
	if err != nil {
		return "", nil, fmt.Errorf("%w: read ML-DSA seed file: %v", ErrInvalidSignature, err)
	}
	algorithm, value, err := parseLabelledKeyLine(raw, mldsaSeedFileLabel)
	if err != nil {
		return "", nil, err
	}
	if !validLowerHex(value, 2*mldsa.PrivateKeySize) {
		return "", nil, fmt.Errorf("%w: ML-DSA seed file must hold 64 lowercase hex characters after its label", ErrInvalidSignature)
	}
	seed, err := hex.DecodeString(value)
	if err != nil {
		return "", nil, fmt.Errorf("%w: invalid ML-DSA seed hex", ErrInvalidSignature)
	}
	return algorithm, seed, nil
}

// parseLabelledKeyLine accepts exactly "label algorithm value\n".
func parseLabelledKeyLine(raw []byte, label string) (string, string, error) {
	text := string(raw)
	if !strings.HasSuffix(text, "\n") || strings.Count(text, "\n") != 1 {
		return "", "", fmt.Errorf("%w: key file must be one line ending in a newline", ErrInvalidSignature)
	}
	fields := strings.Split(strings.TrimSuffix(text, "\n"), " ")
	if len(fields) != 3 || fields[0] != label {
		return "", "", fmt.Errorf("%w: key file must read %q, an algorithm and a value", ErrInvalidSignature, label)
	}
	if _, ok := mldsaAlgorithm(fields[1]); !ok {
		return "", "", fmt.Errorf("%w: key file names unknown algorithm %q", ErrInvalidSignature, fields[1])
	}
	return fields[1], fields[2], nil
}

// VerifyReleaseDirHybrid verifies a release under both keys. It runs the whole
// first-key verification, exactly as VerifyReleaseDir does, then requires
// SHA256SUMS.hybrid.sig.json and accepts it only under both keys. The two
// signature files must describe the same release, and a listed key list must
// name the same two keys. A release without the second signature is refused:
// a verifier that holds the second key never falls back to one signature.
//
// Without an expected tag the first signature's tag is the expected one, so
// the second signature can never be for another release than the first.
func VerifyReleaseDirHybrid(dir string, trust HybridTrust, expectedTag string) (HybridVerifyReport, error) {
	if err := validateHybridTrust(trust); err != nil {
		return HybridVerifyReport{}, err
	}

	sumsRaw, err := readChecksums(dir)
	if err != nil {
		return HybridVerifyReport{}, err
	}
	firstRaw, err := readBoundedRegularFile(filepath.Join(dir, SignatureFile), maxEnvelopeSize)
	if err != nil {
		return HybridVerifyReport{}, fmt.Errorf("%w: read %s: %v", ErrInvalidSignature, SignatureFile, err)
	}
	firstSig, err := Decode(firstRaw)
	if err != nil {
		return HybridVerifyReport{}, err
	}
	first, err := verifyPayload(dir, firstSig, trust.Ed25519, expectedTag, sumsRaw)
	if err != nil {
		return HybridVerifyReport{}, err
	}
	hybridRaw, err := readBoundedRegularFile(filepath.Join(dir, HybridSignatureFile), maxHybridEnvelopeSize)
	if err != nil {
		return HybridVerifyReport{}, fmt.Errorf("%w: this release has no readable %s, and a second key was given: %v", ErrInvalidSignature, HybridSignatureFile, err)
	}
	hybrid, err := DecodeHybrid(hybridRaw)
	if err != nil {
		return HybridVerifyReport{}, err
	}
	mlPub, err := hex.DecodeString(hybrid.MLDSA.PublicKeyHex)
	if err != nil {
		return HybridVerifyReport{}, fmt.Errorf("%w: invalid mldsa public_key_hex", ErrInvalidSignature)
	}
	if !trustsSecondKey(trust, hybrid.MLDSA.Algorithm, mlPub) {
		return HybridVerifyReport{}, fmt.Errorf("%w: hybrid ML-DSA public key does not match the trusted second key", ErrInvalidSignature)
	}
	trusted := HybridPublicKeys{Ed25519: trust.Ed25519, MLDSAAlgorithm: hybrid.MLDSA.Algorithm, MLDSA: mlPub}
	if err := VerifyHybrid(hybrid, trusted, first.Tag, sumsRaw); err != nil {
		return HybridVerifyReport{}, err
	}

	if hybrid.SourceCommit != first.SourceCommit || hybrid.ScanBypassReason != first.ScanBypassReason {
		return HybridVerifyReport{}, fmt.Errorf("%w: %s and %s do not describe the same release", ErrInvalidSignature, SignatureFile, HybridSignatureFile)
	}
	entries, _, err := ParseChecksums(sumsRaw)
	if err != nil {
		return HybridVerifyReport{}, err
	}
	keyListVerified := false
	if listed, ok := entries[KeyListFile]; ok {
		listRaw, err := readBoundedRegularFile(filepath.Join(dir, KeyListFile), maxKeyListSize)
		if err != nil {
			return HybridVerifyReport{}, fmt.Errorf("%w: read %s: %v", ErrArtifactMismatch, KeyListFile, err)
		}
		if sha256Hex(listRaw) != listed {
			return HybridVerifyReport{}, fmt.Errorf("%w: digest mismatch for %s", ErrArtifactMismatch, KeyListFile)
		}
		list, err := DecodeKeyList(listRaw)
		if err != nil {
			return HybridVerifyReport{}, err
		}

		if list.SuiteID != hybrid.SuiteID || list.Ed25519PublicKeyHex != hybrid.Ed25519.PublicKeyHex || list.MLDSAPublicKeyHex != hybrid.MLDSA.PublicKeyHex {
			return HybridVerifyReport{}, fmt.Errorf("%w: %s names other keys than %s", ErrInvalidSignature, KeyListFile, HybridSignatureFile)
		}
		keyListVerified = true
	} else if err := RefuseStrayKeyList(dir); err != nil {
		return HybridVerifyReport{}, err
	}
	fingerprint, err := MLDSAFingerprint(hybrid.MLDSA.Algorithm, mlPub)
	if err != nil {
		return HybridVerifyReport{}, err
	}
	return HybridVerifyReport{
		Schema:             HybridVerifySchema,
		OK:                 true,
		SuiteID:            first.SuiteID,
		HybridSuiteID:      hybrid.SuiteID,
		Tag:                first.Tag,
		SourceCommit:       first.SourceCommit,
		PublicSourceCommit: first.PublicSourceCommit,
		ScanBypassReason:   first.ScanBypassReason,
		KeyID:              first.KeyID,
		PublicKeyHex:       first.PublicKeyHex,
		MLDSAAlgorithm:     hybrid.MLDSA.Algorithm,
		MLDSAFingerprint:   fingerprint,
		KeyListVerified:    keyListVerified,
		ChecksumsSHA256:    first.ChecksumsSHA256,
		FilesVerified:      first.FilesVerified,
	}, nil
}

// RefuseStrayKeyList refuses a release folder that holds a key list for which
// the caller has found no line in SHA256SUMS. Whatever lies under the name
// counts, a file, a link or a folder: no signature covers it, and a reader
// must not take a key from it.
func RefuseStrayKeyList(dir string) error {
	if _, err := os.Lstat(filepath.Join(dir, KeyListFile)); err == nil {
		return fmt.Errorf("%w: %s is in the release folder but %s does not list it, so no signature covers it", ErrInvalidSignature, KeyListFile, ChecksumsFile)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("%w: cannot tell whether an unlisted %s is in the release folder: %v", ErrInvalidSignature, KeyListFile, err)
	}
	return nil
}

// CheckKeyListListed is the same refusal for a caller that has verified a
// release under the first key alone. checksumsSHA256 is the digest that
// verification reported: SHA256SUMS is read again and must still have it.
func CheckKeyListListed(dir, checksumsSHA256 string) error {
	sumsRaw, err := readChecksums(dir)
	if err != nil {
		return err
	}
	if sha256Hex(sumsRaw) != checksumsSHA256 {
		return fmt.Errorf("%w: %s changed after it was verified", ErrArtifactMismatch, ChecksumsFile)
	}
	entries, _, err := ParseChecksums(sumsRaw)
	if err != nil {
		return err
	}
	if _, listed := entries[KeyListFile]; listed {
		return nil
	}
	return RefuseStrayKeyList(dir)
}
