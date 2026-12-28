package kukunext

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	AttestationType          = "https://in-toto.io/Statement/v1"
	AttestationPredicateType = "https://github.com/prismyard/kukunochi/attestations/build/v1"

	// AttestationScope describes a successful VerifyAttestation. It belongs in
	// the caller's report, outside the unsigned Statement v1 wire format.
	AttestationScope = "The artifact bytes, exact manifest bytes and declared recipe match the unsigned statement. Export completeness, payload files, license compliance, SLSA provenance and publisher authority are unverified."

	attestDocumentLimit = 64 << 10
	attestManifestLimit = 16 << 20
	attestArtifactLimit = 512 << 20
)

// AttestationRecipe is supplied independently by the caller. The public
// identifiers, platform and input digests are declarations. The package
// never runs a builder, authenticates identities or fetches evidence URIs.
type AttestationRecipe struct {
	ArtifactName          string   `json:"artifact_name"`
	Platform              string   `json:"platform"`
	ToolchainSHA256       string   `json:"toolchain_sha256"`
	BuildDefinitionSHA256 string   `json:"build_definition_sha256"`
	Builder               string   `json:"builder"`
	Invocation            string   `json:"invocation"`
	Evidence              []string `json:"evidence,omitempty"`
}

type AttestationDigest struct {
	SHA256 string `json:"sha256"`
}

type AttestationSubject struct {
	Name   string            `json:"name"`
	Digest AttestationDigest `json:"digest"`
}

type AttestationPredicate struct {
	SourceCommit          string   `json:"source_commit"`
	SourceManifestSHA256  string   `json:"source_manifest_sha256"`
	Platform              string   `json:"platform"`
	ToolchainSHA256       string   `json:"toolchain_sha256"`
	BuildDefinitionSHA256 string   `json:"build_definition_sha256"`
	Builder               string   `json:"builder"`
	Invocation            string   `json:"invocation"`
	Evidence              []string `json:"evidence,omitempty"`
}

// Attestation is an unsigned in-toto Statement v1 with one binary subject.
type Attestation struct {
	Type          string               `json:"_type"`
	Subject       []AttestationSubject `json:"subject"`
	PredicateType string               `json:"predicateType"`
	Predicate     AttestationPredicate `json:"predicate"`
}

// AttestationComparison keeps independent build observations distinct even
// when the two claimed artifact digests agree.
type AttestationComparison struct {
	Match              bool     `json:"match"`
	SameArtifactDigest bool     `json:"same_artifact_digest"`
	SameBuildInputs    bool     `json:"same_build_inputs"`
	Differences        []string `json:"differences"`
}

func attestSHA256(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Attest hashes the original source or package manifest, including whitespace
// and any release_files. The manifest checks constrain declared mappings only.
// The caller supplies the artifact name and platform as recipe labels.
func Attest(artifact, manifest, recipe []byte) (Attestation, error) {
	return AttestReader(attestBytes(artifact), manifest, recipe)
}

// Avoid hashing a byte slice already known to exceed the stream limit.
func attestBytes(artifact []byte) io.Reader {
	if len(artifact) > attestArtifactLimit {
		return nil
	}
	return bytes.NewReader(artifact)
}

// AttestReader validates the recipe and manifest before reading the artifact.
// The stream must contain 1 byte through 512 MiB. An oversized stream consumes
// at most one extra byte. The caller retains responsibility for closing it.
func AttestReader(artifact io.Reader, manifest, recipe []byte) (Attestation, error) {
	var r AttestationRecipe
	if !attestDecode(recipe, attestDocumentLimit, &r) || !r.valid() {
		return Attestation{}, errors.New("ATTEST_RECIPE_INVALID")
	}
	var m attestManifest
	if !attestDecode(manifest, attestManifestLimit, &m) || !m.valid() {
		return Attestation{}, errors.New("ATTEST_MANIFEST_INVALID")
	}
	manifestSHA := attestSHA256(manifest)
	if artifact == nil {
		return Attestation{}, errors.New("ATTEST_ARTIFACT_INVALID")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(artifact, attestArtifactLimit+1))
	if err != nil || n == 0 || n > attestArtifactLimit {
		return Attestation{}, errors.New("ATTEST_ARTIFACT_INVALID")
	}
	return Attestation{
		Type:          AttestationType,
		PredicateType: AttestationPredicateType,
		Subject:       []AttestationSubject{{Name: r.ArtifactName, Digest: AttestationDigest{SHA256: hex.EncodeToString(h.Sum(nil))}}},
		Predicate: AttestationPredicate{
			SourceCommit:          m.SourceCommit,
			SourceManifestSHA256:  manifestSHA,
			Platform:              r.Platform,
			ToolchainSHA256:       r.ToolchainSHA256,
			BuildDefinitionSHA256: r.BuildDefinitionSHA256,
			Builder:               r.Builder,
			Invocation:            r.Invocation,
			Evidence:              r.Evidence,
		},
	}, nil
}

// VerifyAttestation checks the closed Kukunochi profile of Statement v1
// against the supplied bytes and expected recipe. See AttestationScope.
func VerifyAttestation(statement, artifact, manifest, recipe []byte) error {
	return VerifyAttestationReader(statement, attestBytes(artifact), manifest, recipe)
}

// VerifyAttestationReader validates all three records before reading the
// artifact under the same bound as AttestReader. See AttestationScope.
func VerifyAttestationReader(statement []byte, artifact io.Reader, manifest, recipe []byte) error {
	got, err := readAttestation(statement)
	if err != nil {
		return err
	}
	want, err := AttestReader(artifact, manifest, recipe)
	if err != nil {
		return err
	}
	if diff := compareAttestations(want, got).Differences; len(diff) > 0 {
		return errors.New(diff[0])
	}
	return nil
}

// CompareAttestations compares claims only. Independently verify both
// statements against their own artifacts before relying on the comparison.
func CompareAttestations(left, right []byte) (AttestationComparison, error) {
	a, err := readAttestation(left)
	if err != nil {
		return AttestationComparison{}, err
	}
	b, err := readAttestation(right)
	if err != nil {
		return AttestationComparison{}, err
	}
	return compareAttestations(a, b), nil
}

func compareAttestations(a, b Attestation) AttestationComparison {
	x, y := a.Subject[0], b.Subject[0]
	p, q := a.Predicate, b.Predicate
	out := AttestationComparison{Differences: []string{}, SameArtifactDigest: x.Digest == y.Digest}
	add := func(changed bool, code string) {
		if changed {
			out.Differences = append(out.Differences, code)
		}
	}
	add(!out.SameArtifactDigest, "ATTEST_ARTIFACT_MISMATCH")
	add(x.Name != y.Name, "ATTEST_SUBJECT_NAME_MISMATCH")
	beforeInputs := len(out.Differences)
	add(p.Platform != q.Platform, "ATTEST_PLATFORM_MISMATCH")
	add(p.SourceManifestSHA256 != q.SourceManifestSHA256, "ATTEST_MANIFEST_MISMATCH")
	add(p.SourceCommit != q.SourceCommit, "ATTEST_SOURCE_MISMATCH")
	add(p.ToolchainSHA256 != q.ToolchainSHA256, "ATTEST_TOOLCHAIN_MISMATCH")
	add(p.BuildDefinitionSHA256 != q.BuildDefinitionSHA256, "ATTEST_BUILD_DEFINITION_MISMATCH")
	out.SameBuildInputs = len(out.Differences) == beforeInputs
	add(p.Builder != q.Builder, "ATTEST_BUILDER_MISMATCH")
	add(p.Invocation != q.Invocation, "ATTEST_INVOCATION_MISMATCH")
	add(!slices.Equal(p.Evidence, q.Evidence), "ATTEST_EVIDENCE_MISMATCH")
	out.Match = len(out.Differences) == 0
	return out
}

func readAttestation(raw []byte) (Attestation, error) {
	var s Attestation
	if !attestDecode(raw, attestDocumentLimit, &s) {
		return Attestation{}, errors.New("ATTEST_STATEMENT_INVALID")
	}
	if s.Type != AttestationType {
		return Attestation{}, errors.New("ATTEST_STATEMENT_TYPE")
	}
	if s.PredicateType != AttestationPredicateType {
		return Attestation{}, errors.New("ATTEST_PREDICATE_TYPE")
	}
	if len(s.Subject) != 1 || !attestHex(s.Subject[0].Digest.SHA256, 64) {
		return Attestation{}, errors.New("ATTEST_SUBJECT_INVALID")
	}
	p := s.Predicate
	r := AttestationRecipe{
		ArtifactName:          s.Subject[0].Name,
		Platform:              p.Platform,
		ToolchainSHA256:       p.ToolchainSHA256,
		BuildDefinitionSHA256: p.BuildDefinitionSHA256,
		Builder:               p.Builder,
		Invocation:            p.Invocation,
		Evidence:              p.Evidence,
	}
	if !attestHex(p.SourceCommit, 40) || !attestHex(p.SourceManifestSHA256, 64) || !r.valid() {
		return Attestation{}, errors.New("ATTEST_PREDICATE_INVALID")
	}
	return s, nil
}

var (
	attestLabel    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,127}$`)
	attestPlatform = regexp.MustCompile(`^[a-z][a-z0-9]{0,31}/[a-z0-9]{1,32}$`)
)

func attestHex(s string, n int) bool {
	return len(s) == n && strings.Trim(s, "0123456789abcdef") == ""
}

func attestURI(s string) bool {
	if len(s) > 512 || !strings.HasPrefix(s, "https://") || strings.ContainsAny(s, "<>&?#%\\") {
		return false
	}
	for _, c := range s {
		if c < 33 || c > 126 {
			return false
		}
	}
	u, err := url.Parse(s)
	return err == nil && u.User == nil && u.Hostname() != "" && u.RawPath == ""
}

func (r AttestationRecipe) valid() bool {
	if !attestLabel.MatchString(r.ArtifactName) || !attestPlatform.MatchString(r.Platform) || len(r.Evidence) > 32 {
		return false
	}
	if !attestHex(r.ToolchainSHA256, 64) || !attestHex(r.BuildDefinitionSHA256, 64) {
		return false
	}
	for _, s := range []string{r.Builder, r.Invocation} {
		if !attestLabel.MatchString(s) && !attestURI(s) {
			return false
		}
	}
	for i, s := range r.Evidence {
		if slices.Contains(r.Evidence[:i], s) || !(attestURI(s) || strings.HasPrefix(s, "sha256:") && attestHex(s[7:], 64)) {
			return false
		}
	}
	return true
}

type attestManifest struct {
	Schema              string              `json:"schema"`
	SourceCommit        string              `json:"source_commit"`
	PrivacyPolicySHA256 string              `json:"privacy_policy_sha256"`
	Files               []attestSourceFile  `json:"files"`
	ReleaseFiles        []attestReleaseFile `json:"release_files,omitempty"`
}

type attestSourceFile struct {
	Source       string `json:"source"`
	Export       string `json:"export"`
	SourceSHA256 string `json:"source_sha256"`
	ExportSHA256 string `json:"export_sha256"`
	Transform    string `json:"transform"`
}

type attestReleaseFile struct {
	Export string `json:"export"`
	SHA256 string `json:"sha256"`
	Origin string `json:"origin"`
}

func attestPath(s string) bool {
	if s == "." || len(s) > 4096 || !fs.ValidPath(s) || strings.ContainsAny(s, "\\:") {
		return false
	}
	for part := range strings.SplitSeq(s, "/") {
		if part == ".jj" || part == ".git" || strings.HasPrefix(part, ".kuku-package-") {
			return false
		}
	}
	for _, c := range s {
		if c < 32 || c == 127 {
			return false
		}
	}
	return true
}

// Exact-byte assets are exported under public names. This mapping is shared
// by convention with cmd/kuku-release's assetPaths. The public binary must
// not depend on the private exporter.
func attestAssetSource(dest string) string {
	switch dest {
	case "LICENSE", "NOTICE", "CONTRIBUTING.md", "CREDITS.md", "MACOS.md", "NEXT.md", "README.md",
		"RELEASE_NOTES.md", "REPRODUCING.md", "SECURITY.md", "SETUP.md", "STONES.md", "TRUST_ROOT.md",
		"ci/README.md", "ci/rebuild.sh",
		"WORKSETS.md", "examples/policy.json", "examples/settings.md", "skills/kuku/SKILL.md":
		return "release/" + dest
	case "THIRD_PARTY_NOTICES.md":
		return "third_party/go-toml-LICENSE.txt"
	}
	return ""
}

func attestPublicGo(dest string) bool {
	base, dir := path.Base(dest), path.Dir(dest)
	if !strings.HasSuffix(base, ".go") || strings.HasSuffix(base, "_test.go") ||
		strings.HasPrefix(base, ".") || strings.HasPrefix(base, "_") {
		return false
	}

	if base == "house.go" || strings.HasPrefix(base, "house_") {
		return false
	}
	if dir == "cmd/kuku" || dir == "switchgate" {
		return true
	}
	sub, ok := strings.CutPrefix(dir, "internal/")
	if !ok {
		return false
	}
	first, _, _ := strings.Cut(sub, "/")
	switch first {
	case "entry", "houseplan", "bough", "install", "kukustones", "testcadence":
		return false
	}
	return true
}

// The one vendored dependency, golang.org/x/sys/unix, is exported as the
// exact files `go mod vendor` writes: the module list, the module's LICENSE
// and PATENTS, and the flat unix package directory. The exporter pins the
// bytes; this mirrors only the admitted paths.
const attestVendoredUnix = "vendor/golang.org/x/sys/unix/"

func attestVendored(dest string) bool {
	switch dest {
	case "vendor/modules.txt", "vendor/golang.org/x/sys/LICENSE", "vendor/golang.org/x/sys/PATENTS":
		return true
	}
	base, ok := strings.CutPrefix(dest, attestVendoredUnix)
	return ok && base != "" && !strings.Contains(base, "/")
}

func (f attestSourceFile) valid() bool {
	const prefix = "native/trunk-guard/"
	if !attestPath(f.Source) || !attestPath(f.Export) || !attestHex(f.SourceSHA256, 64) || !attestHex(f.ExportSHA256, 64) {
		return false
	}
	if asset := attestAssetSource(f.Export); asset != "" {
		return f.Source == prefix+asset && f.Transform == "exact-bytes" && f.SourceSHA256 == f.ExportSHA256
	}
	if f.Source != prefix+f.Export {
		return false
	}
	switch {
	case f.Export == "go.sum":
		return f.Transform == "module-sum-exact-bytes" && f.SourceSHA256 == f.ExportSHA256
	case attestVendored(f.Export):
		return f.Transform == "vendored-exact-bytes" && f.SourceSHA256 == f.ExportSHA256
	}
	switch f.Export {
	case "go.mod":
		return f.Transform == "module-path"
	case "internal/settings/settings.go":
		return f.Transform == "go-imports-comments-and-public-stones"
	case "internal/settings/freeze.go":
		return f.Transform == "go-imports-comments-and-public-stones-configure"
	case "internal/kukulocal/public_bough_check.go":
		return f.Transform == "go-imports-comments-and-public-bough-stones"
	default:
		return f.Transform == "go-imports-and-comments" && attestPublicGo(f.Export)
	}
}

func (f attestReleaseFile) valid() bool {

	if !attestLabel.MatchString(f.Origin) || !attestHex(f.SHA256, 64) || !attestPath(f.Export) {
		return false
	}
	root, _, _ := strings.Cut(f.Export, "/")
	switch root {
	case "SOURCE_MANIFEST.json", "BUILDINFO.json", "SHA256SUMS", "SHA256SUMS.sig.json", "vendor":
		return false
	}

	switch path.Base(f.Export) {
	case "go.mod", "go.sum", "go.work", "go.work.sum":
		return false
	}

	switch path.Ext(f.Export) {
	case ".go", ".c", ".cc", ".cpp", ".cxx", ".m", ".h", ".hh", ".hpp", ".hxx",
		".f", ".F", ".for", ".f90", ".s", ".S", ".sx", ".swig", ".swigcxx", ".syso":
		return false
	}
	return attestAssetSource(f.Export) == "" && !strings.HasSuffix(f.Export, ".BUILDINFO.json")
}

func (m attestManifest) valid() bool {
	if m.Schema != "kuku.source-export.v2" || !attestHex(m.SourceCommit, 40) || !attestHex(m.PrivacyPolicySHA256, 64) {
		return false
	}
	previous := ""
	seen := map[string]bool{}
	var destinations []string
	var settings, local bool
	for _, f := range m.Files {
		if f.Source <= previous || seen[f.Export] || !f.valid() {
			return false
		}
		previous = f.Source
		seen[f.Export] = true
		destinations = append(destinations, f.Export)
		switch path.Dir(f.Export) {
		case "internal/settings":
			settings = true
		case "internal/kukulocal":
			local = true
		}
	}

	for _, name := range []string{"cmd/kuku/main.go", "go.mod", "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md"} {
		if !seen[name] {
			return false
		}
	}

	if local && !seen["internal/kukulocal/public_bough_check.go"] {
		return false
	}
	if (settings || local) && (!seen["internal/settings/settings.go"] || !seen["internal/settings/freeze.go"]) {
		return false
	}
	if seen["internal/qualification/off_launch_linux.go"] {
		for _, file := range []string{"advice.go", "runner.go", "off_launch_other.go"} {
			if !seen["internal/qualification/"+file] {
				return false
			}
		}
	}

	vendorAnchors := []string{"internal/sysport/sysport_darwin.go", "go.sum", "vendor/modules.txt", "vendor/golang.org/x/sys/LICENSE", "vendor/golang.org/x/sys/PATENTS"}
	vendored := slices.ContainsFunc(destinations, attestVendored) || seen["go.sum"] || seen["internal/sysport/sysport_darwin.go"]
	for _, name := range vendorAnchors {
		if vendored != seen[name] {
			return false
		}
	}
	for _, f := range m.ReleaseFiles {
		if seen[f.Export] || !f.valid() {
			return false
		}
		seen[f.Export] = true
		destinations = append(destinations, f.Export)
	}

	slices.Sort(destinations)
	for _, dest := range destinations {
		i, _ := slices.BinarySearch(destinations, dest+"/")
		if i < len(destinations) && strings.HasPrefix(destinations[i], dest+"/") {
			return false
		}
	}
	return true
}

// Reject duplicate keys and case aliases before encoding/json folds them.
// These three schemas have only string leaves and one mixed-case key.
func attestDecode(raw []byte, limit int, dst any) bool {
	if len(raw) == 0 || len(raw) > limit || !utf8.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if !attestValue(d, 0) {
		return false
	}
	if _, err := d.Token(); err != io.EOF {
		return false
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(dst) == nil
}

func attestKey(k string) bool {
	if k == "predicateType" {
		return true
	}
	return k != "predicatetype" && strings.Trim(k, "abcdefghijklmnopqrstuvwxyz_0123456789") == ""
}

func attestValue(d *json.Decoder, depth int) bool {
	if depth > 5 {
		return false
	}
	token, err := d.Token()
	if err != nil {
		return false
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			key, e := d.Token()
			k, ok := key.(string)
			if e != nil || !ok || len(k) > 64 || len(seen) >= 16 || seen[k] || !attestKey(k) {
				return false
			}
			seen[k] = true
			if !attestValue(d, depth+1) {
				return false
			}
		}
		end, e := d.Token()
		return e == nil && end == json.Delim('}')
	case json.Delim('['):
		for i := 0; d.More(); i++ {
			if i >= 16384 || !attestValue(d, depth+1) {
				return false
			}
		}
		end, e := d.Token()
		return e == nil && end == json.Delim(']')
	default:
		s, ok := token.(string)
		return ok && len(s) <= 4096 && !strings.ContainsRune(s, utf8.RuneError)
	}
}
