package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/jqjson"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

const versionBinaryLimit = 256 << 20
const versionBuildInfoLimit = 2 << 20

var (
	// buildChannel and publicSourceCommit may be injected at link time for
	// public release builds without embedding a private-repository sourceCommit.
	buildChannel       string
	publicSourceCommit string
)

var openVersionSelf = openRunningVersionSelf
var errVersionCompanionUnavailable = errors.New("automatic BUILDINFO custody unavailable")

type versionBinary struct {
	Status string `json:"status"`
	SHA256 string `json:"sha256,omitempty"`
	Scope  string `json:"scope"`
}

type versionBuildInfo struct {
	Status               string           `json:"status"`
	Reference            *state.Reference `json:"reference"`
	SuppliedPin          bool             `json:"supplied_pin"`
	SourceManifestSHA256 string           `json:"source_manifest_sha256,omitempty"`
	SourceOnlyGitCommit  string           `json:"source_only_git_commit,omitempty"`
	Reason               string           `json:"reason,omitempty"`
}

type versionLandingReceipt struct {
	Status       string           `json:"status"`
	Reference    *state.Reference `json:"reference"`
	Verification string           `json:"verification"`
}

type versionProblem struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Fix     string `json:"fix"`
}

type versionReport struct {
	Schema             string                `json:"schema"`
	Version            string                `json:"version"`
	BuildChannel       string                `json:"build_channel,omitempty"`
	PublicSourceCommit string                `json:"public_source_commit,omitempty"`
	SourceCommit       string                `json:"source_commit,omitempty"`
	SourceStatus       string                `json:"source_status"`
	Binary             versionBinary         `json:"binary"`
	BuildInfo          versionBuildInfo      `json:"buildinfo"`
	LandingReceipt     versionLandingReceipt `json:"landing_receipt"`
	Problems           []versionProblem      `json:"problems"`
}

func runVersion(args []string, out, diag io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", false, "write a version report")
	buildInfo, selected := "", false
	fs.Func("buildinfo", "explicit BUILDINFO FILE@SHA256", func(value string) error {
		if selected {
			return errors.New("--buildinfo may be supplied only once")
		}
		buildInfo, selected = value, true
		return nil
	})
	verifyReceipt, verifyReceiptSelected := "", false
	fs.Func("verify-landing-receipt", "optional local LANDED .terminal.json FILE@SHA256 to verify", func(value string) error {
		if verifyReceiptSelected {
			return errors.New("--verify-landing-receipt may be supplied only once")
		}
		verifyReceipt, verifyReceiptSelected = value, true
		return nil
	})
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			if _, err := fmt.Fprintln(out, "Usage: kuku version [--json] [--buildinfo FILE@SHA256] [--verify-landing-receipt FILE@SHA256]"); err != nil {
				return reportWriteFailure(diag, err)
			}
			return 0
		}
		return usageRefusal(diag, err.Error(), "run kuku version [--json] [--buildinfo FILE@SHA256] [--verify-landing-receipt FILE@SHA256]")
	}
	if fs.NArg() != 0 {
		return usageRefusal(diag, "version accepts no positional arguments", "use only --json, --buildinfo FILE@SHA256, and --verify-landing-receipt FILE@SHA256")
	}
	var explicit *state.Reference
	if selected {
		ref, err := state.ParseReference(buildInfo)
		if err == nil && (!utf8.ValidString(ref.Path) || len(ref.Path) > 4096 || strings.ContainsRune(ref.Path, 0)) {
			err = errors.New("BUILDINFO reference path is not bounded UTF-8")
		}
		if err != nil {
			return usageRefusal(diag, err.Error(), "supply a canonical absolute BUILDINFO file and its SHA256")
		}
		explicit = &ref
	}
	var receiptPin *state.Reference
	if verifyReceiptSelected {
		ref, err := state.ParseReference(verifyReceipt)
		if err == nil && (!filepath.IsAbs(ref.Path) || filepath.Clean(ref.Path) != ref.Path || !utf8.ValidString(ref.Path) || len(ref.Path) > 4096 || strings.ContainsRune(ref.Path, 0)) {
			err = errors.New("landing receipt path must be a canonical absolute path")
		}
		if err != nil {
			return usageRefusal(diag, err.Error(), "supply a canonical absolute LANDED .terminal.json FILE@SHA256")
		}
		receiptPin = &ref
	}
	report := collectVersionReport(explicit)
	if receiptPin != nil {
		verifyVersionLandingReceipt(&report, *receiptPin)
	}
	var err error
	if *asJSON {
		err = json.NewEncoder(out).Encode(report)
	} else {
		err = writeVersionText(out, report)
	}
	if err != nil {
		return reportWriteFailure(diag, err)
	}
	for _, problem := range report.Problems {
		if _, err = fmt.Fprintf(diag, "kuku: %s: %s\nfix: %s\n", problem.Code, strconv.QuoteToGraphic(problem.Message), problem.Fix); err != nil {
			return reportWriteFailure(diag, err)
		}
	}
	if len(report.Problems) != 0 {
		return 4
	}
	return 0
}

func collectVersionReport(explicit *state.Reference) (r versionReport) {
	r = versionReport{Schema: "kuku.version.v1", Version: version, SourceCommit: sourceCommit, SourceStatus: "unavailable",
		Binary:         versionBinary{Status: "unavailable", Scope: "running-executable-file"},
		BuildInfo:      versionBuildInfo{Status: "unavailable", SuppliedPin: explicit != nil, Reason: "not examined: running binary unavailable"},
		LandingReceipt: versionLandingReceipt{Status: "unavailable", Verification: "not-performed"}, Problems: []versionProblem{}}
	switch buildChannel {
	case "", "development", "release":
		r.BuildChannel = buildChannel
	default:
		r.Problems = append(r.Problems, versionProblem{"VERSION_BUILD_METADATA_INVALID", "embedded build channel is not development or release", "rebuild with -X main.buildChannel=release or omit buildChannel"})
	}
	if publicSourceCommit != "" {
		if state.Hex(publicSourceCommit, 40) {
			r.PublicSourceCommit = publicSourceCommit
		} else {
			r.Problems = append(r.Problems, versionProblem{"VERSION_BUILD_METADATA_INVALID", "embedded public source commit is not a lowercase 40-hex commit ID", "rebuild with a lowercase 40-hex -X main.publicSourceCommit or omit it"})
		}
	}
	if r.SourceCommit != "" || r.PublicSourceCommit != "" {
		r.SourceStatus = "available"
	}
	self, err := openVersionSelf()
	if err != nil {
		r.Problems = append(r.Problems, versionProblem{"VERSION_BINARY_UNAVAILABLE", err.Error(), versionSelfUnavailableFix})
		return r
	}
	defer self.file.Close()
	defer func() {
		if err := self.verify(); err != nil {
			r.Binary = versionBinary{Status: "unavailable", Scope: "running-executable-file"}
			r.BuildInfo.Status, r.BuildInfo.Reason = "unavailable", "running binary changed or became unreadable"
			r.BuildInfo.SourceManifestSHA256, r.BuildInfo.SourceOnlyGitCommit = "", ""
			r.LandingReceipt = versionLandingReceipt{Status: "unavailable", Verification: "not-performed"}
			r.Problems = append(r.Problems, versionProblem{"VERSION_BINARY_UNAVAILABLE", err.Error(), versionSelfChangedFix})
			return
		}
		if explicit == nil && !self.named() {
			r.BuildInfo = versionBuildInfo{Status: "unavailable", Reason: "running executable has no stable named path; select --buildinfo explicitly"}
			r.LandingReceipt = versionLandingReceipt{Status: "unavailable", Verification: "not-performed"}
			kept := r.Problems[:0]
			for _, problem := range r.Problems {
				if problem.Code != "VERSION_BUILDINFO_INVALID" {
					kept = append(kept, problem)
				}
			}
			r.Problems = kept
		}
	}()
	r.Binary.Status, r.Binary.SHA256 = "available", self.sha256
	path := ""
	if explicit != nil {
		path = explicit.Path
	} else if self.named() {
		path = self.path + ".BUILDINFO.json"
	} else {
		r.BuildInfo.Reason = "running executable has no stable named path; select --buildinfo explicitly"
		return r
	}
	var companion *versionSelf
	if explicit == nil {
		companion = self
	}
	raw, err := readVersionBuildInfo(path, companion)
	if explicit == nil && errors.Is(err, errVersionCompanionUnavailable) {
		r.BuildInfo.Reason = err.Error()
		return r
	}
	if os.IsNotExist(err) && explicit == nil {
		r.BuildInfo.Reason = "no companion BUILDINFO"
		return r
	}
	if err != nil {
		r.BuildInfo.Status, r.BuildInfo.Reason = "invalid", err.Error()
		r.Problems = append(r.Problems, versionProblem{"VERSION_BUILDINFO_INVALID", err.Error(), "restore the exact regular BUILDINFO companion or select an explicit pinned reference"})
		return r
	}
	ref := state.Reference{Path: path, SHA256: state.Digest(raw)}
	r.BuildInfo.Reference, r.BuildInfo.SuppliedPin = &ref, explicit != nil
	if explicit != nil && explicit.SHA256 != ref.SHA256 {
		err = errors.New("BUILDINFO supplied digest differs from observed bytes")
	} else {
		err = applyVersionBuildInfo(&r, raw, runtime.GOOS+"/"+runtime.GOARCH)
	}
	if err != nil {
		r.BuildInfo.Status, r.BuildInfo.Reason = "invalid", err.Error()
		r.LandingReceipt = versionLandingReceipt{Status: "unavailable", Verification: "not-performed"}
		r.Problems = append(r.Problems, versionProblem{"VERSION_BUILDINFO_INVALID", err.Error(), "restore a BUILDINFO matching this executable's version, source and target fingerprint"})
		return r
	}
	r.BuildInfo.Status, r.BuildInfo.Reason = "binary-consistent", ""
	return r
}

type versionSelf struct {
	file         *os.File
	info         os.FileInfo
	sha256, path string
}

func hashVersionFile(f *os.File) (string, os.FileInfo, error) {
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > versionBinaryLimit {
		return "", nil, errors.New("running executable is not a bounded regular file")
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return "", nil, err
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, versionBinaryLimit+1))
	after, statErr := f.Stat()
	if err != nil || statErr != nil || n != before.Size() || !sameVersionFile(before, after) {
		return "", nil, errors.New("running executable changed while hashing")
	}
	return hex.EncodeToString(hash.Sum(nil)), after, nil
}

func sameVersionFile(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Mode() != b.Mode() || a.Size() != b.Size() || !a.ModTime().Equal(b.ModTime()) {
		return false
	}
	x, ok := a.Sys().(*syscall.Stat_t)
	y, other := b.Sys().(*syscall.Stat_t)
	return ok && other && x != nil && y != nil && x.Uid == y.Uid && x.Gid == y.Gid && x.Nlink == y.Nlink && sysport.Mtim(x) == sysport.Mtim(y) && sysport.Ctim(x) == sysport.Ctim(y)
}

func (s *versionSelf) verify() error {
	info, err := s.file.Stat()
	if err != nil {
		return err
	}
	if sameVersionFile(s.info, info) {
		return nil
	}

	digest, info, err := hashVersionFile(s.file)
	if err != nil || digest != s.sha256 {
		return errors.New("running executable bytes changed during observation")
	}
	s.info = info
	return nil
}
func (s *versionSelf) named() bool {
	if !utf8.ValidString(s.path) || len(s.path) > 4096 || !filepath.IsAbs(s.path) || filepath.Clean(s.path) != s.path {
		return false
	}
	physical, err := filepath.EvalSymlinks(s.path)
	if err != nil || physical != s.path {
		return false
	}
	info, err := os.Lstat(s.path)
	return err == nil && info.Mode().IsRegular() && sameVersionFile(s.info, info)
}

func openVersionBuildInfoRoot(path string) (*os.Root, os.FileInfo, error) {
	if path != "/" {
		return state.OpenReadRoot(path)
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, nil, err
	}
	info, err := root.Stat(".")
	named, namedErr := os.Lstat("/")
	if err != nil || namedErr != nil || !sameVersionFile(info, named) {
		_ = root.Close()
		return nil, nil, errors.New("BUILDINFO root identity unavailable")
	}
	return root, info, nil
}

func versionCompanionOwnerAllowed(info, executable os.FileInfo) bool {
	if info == nil || executable == nil {
		return false
	}
	file, ok := info.Sys().(*syscall.Stat_t)
	self, known := executable.Sys().(*syscall.Stat_t)
	return ok && known && file != nil && self != nil && (file.Uid == uint32(os.Geteuid()) || file.Uid == 0 || file.Uid == self.Uid)
}

func readVersionBuildInfo(path string, companion *versionSelf) ([]byte, error) {
	root, parent, err := openVersionBuildInfoRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if companion != nil && parent.Mode().Perm()&0022 != 0 {
		return nil, fmt.Errorf("%w: parent directory is group/other writable", errVersionCompanionUnavailable)
	}
	name := filepath.Base(path)
	before, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if companion != nil && !versionCompanionOwnerAllowed(before, companion.info) {
		return nil, fmt.Errorf("%w: file owner is not caller, root or executable owner", errVersionCompanionUnavailable)
	}
	if !before.Mode().IsRegular() || before.Mode().Perm()&0022 != 0 || before.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || before.Size() <= 0 || before.Size() > versionBuildInfoLimit {
		return nil, errors.New("BUILDINFO must be a bounded regular file without group/other writes")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !sameVersionFile(before, opened) {
		return nil, errors.New("BUILDINFO identity changed before reading")
	}
	raw, err := io.ReadAll(io.LimitReader(f, versionBuildInfoLimit+1))
	after, statErr := f.Stat()
	named, namedErr := root.Lstat(name)
	rootInfo, rootErr := root.Stat(".")
	renamedRoot, namedRoot, namedRootErr := openVersionBuildInfoRoot(filepath.Dir(path))
	if namedRootErr == nil {
		defer renamedRoot.Close()
	}
	if err != nil || statErr != nil || namedErr != nil || rootErr != nil || namedRootErr != nil || int64(len(raw)) != before.Size() || !sameVersionFile(before, after) || !sameVersionFile(after, named) || !sameVersionFile(parent, rootInfo) || !sameVersionFile(rootInfo, namedRoot) {
		return nil, errors.New("BUILDINFO bytes or custody changed during reading")
	}
	return raw, nil
}

func versionString(fields map[string]json.RawMessage, key string, max int) (string, error) {
	var value *string
	if json.Unmarshal(fields[key], &value) != nil || value == nil || *value == "" || len(*value) > max || !utf8.ValidString(*value) || strings.ContainsRune(*value, 0) {
		return "", fmt.Errorf("invalid BUILDINFO %s", key)
	}
	return *value, nil
}

func applyVersionBuildInfo(report *versionReport, raw []byte, target string) error {
	var fields map[string]json.RawMessage
	if err := state.Decode(raw, &fields); err != nil {
		return errors.New("BUILDINFO is not strict duplicate-free JSON")
	}
	if _, err := jqjson.DecodeJQ(raw); err != nil {
		return errors.New("BUILDINFO is not valid scalar Unicode JSON")
	}
	schema, err := versionString(fields, "schema", 128)
	if err != nil || schema != "kuku.local-build.v1" {
		return errors.New("unsupported BUILDINFO schema")
	}
	v, err := versionString(fields, "version", 128)
	if err != nil || v != report.Version {
		return errors.New("BUILDINFO version differs from running build")
	}
	source, err := versionString(fields, "source_commit", 40)
	if err != nil || !state.Hex(source, 40) {
		return errors.New("BUILDINFO source differs from running build")
	}
	if report.SourceCommit != "" && source != report.SourceCommit {
		return errors.New("BUILDINFO source differs from running build")
	}
	if report.SourceCommit == "" && report.PublicSourceCommit == "" {
		return errors.New("BUILDINFO source differs from running build")
	}
	manifest, err := versionString(fields, "source_manifest_sha256", 64)
	if err != nil || !state.Hex(manifest, 64) {
		return errors.New("invalid BUILDINFO manifest digest")
	}
	var rows []map[string]json.RawMessage
	if json.Unmarshal(fields["binaries"], &rows) != nil || len(rows) == 0 || len(rows) > 128 {
		return errors.New("invalid BUILDINFO binary inventory")
	}
	seen, matched := map[string]bool{}, false
	for _, row := range rows {
		rowTarget, e := versionString(row, "target", 128)
		if e != nil || seen[rowTarget] {
			return errors.New("invalid or duplicate BUILDINFO binary target")
		}
		seen[rowTarget] = true
		if _, e := versionString(row, "path", 4096); e != nil {
			return e
		}
		digest, e := versionString(row, "sha256", 64)
		if e != nil || !state.Hex(digest, 64) {
			return errors.New("invalid BUILDINFO binary digest")
		}
		if rowTarget == target {
			if digest != report.Binary.SHA256 {
				return errors.New("BUILDINFO binary digest differs from running executable")
			}
			matched = true
		}
	}
	if !matched {
		return errors.New("BUILDINFO has no running target")
	}
	publicSource := ""
	if rawSource, ok := fields["source_only_git_commit"]; ok {
		var source *string
		if json.Unmarshal(rawSource, &source) != nil || source == nil || !state.Hex(*source, 40) {
			return errors.New("invalid BUILDINFO public source commit")
		}
		publicSource = *source
	}
	if report.PublicSourceCommit != "" && publicSource != report.PublicSourceCommit {
		return errors.New("BUILDINFO public source differs from running build")
	}
	var landing *state.Reference
	if rawReceipt, ok := fields["landing_receipt"]; ok {
		var ref state.Reference
		if state.Decode(rawReceipt, &ref) != nil || ref.Path == "" || len(ref.Path) > 4096 || !utf8.ValidString(ref.Path) || strings.ContainsRune(ref.Path, 0) || !state.Hex(ref.SHA256, 64) {
			return errors.New("invalid BUILDINFO landing receipt reference")
		}
		landing = &ref
	}
	report.BuildInfo.SourceManifestSHA256 = manifest
	report.BuildInfo.SourceOnlyGitCommit = publicSource
	if landing != nil {
		report.LandingReceipt.Status, report.LandingReceipt.Reference = "supplied-reference", landing
	}
	return nil
}

func isDevelopmentVersionReport(r versionReport) bool {
	return (r.BuildChannel == "" || r.BuildChannel == "development") && r.PublicSourceCommit == "" && r.SourceCommit == "" && r.BuildInfo.Status == "unavailable" && len(r.Problems) == 0
}

// unstampedVersion is the source default for version. Release builds stamp
// their number with -X main.version; a build that kept the default has no
// release number to report.
const unstampedVersion = "0.1.0"

func writeVersionText(out io.Writer, r versionReport) error {
	if isDevelopmentVersionReport(r) && r.Version == unstampedVersion {
		_, err := fmt.Fprintln(out, "kuku development build")
		return err
	}
	if _, err := fmt.Fprintf(out, "kuku %s\n", r.Version); err != nil {
		return err
	}
	if r.PublicSourceCommit != "" {
		if _, err := fmt.Fprintln(out, "public-source", r.PublicSourceCommit); err != nil {
			return err
		}
	}
	if r.SourceCommit != "" {
		if _, err := fmt.Fprintf(out, "origin-source %s (private development repository; see release tag or source_only_git_commit)\n", r.SourceCommit); err != nil {
			return err
		}
	}
	if isDevelopmentVersionReport(r) {
		_, err := fmt.Fprintln(out, "development build")
		return err
	}
	if _, err := fmt.Fprintln(out, "binary-sha256", availableVersionText(r.Binary.SHA256)); err != nil {
		return err
	}
	if err := writeVersionBuildInfoText(out, r); err != nil {
		return err
	}
	if r.BuildInfo.SourceOnlyGitCommit != "" {
		if _, err := fmt.Fprintln(out, "source-only-git-commit", r.BuildInfo.SourceOnlyGitCommit); err != nil {
			return err
		}
	}
	return writeVersionLandingReceiptText(out, r)
}

func writeVersionBuildInfoText(out io.Writer, r versionReport) error {
	switch {
	case r.BuildInfo.Reference != nil:
		build := strconv.QuoteToGraphic(r.BuildInfo.Reference.Path) + "@" + r.BuildInfo.Reference.SHA256
		if r.BuildInfo.SuppliedPin && r.BuildInfo.Status == "binary-consistent" {
			build += " pin-matched"
		}
		if _, err := fmt.Fprintln(out, "buildinfo", build, availableVersionText(r.BuildInfo.Status)); err != nil {
			return err
		}
		_, err := fmt.Fprintln(out, "source-manifest-sha256", availableVersionText(r.BuildInfo.SourceManifestSHA256))
		return err
	case r.BuildInfo.Status == "unavailable":
		if r.BuildInfo.Reason == "" || r.BuildInfo.Reason == "no companion BUILDINFO" {
			if _, err := fmt.Fprintln(out, "buildinfo not present (optional; pass --buildinfo FILE@SHA256 to verify companion metadata)"); err != nil {
				return err
			}
		} else {
			if _, err := fmt.Fprintf(out, "buildinfo unavailable (%s)\n", strconv.QuoteToGraphic(r.BuildInfo.Reason)); err != nil {
				return err
			}
		}
		_, err := fmt.Fprintln(out, "source-manifest-sha256 not present (optional; requires BUILDINFO)")
		return err
	default:
		if _, err := fmt.Fprintln(out, "buildinfo", availableVersionText(r.BuildInfo.Status)); err != nil {
			return err
		}
		_, err := fmt.Fprintln(out, "source-manifest-sha256", availableVersionText(r.BuildInfo.SourceManifestSHA256))
		return err
	}
}

func writeVersionLandingReceiptText(out io.Writer, r versionReport) error {
	if r.LandingReceipt.Reference != nil {
		statusNote := "supplied-reference; verification " + r.LandingReceipt.Verification
		_, err := fmt.Fprintln(out, "landing-receipt", strconv.QuoteToGraphic(r.LandingReceipt.Reference.Path)+"@"+r.LandingReceipt.Reference.SHA256+" "+statusNote)
		return err
	}
	if r.BuildInfo.Status == "unavailable" {
		_, err := fmt.Fprintln(out, "landing-receipt not present (optional; requires BUILDINFO)")
		return err
	}
	if r.BuildInfo.Status == "binary-consistent" {
		_, err := fmt.Fprintln(out, "landing-receipt not present (optional)")
		return err
	}
	_, err := fmt.Fprintln(out, "landing-receipt unavailable")
	return err
}

func verifyVersionLandingReceipt(r *versionReport, pin state.Reference) {

	if r.SourceCommit == "" {
		r.Problems = append(r.Problems, versionProblem{
			Code:    "VERSION_LANDING_RECEIPT_UNBOUND",
			Message: "this build embeds no source commit, so no landing receipt can be bound to it; nothing was verified",
			Fix:     "use --verify-landing-receipt only with a build that embeds its source commit",
		})
		return
	}
	raw, err := os.ReadFile(pin.Path)
	if err != nil {
		r.LandingReceipt.Verification = "verification-failed"
		r.Problems = append(r.Problems, versionProblem{
			Code:    "VERSION_LANDING_RECEIPT_UNAVAILABLE",
			Message: "could not read supplied landing receipt file",
			Fix:     "pass a readable local LANDED .terminal.json FILE@SHA256",
		})
		return
	}
	sum := sha256.Sum256(raw)
	gotSHA := hex.EncodeToString(sum[:])
	if gotSHA != pin.SHA256 {
		r.LandingReceipt.Verification = "verification-failed"
		r.Problems = append(r.Problems, versionProblem{
			Code:    "VERSION_LANDING_RECEIPT_DIGEST_MISMATCH",
			Message: "supplied landing receipt file digest does not match pin",
			Fix:     "verify the receipt file SHA-256 and pass the exact FILE@SHA256",
		})
		return
	}
	var fields map[string]json.RawMessage
	var stateStr, candidate string
	if state.Decode(raw, &fields) != nil ||
		json.Unmarshal(fields["state"], &stateStr) != nil || stateStr != "LANDED" ||
		json.Unmarshal(fields["candidate"], &candidate) != nil || !state.Hex(candidate, 40) {
		r.LandingReceipt.Verification = "verification-failed"
		r.Problems = append(r.Problems, versionProblem{
			Code:    "VERSION_LANDING_RECEIPT_INVALID",
			Message: "supplied landing receipt is not a valid LANDED generation receipt",
			Fix:     "supply a guard LANDED .terminal.json receipt matching this release",
		})
		return
	}
	if candidate != r.SourceCommit {
		r.LandingReceipt.Verification = "verification-failed"
		r.Problems = append(r.Problems, versionProblem{
			Code:    "VERSION_LANDING_RECEIPT_CANDIDATE_MISMATCH",
			Message: "supplied landing receipt candidate differs from binary source commit",
			Fix:     "supply the LANDED receipt for commit " + r.SourceCommit,
		})
		return
	}
	if r.LandingReceipt.Reference != nil && r.LandingReceipt.Reference.SHA256 != pin.SHA256 {
		r.LandingReceipt.Verification = "verification-failed"
		r.Problems = append(r.Problems, versionProblem{
			Code:    "VERSION_LANDING_RECEIPT_BUILDINFO_MISMATCH",
			Message: "supplied landing receipt digest differs from BUILDINFO landing_receipt",
			Fix:     "supply the exact LANDED receipt referenced in BUILDINFO.json",
		})
		return
	}
	if r.LandingReceipt.Reference == nil {
		ref := pin
		r.LandingReceipt.Reference = &ref
		r.LandingReceipt.Status = "verified"
	}
	r.LandingReceipt.Verification = "verified-local-receipt"
}

func availableVersionText(value string) string {
	if value == "" {
		return "unavailable"
	}
	return value
}
