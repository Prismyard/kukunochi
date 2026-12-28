package receipt

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// PortableReceiptSchema identifies the versioned Kukunochi portable receipt predicate.
	PortableReceiptSchema = "kuku.portable-receipt.v1"
	// PortableStatementType is the in-toto Statement v1 envelope type URI.
	PortableStatementType = "https://in-toto.io/Statement/v1"
	// PortablePredicateType is the Kukunochi portable receipt predicate type URI.
	PortablePredicateType = "https://kukunochi.dev/receipt/v1"

	// PortableSignatureMethodNone declares that no cryptographic signature is attached in v1.
	PortableSignatureMethodNone = "none"
	// PortableTrustModelUnsigned declares an unsigned content-addressed receipt.
	PortableTrustModelUnsigned = "unsigned-content-addressed"
	// PortableSLSALevelNone declares that no SLSA build level is claimed or inferred.
	PortableSLSALevelNone = "none"

	// PortableVerifySchema identifies the structured output of VerifyPortableReceipt.
	PortableVerifySchema = "kuku.portable-receipt-verify.v1"

	// PortableQualificationSchema identifies an optional portable supplement JSON input.
	PortableQualificationSchema = "kuku.portable-qualification.v1"

	// PortableOmissionsRecorded means the source explicitly listed omitted checks (possibly empty).
	PortableOmissionsRecorded = "recorded"
	// PortableOmissionsNotRecorded means the source did not state which checks were omitted.
	PortableOmissionsNotRecorded = "not_recorded"

	// PortableTimestampRecorded means terminal.timestamp_utc came from the source receipt.
	PortableTimestampRecorded = "recorded"
	// PortableTimestampNotRecorded means the source receipt format does not record a timestamp.
	PortableTimestampNotRecorded = "not_recorded"

	// PortablePlatformRecorded means predicate.platform came from the source record.
	PortablePlatformRecorded = "recorded"
	// PortablePlatformNotRecorded means the source record did not record an execution platform.
	PortablePlatformNotRecorded = "not_recorded"

	// PortableMembersRecorded means predicate.members holds the complete recorded member list (possibly empty).
	PortableMembersRecorded = "recorded"
	// PortableMembersNotRecorded means the source record did not record its member set.
	PortableMembersNotRecorded = "not_recorded"

	// PortablePolicyRecorded means predicate.policy_sha256 came from the source record.
	PortablePolicyRecorded = "recorded"
	// PortablePolicyNotRecorded means the source record did not record a policy digest.
	PortablePolicyNotRecorded = "not_recorded"

	// PortablePolicySourceCommitted means predicate.policy_sha256 is the SHA-256 of the governing committed .kuku/policy.json.
	PortablePolicySourceCommitted = "committed"
	// PortablePolicySourceLocalProfile means predicate.policy_sha256 is the local profile digest (no committed .kuku/policy.json governed).
	PortablePolicySourceLocalProfile = "local-profile"

	boughIntentSchema       = "kukunochi.bough-intent.v1"
	boughNativeLandSchema   = "kukunochi.bough-native-land.v1"
	boughAnchorSchema       = "kukunochi.bough-anchor.v1"
	boughIndexSchema        = "kukunochi.bough-index.v1"
	boughFormationSchema    = "kukunochi.bough-formation.v1"
	boughEventSchema        = "kukunochi.bough-event.v1"
	foldNativeRequestSchema = "kuku.fold-native-request.v1"

	// PortableReceiptScope documents what offline verification establishes and what it does not.
	PortableReceiptScope = "Integrity of the unsigned portable receipt matches receipt_digest and no known local path pattern was found. No cryptographic signature, issuer identity, repository state, or SLSA build level is claimed or verified."
	// PortableReceiptFailureScope is emitted when verification fails so failures never claim a digest match.
	PortableReceiptFailureScope = "Verification failed. No integrity, check outcome, signature, issuer identity, or SLSA build level claim is established."

	portableMaxReceiptBytes = 2 << 20
	portableMaxLocalBytes   = 16 << 20
	portableMaxChecks       = 256
	portableMaxOmitted      = 256
	portableMaxMembers      = 1024
	portableMaxToolPins     = 256
	portableMaxTextBytes    = 4096
)

var (
	// ErrPortableInvalidJSON marks malformed, duplicate-key, trailing-byte, or oversized JSON.
	ErrPortableInvalidJSON = errors.New("PORTABLE_RECEIPT_INVALID_JSON")
	// ErrPortableSchema marks schema, envelope, type, or invariant violations.
	ErrPortableSchema = errors.New("PORTABLE_RECEIPT_SCHEMA_INVALID")
	// ErrPortableTrustClaim marks unsupported signature, trust model, or SLSA level claims.
	ErrPortableTrustClaim = errors.New("PORTABLE_RECEIPT_TRUST_CLAIM_REFUSED")
	// ErrPortableLocalPath marks leaked filesystem paths, URIs, or machine-local identifiers.
	ErrPortableLocalPath = errors.New("PORTABLE_RECEIPT_LOCAL_PATH_LEAK")
	// ErrPortableDigestMismatch marks a receipt_digest that does not match the canonical statement.
	ErrPortableDigestMismatch = errors.New("PORTABLE_RECEIPT_DIGEST_MISMATCH")
	// ErrPortableExpectation marks a valid receipt that fails caller-supplied expectations.
	ErrPortableExpectation = errors.New("PORTABLE_RECEIPT_EXPECTATION_MISMATCH")
	// ErrPortableUnsupportedSource marks an unrecognized local terminal or qualification schema.
	ErrPortableUnsupportedSource = errors.New("PORTABLE_RECEIPT_UNSUPPORTED_SOURCE")
)

type portableError struct {
	sentinel error
	code     string
	message  string
}

func (e *portableError) Error() string { return e.code + ": " + e.message }
func (e *portableError) Unwrap() error { return e.sentinel }

func newPortableError(sentinel error, code, format string, args ...any) error {
	return &portableError{sentinel: sentinel, code: code, message: fmt.Sprintf(format, args...)}
}

func portableErrorCode(err error) string {
	var pe *portableError
	if errors.As(err, &pe) {
		return pe.code
	}
	return "PORTABLE_RECEIPT_INVALID"
}

func portableErrorMessage(err error) string {
	var pe *portableError
	if errors.As(err, &pe) {
		return pe.message
	}
	return err.Error()
}

// PortableTrust explicitly records the absence of signatures and SLSA claims in v1.
type PortableTrust struct {
	SignatureMethod string `json:"signature_method"`
	TrustModel      string `json:"trust_model"`
	SLSALevel       string `json:"slsa_level"`
}

// DefaultPortableTrust returns the only trust declaration accepted by v1.
func DefaultPortableTrust() PortableTrust {
	return PortableTrust{
		SignatureMethod: PortableSignatureMethodNone,
		TrustModel:      PortableTrustModelUnsigned,
		SLSALevel:       PortableSLSALevelNone,
	}
}

// PortableDigest holds standard in-toto v1 content-addressed Git digests.
type PortableDigest struct {
	GitCommit string `json:"gitCommit"`
	GitTree   string `json:"gitTree"`
}

// PortableSubject names the protected line and binds its candidate commit and tree.
type PortableSubject struct {
	Name   string         `json:"name"`
	Digest PortableDigest `json:"digest"`
}

// PortableRevision identifies a commit and optional tree with full lowercase hex digests.
type PortableRevision struct {
	Commit string `json:"commit"`
	Tree   string `json:"tree,omitempty"`
}

// PortableMember records an original member commit and whether its change survived.
type PortableMember struct {
	Commit   string `json:"commit"`
	Survived bool   `json:"survived"`
	Status   string `json:"status"`
	Note     string `json:"note,omitempty"`
}

// PortableCheckRun records one executed (or explicitly reused) check without local paths.
type PortableCheckRun struct {
	ID           string `json:"id"`
	ToolName     string `json:"tool_name"`
	ToolSHA256   string `json:"tool_sha256,omitempty"`
	PolicySHA256 string `json:"policy_sha256,omitempty"`
	OutputSHA256 string `json:"output_sha256,omitempty"`
	ExitCode     int    `json:"exit_code"`
	Outcome      string `json:"outcome"`
	Reused       bool   `json:"reused,omitempty"`
}

// PortableCheckOmitted explicitly records a check or check class that was not run.
type PortableCheckOmitted struct {
	ID     string `json:"id"`
	Class  string `json:"class,omitempty"`
	Reason string `json:"reason"`
}

// PortableToolPin binds a portable tool basename to its content-addressed SHA-256 digest.
type PortableToolPin struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Role   string `json:"role,omitempty"`
}

// PortableTerminal binds the source terminal state, digest, and UTC timestamp without paths.
// When the source receipt format records no timestamp, TimestampUTC is omitted and
// TimestampStatus is set to PortableTimestampNotRecorded rather than inventing a clock time.
type PortableTerminal struct {
	State               string `json:"state"`
	SourceReceiptSHA256 string `json:"source_receipt_sha256"`
	TimestampUTC        string `json:"timestamp_utc,omitempty"`
	TimestampStatus     string `json:"timestamp_status,omitempty"`
}

// PortablePredicate holds all Honest-Green evidence inside the in-toto Statement v1 envelope.
type PortablePredicate struct {
	Schema           string                 `json:"schema"`
	Trust            PortableTrust          `json:"trust"`
	Operation        string                 `json:"operation,omitempty"`
	Platform         string                 `json:"platform,omitempty"`
	PlatformStatus   string                 `json:"platform_status,omitempty"`
	Line             string                 `json:"line"`
	Candidate        PortableRevision       `json:"candidate"`
	Base             PortableRevision       `json:"base"`
	RollbackOf       string                 `json:"rollback_of,omitempty"`
	ExternalRollback bool                   `json:"external_rollback,omitempty"`
	Members          []PortableMember       `json:"members,omitempty"`
	MembersStatus    string                 `json:"members_status,omitempty"`
	ChecksRun        []PortableCheckRun     `json:"checks_run"`
	ChecksOmitted    []PortableCheckOmitted `json:"checks_omitted"`
	OmissionsStatus  string                 `json:"omissions_status"`
	ToolPins         []PortableToolPin      `json:"tool_pins"`
	PolicySHA256     string                 `json:"policy_sha256,omitempty"`
	PolicyStatus     string                 `json:"policy_status,omitempty"`
	PolicySource     string                 `json:"policy_source,omitempty"`
	Terminal         PortableTerminal       `json:"terminal"`
}

// PortableReceipt is an unsigned in-toto Statement v1 paired with its canonical SHA-256 digest.
type PortableReceipt struct {
	Type          string            `json:"_type"`
	Subject       []PortableSubject `json:"subject"`
	PredicateType string            `json:"predicateType"`
	Predicate     PortablePredicate `json:"predicate"`
	ReceiptDigest string            `json:"receipt_digest"`
}

// portableUnsignedStatement is the exact canonical payload hashed into receipt_digest.
type portableUnsignedStatement struct {
	Type          string            `json:"_type"`
	Subject       []PortableSubject `json:"subject"`
	PredicateType string            `json:"predicateType"`
	Predicate     PortablePredicate `json:"predicate"`
}

// PortableReceiptInput supplies normalized, path-free facts to BuildPortableReceipt.
type PortableReceiptInput struct {
	Operation        string
	Platform         string
	PlatformStatus   string
	Line             string
	Candidate        PortableRevision
	Base             PortableRevision
	RollbackOf       string
	ExternalRollback bool
	Members          []PortableMember
	MembersStatus    string
	ChecksRun        []PortableCheckRun
	ChecksOmitted    []PortableCheckOmitted
	OmissionsStatus  string
	ToolPins         []PortableToolPin
	PolicySHA256     string
	PolicyStatus     string
	PolicySource     string
	Terminal         PortableTerminal
	Trust            *PortableTrust
	LocalPaths       []string
	LocalHosts       []string
}

// ExportOptions configures ExportPortableReceiptFromLocal.
type ExportOptions struct {
	QualificationPath      string
	StateDir               string
	ExpectedTerminalSHA256 string
	Line                   string
	BaseCommit             string
	BaseTree               string
	CandidateCommit        string
	CandidateTree          string
	PolicySHA256           string
	Members                []PortableMember
	MembersRecorded        bool
	ChecksOmitted          []PortableCheckOmitted
	OmissionsRecorded      bool
	ToolPins               []PortableToolPin
	LocalPaths             []string
	LocalHostnames         []string
	SkipAutoHostname       bool
}

// VerifyExpectations defines optional caller-supplied acceptance checks for offline verification.
type VerifyExpectations struct {
	ExpectedCandidate     string            `json:"expected_candidate,omitempty"`
	ExpectedTree          string            `json:"expected_tree,omitempty"`
	ExpectedLine          string            `json:"expected_line,omitempty"`
	ExpectedOperation     string            `json:"expected_operation,omitempty"`
	ExpectedPlatform      string            `json:"expected_platform,omitempty"`
	ExpectedPolicySHA256  string            `json:"expected_policy_sha256,omitempty"`
	ExpectedTerminalState string            `json:"expected_terminal_state,omitempty"`
	RequiredMembers       []string          `json:"required_members,omitempty"`
	ExactMembers          bool              `json:"exact_members,omitempty"`
	RequiredToolPins      map[string]string `json:"required_tool_pins,omitempty"`
	ForbidOmitted         bool              `json:"forbid_omitted,omitempty"`
}

// VerifyResult is returned by VerifyPortableReceipt for both PASS and FAIL outcomes.
type VerifyResult struct {
	Schema          string           `json:"schema"`
	OK              bool             `json:"ok"`
	Code            string           `json:"code"`
	Message         string           `json:"message"`
	ReceiptDigest   string           `json:"receipt_digest,omitempty"`
	Operation       string           `json:"operation,omitempty"`
	RollbackOf      string           `json:"rollback_of,omitempty"`
	Platform        string           `json:"platform,omitempty"`
	PlatformStatus  string           `json:"platform_status,omitempty"`
	Line            string           `json:"line,omitempty"`
	Candidate       string           `json:"candidate,omitempty"`
	Tree            string           `json:"tree,omitempty"`
	TerminalState   string           `json:"terminal_state,omitempty"`
	Trust           PortableTrust    `json:"trust"`
	MembersStatus   string           `json:"members_status,omitempty"`
	PolicyStatus    string           `json:"policy_status,omitempty"`
	PolicySource    string           `json:"policy_source,omitempty"`
	ChecksRun       int              `json:"checks_run"`
	ChecksNonGreen  int              `json:"checks_non_green"`
	ChecksSkipped   int              `json:"checks_skipped"`
	ChecksOmitted   int              `json:"checks_omitted"`
	OmissionsStatus string           `json:"omissions_status,omitempty"`
	Scope           string           `json:"scope"`
	Receipt         *PortableReceipt `json:"receipt,omitempty"`
}

// BuildPortableReceipt validates, normalizes, scrubs, digests, and encodes a portable receipt.
func BuildPortableReceipt(input PortableReceiptInput) ([]byte, PortableReceipt, error) {
	trust := DefaultPortableTrust()
	if input.Trust != nil {
		trust = *input.Trust
	}
	if err := validatePortableTrust(trust); err != nil {
		return nil, PortableReceipt{}, err
	}

	line := cleanBookmarkName(input.Line)
	checksRun := make([]PortableCheckRun, len(input.ChecksRun))
	for i, c := range input.ChecksRun {
		c.ToolName = portableToolName(c.ToolName)
		if c.PolicySHA256 == "" {
			c.PolicySHA256 = input.PolicySHA256
		}
		checksRun[i] = c
	}
	checksOmitted := make([]PortableCheckOmitted, len(input.ChecksOmitted))
	copy(checksOmitted, input.ChecksOmitted)

	omissionsStatus := input.OmissionsStatus
	if omissionsStatus == "" {
		if len(checksOmitted) > 0 {
			omissionsStatus = PortableOmissionsRecorded
		} else {
			omissionsStatus = PortableOmissionsNotRecorded
		}
	}

	members := make([]PortableMember, len(input.Members))
	copy(members, input.Members)
	membersStatus := input.MembersStatus
	if membersStatus == "" && len(members) > 0 {
		membersStatus = PortableMembersRecorded
	}

	toolPins := canonicalToolPins(input.ToolPins, checksRun)

	timestampUTC := input.Terminal.TimestampUTC
	if timestampUTC != "" {
		if t, err := time.Parse(time.RFC3339Nano, timestampUTC); err == nil {
			timestampUTC = t.UTC().Format(time.RFC3339Nano)
		}
	}

	unsigned := portableUnsignedStatement{
		Type: PortableStatementType,
		Subject: []PortableSubject{{
			Name: line,
			Digest: PortableDigest{
				GitCommit: input.Candidate.Commit,
				GitTree:   input.Candidate.Tree,
			},
		}},
		PredicateType: PortablePredicateType,
		Predicate: PortablePredicate{
			Schema:           PortableReceiptSchema,
			Trust:            trust,
			Operation:        input.Operation,
			Platform:         input.Platform,
			PlatformStatus:   input.PlatformStatus,
			Line:             line,
			Candidate:        input.Candidate,
			Base:             input.Base,
			RollbackOf:       input.RollbackOf,
			ExternalRollback: input.ExternalRollback,
			Members:          members,
			MembersStatus:    membersStatus,
			ChecksRun:        checksRun,
			ChecksOmitted:    checksOmitted,
			OmissionsStatus:  omissionsStatus,
			ToolPins:         toolPins,
			PolicySHA256:     input.PolicySHA256,
			PolicyStatus:     input.PolicyStatus,
			PolicySource:     input.PolicySource,
			Terminal: PortableTerminal{
				State:               input.Terminal.State,
				SourceReceiptSHA256: input.Terminal.SourceReceiptSHA256,
				TimestampUTC:        timestampUTC,
				TimestampStatus:     input.Terminal.TimestampStatus,
			},
		},
	}

	digest, err := canonicalStatementDigest(unsigned)
	if err != nil {
		return nil, PortableReceipt{}, err
	}
	rec := PortableReceipt{
		Type:          unsigned.Type,
		Subject:       unsigned.Subject,
		PredicateType: unsigned.PredicateType,
		Predicate:     unsigned.Predicate,
		ReceiptDigest: digest,
	}

	if err := validatePortableReceipt(rec); err != nil {
		return nil, PortableReceipt{}, err
	}
	if err := ValidateNoLocalPaths(rec); err != nil {
		return nil, PortableReceipt{}, err
	}
	if err := validateNoBans(rec, input.LocalPaths, input.LocalHosts); err != nil {
		return nil, PortableReceipt{}, err
	}

	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return nil, PortableReceipt{}, err
	}
	raw = append(raw, '\n')
	if len(raw) > portableMaxReceiptBytes {
		return nil, PortableReceipt{}, newPortableError(ErrPortableSchema, "PORTABLE_RECEIPT_TOO_LARGE", "portable receipt exceeds %d bytes", portableMaxReceiptBytes)
	}
	return raw, rec, nil
}

func countCheckStates(checks []PortableCheckRun) (nonGreen, skipped int) {
	for _, c := range checks {
		if c.Outcome != "GREEN" {
			nonGreen++
		}
		if c.Outcome == "SKIPPED" {
			skipped++
		}
	}
	return nonGreen, skipped
}

func hasExpectations(expect VerifyExpectations) bool {
	return expect.ExpectedCandidate != "" ||
		expect.ExpectedTree != "" ||
		expect.ExpectedLine != "" ||
		expect.ExpectedOperation != "" ||
		expect.ExpectedPlatform != "" ||
		expect.ExpectedPolicySHA256 != "" ||
		expect.ExpectedTerminalState != "" ||
		len(expect.RequiredMembers) > 0 ||
		expect.ExactMembers ||
		len(expect.RequiredToolPins) > 0 ||
		expect.ForbidOmitted
}

// VerifyPortableReceipt verifies a portable receipt strictly offline with zero repository or tool access.
func VerifyPortableReceipt(raw []byte, expect VerifyExpectations) (VerifyResult, error) {
	fail := func(err error, rec *PortableReceipt) (VerifyResult, error) {
		res := VerifyResult{
			Schema:  PortableVerifySchema,
			OK:      false,
			Code:    portableErrorCode(err),
			Message: portableErrorMessage(err),
			Scope:   PortableReceiptFailureScope,
		}
		if rec != nil {
			nonGreen, skipped := countCheckStates(rec.Predicate.ChecksRun)
			res.ReceiptDigest = rec.ReceiptDigest
			res.Operation = rec.Predicate.Operation
			res.RollbackOf = rec.Predicate.RollbackOf
			res.Platform = rec.Predicate.Platform
			res.PlatformStatus = rec.Predicate.PlatformStatus
			res.Line = rec.Predicate.Line
			res.Candidate = rec.Predicate.Candidate.Commit
			res.Tree = rec.Predicate.Candidate.Tree
			res.TerminalState = rec.Predicate.Terminal.State
			res.Trust = rec.Predicate.Trust
			res.MembersStatus = rec.Predicate.MembersStatus
			res.PolicyStatus = rec.Predicate.PolicyStatus
			res.PolicySource = rec.Predicate.PolicySource
			res.ChecksRun = len(rec.Predicate.ChecksRun)
			res.ChecksNonGreen = nonGreen
			res.ChecksSkipped = skipped
			res.ChecksOmitted = len(rec.Predicate.ChecksOmitted)
			res.OmissionsStatus = rec.Predicate.OmissionsStatus
		}
		return res, err
	}

	var rec PortableReceipt
	if err := decodeStrictPortableJSON(raw, portableMaxReceiptBytes, &rec); err != nil {
		return fail(err, nil)
	}
	if err := validatePortableTrust(rec.Predicate.Trust); err != nil {
		return fail(err, &rec)
	}
	if err := validatePortableReceipt(rec); err != nil {
		return fail(err, &rec)
	}
	if err := ValidateNoLocalPaths(rec); err != nil {
		return fail(err, &rec)
	}

	unsigned := portableUnsignedStatement{
		Type:          rec.Type,
		Subject:       rec.Subject,
		PredicateType: rec.PredicateType,
		Predicate:     rec.Predicate,
	}
	wantDigest, err := canonicalStatementDigest(unsigned)
	if err != nil {
		return fail(err, &rec)
	}
	if !portableHex(rec.ReceiptDigest, 64) || !hmac.Equal([]byte(rec.ReceiptDigest), []byte(wantDigest)) {
		return fail(newPortableError(ErrPortableDigestMismatch, "PORTABLE_RECEIPT_DIGEST_MISMATCH", "receipt_digest does not match canonical statement payload"), &rec)
	}

	if err := verifyExpectations(rec, expect); err != nil {
		return fail(err, &rec)
	}

	nonGreen, skipped := countCheckStates(rec.Predicate.ChecksRun)
	msg := "receipt is intact (unsigned); check outcomes are reported, not judged"
	if hasExpectations(expect) {
		msg = "receipt is intact and supplied expectations matched (unsigned); check outcomes are reported, not judged"
	}
	recCopy := rec
	return VerifyResult{
		Schema:          PortableVerifySchema,
		OK:              true,
		Code:            "PORTABLE_RECEIPT_VERIFIED",
		Message:         msg,
		ReceiptDigest:   rec.ReceiptDigest,
		Operation:       rec.Predicate.Operation,
		RollbackOf:      rec.Predicate.RollbackOf,
		Platform:        rec.Predicate.Platform,
		PlatformStatus:  rec.Predicate.PlatformStatus,
		Line:            rec.Predicate.Line,
		Candidate:       rec.Predicate.Candidate.Commit,
		Tree:            rec.Predicate.Candidate.Tree,
		TerminalState:   rec.Predicate.Terminal.State,
		Trust:           rec.Predicate.Trust,
		MembersStatus:   rec.Predicate.MembersStatus,
		PolicyStatus:    rec.Predicate.PolicyStatus,
		PolicySource:    rec.Predicate.PolicySource,
		ChecksRun:       len(rec.Predicate.ChecksRun),
		ChecksNonGreen:  nonGreen,
		ChecksSkipped:   skipped,
		ChecksOmitted:   len(rec.Predicate.ChecksOmitted),
		OmissionsStatus: rec.Predicate.OmissionsStatus,
		Scope:           PortableReceiptScope,
		Receipt:         &recCopy,
	}, nil
}

func verifyExpectations(rec PortableReceipt, expect VerifyExpectations) error {
	p := rec.Predicate
	if expect.ExpectedCandidate != "" {
		if !portableHex(expect.ExpectedCandidate, 40) {
			return newPortableError(ErrPortableExpectation, "EXPECTATION_CANDIDATE_INVALID", "expected candidate must be 40 lowercase hex characters")
		}
		if p.Candidate.Commit != expect.ExpectedCandidate {
			return newPortableError(ErrPortableExpectation, "EXPECTATION_CANDIDATE_MISMATCH", "candidate %s does not match expected %s", p.Candidate.Commit, expect.ExpectedCandidate)
		}
	}
	if expect.ExpectedTree != "" {
		if !portableHex(expect.ExpectedTree, 40) {
			return newPortableError(ErrPortableExpectation, "EXPECTATION_TREE_INVALID", "expected tree must be 40 lowercase hex characters")
		}
		if p.Candidate.Tree != expect.ExpectedTree {
			return newPortableError(ErrPortableExpectation, "EXPECTATION_TREE_MISMATCH", "tree %s does not match expected %s", p.Candidate.Tree, expect.ExpectedTree)
		}
	}
	if expect.ExpectedLine != "" {
		if p.Line != expect.ExpectedLine {
			return newPortableError(ErrPortableExpectation, "EXPECTATION_LINE_MISMATCH", "line %q does not match expected %q", p.Line, expect.ExpectedLine)
		}
	}
	if expect.ExpectedOperation != "" {
		if p.Operation != expect.ExpectedOperation {
			return newPortableError(ErrPortableExpectation, "EXPECTATION_OPERATION_MISMATCH", "operation %q does not match expected %q", p.Operation, expect.ExpectedOperation)
		}
	}
	if expect.ExpectedPlatform != "" {
		if !portablePlatformRE.MatchString(expect.ExpectedPlatform) {
			return newPortableError(ErrPortableExpectation, "EXPECTATION_PLATFORM_INVALID", "expected platform %q must be os/arch lowercase token", expect.ExpectedPlatform)
		}
		if p.Platform == "" || p.PlatformStatus != PortablePlatformRecorded {
			return newPortableError(ErrPortableExpectation, "EXPECTATION_PLATFORM_NOT_RECORDED", "source record did not record execution platform")
		}
		if p.Platform != expect.ExpectedPlatform {
			return newPortableError(ErrPortableExpectation, "EXPECTATION_PLATFORM_MISMATCH", "platform %q does not match expected %q", p.Platform, expect.ExpectedPlatform)
		}
	}
	if expect.ExpectedPolicySHA256 != "" {
		if !portableHex(expect.ExpectedPolicySHA256, 64) {
			return newPortableError(ErrPortableExpectation, "EXPECTATION_POLICY_INVALID", "expected policy SHA-256 must be 64 lowercase hex characters")
		}
		if p.PolicyStatus == PortablePolicyNotRecorded || p.PolicySHA256 == "" {
			return newPortableError(ErrPortableExpectation, "EXPECTATION_POLICY_NOT_RECORDED", "source record did not record a policy SHA-256")
		}
		if p.PolicySHA256 != expect.ExpectedPolicySHA256 {
			return newPortableError(ErrPortableExpectation, "EXPECTATION_POLICY_MISMATCH", "policy_sha256 does not match expected digest")
		}
	}
	if expect.ExpectedTerminalState != "" {
		if p.Terminal.State != expect.ExpectedTerminalState {
			return newPortableError(ErrPortableExpectation, "EXPECTATION_STATE_MISMATCH", "terminal state %q does not match expected %q", p.Terminal.State, expect.ExpectedTerminalState)
		}
	}
	if expect.ForbidOmitted {
		if p.OmissionsStatus != PortableOmissionsRecorded {
			return newPortableError(ErrPortableExpectation, "EXPECTATION_OMISSIONS_NOT_RECORDED", "source did not record which checks were omitted")
		}
		if len(p.ChecksOmitted) > 0 {
			return newPortableError(ErrPortableExpectation, "EXPECTATION_OMITTED_CHECKS_PRESENT", "receipt lists %d omitted check(s)", len(p.ChecksOmitted))
		}
		if _, skipped := countCheckStates(p.ChecksRun); skipped > 0 {
			return newPortableError(ErrPortableExpectation, "EXPECTATION_SKIPPED_CHECKS_PRESENT", "receipt lists %d skipped check(s)", skipped)
		}
	}
	if len(expect.RequiredToolPins) > 0 {
		names := make([]string, 0, len(expect.RequiredToolPins))
		for name := range expect.RequiredToolPins {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			wantSHA := expect.RequiredToolPins[name]
			if err := checkPortableBasename("required_tool_pins", name); err != nil {
				return newPortableError(ErrPortableExpectation, "EXPECTATION_TOOL_PIN_INVALID", "required tool name %q is invalid", name)
			}
			if !portableHex(wantSHA, 64) {
				return newPortableError(ErrPortableExpectation, "EXPECTATION_TOOL_PIN_INVALID", "required tool %q SHA-256 must be 64 lowercase hex characters", name)
			}
			matched := false
			for _, pin := range p.ToolPins {
				if pin.Name == name {
					if !hmac.Equal([]byte(pin.SHA256), []byte(wantSHA)) {
						return newPortableError(ErrPortableExpectation, "EXPECTATION_TOOL_PIN_MISMATCH", "tool %q digest does not match expected pin", name)
					}
					matched = true
				}
			}
			for _, ch := range p.ChecksRun {
				if ch.ToolName == name && ch.ToolSHA256 != "" {
					if !hmac.Equal([]byte(ch.ToolSHA256), []byte(wantSHA)) {
						return newPortableError(ErrPortableExpectation, "EXPECTATION_TOOL_PIN_MISMATCH", "check %q tool %q digest does not match expected pin", ch.ID, name)
					}
					matched = true
				}
			}
			if !matched {
				return newPortableError(ErrPortableExpectation, "EXPECTATION_TOOL_PIN_MISSING", "required tool %q is not pinned in receipt", name)
			}
		}
	}
	if len(expect.RequiredMembers) > 0 || expect.ExactMembers {
		if expect.ExactMembers && p.MembersStatus != PortableMembersRecorded {
			return newPortableError(ErrPortableExpectation, "EXPECTATION_MEMBERS_NOT_RECORDED", "source record did not record its complete member set")
		}
		have := make(map[string]PortableMember, len(p.Members))
		for _, m := range p.Members {
			have[m.Commit] = m
		}
		requiredSet := make(map[string]bool, len(expect.RequiredMembers))
		for _, req := range expect.RequiredMembers {
			if !portableHex(req, 40) {
				return newPortableError(ErrPortableExpectation, "EXPECTATION_MEMBER_INVALID", "required member commit %q must be 40 lowercase hex characters", req)
			}
			requiredSet[req] = true
			m, ok := have[req]
			if !ok {
				return newPortableError(ErrPortableExpectation, "EXPECTATION_MEMBER_MISSING", "required member %s is absent from receipt", req)
			}
			if !m.Survived {
				return newPortableError(ErrPortableExpectation, "EXPECTATION_MEMBER_NOT_SURVIVED", "required member %s did not survive (status=%s)", req, m.Status)
			}
		}
		if expect.ExactMembers {
			for _, m := range p.Members {
				if !requiredSet[m.Commit] {
					return newPortableError(ErrPortableExpectation, "EXPECTATION_EXTRA_MEMBER", "receipt contains unexpected extra member %s", m.Commit)
				}
			}
		}
	}
	return nil
}

// ValidateNoLocalPaths fails closed if any field contains absolute paths, drive letters,
// UNC paths, home-relative paths, or file:// URIs.
func ValidateNoLocalPaths(rec PortableReceipt) error {
	if err := checkSafeText("subject.name", rec.SubjectNameForCheck(), true); err != nil {
		return err
	}
	p := rec.Predicate
	if p.Operation != "" {
		if err := checkSafeText("predicate.operation", p.Operation, false); err != nil {
			return err
		}
	}
	if p.Platform != "" {
		if err := checkSafeText("predicate.platform", p.Platform, false); err != nil {
			return err
		}
	}
	if p.PlatformStatus != "" {
		if err := checkSafeText("predicate.platform_status", p.PlatformStatus, false); err != nil {
			return err
		}
	}
	if p.MembersStatus != "" {
		if err := checkSafeText("predicate.members_status", p.MembersStatus, false); err != nil {
			return err
		}
	}
	if p.PolicyStatus != "" {
		if err := checkSafeText("predicate.policy_status", p.PolicyStatus, false); err != nil {
			return err
		}
	}
	if p.PolicySource != "" {
		if err := checkSafeText("predicate.policy_source", p.PolicySource, false); err != nil {
			return err
		}
	}
	if err := checkSafeText("predicate.line", p.Line, true); err != nil {
		return err
	}
	for i, m := range p.Members {
		if m.Note != "" {
			if err := checkSafeText(fmt.Sprintf("predicate.members[%d].note", i), m.Note, false); err != nil {
				return err
			}
		}
	}
	for i, c := range p.ChecksRun {
		if err := checkSafeText(fmt.Sprintf("predicate.checks_run[%d].id", i), c.ID, false); err != nil {
			return err
		}
		if err := checkPortableBasename(fmt.Sprintf("predicate.checks_run[%d].tool_name", i), c.ToolName); err != nil {
			return err
		}
		if err := checkSafeText(fmt.Sprintf("predicate.checks_run[%d].outcome", i), c.Outcome, false); err != nil {
			return err
		}
	}
	for i, o := range p.ChecksOmitted {
		if err := checkSafeText(fmt.Sprintf("predicate.checks_omitted[%d].id", i), o.ID, false); err != nil {
			return err
		}
		if o.Class != "" {
			if err := checkSafeText(fmt.Sprintf("predicate.checks_omitted[%d].class", i), o.Class, false); err != nil {
				return err
			}
		}
		if err := checkSafeText(fmt.Sprintf("predicate.checks_omitted[%d].reason", i), o.Reason, false); err != nil {
			return err
		}
	}
	for i, pin := range p.ToolPins {
		if err := checkPortableBasename(fmt.Sprintf("predicate.tool_pins[%d].name", i), pin.Name); err != nil {
			return err
		}
		if pin.Role != "" {
			if err := checkSafeText(fmt.Sprintf("predicate.tool_pins[%d].role", i), pin.Role, false); err != nil {
				return err
			}
		}
	}
	if err := checkSafeText("predicate.terminal.state", p.Terminal.State, false); err != nil {
		return err
	}
	if err := checkSafeText("predicate.terminal.timestamp_utc", p.Terminal.TimestampUTC, false); err != nil {
		return err
	}
	if p.Terminal.TimestampStatus != "" {
		if err := checkSafeText("predicate.terminal.timestamp_status", p.Terminal.TimestampStatus, false); err != nil {
			return err
		}
	}
	if err := checkSafeText("predicate.trust.signature_method", p.Trust.SignatureMethod, false); err != nil {
		return err
	}
	if err := checkSafeText("predicate.trust.trust_model", p.Trust.TrustModel, false); err != nil {
		return err
	}
	if err := checkSafeText("predicate.trust.slsa_level", p.Trust.SLSALevel, false); err != nil {
		return err
	}
	return nil
}

func (r PortableReceipt) SubjectNameForCheck() string {
	if len(r.Subject) == 0 {
		return ""
	}
	return r.Subject[0].Name
}

var (
	unixKnownRootRE    = regexp.MustCompile(`(?i)/(?:home|users|tmp|var|opt|etc|usr|root|private|volumes|mnt|media|srv|run|proc|sys|dev|fixture|nix|workspace|data|work)(?:/|$|[^\p{L}\p{N}_-])`)
	unixMultiSegRE     = regexp.MustCompile(`/[A-Za-z0-9._-]+/[A-Za-z0-9._/-]*`)
	windowsDriveRE     = regexp.MustCompile(`(?i)[a-z]:[\\/]`)
	uncPathRE          = regexp.MustCompile(`\\\\[A-Za-z0-9._-]+\\[A-Za-z0-9._-]+`)
	winEnvPathRE       = regexp.MustCompile(`%[A-Za-z_][A-Za-z0-9_]*%[\\/]`)
	percentSlashRE     = regexp.MustCompile(`(?i)%2f|%5c`)
	homeRelPathRE      = regexp.MustCompile(`~[A-Za-z0-9._-]*[\\/]`)
	localURIScheme     = regexp.MustCompile(`(?i)(?:file|vscode|ssh|sftp)://`)
	userAtHostRE       = regexp.MustCompile(`[A-Za-z0-9._-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*`)
	doubleSlashRE      = regexp.MustCompile(`//`)
	dotDotPathRE       = regexp.MustCompile(`\.\.[\\/]`)
	controlCharRE      = regexp.MustCompile(`[\x00-\x1f\x7f]`)
	portablePlatformRE = regexp.MustCompile(`^[a-z0-9_]+/[a-z0-9_]+$`)
)

func isPathBoundaryBefore(s string, idx int) bool {
	if idx == 0 {
		return true
	}
	r, _ := utf8.DecodeLastRuneInString(s[:idx])
	return !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '_' || r == '-')
}

func isCompilerFlagPrefix(s string, idx int) bool {

	if idx >= 2 && s[idx-2] == '-' {
		flagCh := s[idx-1]
		if (flagCh >= 'A' && flagCh <= 'Z') || (flagCh >= 'a' && flagCh <= 'z') {
			return idx == 2 || isPathBoundaryBefore(s, idx-2)
		}
	}
	return false
}

func isHTTPURLSlash(s string, idx int) bool {
	if idx >= 1 && s[idx-1] == '/' {
		prefix := strings.ToLower(s[:idx-1])
		return strings.HasSuffix(prefix, "http:") || strings.HasSuffix(prefix, "https:")
	}
	return false
}

func matchAtPathStart(re *regexp.Regexp, s string, allowCompilerFlag bool) bool {
	for _, loc := range re.FindAllStringIndex(s, -1) {
		start := loc[0]
		if isHTTPURLSlash(s, start) {
			continue
		}
		if isPathBoundaryBefore(s, start) || (allowCompilerFlag && isCompilerFlagPrefix(s, start)) {
			return true
		}
	}
	return false
}

func containsLocalPathPattern(s string) string {
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, `\`) {
		return "absolute path prefix"
	}
	if localURIScheme.MatchString(s) {
		return "local URI scheme"
	}
	if percentSlashRE.MatchString(s) {
		return "percent-encoded path separator"
	}
	if winEnvPathRE.MatchString(s) {
		return "Windows environment path"
	}
	if uncPathRE.MatchString(s) {
		return "UNC path"
	}
	if userAtHostRE.MatchString(s) {
		return "user@host identifier"
	}
	if matchAtPathStart(windowsDriveRE, s, false) {
		return "drive-letter path"
	}
	if matchAtPathStart(homeRelPathRE, s, false) {
		return "home-relative path"
	}
	if dotDotPathRE.MatchString(s) {

		if strings.Contains(s, "../../") || strings.Contains(s, `..\..\`) || unixKnownRootRE.MatchString(s) || strings.Contains(s, "..//") || strings.Contains(s, "../+") {
			return "parent-relative filesystem path"
		}
	}
	for _, loc := range doubleSlashRE.FindAllStringIndex(s, -1) {

		prefix := strings.ToLower(s[:loc[0]])
		if strings.HasSuffix(prefix, "http:") || strings.HasSuffix(prefix, "https:") {
			continue
		}
		return "double-slash path"
	}
	if matchAtPathStart(unixKnownRootRE, s, true) {
		return "absolute local directory"
	}
	if matchAtPathStart(unixMultiSegRE, s, true) {
		return "absolute filesystem path"
	}
	return ""
}

func checkSafeText(field, s string, allowBookmarkSlash bool) error {
	if s == "" {
		return nil
	}
	if strings.ContainsRune(s, 0) || controlCharRE.MatchString(s) {
		return newPortableError(ErrPortableLocalPath, "LOCAL_PATH_CONTROL_CHAR", "%s contains disallowed control characters", field)
	}
	if allowBookmarkSlash {
		if !validBookmarkName(s) {
			return newPortableError(ErrPortableLocalPath, "LOCAL_PATH_IN_LINE", "%s %q is not a safe relative bookmark name", field, s)
		}
		return nil
	}
	if reason := containsLocalPathPattern(s); reason != "" {
		return newPortableError(ErrPortableLocalPath, "LOCAL_PATH_DETECTED", "%s contains a %s", field, reason)
	}
	return nil
}

func checkPortableBasename(field, s string) error {
	if s == "" {
		return newPortableError(ErrPortableSchema, "PORTABLE_TOOL_NAME_EMPTY", "%s must not be empty", field)
	}
	if controlCharRE.MatchString(s) {
		return newPortableError(ErrPortableLocalPath, "LOCAL_PATH_CONTROL_CHAR", "%s contains disallowed control characters", field)
	}
	if strings.ContainsAny(s, `/\:`) || s == "." || s == ".." || strings.HasPrefix(s, "~") {
		return newPortableError(ErrPortableLocalPath, "LOCAL_PATH_IN_TOOL_NAME", "%s must be a portable basename without path separators", field)
	}
	if reason := containsLocalPathPattern(s); reason != "" {
		return newPortableError(ErrPortableLocalPath, "LOCAL_PATH_DETECTED", "%s contains a %s", field, reason)
	}
	return nil
}

func validateNoBans(rec PortableReceipt, localPaths, localHosts []string) error {
	fields := collectPortableStrings(rec)
	for _, rawPath := range localPaths {
		trimmed := strings.TrimRight(strings.TrimSpace(rawPath), `/\`)
		if len(trimmed) < 3 {
			continue
		}
		for _, f := range fields {
			if strings.Contains(f.val, trimmed) {
				return newPortableError(ErrPortableLocalPath, "LOCAL_PATH_BANNED_ROOT", "%s leaks local root path", f.name)
			}
		}
	}
	for _, rawHost := range expandLocalHosts(localHosts) {
		host := strings.ToLower(strings.TrimSpace(rawHost))
		if len(host) < 3 || isCommonVocabWord(host) {
			continue
		}
		for _, f := range fields {
			if f.isDigestOrTimestamp {
				continue
			}
			if containsWordFold(f.val, host) {
				return newPortableError(ErrPortableLocalPath, "LOCAL_HOSTNAME_LEAK", "%s leaks local host or user identifier", f.name)
			}
		}
	}
	return nil
}

func expandLocalHosts(hosts []string) []string {
	out := make([]string, 0, len(hosts)*2)
	for _, raw := range hosts {
		h := strings.TrimSpace(raw)
		if h == "" {
			continue
		}
		out = append(out, h)
		if short, _, ok := strings.Cut(h, "."); ok && short != "" {
			out = append(out, short)
		}
	}
	return out
}

type portableStringField struct {
	name                string
	val                 string
	isDigestOrTimestamp bool
}

func collectPortableStrings(rec PortableReceipt) []portableStringField {
	p := rec.Predicate
	out := []portableStringField{
		{name: "predicate.line", val: p.Line},
	}
	if p.Operation != "" {
		out = append(out, portableStringField{name: "predicate.operation", val: p.Operation})
	}
	if p.Platform != "" {
		out = append(out, portableStringField{name: "predicate.platform", val: p.Platform})
	}
	if p.PlatformStatus != "" {
		out = append(out, portableStringField{name: "predicate.platform_status", val: p.PlatformStatus})
	}
	if p.MembersStatus != "" {
		out = append(out, portableStringField{name: "predicate.members_status", val: p.MembersStatus})
	}
	if p.PolicyStatus != "" {
		out = append(out, portableStringField{name: "predicate.policy_status", val: p.PolicyStatus})
	}
	if p.PolicySource != "" {
		out = append(out, portableStringField{name: "predicate.policy_source", val: p.PolicySource})
	}
	for i, s := range rec.Subject {
		out = append(out, portableStringField{name: fmt.Sprintf("subject[%d].name", i), val: s.Name})
	}
	for i, m := range p.Members {
		if m.Note != "" {
			out = append(out, portableStringField{name: fmt.Sprintf("predicate.members[%d].note", i), val: m.Note})
		}
	}
	for i, c := range p.ChecksRun {
		out = append(out,
			portableStringField{name: fmt.Sprintf("predicate.checks_run[%d].id", i), val: c.ID},
			portableStringField{name: fmt.Sprintf("predicate.checks_run[%d].tool_name", i), val: c.ToolName},
			portableStringField{name: fmt.Sprintf("predicate.checks_run[%d].outcome", i), val: c.Outcome},
		)
	}
	for i, o := range p.ChecksOmitted {
		out = append(out,
			portableStringField{name: fmt.Sprintf("predicate.checks_omitted[%d].id", i), val: o.ID},
			portableStringField{name: fmt.Sprintf("predicate.checks_omitted[%d].class", i), val: o.Class},
			portableStringField{name: fmt.Sprintf("predicate.checks_omitted[%d].reason", i), val: o.Reason},
		)
	}
	for i, pin := range p.ToolPins {
		out = append(out,
			portableStringField{name: fmt.Sprintf("predicate.tool_pins[%d].name", i), val: pin.Name},
			portableStringField{name: fmt.Sprintf("predicate.tool_pins[%d].role", i), val: pin.Role},
		)
	}
	return out
}

func containsWordFold(haystack, needle string) bool {
	h := strings.ToLower(haystack)
	n := strings.ToLower(needle)
	offset := 0
	for {
		idx := strings.Index(h[offset:], n)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(n)
		leftOK := start == 0
		if !leftOK {
			r, _ := utf8.DecodeLastRuneInString(h[:start])
			leftOK = !isWordChar(r)
		}
		rightOK := end == len(h)
		if !rightOK {
			r, _ := utf8.DecodeRuneInString(h[end:])
			rightOK = !isWordChar(r)
		}
		if leftOK && rightOK {
			return true
		}
		offset = start + 1
	}
}

func isWordChar(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_'
}

func isCommonVocabWord(s string) bool {
	switch s {
	case "main", "trunk", "none", "landed", "qualified", "green", "red", "check", "tool", "test", "policy", "local", "linux", "darwin", "amd64", "arm64", "localhost", "app", "api", "cli", "dev", "log", "run", "vcs", "git":
		return true
	}
	return false
}

func validatePortableTrust(t PortableTrust) error {
	if t.SignatureMethod != PortableSignatureMethodNone {
		return newPortableError(ErrPortableTrustClaim, "SIGNATURE_CLAIM_UNSUPPORTED", "signature_method %q is not supported in %s (must be %q)", t.SignatureMethod, PortableReceiptSchema, PortableSignatureMethodNone)
	}
	if t.TrustModel != PortableTrustModelUnsigned {
		return newPortableError(ErrPortableTrustClaim, "TRUST_MODEL_UNSUPPORTED", "trust_model %q is not supported in %s (must be %q)", t.TrustModel, PortableReceiptSchema, PortableTrustModelUnsigned)
	}
	if t.SLSALevel != PortableSLSALevelNone {
		return newPortableError(ErrPortableTrustClaim, "SLSA_CLAIM_UNSUPPORTED", "slsa_level %q is not supported in %s (must be %q)", t.SLSALevel, PortableReceiptSchema, PortableSLSALevelNone)
	}
	return nil
}

func validatePortableReceipt(rec PortableReceipt) error {
	if rec.Type != PortableStatementType {
		return newPortableError(ErrPortableSchema, "STATEMENT_TYPE_INVALID", "_type must be %q", PortableStatementType)
	}
	if rec.PredicateType != PortablePredicateType {
		return newPortableError(ErrPortableSchema, "PREDICATE_TYPE_INVALID", "predicateType must be %q", PortablePredicateType)
	}
	if len(rec.Subject) != 1 {
		return newPortableError(ErrPortableSchema, "SUBJECT_COUNT_INVALID", "statement must have exactly 1 subject")
	}
	p := rec.Predicate
	if p.Schema != PortableReceiptSchema {
		return newPortableError(ErrPortableSchema, "PREDICATE_SCHEMA_INVALID", "predicate.schema must be %q", PortableReceiptSchema)
	}
	switch p.Operation {
	case "", "land", "qualify", "rollback", "bough_land", "bough_fold":
	default:
		return newPortableError(ErrPortableSchema, "OPERATION_INVALID", "predicate.operation %q is not recognized", p.Operation)
	}
	if p.Operation == "rollback" {
		if !portableHex(p.RollbackOf, 40) {
			return newPortableError(ErrPortableSchema, "ROLLBACK_OF_INVALID", "operation \"rollback\" requires a 40 lowercase hex rollback_of commit")
		}
	} else {
		if p.RollbackOf != "" || p.ExternalRollback {
			return newPortableError(ErrPortableSchema, "ROLLBACK_FIELDS_INVALID", "rollback_of and external_rollback require operation \"rollback\"")
		}
	}
	if p.Platform != "" {
		if !portablePlatformRE.MatchString(p.Platform) {
			return newPortableError(ErrPortableSchema, "PLATFORM_INVALID", "predicate.platform %q must match lowercase os/arch", p.Platform)
		}
		if p.PlatformStatus != PortablePlatformRecorded {
			return newPortableError(ErrPortableSchema, "PLATFORM_STATUS_INVALID", "predicate.platform requires platform_status %q", PortablePlatformRecorded)
		}
	} else if p.PlatformStatus != "" && p.PlatformStatus != PortablePlatformNotRecorded {
		return newPortableError(ErrPortableSchema, "PLATFORM_STATUS_INVALID", "predicate.platform_status %q invalid without platform", p.PlatformStatus)
	}
	if !validBookmarkName(p.Line) {
		return newPortableError(ErrPortableSchema, "LINE_INVALID", "line %q is not a valid bookmark name", p.Line)
	}
	if !portableHex(p.Candidate.Commit, 40) || !portableHex(p.Candidate.Tree, 40) {
		return newPortableError(ErrPortableSchema, "CANDIDATE_INVALID", "candidate commit and tree must be 40 lowercase hex characters")
	}
	if !portableHex(p.Base.Commit, 40) || (p.Base.Tree != "" && !portableHex(p.Base.Tree, 40)) {
		return newPortableError(ErrPortableSchema, "BASE_INVALID", "base commit (and optional tree) must be 40 lowercase hex characters")
	}
	if rec.Subject[0].Name != p.Line || rec.Subject[0].Digest.GitCommit != p.Candidate.Commit || rec.Subject[0].Digest.GitTree != p.Candidate.Tree {
		return newPortableError(ErrPortableSchema, "SUBJECT_MISMATCH", "statement subject must match predicate line, candidate commit, and candidate tree")
	}
	switch p.PolicyStatus {
	case "", PortablePolicyRecorded:
		if !portableHex(p.PolicySHA256, 64) {
			return newPortableError(ErrPortableSchema, "POLICY_SHA256_INVALID", "policy_sha256 must be 64 lowercase hex characters")
		}
		if p.PolicySource != "" && p.PolicySource != PortablePolicySourceCommitted && p.PolicySource != PortablePolicySourceLocalProfile {
			return newPortableError(ErrPortableSchema, "POLICY_SOURCE_INVALID", "policy_source must be %q or %q", PortablePolicySourceCommitted, PortablePolicySourceLocalProfile)
		}
	case PortablePolicyNotRecorded:
		if p.PolicySHA256 != "" {
			return newPortableError(ErrPortableSchema, "POLICY_STATUS_MISMATCH", "policy_status %q cannot carry policy_sha256", p.PolicyStatus)
		}
		if p.PolicySource != "" {
			return newPortableError(ErrPortableSchema, "POLICY_STATUS_MISMATCH", "policy_status %q cannot carry policy_source", p.PolicyStatus)
		}
	default:
		return newPortableError(ErrPortableSchema, "POLICY_STATUS_INVALID", "policy_status must be %q or %q", PortablePolicyRecorded, PortablePolicyNotRecorded)
	}
	switch p.MembersStatus {
	case "", PortableMembersRecorded:
	case PortableMembersNotRecorded:
		if len(p.Members) > 0 {
			return newPortableError(ErrPortableSchema, "MEMBERS_STATUS_MISMATCH", "members_status %q cannot carry %d member(s)", p.MembersStatus, len(p.Members))
		}
	default:
		return newPortableError(ErrPortableSchema, "MEMBERS_STATUS_INVALID", "members_status must be %q or %q", PortableMembersRecorded, PortableMembersNotRecorded)
	}
	if len(p.Members) > portableMaxMembers {
		return newPortableError(ErrPortableSchema, "MEMBERS_LIMIT", "too many members")
	}
	seenMembers := make(map[string]bool, len(p.Members))
	for i, m := range p.Members {
		if !portableHex(m.Commit, 40) || seenMembers[m.Commit] {
			return newPortableError(ErrPortableSchema, "MEMBER_INVALID", "members[%d] has invalid or duplicate commit", i)
		}
		switch m.Status {
		case "survived":
			if !m.Survived {
				return newPortableError(ErrPortableSchema, "MEMBER_STATUS_MISMATCH", "members[%d] status %q requires survived=true", i, m.Status)
			}
		case "dropped", "superseded", "reverted", "rewritten":
			if m.Survived {
				return newPortableError(ErrPortableSchema, "MEMBER_STATUS_MISMATCH", "members[%d] status %q requires survived=false", i, m.Status)
			}
		default:
			return newPortableError(ErrPortableSchema, "MEMBER_STATUS_INVALID", "members[%d] has unknown status %q", i, m.Status)
		}
		if len(m.Note) > portableMaxTextBytes {
			return newPortableError(ErrPortableSchema, "MEMBER_NOTE_TOO_LONG", "members[%d] note exceeds limit", i)
		}
		seenMembers[m.Commit] = true
	}
	if p.ChecksRun == nil || len(p.ChecksRun) > portableMaxChecks {
		return newPortableError(ErrPortableSchema, "CHECKS_RUN_INVALID", "checks_run must be a present array within limit")
	}
	seenChecks := make(map[string]bool, len(p.ChecksRun))
	for i, c := range p.ChecksRun {
		if c.ID == "" || len(c.ID) > 256 || seenChecks[c.ID] {
			return newPortableError(ErrPortableSchema, "CHECK_ID_INVALID", "checks_run[%d] has empty, oversized, or duplicate id", i)
		}
		if err := checkPortableBasename(fmt.Sprintf("checks_run[%d].tool_name", i), c.ToolName); err != nil {
			return err
		}
		if c.ToolSHA256 != "" && !portableHex(c.ToolSHA256, 64) {
			return newPortableError(ErrPortableSchema, "CHECK_TOOL_SHA256_INVALID", "checks_run[%d].tool_sha256 must be 64 lowercase hex characters", i)
		}
		if p.PolicyStatus == PortablePolicyNotRecorded {
			if c.PolicySHA256 != "" {
				return newPortableError(ErrPortableSchema, "CHECK_POLICY_SHA256_UNRECORDED", "checks_run[%d].policy_sha256 must be empty when policy_status is %q", i, PortablePolicyNotRecorded)
			}
		} else if !portableHex(c.PolicySHA256, 64) {
			return newPortableError(ErrPortableSchema, "CHECK_POLICY_SHA256_INVALID", "checks_run[%d].policy_sha256 must be 64 lowercase hex characters", i)
		}
		if c.OutputSHA256 != "" && !portableHex(c.OutputSHA256, 64) {
			return newPortableError(ErrPortableSchema, "CHECK_OUTPUT_SHA256_INVALID", "checks_run[%d].output_sha256 must be 64 lowercase hex characters", i)
		}
		switch c.Outcome {
		case "GREEN":
			if c.ExitCode != 0 {
				return newPortableError(ErrPortableSchema, "CHECK_OUTCOME_MISMATCH", "checks_run[%d] outcome GREEN requires exit_code 0", i)
			}
		case "RED", "SKIPPED", "ERROR", "UNAVAILABLE":
		default:
			return newPortableError(ErrPortableSchema, "CHECK_OUTCOME_INVALID", "checks_run[%d] has unknown outcome %q", i, c.Outcome)
		}
		seenChecks[c.ID] = true
	}
	if p.ChecksOmitted == nil || len(p.ChecksOmitted) > portableMaxOmitted {
		return newPortableError(ErrPortableSchema, "CHECKS_OMITTED_INVALID", "checks_omitted must be a present array within limit")
	}
	switch p.OmissionsStatus {
	case PortableOmissionsRecorded:
	case PortableOmissionsNotRecorded:
		if len(p.ChecksOmitted) > 0 {
			return newPortableError(ErrPortableSchema, "OMISSIONS_STATUS_MISMATCH", "omissions_status %q cannot carry %d omitted check(s)", p.OmissionsStatus, len(p.ChecksOmitted))
		}
	default:
		return newPortableError(ErrPortableSchema, "OMISSIONS_STATUS_INVALID", "omissions_status must be %q or %q", PortableOmissionsRecorded, PortableOmissionsNotRecorded)
	}
	seenOmitted := make(map[string]bool, len(p.ChecksOmitted))
	for i, o := range p.ChecksOmitted {
		if o.ID == "" || len(o.ID) > 256 || len(o.Class) > 128 || o.Reason == "" || len(o.Reason) > portableMaxTextBytes {
			return newPortableError(ErrPortableSchema, "CHECK_OMITTED_INVALID", "checks_omitted[%d] requires non-empty id and reason", i)
		}
		key := o.ID + "\x00" + o.Class
		if seenOmitted[key] {
			return newPortableError(ErrPortableSchema, "CHECK_OMITTED_DUPLICATE", "checks_omitted[%d] duplicates (%q, %q)", i, o.ID, o.Class)
		}
		seenOmitted[key] = true
	}
	if p.ToolPins == nil || len(p.ToolPins) > portableMaxToolPins {
		return newPortableError(ErrPortableSchema, "TOOL_PINS_INVALID", "tool_pins must be a present array within limit")
	}
	seenPins := make(map[string]bool, len(p.ToolPins))
	for i, pin := range p.ToolPins {
		if err := checkPortableBasename(fmt.Sprintf("tool_pins[%d].name", i), pin.Name); err != nil {
			return err
		}
		if !portableHex(pin.SHA256, 64) {
			return newPortableError(ErrPortableSchema, "TOOL_PIN_SHA256_INVALID", "tool_pins[%d].sha256 must be 64 lowercase hex characters", i)
		}
		if len(pin.Role) > 64 {
			return newPortableError(ErrPortableSchema, "TOOL_PIN_ROLE_INVALID", "tool_pins[%d].role exceeds limit", i)
		}
		key := pin.Name + "\x00" + pin.Role + "\x00" + pin.SHA256
		if seenPins[key] {
			return newPortableError(ErrPortableSchema, "TOOL_PIN_DUPLICATE", "tool_pins[%d] is duplicated", i)
		}
		seenPins[key] = true
	}
	switch p.Terminal.State {
	case "LANDED", "QUALIFIED", "APPLIED_NON_PROJECTING":
		if len(p.ChecksRun) == 0 {
			return newPortableError(ErrPortableSchema, "CHECKS_RUN_EMPTY", "terminal.state %q requires at least one check in checks_run", p.Terminal.State)
		}
	case "REFUSED_BEFORE_MUTATION", "ABORTED_BEFORE_MUTATION":
	default:
		return newPortableError(ErrPortableSchema, "TERMINAL_STATE_INVALID", "terminal.state %q is not recognized", p.Terminal.State)
	}
	if !portableHex(p.Terminal.SourceReceiptSHA256, 64) {
		return newPortableError(ErrPortableSchema, "SOURCE_RECEIPT_SHA256_INVALID", "terminal.source_receipt_sha256 must be 64 lowercase hex characters")
	}
	if p.Terminal.TimestampUTC == "" {
		if p.Terminal.TimestampStatus != PortableTimestampNotRecorded {
			return newPortableError(ErrPortableSchema, "TIMESTAMP_MISSING", "terminal.timestamp_utc is required unless timestamp_status is %q", PortableTimestampNotRecorded)
		}
	} else {
		if p.Terminal.TimestampStatus != "" && p.Terminal.TimestampStatus != PortableTimestampRecorded {
			return newPortableError(ErrPortableSchema, "TIMESTAMP_STATUS_INVALID", "terminal.timestamp_status %q conflicts with present timestamp_utc", p.Terminal.TimestampStatus)
		}
		if !strings.HasSuffix(p.Terminal.TimestampUTC, "Z") {
			return newPortableError(ErrPortableSchema, "TIMESTAMP_NOT_UTC", "terminal.timestamp_utc must be UTC (ending in Z)")
		}
		if _, err := time.Parse(time.RFC3339Nano, p.Terminal.TimestampUTC); err != nil {
			return newPortableError(ErrPortableSchema, "TIMESTAMP_INVALID", "terminal.timestamp_utc is not valid RFC3339Nano")
		}
	}
	if !portableHex(rec.ReceiptDigest, 64) {
		return newPortableError(ErrPortableSchema, "RECEIPT_DIGEST_INVALID", "receipt_digest must be 64 lowercase hex characters")
	}
	return nil
}

func canonicalStatementDigest(s portableUnsignedStatement) (string, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func canonicalToolPins(explicit []PortableToolPin, checks []PortableCheckRun) []PortableToolPin {
	seen := map[string]bool{}
	out := make([]PortableToolPin, 0, len(explicit)+len(checks))
	add := func(pin PortableToolPin) {
		pin.Name = portableToolName(pin.Name)
		if pin.Name == "" || !portableHex(pin.SHA256, 64) {
			return
		}
		key := pin.Name + "\x00" + pin.Role + "\x00" + pin.SHA256
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, pin)
	}
	for _, pin := range explicit {
		add(pin)
	}
	for _, c := range checks {
		if c.ToolSHA256 != "" && c.ToolName != "" {
			add(PortableToolPin{Name: c.ToolName, SHA256: c.ToolSHA256, Role: "check"})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].Role != out[j].Role {
			return out[i].Role < out[j].Role
		}
		return out[i].SHA256 < out[j].SHA256
	})
	return out
}

func portableToolName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}

	s = strings.ReplaceAll(s, `\`, "/")
	base := path.Base(s)
	if base == "." || base == "/" || base == ".." {
		return ""
	}
	return base
}

func cleanBookmarkName(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "refs/heads/")
	s = strings.TrimPrefix(s, "refs/remotes/origin/")
	return s
}

func validBookmarkName(s string) bool {
	if s == "" || len(s) > 255 || strings.HasPrefix(s, "/") || strings.HasSuffix(s, "/") || strings.Contains(s, "//") {
		return false
	}
	if strings.ContainsAny(s, `\:@~^?*[] `+"\x00\r\n\t") || controlCharRE.MatchString(s) {
		return false
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func portableHex(s string, n int) bool {
	if len(s) != n {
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

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

type localExportTerminal struct {
	Schema        string `json:"schema"`
	Transaction   string `json:"transaction"`
	IntentSHA256  string `json:"intent_sha256"`
	State         string `json:"state"`
	MutationTried bool   `json:"mutation_tried"`
	Observed      *struct {
		Primary       string `json:"primary"`
		Git           string `json:"git"`
		CandidateTree string `json:"candidate_tree"`
		Workspaces    []struct {
			Root string `json:"root"`
		} `json:"workspace_targets"`
	} `json:"observed"`
	CreatedAt string `json:"created_at"`
}

type localExportIntent struct {
	Schema                string `json:"schema"`
	Transaction           string `json:"transaction"`
	ReceiptRoot           string `json:"receipt_root"`
	Repository            string `json:"repository"`
	PrimaryRef            string `json:"primary_ref"`
	SettingsSHA256        string `json:"settings_sha256"`
	CommittedPolicySHA256 string `json:"committed_policy_sha256"`
	Expected              string `json:"expected"`
	Candidate             string `json:"candidate"`
	Actor                 string `json:"actor"`
	RollbackOf            string `json:"rollback_of"`
	QualifyOnly           bool   `json:"qualify_only"`
	ExternalRollback      bool   `json:"external_rollback"`
	Qualified             struct {
		CandidateTree string `json:"candidate_tree"`
		Workspaces    []struct {
			Root string `json:"root"`
		} `json:"workspace_targets"`
	} `json:"qualified"`
	Checks []struct {
		Spec struct {
			ID          string   `json:"id"`
			CommittedID string   `json:"committed_id"`
			Argv        []string `json:"argv"`
			SHA256      string   `json:"sha256"`
		} `json:"spec"`
		ExecutedArgv      []string `json:"executed_argv"`
		Dir               string   `json:"dir"`
		InterpreterPath   string   `json:"interpreter_path"`
		InterpreterSHA256 string   `json:"interpreter_sha256"`
		OutputSHA256      string   `json:"output_sha256"`
		Code              string   `json:"code"`
		RC                int      `json:"rc"`
		Reuse             *struct {
			Schema string `json:"schema"`
		} `json:"reuse"`
	} `json:"checks"`
	OmissionsStatus string              `json:"omissions_status"`
	ChecksOmitted   []LocalCheckOmitted `json:"checks_omitted"`
}

type localExportCheckReport struct {
	Schema       string `json:"schema"`
	Outcome      string `json:"outcome"`
	Code         string `json:"code"`
	Line         string `json:"line"`
	Commit       string `json:"commit"`
	Base         string `json:"base"`
	Tree         string `json:"tree"`
	BaseTree     string `json:"base_tree"`
	PolicySource string `json:"policy_source"`
	PolicySHA256 string `json:"policy_sha256"`
	Checks       []struct {
		ID                string   `json:"id"`
		PolicySHA256      string   `json:"policy_sha256"`
		Argv              []string `json:"argv"`
		Dir               string   `json:"dir"`
		ToolSHA256        string   `json:"tool_sha256"`
		InterpreterPath   string   `json:"interpreter_path"`
		InterpreterSHA256 string   `json:"interpreter_sha256"`
		RC                int      `json:"rc"`
		Code              string   `json:"code"`
		OutputSHA256      string   `json:"output_sha256"`
	} `json:"checks"`
}

type portableQualificationSupplement struct {
	Schema        string                 `json:"schema"`
	Platform      string                 `json:"platform,omitempty"`
	Line          string                 `json:"line,omitempty"`
	BaseTree      string                 `json:"base_tree,omitempty"`
	PolicySHA256  string                 `json:"policy_sha256,omitempty"`
	Members       []PortableMember       `json:"members,omitempty"`
	ChecksOmitted []PortableCheckOmitted `json:"checks_omitted,omitempty"`
	ToolPins      []PortableToolPin      `json:"tool_pins,omitempty"`
}

type localExportGenerationTerminal struct {
	Schema        string `json:"schema"`
	State         string `json:"state"`
	TransactionID string `json:"transaction_id"`
	CreatedAtUTC  string `json:"created_at_utc"`
	Actor         struct {
		Name string `json:"name"`
	} `json:"actor"`
	Node      string `json:"node"`
	Candidate string `json:"candidate"`
	Expected  struct {
		PrimaryReference string `json:"primary_reference"`
		LocalTrunk       string `json:"local_trunk"`
		GitTrunk         string `json:"git_trunk"`
	} `json:"expected"`
	ObservedAfter struct {
		LocalTrunk string `json:"local_trunk"`
		GitTrunk   string `json:"git_trunk"`
	} `json:"observed_after"`
	Verification []struct {
		Command      string `json:"command"`
		Exit         int    `json:"exit"`
		OutputSHA256 string `json:"output_sha256"`
	} `json:"verification"`
	IntegratedCommits []struct {
		CommitID    string `json:"commit_id"`
		Description string `json:"description"`
	} `json:"integrated_commits"`
	Intent struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
		State  string `json:"state"`
	} `json:"intent"`
	NonProjecting *struct {
		Mode                string `json:"mode"`
		NativeRequest       string `json:"native_request"`
		NativeRequestSHA256 string `json:"native_request_sha256"`
		CallerRoot          string `json:"caller_root"`
		Workspaces          []struct {
			Root string `json:"root"`
		} `json:"workspaces"`
	} `json:"non_projecting"`
}

type localExportGenerationIntent struct {
	Schema        string `json:"schema"`
	TransactionID string `json:"transaction_id"`
	Candidate     string `json:"candidate"`
	Expected      struct {
		PrimaryReference string `json:"primary_reference"`
		LocalTrunk       string `json:"local_trunk"`
		GitTrunk         string `json:"git_trunk"`
	} `json:"expected"`
	ExpectedTerminal struct {
		Path   string `json:"path"`
		Schema string `json:"schema"`
	} `json:"expected_terminal"`
	NonProjecting *struct {
		Mode                string `json:"mode"`
		NativeRequest       string `json:"native_request"`
		NativeRequestSHA256 string `json:"native_request_sha256"`
		CallerRoot          string `json:"caller_root"`
		Workspaces          []struct {
			Root string `json:"root"`
		} `json:"workspaces"`
	} `json:"non_projecting"`
}

type localExportFoldNativeRequest struct {
	Schema             string `json:"schema"`
	Mode               string `json:"mode"`
	PublicIntentSHA256 string `json:"public_intent_sha256"`
	Phase              string `json:"phase"`
	PreparedSHA256     string `json:"prepared_sha256"`
	Repository         string `json:"repository"`
	Primary            string `json:"primary"`
	Expected           string `json:"expected"`
	Candidate          string `json:"candidate"`
	Tree               string `json:"tree"`
}

type localExportBoughGeneration struct {
	BoughID         string `json:"bough_id"`
	FormationSHA256 string `json:"formation_sha256"`
}

type localExportBoughSpan struct {
	Length uint64 `json:"length"`
	Offset uint64 `json:"offset"`
	SHA256 string `json:"sha256"`
}

type localExportBoughAnchor struct {
	GenesisSHA256 string `json:"genesis_sha256"`
	History       struct {
		Length uint64 `json:"length"`
	} `json:"history"`
	Index            localExportBoughSpan `json:"index"`
	RepositorySHA256 string               `json:"repository_sha256"`
	Schema           string               `json:"schema"`
	Sequence         uint64               `json:"sequence"`
}

type localExportBoughIndex struct {
	Schema        string `json:"schema"`
	Sequence      uint64 `json:"sequence"`
	PreviousIndex string `json:"previous_index"`
	Live          []struct {
		Formation localExportBoughSpan `json:"formation"`
		Intent    localExportBoughSpan `json:"intent"`
		Event     localExportBoughSpan `json:"event"`
	} `json:"live"`
}

type localExportBoughFormation struct {
	Schema                    string `json:"schema"`
	Name                      string `json:"name"`
	Bookmark                  string `json:"bookmark"`
	BaseCommit                string `json:"base_commit"`
	BaseTree                  string `json:"base_tree"`
	Primary                   string `json:"primary"`
	QualificationPolicySHA256 string `json:"qualification_policy_sha256"`
}

type localExportBoughIntent struct {
	Schema           string                     `json:"schema"`
	Kind             string                     `json:"kind"`
	Bough            localExportBoughGeneration `json:"bough"`
	Candidate        string                     `json:"candidate"`
	CheckedTree      string                     `json:"checked_tree"`
	ExpectedBough    string                     `json:"expected_bough"`
	ProfileReference string                     `json:"profile_reference"`
	ProfileSHA256    string                     `json:"profile_sha256"`
	ProjectID        string                     `json:"project_id"`
}

type localExportBoughEvent struct {
	Schema       string                     `json:"schema"`
	Bough        localExportBoughGeneration `json:"bough"`
	Phase        string                     `json:"phase"`
	Base         string                     `json:"base"`
	Head         string                     `json:"head"`
	IntentSHA256 string                     `json:"intent_sha256"`
	Proofs       []struct {
		Kind string               `json:"kind"`
		Span localExportBoughSpan `json:"span"`
	} `json:"proofs"`
}

type localExportBoughNativeLand struct {
	Schema string `json:"schema"`
	Roots  struct {
		Boughs           string `json:"Boughs"`
		State            string `json:"State"`
		RepositorySHA256 string `json:"RepositorySHA256"`
	} `json:"roots"`
	ProfileSHA256       string                     `json:"profile_sha256"`
	ProfileReference    string                     `json:"profile_reference"`
	Bough               localExportBoughGeneration `json:"bough"`
	IntentSHA256        string                     `json:"intent_sha256"`
	QualificationSHA256 string                     `json:"qualification_sha256"`
	Primary             string                     `json:"primary"`
	Main                string                     `json:"main"`
	Bookmark            string                     `json:"bookmark"`
	Expected            string                     `json:"expected"`
	Candidate           string                     `json:"candidate"`
}

type localExportBoughCheckResult struct {
	Spec struct {
		ID          string   `json:"id"`
		CommittedID string   `json:"committed_id"`
		Argv        []string `json:"argv"`
		SHA256      string   `json:"sha256"`
	} `json:"spec"`
	ExecutedArgv      []string `json:"executed_argv"`
	Dir               string   `json:"dir"`
	InterpreterPath   string   `json:"interpreter_path"`
	InterpreterSHA256 string   `json:"interpreter_sha256"`
	OutputSHA256      string   `json:"output_sha256"`
	Code              string   `json:"code"`
	RC                int      `json:"rc"`
	Reuse             *struct {
		Schema string `json:"schema"`
	} `json:"reuse"`
}

type localExportBoughCheckRun struct {
	Candidate struct {
		Commit         string `json:"Commit"`
		Tree           string `json:"Tree"`
		ManifestSHA256 string `json:"ManifestSHA256"`
	} `json:"Candidate"`
	ProfileSHA256      string `json:"ProfileSHA256"`
	CheckProfileSHA256 string `json:"CheckProfileSHA256"`
	Specs              []struct {
		ID     string   `json:"id"`
		Argv   []string `json:"argv"`
		SHA256 string   `json:"sha256"`
	} `json:"Specs"`
	Results         []localExportBoughCheckResult `json:"Results"`
	OmissionsStatus string                        `json:"OmissionsStatus"`
	ChecksOmitted   []LocalCheckOmitted           `json:"ChecksOmitted"`
}

type schemaProbe struct {
	Schema string `json:"schema"`
}

// ExportPortableReceiptFromLocal reads a local guard terminal receipt JSON and its
// digest-matched sibling .intent.json (plus an optional qualification JSON), strips
// local machine paths and hostnames, and builds a verified portable receipt.
func ExportPortableReceiptFromLocal(terminalPath string, opts ExportOptions) ([]byte, PortableReceipt, error) {
	termRaw, err := readBoundedRegularFile(terminalPath, portableMaxLocalBytes)
	if err != nil {
		return nil, PortableReceipt{}, newPortableError(ErrPortableUnsupportedSource, "TERMINAL_READ_FAILED", "read terminal receipt: %v", err)
	}
	termSHA := sha256Hex(termRaw)
	if opts.ExpectedTerminalSHA256 != "" {
		if !portableHex(opts.ExpectedTerminalSHA256, 64) {
			return nil, PortableReceipt{}, newPortableError(ErrPortableDigestMismatch, "TERMINAL_DIGEST_INVALID", "expected terminal SHA-256 must be 64 lowercase hex characters")
		}
		if !hmac.Equal([]byte(termSHA), []byte(opts.ExpectedTerminalSHA256)) {
			return nil, PortableReceipt{}, newPortableError(ErrPortableDigestMismatch, "TERMINAL_DIGEST_MISMATCH", "terminal receipt SHA-256 does not match pinned digest")
		}
	}
	var probe schemaProbe
	if err := json.Unmarshal(termRaw, &probe); err != nil {
		return nil, PortableReceipt{}, newPortableError(ErrPortableInvalidJSON, "TERMINAL_JSON_INVALID", "decode terminal receipt schema: %v", err)
	}

	omissionsStatus := PortableOmissionsNotRecorded
	if opts.OmissionsRecorded || len(opts.ChecksOmitted) > 0 {
		omissionsStatus = PortableOmissionsRecorded
	}
	membersStatus := PortableMembersNotRecorded
	if opts.MembersRecorded || len(opts.Members) > 0 {
		membersStatus = PortableMembersRecorded
	}

	var localPaths []string
	if absTerm, aerr := filepath.Abs(terminalPath); aerr == nil {
		localPaths = append(localPaths, filepath.Dir(absTerm))
	}
	localPaths = append(localPaths, opts.LocalPaths...)

	input := PortableReceiptInput{
		PlatformStatus: PortablePlatformNotRecorded,
		Line:           opts.Line,
		Candidate: PortableRevision{
			Commit: opts.CandidateCommit,
			Tree:   opts.CandidateTree,
		},
		Base: PortableRevision{
			Commit: opts.BaseCommit,
			Tree:   opts.BaseTree,
		},
		Members:         append([]PortableMember{}, opts.Members...),
		MembersStatus:   membersStatus,
		ChecksOmitted:   append([]PortableCheckOmitted{}, opts.ChecksOmitted...),
		OmissionsStatus: omissionsStatus,
		ToolPins:        append([]PortableToolPin{}, opts.ToolPins...),
		PolicySHA256:    opts.PolicySHA256,
		LocalPaths:      localPaths,
		LocalHosts:      append([]string{}, opts.LocalHostnames...),
	}
	if !opts.SkipAutoHostname {
		if h, herr := os.Hostname(); herr == nil && h != "" {
			input.LocalHosts = append(input.LocalHosts, h)
		}
	}
	input.Terminal.SourceReceiptSHA256 = termSHA

	switch probe.Schema {
	case LocalTerminalSchema:
		var term localExportTerminal
		if err := json.Unmarshal(termRaw, &term); err != nil {
			return nil, PortableReceipt{}, newPortableError(ErrPortableInvalidJSON, "TERMINAL_JSON_INVALID", "decode local terminal receipt: %v", err)
		}
		if !portableHex(term.IntentSHA256, 64) {
			return nil, PortableReceipt{}, newPortableError(ErrPortableDigestMismatch, "INTENT_DIGEST_MISSING", "terminal receipt lacks a valid 64-hex intent_sha256")
		}
		input.Terminal.State = term.State
		input.Terminal.TimestampUTC = term.CreatedAt

		intentPath := resolveSiblingIntentPath(terminalPath, term.Transaction)
		if intentPath == "" {
			expectedName := "<transaction>.intent.json"
			if term.Transaction != "" {
				expectedName = term.Transaction + ".intent.json"
			}
			return nil, PortableReceipt{}, newPortableError(ErrPortableUnsupportedSource, "INTENT_MISSING", "sibling intent file %s not found alongside terminal receipt", expectedName)
		}
		intentRaw, ierr := readBoundedRegularFile(intentPath, portableMaxLocalBytes)
		if ierr != nil {
			return nil, PortableReceipt{}, newPortableError(ErrPortableUnsupportedSource, "INTENT_READ_FAILED", "read sibling intent file: %v", ierr)
		}
		if !hmac.Equal([]byte(sha256Hex(intentRaw)), []byte(term.IntentSHA256)) {
			return nil, PortableReceipt{}, newPortableError(ErrPortableDigestMismatch, "INTENT_DIGEST_MISMATCH", "sibling intent digest does not match terminal intent_sha256")
		}
		var intent localExportIntent
		if err := json.Unmarshal(intentRaw, &intent); err != nil {
			return nil, PortableReceipt{}, newPortableError(ErrPortableInvalidJSON, "INTENT_JSON_INVALID", "decode sibling intent: %v", err)
		}
		if intent.Schema != LocalIntentSchema {
			return nil, PortableReceipt{}, newPortableError(ErrPortableUnsupportedSource, "INTENT_SCHEMA_INVALID", "sibling intent schema %q unsupported", intent.Schema)
		}
		if term.Transaction == "" || term.Transaction != intent.Transaction {
			return nil, PortableReceipt{}, newPortableError(ErrPortableSchema, "INTENT_TRANSACTION_MISMATCH", "sibling intent transaction does not match terminal transaction")
		}
		if intent.QualifyOnly && intent.RollbackOf != "" {
			return nil, PortableReceipt{}, newPortableError(ErrPortableSchema, "INTENT_CONFLICT", "qualify-only intent must not carry rollback_of")
		}
		if intent.ExternalRollback && intent.RollbackOf == "" {
			return nil, PortableReceipt{}, newPortableError(ErrPortableSchema, "INTENT_CONFLICT", "external_rollback intent requires rollback_of")
		}
		if term.State == "LANDED" && intent.QualifyOnly {
			return nil, PortableReceipt{}, newPortableError(ErrPortableSchema, "TERMINAL_INTENT_MISMATCH", "qualify-only intent cannot produce terminal state LANDED")
		}
		if term.State == "QUALIFIED" && !intent.QualifyOnly {
			return nil, PortableReceipt{}, newPortableError(ErrPortableSchema, "TERMINAL_INTENT_MISMATCH", "non-qualify intent cannot produce terminal state QUALIFIED")
		}
		if intent.RollbackOf != "" {
			if !portableHex(intent.RollbackOf, 40) {
				return nil, PortableReceipt{}, newPortableError(ErrPortableSchema, "ROLLBACK_OF_INVALID", "sibling intent rollback_of must be 40 lowercase hex characters")
			}
			input.Operation = "rollback"
			input.RollbackOf = intent.RollbackOf
			input.ExternalRollback = intent.ExternalRollback
		} else if intent.QualifyOnly {
			input.Operation = "qualify"
		} else {
			input.Operation = "land"
		}
		if intent.Repository != "" {
			input.LocalPaths = append(input.LocalPaths, intent.Repository)
		}
		if intent.ReceiptRoot != "" {
			input.LocalPaths = append(input.LocalPaths, intent.ReceiptRoot)
		}
		if intent.Actor != "" {
			input.LocalHosts = append(input.LocalHosts, intent.Actor)
		}
		for _, ws := range intent.Qualified.Workspaces {
			if ws.Root != "" {
				input.LocalPaths = append(input.LocalPaths, ws.Root)
			}
		}
		if err := assignConsistent(&input.Line, cleanBookmarkName(intent.PrimaryRef), "line"); err != nil {
			return nil, PortableReceipt{}, err
		}
		if err := assignConsistent(&input.Base.Commit, intent.Expected, "base.commit"); err != nil {
			return nil, PortableReceipt{}, err
		}

		if err := assignConsistent(&input.Candidate.Commit, intent.Candidate, "candidate.commit"); err != nil {
			return nil, PortableReceipt{}, err
		}
		if err := assignConsistent(&input.Candidate.Tree, intent.Qualified.CandidateTree, "candidate.tree"); err != nil {
			return nil, PortableReceipt{}, err
		}
		if term.State == "LANDED" || term.State == "QUALIFIED" {
			if term.Observed == nil {
				return nil, PortableReceipt{}, newPortableError(ErrPortableSchema, "OBSERVED_MISSING", "terminal state %q requires observed postcondition", term.State)
			}
			if err := assignConsistent(&input.Candidate.Commit, term.Observed.Primary, "candidate.commit"); err != nil {
				return nil, PortableReceipt{}, err
			}
			if term.Observed.Git != "" {
				if err := assignConsistent(&input.Candidate.Commit, term.Observed.Git, "candidate.commit"); err != nil {
					return nil, PortableReceipt{}, err
				}
			}
			if err := assignConsistent(&input.Candidate.Tree, term.Observed.CandidateTree, "candidate.tree"); err != nil {
				return nil, PortableReceipt{}, err
			}
		}
		if term.Observed != nil {
			for _, ws := range term.Observed.Workspaces {
				if ws.Root != "" {
					input.LocalPaths = append(input.LocalPaths, ws.Root)
				}
			}
		}
		governingPolicySHA := ""
		if intent.CommittedPolicySHA256 != "" {
			if !portableHex(intent.CommittedPolicySHA256, 64) {
				return nil, PortableReceipt{}, newPortableError(ErrPortableSchema, "COMMITTED_POLICY_SHA256_INVALID", "sibling intent committed_policy_sha256 must be 64 lowercase hex characters")
			}
			governingPolicySHA = intent.CommittedPolicySHA256
			if err := assignConsistent(&input.PolicySHA256, intent.CommittedPolicySHA256, "policy_sha256"); err != nil {
				return nil, PortableReceipt{}, err
			}
			if err := assignConsistent(&input.PolicySource, PortablePolicySourceCommitted, "policy_source"); err != nil {
				return nil, PortableReceipt{}, err
			}
		} else if portableHex(intent.SettingsSHA256, 64) {
			governingPolicySHA = intent.SettingsSHA256
			if err := assignConsistent(&input.PolicySHA256, intent.SettingsSHA256, "policy_sha256"); err != nil {
				return nil, PortableReceipt{}, err
			}
			if err := assignConsistent(&input.PolicySource, PortablePolicySourceLocalProfile, "policy_source"); err != nil {
				return nil, PortableReceipt{}, err
			}
		}
		for _, ch := range intent.Checks {
			if ch.Dir != "" {
				input.LocalPaths = append(input.LocalPaths, ch.Dir)
			}
			if ch.InterpreterPath != "" {
				input.LocalPaths = append(input.LocalPaths, ch.InterpreterPath)
			}
			var argv0 string
			if len(ch.Spec.Argv) > 0 {
				argv0 = ch.Spec.Argv[0]
			} else if len(ch.ExecutedArgv) > 0 {
				argv0 = ch.ExecutedArgv[0]
			}
			toolName := portableToolName(argv0)
			if toolName == "" {
				toolName = "check"
			}
			policySHA := input.PolicySHA256
			if governingPolicySHA != "" {
				policySHA = governingPolicySHA
			}
			checkID := ch.Spec.ID
			if intent.CommittedPolicySHA256 != "" && ch.Spec.CommittedID != "" {
				checkID = ch.Spec.CommittedID
			}
			outcome := normalizeCheckOutcome(ch.Code)
			input.ChecksRun = append(input.ChecksRun, PortableCheckRun{
				ID:           checkID,
				ToolName:     toolName,
				ToolSHA256:   ch.Spec.SHA256,
				PolicySHA256: policySHA,
				OutputSHA256: ch.OutputSHA256,
				ExitCode:     ch.RC,
				Outcome:      outcome,
				Reused:       ch.Reuse != nil,
			})
			if ch.InterpreterSHA256 != "" && ch.InterpreterPath != "" {
				input.ToolPins = append(input.ToolPins, PortableToolPin{
					Name:   portableToolName(ch.InterpreterPath),
					SHA256: ch.InterpreterSHA256,
					Role:   "interpreter",
				})
			}
		}
		if err := applyRecordedSourceOmissions(intent.OmissionsStatus, intent.ChecksOmitted, input.ChecksRun, &input); err != nil {
			return nil, PortableReceipt{}, err
		}
	case NonProjectingTerminalSchema, PublicNonProjectingTerminalSchema:
		if err := loadGenerationFoldSource(terminalPath, termRaw, opts, &input); err != nil {
			return nil, PortableReceipt{}, err
		}
	case boughIntentSchema:
		if err := loadBoughIntentSource(terminalPath, termRaw, termSHA, opts, &input); err != nil {
			return nil, PortableReceipt{}, err
		}
	case boughNativeLandSchema:
		if err := loadBoughNativeLandSource(terminalPath, termRaw, opts, &input); err != nil {
			return nil, PortableReceipt{}, err
		}
	default:
		return nil, PortableReceipt{}, newPortableError(ErrPortableUnsupportedSource, "TERMINAL_SCHEMA_UNSUPPORTED", "unsupported terminal receipt schema %q", probe.Schema)
	}

	var qualConsumed bool
	if opts.QualificationPath != "" && probe.Schema == boughNativeLandSchema {
		qualConsumed = true
	}
	if opts.QualificationPath != "" && !qualConsumed {
		qualRaw, err := readBoundedRegularFile(opts.QualificationPath, portableMaxLocalBytes)
		if err != nil {
			return nil, PortableReceipt{}, newPortableError(ErrPortableUnsupportedSource, "QUALIFICATION_READ_FAILED", "read qualification file: %v", err)
		}
		if absQual, aerr := filepath.Abs(opts.QualificationPath); aerr == nil {
			input.LocalPaths = append(input.LocalPaths, filepath.Dir(absQual))
		}
		var qprobe schemaProbe
		if err := json.Unmarshal(qualRaw, &qprobe); err != nil {
			return nil, PortableReceipt{}, newPortableError(ErrPortableInvalidJSON, "QUALIFICATION_JSON_INVALID", "decode qualification schema: %v", err)
		}
		switch qprobe.Schema {
		case "kuku.check-report.v1":
			var rep localExportCheckReport
			if err := json.Unmarshal(qualRaw, &rep); err != nil {
				return nil, PortableReceipt{}, newPortableError(ErrPortableInvalidJSON, "QUALIFICATION_JSON_INVALID", "decode check report: %v", err)
			}
			if rep.Outcome != "" && strings.ToUpper(strings.TrimSpace(rep.Outcome)) != "GREEN" {
				return nil, PortableReceipt{}, newPortableError(ErrPortableSchema, "QUALIFICATION_NOT_GREEN", "check report outcome is %q (code %q), refusing to drop non-GREEN qualification", rep.Outcome, rep.Code)
			}
			if rep.Line != "" {
				if err := assignConsistent(&input.Line, cleanBookmarkName(rep.Line), "line"); err != nil {
					return nil, PortableReceipt{}, err
				}
			}
			if rep.Commit != "" {
				if err := assignConsistent(&input.Candidate.Commit, rep.Commit, "candidate.commit"); err != nil {
					return nil, PortableReceipt{}, err
				}
			}
			if rep.Tree != "" {
				if err := assignConsistent(&input.Candidate.Tree, rep.Tree, "candidate.tree"); err != nil {
					return nil, PortableReceipt{}, err
				}
			}
			if rep.Base != "" {
				if err := assignConsistent(&input.Base.Commit, rep.Base, "base.commit"); err != nil {
					return nil, PortableReceipt{}, err
				}
			}
			if rep.BaseTree != "" {
				if err := assignConsistent(&input.Base.Tree, rep.BaseTree, "base.tree"); err != nil {
					return nil, PortableReceipt{}, err
				}
			}
			if rep.PolicySource != "" {
				if input.PolicyStatus == PortablePolicyNotRecorded {
					return nil, PortableReceipt{}, newPortableError(ErrPortableSchema, "FOLD_POLICY_UNRECORDED_SUPPLEMENT_REFUSED", "fold receipts do not record policy_source; refusing check report policy_source")
				}
				if err := assignConsistent(&input.PolicySource, normalizeCheckReportPolicySource(rep.PolicySource), "policy_source"); err != nil {
					return nil, PortableReceipt{}, err
				}
			}
			if rep.PolicySHA256 != "" {
				if input.PolicyStatus == PortablePolicyNotRecorded {
					return nil, PortableReceipt{}, newPortableError(ErrPortableSchema, "FOLD_POLICY_UNRECORDED_SUPPLEMENT_REFUSED", "fold receipts do not record policy_sha256; refusing check report policy_sha256")
				}
				if err := assignConsistent(&input.PolicySHA256, rep.PolicySHA256, "policy_sha256"); err != nil {
					return nil, PortableReceipt{}, err
				}
			}
			if len(rep.Checks) > 0 {
				var qChecks []PortableCheckRun
				for _, ch := range rep.Checks {
					if ch.Dir != "" {
						input.LocalPaths = append(input.LocalPaths, ch.Dir)
					}
					if ch.InterpreterPath != "" {
						input.LocalPaths = append(input.LocalPaths, ch.InterpreterPath)
					}
					var argv0 string
					if len(ch.Argv) > 0 {
						argv0 = ch.Argv[0]
					}
					toolName := portableToolName(argv0)
					if toolName == "" {
						toolName = "check"
					}
					policySHA := ch.PolicySHA256
					if input.PolicyStatus == PortablePolicyNotRecorded {
						if policySHA != "" {
							return nil, PortableReceipt{}, newPortableError(ErrPortableSchema, "FOLD_POLICY_UNRECORDED_SUPPLEMENT_REFUSED", "fold receipts do not record policy_sha256; refusing check report check %q policy_sha256", ch.ID)
						}
					} else {
						if policySHA != "" && portableHex(input.PolicySHA256, 64) && policySHA != input.PolicySHA256 {
							return nil, PortableReceipt{}, newPortableError(ErrPortableSchema, "SOURCE_CONFLICT", "check report check %q policy_sha256 differs from receipt policy_sha256", ch.ID)
						}
						if policySHA == "" {
							policySHA = input.PolicySHA256
						}
					}
					qChecks = append(qChecks, PortableCheckRun{
						ID:           ch.ID,
						ToolName:     toolName,
						ToolSHA256:   ch.ToolSHA256,
						PolicySHA256: policySHA,
						OutputSHA256: ch.OutputSHA256,
						ExitCode:     ch.RC,
						Outcome:      normalizeCheckOutcome(ch.Code),
					})
					if ch.InterpreterSHA256 != "" && ch.InterpreterPath != "" {
						input.ToolPins = append(input.ToolPins, PortableToolPin{
							Name:   portableToolName(ch.InterpreterPath),
							SHA256: ch.InterpreterSHA256,
							Role:   "interpreter",
						})
					}
				}
				merged, err := mergeChecksRun(input.ChecksRun, qChecks)
				if err != nil {
					return nil, PortableReceipt{}, err
				}
				input.ChecksRun = merged
			}
		case PortableQualificationSchema:
			var sup portableQualificationSupplement
			if err := decodeStrictPortableJSON(qualRaw, portableMaxReceiptBytes, &sup); err != nil {
				return nil, PortableReceipt{}, err
			}
			var rawKeys map[string]json.RawMessage
			if err := json.Unmarshal(qualRaw, &rawKeys); err == nil {
				if _, declared := rawKeys["checks_omitted"]; declared {
					input.OmissionsStatus = PortableOmissionsRecorded
				}
				if _, declared := rawKeys["members"]; declared {
					input.MembersStatus = PortableMembersRecorded
				}
			}
			for i, pin := range sup.ToolPins {
				if !portableHex(pin.SHA256, 64) {
					return nil, PortableReceipt{}, newPortableError(ErrPortableSchema, "TOOL_PIN_SHA256_INVALID", "supplement tool_pins[%d].sha256 must be 64 lowercase hex characters", i)
				}
			}
			if sup.Platform != "" {
				return nil, PortableReceipt{}, newPortableError(ErrPortableSchema, "PLATFORM_UNRECORDED_SUPPLEMENT_REFUSED", "caller-supplied supplement cannot assert an unrecorded execution platform")
			}
			if sup.Line != "" {
				if err := assignConsistent(&input.Line, cleanBookmarkName(sup.Line), "line"); err != nil {
					return nil, PortableReceipt{}, err
				}
			}
			if sup.BaseTree != "" {
				if err := assignConsistent(&input.Base.Tree, sup.BaseTree, "base.tree"); err != nil {
					return nil, PortableReceipt{}, err
				}
			}
			if sup.PolicySHA256 != "" {
				if input.PolicyStatus == PortablePolicyNotRecorded {
					return nil, PortableReceipt{}, newPortableError(ErrPortableSchema, "FOLD_POLICY_UNRECORDED_SUPPLEMENT_REFUSED", "fold receipts do not record policy_sha256; refusing supplement policy_sha256")
				}
				if err := assignConsistent(&input.PolicySHA256, sup.PolicySHA256, "policy_sha256"); err != nil {
					return nil, PortableReceipt{}, err
				}
			}
			input.Members = append(input.Members, sup.Members...)
			mergedOmitted, err := mergeChecksOmitted(input.ChecksOmitted, sup.ChecksOmitted)
			if err != nil {
				return nil, PortableReceipt{}, err
			}
			input.ChecksOmitted = mergedOmitted
			input.ToolPins = append(input.ToolPins, sup.ToolPins...)
		default:
			return nil, PortableReceipt{}, newPortableError(ErrPortableUnsupportedSource, "QUALIFICATION_SCHEMA_UNSUPPORTED", "unsupported qualification schema %q", qprobe.Schema)
		}
	}

	if input.PolicyStatus != PortablePolicyNotRecorded && portableHex(input.PolicySHA256, 64) {
		for i := range input.ChecksRun {
			if !portableHex(input.ChecksRun[i].PolicySHA256, 64) {
				input.ChecksRun[i].PolicySHA256 = input.PolicySHA256
			}
		}
	}

	return BuildPortableReceipt(input)
}

func mergeChecksRun(base, extra []PortableCheckRun) ([]PortableCheckRun, error) {
	if len(base) == 0 {
		return extra, nil
	}
	byID := make(map[string]PortableCheckRun, len(base))
	out := make([]PortableCheckRun, len(base))
	copy(out, base)
	for _, c := range base {
		byID[c.ID] = c
	}
	for _, c := range extra {
		if existing, ok := byID[c.ID]; ok {
			if existing.Outcome != c.Outcome || existing.ExitCode != c.ExitCode {
				return nil, newPortableError(ErrPortableSchema, "SOURCE_CONFLICT", "check %q disagrees across inputs (%s/%d vs %s/%d)", c.ID, existing.Outcome, existing.ExitCode, c.Outcome, c.ExitCode)
			}
			if existing.ToolSHA256 != "" && c.ToolSHA256 != "" && existing.ToolSHA256 != c.ToolSHA256 {
				return nil, newPortableError(ErrPortableSchema, "SOURCE_CONFLICT", "check %q tool_sha256 disagrees across inputs", c.ID)
			}
			if existing.PolicySHA256 != "" && c.PolicySHA256 != "" && existing.PolicySHA256 != c.PolicySHA256 {
				return nil, newPortableError(ErrPortableSchema, "SOURCE_CONFLICT", "check %q policy_sha256 disagrees across inputs", c.ID)
			}
			if existing.OutputSHA256 != "" && c.OutputSHA256 != "" && existing.OutputSHA256 != c.OutputSHA256 {
				return nil, newPortableError(ErrPortableSchema, "SOURCE_CONFLICT", "check %q output_sha256 disagrees across inputs", c.ID)
			}
			continue
		}
		byID[c.ID] = c
		out = append(out, c)
	}
	return out, nil
}

func loadGenerationFoldSource(terminalPath string, termRaw []byte, opts ExportOptions, input *PortableReceiptInput) error {
	var term localExportGenerationTerminal
	if err := json.Unmarshal(termRaw, &term); err != nil {
		return newPortableError(ErrPortableInvalidJSON, "TERMINAL_JSON_INVALID", "decode generation terminal receipt: %v", err)
	}
	if term.State != NonProjectingApplied && term.State != "ABORTED_BEFORE_MUTATION" {
		return newPortableError(ErrPortableSchema, "TERMINAL_STATE_INVALID", "fold terminal state %q is not a completed or aborted state", term.State)
	}
	if !portableHex(term.Intent.SHA256, 64) {
		return newPortableError(ErrPortableDigestMismatch, "INTENT_DIGEST_MISSING", "fold terminal receipt lacks a valid 64-hex intent.sha256")
	}
	intentPath := resolveSiblingIntentPath(terminalPath, term.TransactionID)
	if intentPath == "" {
		expectedName := "<transaction>.intent.json"
		if term.TransactionID != "" {
			expectedName = term.TransactionID + ".intent.json"
		}
		return newPortableError(ErrPortableUnsupportedSource, "INTENT_MISSING", "sibling intent file %s not found alongside fold terminal receipt", expectedName)
	}
	intentRaw, err := readBoundedRegularFile(intentPath, portableMaxLocalBytes)
	if err != nil {
		return newPortableError(ErrPortableUnsupportedSource, "INTENT_READ_FAILED", "read sibling fold intent: %v", err)
	}
	if !hmac.Equal([]byte(sha256Hex(intentRaw)), []byte(term.Intent.SHA256)) {
		return newPortableError(ErrPortableDigestMismatch, "INTENT_DIGEST_MISMATCH", "sibling fold intent digest does not match terminal intent.sha256")
	}
	var intent localExportGenerationIntent
	if err := json.Unmarshal(intentRaw, &intent); err != nil {
		return newPortableError(ErrPortableInvalidJSON, "INTENT_JSON_INVALID", "decode sibling fold intent: %v", err)
	}
	wantIntentSchema := NonProjectingIntentFor(term.Schema)
	if wantIntentSchema == "" {
		return newPortableError(ErrPortableUnsupportedSource, "TERMINAL_SCHEMA_UNSUPPORTED", "unsupported terminal receipt schema %q", term.Schema)
	}
	if intent.Schema != wantIntentSchema {
		return newPortableError(ErrPortableUnsupportedSource, "INTENT_SCHEMA_INVALID", "sibling fold intent schema %q unsupported", intent.Schema)
	}
	var intentExpected struct {
		ExpectedTerminal struct {
			Schema string `json:"schema"`
		} `json:"expected_terminal"`
	}
	if err := json.Unmarshal(intentRaw, &intentExpected); err != nil {
		return newPortableError(ErrPortableInvalidJSON, "INTENT_JSON_INVALID", "decode sibling fold intent: %v", err)
	}
	if intentExpected.ExpectedTerminal.Schema != term.Schema {
		return newPortableError(ErrPortableSchema, "INTENT_EXPECTED_TERMINAL_MISMATCH", "sibling fold intent expected_terminal.schema %q does not match terminal schema %q", intentExpected.ExpectedTerminal.Schema, term.Schema)
	}
	if term.TransactionID == "" || term.TransactionID != intent.TransactionID {
		return newPortableError(ErrPortableSchema, "INTENT_TRANSACTION_MISMATCH", "sibling fold intent transaction_id does not match terminal")
	}
	if term.Candidate != intent.Candidate || term.Expected.LocalTrunk != intent.Expected.LocalTrunk {
		return newPortableError(ErrPortableSchema, "INTENT_BINDING_MISMATCH", "sibling fold intent candidate or expected commit does not match terminal")
	}
	if term.NonProjecting == nil || intent.NonProjecting == nil {
		return newPortableError(ErrPortableSchema, "FOLD_BINDING_MISSING", "fold receipt pair lacks non_projecting binding")
	}
	if term.NonProjecting.Mode != PreserveWorkspaces || intent.NonProjecting.Mode != PreserveWorkspaces {
		return newPortableError(ErrPortableSchema, "FOLD_MODE_INVALID", "fold receipt non_projecting.mode must be %q", PreserveWorkspaces)
	}
	if !portableHex(term.NonProjecting.NativeRequestSHA256, 64) ||
		term.NonProjecting.NativeRequestSHA256 != intent.NonProjecting.NativeRequestSHA256 ||
		term.NonProjecting.NativeRequest != intent.NonProjecting.NativeRequest {
		return newPortableError(ErrPortableDigestMismatch, "FOLD_NATIVE_REQUEST_MISMATCH", "fold native request binding differs between intent and terminal")
	}
	nativeRaw := []byte(term.NonProjecting.NativeRequest)
	if !hmac.Equal([]byte(sha256Hex(nativeRaw)), []byte(term.NonProjecting.NativeRequestSHA256)) {
		return newPortableError(ErrPortableDigestMismatch, "FOLD_NATIVE_REQUEST_DIGEST_MISMATCH", "fold native request bytes do not match native_request_sha256")
	}
	var nativeReq localExportFoldNativeRequest
	if err := json.Unmarshal(nativeRaw, &nativeReq); err != nil {
		return newPortableError(ErrPortableInvalidJSON, "FOLD_NATIVE_REQUEST_INVALID", "decode fold native request: %v", err)
	}
	if nativeReq.Schema != foldNativeRequestSchema || nativeReq.Mode != PreserveWorkspaces || nativeReq.Phase != "primary" {
		return newPortableError(ErrPortableSchema, "FOLD_NATIVE_REQUEST_INVALID", "fold native request schema, mode, or phase is invalid")
	}
	if nativeReq.Candidate != term.Candidate || nativeReq.Expected != term.Expected.LocalTrunk {
		return newPortableError(ErrPortableSchema, "FOLD_NATIVE_REQUEST_MISMATCH", "fold native request commits do not match terminal receipt")
	}
	if term.State == NonProjectingApplied {
		if term.ObservedAfter.LocalTrunk != term.Candidate || term.ObservedAfter.GitTrunk != term.Candidate {
			return newPortableError(ErrPortableSchema, "FOLD_POSTCONDITION_MISMATCH", "fold terminal observed_after commits do not match candidate")
		}
	}

	input.Operation = "bough_fold"
	input.Terminal.State = term.State
	input.Terminal.TimestampUTC = term.CreatedAtUTC

	if term.Intent.Path != "" {
		input.LocalPaths = append(input.LocalPaths, term.Intent.Path)
	}
	if intent.ExpectedTerminal.Path != "" {
		input.LocalPaths = append(input.LocalPaths, intent.ExpectedTerminal.Path)
	}
	if nativeReq.Repository != "" {
		input.LocalPaths = append(input.LocalPaths, nativeReq.Repository)
	}
	for _, root := range []string{term.NonProjecting.CallerRoot, intent.NonProjecting.CallerRoot} {
		if root != "" {
			input.LocalPaths = append(input.LocalPaths, root)
		}
	}
	for _, ws := range term.NonProjecting.Workspaces {
		if ws.Root != "" {
			input.LocalPaths = append(input.LocalPaths, ws.Root)
		}
	}
	for _, ws := range intent.NonProjecting.Workspaces {
		if ws.Root != "" {
			input.LocalPaths = append(input.LocalPaths, ws.Root)
		}
	}
	if term.Actor.Name != "" {
		input.LocalHosts = append(input.LocalHosts, term.Actor.Name)
	}
	if term.Node != "" {
		input.LocalHosts = append(input.LocalHosts, term.Node)
	}

	if err := assignConsistent(&input.Line, cleanBookmarkName(nativeReq.Primary), "line"); err != nil {
		return err
	}
	if term.Expected.PrimaryReference != "" {
		if err := assignConsistent(&input.Line, cleanBookmarkName(term.Expected.PrimaryReference), "line"); err != nil {
			return err
		}
	}
	if err := assignConsistent(&input.Base.Commit, term.Expected.LocalTrunk, "base.commit"); err != nil {
		return err
	}
	if err := assignConsistent(&input.Candidate.Commit, term.Candidate, "candidate.commit"); err != nil {
		return err
	}
	if err := assignConsistent(&input.Candidate.Tree, nativeReq.Tree, "candidate.tree"); err != nil {
		return err
	}

	if term.State == NonProjectingApplied {
		var rawKeys map[string]json.RawMessage
		if err := json.Unmarshal(termRaw, &rawKeys); err == nil {
			if _, declared := rawKeys["integrated_commits"]; declared {
				input.MembersStatus = PortableMembersRecorded
				for i, c := range term.IntegratedCommits {
					if !portableHex(c.CommitID, 40) {
						return newPortableError(ErrPortableSchema, "FOLD_INTEGRATED_COMMIT_INVALID", "integrated_commits[%d].commit_id must be 40 lowercase hex characters", i)
					}
					input.Members = append(input.Members, PortableMember{
						Commit:   c.CommitID,
						Survived: true,
						Status:   "survived",
					})
				}
			}
		}
	}

	var foldQual *localExportBoughCheckRun
	var foldProfileSHA string
	if portableHex(nativeReq.PublicIntentSHA256, 64) {
		q, profSHA, found, qerr := loadAnchoredFoldQualification(terminalPath, opts.StateDir, nativeReq.PublicIntentSHA256, term.Candidate, nativeReq.Tree, input)
		if qerr != nil {
			return qerr
		}
		if found {
			foldQual = &q
			foldProfileSHA = profSHA
		}
	}

	if foldQual != nil {
		input.PolicyStatus = PortablePolicyRecorded
		if err := assignConsistent(&input.PolicySHA256, foldProfileSHA, "policy_sha256"); err != nil {
			return err
		}
		if err := assignConsistent(&input.PolicySource, PortablePolicySourceLocalProfile, "policy_source"); err != nil {
			return err
		}
		if err := appendBoughCheckRun(*foldQual, input); err != nil {
			return err
		}
		for i, v := range term.Verification {
			tok := commandFirstToken(v.Command)
			if !strings.HasPrefix(tok, "builtin:") {
				continue
			}
			toolName := portableVerificationToolName(v.Command)
			if toolName == "" {
				toolName = "check"
			}
			outcome := "RED"
			if v.Exit == 0 {
				outcome = "GREEN"
			}
			outSHA := ""
			if portableHex(v.OutputSHA256, 64) {
				outSHA = v.OutputSHA256
			}
			input.ChecksRun = append(input.ChecksRun, PortableCheckRun{
				ID:           fmt.Sprintf("verification-%d", i+1),
				ToolName:     toolName,
				PolicySHA256: input.PolicySHA256,
				OutputSHA256: outSHA,
				ExitCode:     v.Exit,
				Outcome:      outcome,
			})
		}
		return nil
	}

	if opts.PolicySHA256 != "" {
		return newPortableError(ErrPortableSchema, "FOLD_POLICY_UNRECORDED_SUPPLEMENT_REFUSED", "fold receipts do not record policy_sha256; refusing unrecorded policy override")
	}
	input.PolicySHA256 = ""
	input.PolicyStatus = PortablePolicyNotRecorded

	for i, v := range term.Verification {
		toolName := portableVerificationToolName(v.Command)
		if toolName == "" {
			toolName = "check"
		}
		outcome := "RED"
		if v.Exit == 0 {
			outcome = "GREEN"
		}
		outSHA := ""
		if portableHex(v.OutputSHA256, 64) {
			outSHA = v.OutputSHA256
		}
		input.ChecksRun = append(input.ChecksRun, PortableCheckRun{
			ID:           fmt.Sprintf("verification-%d", i+1),
			ToolName:     toolName,
			OutputSHA256: outSHA,
			ExitCode:     v.Exit,
			Outcome:      outcome,
		})
	}
	return nil
}

func loadAnchoredFoldQualification(terminalPath, stateDirOverride, publicIntentSHA, candidate, tree string, input *PortableReceiptInput) (localExportBoughCheckRun, string, bool, error) {
	absTerm, err := filepath.Abs(terminalPath)
	if err != nil {
		return localExportBoughCheckRun{}, "", false, nil
	}
	receiptsDir := filepath.Dir(absTerm)
	baseDir := filepath.Dir(receiptsDir)
	boughsDir := filepath.Join(baseDir, "boughs")
	packDir := filepath.Join(boughsDir, "public-v1")
	stateDir := stateDirOverride
	if stateDir == "" {
		stateDir = filepath.Join(baseDir, "state")
	}
	anchorPath := filepath.Join(stateDir, "public-bough-anchor.v1.json")
	historyPath := filepath.Join(packDir, "history")
	reqPath := filepath.Join(packDir, "requests", publicIntentSHA+".json")

	for _, p := range []string{anchorPath, historyPath, reqPath} {
		info, lerr := os.Lstat(p)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				return localExportBoughCheckRun{}, "", false, nil
			}
			return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableUnsupportedSource, "BOUGH_FOLD_STORE_UNREADABLE", "inspect sibling bough store: %v", lerr)
		}
		if !info.Mode().IsRegular() {
			return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableUnsupportedSource, "BOUGH_FOLD_STORE_INVALID", "sibling bough store entry is not a regular file")
		}
	}

	input.LocalPaths = append(input.LocalPaths, baseDir, boughsDir, packDir, stateDir)

	reqRaw, err := readBoundedRegularFile(reqPath, 16<<10)
	if err != nil {
		return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableUnsupportedSource, "BOUGH_INTENT_READ_FAILED", "read sibling fold bough intent: %v", err)
	}
	if !hmac.Equal([]byte(sha256Hex(reqRaw)), []byte(publicIntentSHA)) {
		return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableDigestMismatch, "BOUGH_INTENT_MISMATCH", "sibling fold bough intent digest does not match public_intent_sha256")
	}
	var boughIntent localExportBoughIntent
	if err := json.Unmarshal(reqRaw, &boughIntent); err != nil {
		return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableInvalidJSON, "BOUGH_INTENT_JSON_INVALID", "decode sibling fold bough intent: %v", err)
	}
	if boughIntent.Schema != boughIntentSchema || boughIntent.Kind != "fold" ||
		boughIntent.Candidate != candidate || (tree != "" && boughIntent.CheckedTree != tree) ||
		!portableHex(boughIntent.ProfileSHA256, 64) {
		return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableSchema, "BOUGH_INTENT_MISMATCH", "sibling fold bough intent disagrees with fold terminal receipt")
	}
	if boughIntent.ProfileReference != "" {
		if p, _, ok := strings.Cut(boughIntent.ProfileReference, "@"); ok && p != "" {
			input.LocalPaths = append(input.LocalPaths, p)
		}
	}

	anchorRaw, err := readBoundedRegularFile(anchorPath, 4096)
	if err != nil {
		return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableUnsupportedSource, "BOUGH_ANCHOR_MISSING", "read bough anchor: %v", err)
	}
	var anchor localExportBoughAnchor
	if err := json.Unmarshal(anchorRaw, &anchor); err != nil {
		return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableInvalidJSON, "BOUGH_ANCHOR_INVALID", "decode bough anchor: %v", err)
	}
	if anchor.Schema != boughAnchorSchema || !portableHex(anchor.Index.SHA256, 64) {
		return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableSchema, "BOUGH_ANCHOR_INVALID", "bough anchor schema or index digest invalid")
	}

	hInfo, err := os.Lstat(historyPath)
	if err != nil || !hInfo.Mode().IsRegular() {
		return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableUnsupportedSource, "BOUGH_HISTORY_MISSING", "bough history file not found")
	}
	fileSize := uint64(hInfo.Size())
	if fileSize != anchor.History.Length || anchor.Index.Offset > fileSize || anchor.Index.Length != fileSize-anchor.Index.Offset {
		return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableDigestMismatch, "BOUGH_HISTORY_MISMATCH", "bough history length does not match anchor")
	}
	const maxHistoryScanBytes = 64 << 20
	if fileSize > maxHistoryScanBytes {
		return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableUnsupportedSource, "BOUGH_HISTORY_TOO_LARGE", "bough history exceeds bounded export scan limit")
	}
	hf, err := os.Open(historyPath)
	if err != nil {
		return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableUnsupportedSource, "BOUGH_HISTORY_OPEN_FAILED", "open bough history: %v", err)
	}
	defer hf.Close()

	framesBySHA := make(map[string]localExportBoughSpan)
	dupSHA := make(map[string]bool)
	var offset uint64
	for offset < fileSize {
		if fileSize-offset < 8 {
			return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableDigestMismatch, "BOUGH_HISTORY_CORRUPT", "bough history truncated at frame header")
		}
		var hdr [8]byte
		if _, err := hf.ReadAt(hdr[:], int64(offset)); err != nil {
			return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableDigestMismatch, "BOUGH_HISTORY_CORRUPT", "read bough history frame header: %v", err)
		}
		length := binary.BigEndian.Uint64(hdr[:])
		if length == 0 || length > 2<<20 || length > fileSize-offset-8 {
			return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableDigestMismatch, "BOUGH_HISTORY_CORRUPT", "bough history frame length out of bounds")
		}
		payload := make([]byte, int(length))
		if _, err := hf.ReadAt(payload, int64(offset+8)); err != nil {
			return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableDigestMismatch, "BOUGH_HISTORY_CORRUPT", "read bough history frame payload: %v", err)
		}
		sum := sha256Hex(payload)
		if _, exists := framesBySHA[sum]; exists {
			dupSHA[sum] = true
		} else {
			framesBySHA[sum] = localExportBoughSpan{Length: length, Offset: offset + 8, SHA256: sum}
		}
		offset += 8 + length
	}

	curSpan := anchor.Index
	seq := anchor.Sequence
	intentVerified := false
	for {
		indexRaw, err := readBoughFrame(hf, fileSize, curSpan, 256<<10)
		if err != nil {
			return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableDigestMismatch, "BOUGH_INDEX_FRAME_INVALID", "read bough index frame: %v", err)
		}
		var idx localExportBoughIndex
		if err := json.Unmarshal(indexRaw, &idx); err != nil {
			return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableInvalidJSON, "BOUGH_INDEX_INVALID", "decode bough index: %v", err)
		}
		if idx.Schema != boughIndexSchema || idx.Sequence != seq {
			return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableSchema, "BOUGH_INDEX_INVALID", "bough index schema or sequence mismatch")
		}
		for _, row := range idx.Live {
			if row.Intent.SHA256 != publicIntentSHA {
				continue
			}
			if !intentVerified {
				storedIntentRaw, err := readBoughFrame(hf, fileSize, row.Intent, 16<<10)
				if err != nil || !bytes.Equal(storedIntentRaw, reqRaw) {
					return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableDigestMismatch, "BOUGH_INTENT_MISMATCH", "bough fold request record does not match anchored history intent frame")
				}
				intentVerified = true
			}
			eventRaw, err := readBoughFrame(hf, fileSize, row.Event, 16<<10)
			if err != nil {
				return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableDigestMismatch, "BOUGH_EVENT_INVALID", "read bough fold event frame: %v", err)
			}
			var ev localExportBoughEvent
			if err := json.Unmarshal(eventRaw, &ev); err != nil {
				return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableInvalidJSON, "BOUGH_EVENT_INVALID", "decode bough fold event: %v", err)
			}
			if ev.Schema != boughEventSchema || ev.IntentSHA256 != publicIntentSHA || ev.Bough != boughIntent.Bough {
				return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableSchema, "BOUGH_EVENT_MISMATCH", "bough fold event does not bind to intent")
			}
			for _, pr := range ev.Proofs {
				if pr.Kind != "qualification" {
					continue
				}
				qualRaw, err := readBoughFrame(hf, fileSize, pr.Span, 256<<10)
				if err != nil {
					return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableDigestMismatch, "BOUGH_QUALIFICATION_INVALID", "read bough fold qualification proof: %v", err)
				}
				trimmed := bytes.TrimSpace(qualRaw)
				if len(trimmed) > 0 && trimmed[0] == '[' {
					var results []localExportBoughCheckResult
					if err := json.Unmarshal(trimmed, &results); err != nil {
						return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableInvalidJSON, "BOUGH_QUALIFICATION_INVALID", "decode bough fold qualification results: %v", err)
					}
					if len(results) == 0 {
						return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableSchema, "BOUGH_QUALIFICATION_INCOMPLETE", "bough fold qualification results must be non-empty")
					}
					var qual localExportBoughCheckRun
					qual.Candidate.Commit = boughIntent.Candidate
					qual.Candidate.Tree = boughIntent.CheckedTree
					qual.ProfileSHA256 = boughIntent.ProfileSHA256
					qual.Results = results
					qual.Specs = make([]struct {
						ID     string   `json:"id"`
						Argv   []string `json:"argv"`
						SHA256 string   `json:"sha256"`
					}, len(results))
					for i, res := range results {
						qual.Specs[i].ID = res.Spec.ID
						qual.Specs[i].Argv = res.Spec.Argv
						qual.Specs[i].SHA256 = res.Spec.SHA256
					}
					return qual, boughIntent.ProfileSHA256, true, nil
				}
				var qual localExportBoughCheckRun
				if err := json.Unmarshal(trimmed, &qual); err != nil {
					return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableInvalidJSON, "BOUGH_QUALIFICATION_INVALID", "decode bough fold qualification proof: %v", err)
				}
				if qual.Candidate.Commit != boughIntent.Candidate || qual.Candidate.Tree != boughIntent.CheckedTree ||
					qual.ProfileSHA256 != boughIntent.ProfileSHA256 {
					return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableSchema, "BOUGH_QUALIFICATION_MISMATCH", "bough fold qualification proof disagrees with anchored intent")
				}
				return qual, boughIntent.ProfileSHA256, true, nil
			}
		}
		if seq == 0 {
			break
		}
		if !portableHex(idx.PreviousIndex, 64) {
			return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableSchema, "BOUGH_INDEX_CHAIN_INVALID", "bough index missing previous_index")
		}
		prevSpan, ok := framesBySHA[idx.PreviousIndex]
		if !ok || dupSHA[idx.PreviousIndex] || prevSpan.Offset >= curSpan.Offset {
			return localExportBoughCheckRun{}, "", false, newPortableError(ErrPortableDigestMismatch, "BOUGH_INDEX_CHAIN_INVALID", "bough index chain link missing or ambiguous")
		}
		curSpan = prevSpan
		seq--
	}
	return localExportBoughCheckRun{}, "", false, nil
}

func loadBoughIntentSource(terminalPath string, intentRaw []byte, intentSHA string, opts ExportOptions, input *PortableReceiptInput) error {
	var intent localExportBoughIntent
	if err := json.Unmarshal(intentRaw, &intent); err != nil {
		return newPortableError(ErrPortableInvalidJSON, "BOUGH_INTENT_JSON_INVALID", "decode bough intent: %v", err)
	}
	if intent.Kind != "land" {
		return newPortableError(ErrPortableUnsupportedSource, "BOUGH_INTENT_KIND_UNSUPPORTED", "bough intent kind %q is not a land receipt (for bough fold export the trunk-generation-native-*.terminal.json receipt)", intent.Kind)
	}
	if intent.ProfileReference != "" {
		if p, _, ok := strings.Cut(intent.ProfileReference, "@"); ok && p != "" {
			input.LocalPaths = append(input.LocalPaths, p)
		}
	}

	absTerm, err := filepath.Abs(terminalPath)
	if err != nil {
		return newPortableError(ErrPortableUnsupportedSource, "BOUGH_PATH_INVALID", "resolve bough intent path: %v", err)
	}
	requestsDir := filepath.Dir(absTerm)
	packDir := filepath.Dir(requestsDir)
	boughsDir := filepath.Dir(packDir)
	baseDir := filepath.Dir(boughsDir)
	stateDir := opts.StateDir
	if stateDir == "" {
		stateDir = filepath.Join(baseDir, "state")
	}
	input.LocalPaths = append(input.LocalPaths, baseDir, boughsDir, packDir, stateDir)

	anchorPath := filepath.Join(stateDir, "public-bough-anchor.v1.json")
	anchorRaw, err := readBoundedRegularFile(anchorPath, 4096)
	if err != nil {
		return newPortableError(ErrPortableUnsupportedSource, "BOUGH_ANCHOR_MISSING", "bough anchor file not found alongside store: %v", err)
	}
	var anchor localExportBoughAnchor
	if err := json.Unmarshal(anchorRaw, &anchor); err != nil {
		return newPortableError(ErrPortableInvalidJSON, "BOUGH_ANCHOR_INVALID", "decode bough anchor: %v", err)
	}
	if anchor.Schema != boughAnchorSchema || !portableHex(anchor.Index.SHA256, 64) {
		return newPortableError(ErrPortableSchema, "BOUGH_ANCHOR_INVALID", "bough anchor schema or index digest invalid")
	}

	historyPath := filepath.Join(packDir, "history")
	hInfo, err := os.Lstat(historyPath)
	if err != nil || !hInfo.Mode().IsRegular() {
		return newPortableError(ErrPortableUnsupportedSource, "BOUGH_HISTORY_MISSING", "bough history file not found alongside request record")
	}
	fileSize := uint64(hInfo.Size())
	if fileSize != anchor.History.Length || anchor.Index.Offset > fileSize || anchor.Index.Length != fileSize-anchor.Index.Offset {
		return newPortableError(ErrPortableDigestMismatch, "BOUGH_HISTORY_MISMATCH", "bough history length does not match anchor")
	}
	hf, err := os.Open(historyPath)
	if err != nil {
		return newPortableError(ErrPortableUnsupportedSource, "BOUGH_HISTORY_OPEN_FAILED", "open bough history: %v", err)
	}
	defer hf.Close()

	indexRaw, err := readBoughFrame(hf, fileSize, anchor.Index, 256<<10)
	if err != nil {
		return newPortableError(ErrPortableDigestMismatch, "BOUGH_INDEX_FRAME_INVALID", "read bough index frame: %v", err)
	}
	var idx localExportBoughIndex
	if err := json.Unmarshal(indexRaw, &idx); err != nil {
		return newPortableError(ErrPortableInvalidJSON, "BOUGH_INDEX_INVALID", "decode bough index: %v", err)
	}
	if idx.Schema != boughIndexSchema || idx.Sequence != anchor.Sequence {
		return newPortableError(ErrPortableSchema, "BOUGH_INDEX_INVALID", "bough index schema or sequence mismatch")
	}

	var matchedRow = -1
	for i, row := range idx.Live {
		if row.Intent.SHA256 == intentSHA {
			matchedRow = i
			break
		}
	}
	if matchedRow < 0 {
		return newPortableError(ErrPortableUnsupportedSource, "BOUGH_INTENT_NOT_CURRENT", "bough intent %s is not indexed as a live anchored record", intentSHA)
	}
	row := idx.Live[matchedRow]
	storedIntentRaw, err := readBoughFrame(hf, fileSize, row.Intent, 16<<10)
	if err != nil || !bytes.Equal(storedIntentRaw, intentRaw) {
		return newPortableError(ErrPortableDigestMismatch, "BOUGH_INTENT_MISMATCH", "bough request record does not match anchored history intent frame")
	}
	formationRaw, err := readBoughFrame(hf, fileSize, row.Formation, (1<<20)+4096)
	if err != nil {
		return newPortableError(ErrPortableDigestMismatch, "BOUGH_FORMATION_INVALID", "read bough formation frame: %v", err)
	}
	var formation localExportBoughFormation
	if err := json.Unmarshal(formationRaw, &formation); err != nil {
		return newPortableError(ErrPortableInvalidJSON, "BOUGH_FORMATION_INVALID", "decode bough formation: %v", err)
	}
	if formation.Schema != boughFormationSchema || row.Formation.SHA256 != intent.Bough.FormationSHA256 {
		return newPortableError(ErrPortableSchema, "BOUGH_FORMATION_MISMATCH", "bough formation does not match intent generation")
	}
	eventRaw, err := readBoughFrame(hf, fileSize, row.Event, 16<<10)
	if err != nil {
		return newPortableError(ErrPortableDigestMismatch, "BOUGH_EVENT_INVALID", "read bough event frame: %v", err)
	}
	var event localExportBoughEvent
	if err := json.Unmarshal(eventRaw, &event); err != nil {
		return newPortableError(ErrPortableInvalidJSON, "BOUGH_EVENT_INVALID", "decode bough event: %v", err)
	}
	if event.Schema != boughEventSchema || event.IntentSHA256 != intentSHA || event.Bough != intent.Bough {
		return newPortableError(ErrPortableSchema, "BOUGH_EVENT_MISMATCH", "bough event does not bind to intent")
	}
	if event.Phase != "complete" {
		return newPortableError(ErrPortableSchema, "BOUGH_NOT_COMPLETE", "bough land event phase %q is not complete", event.Phase)
	}
	if event.Head != intent.Candidate {
		return newPortableError(ErrPortableSchema, "BOUGH_HEAD_MISMATCH", "bough completed event head does not match intent candidate")
	}

	var qualSpan, nativeSpan *localExportBoughSpan
	for i := range event.Proofs {
		switch event.Proofs[i].Kind {
		case "qualification":
			sp := event.Proofs[i].Span
			qualSpan = &sp
		case "native":
			sp := event.Proofs[i].Span
			nativeSpan = &sp
		}
	}
	if qualSpan == nil || nativeSpan == nil {
		return newPortableError(ErrPortableSchema, "BOUGH_PROOFS_INCOMPLETE", "completed bough land event lacks qualification or native proof")
	}

	nativeRaw, err := readBoughFrame(hf, fileSize, *nativeSpan, 16<<10)
	if err != nil {
		return newPortableError(ErrPortableDigestMismatch, "BOUGH_NATIVE_PROOF_INVALID", "read bough native land proof: %v", err)
	}
	var native localExportBoughNativeLand
	if err := json.Unmarshal(nativeRaw, &native); err != nil {
		return newPortableError(ErrPortableInvalidJSON, "BOUGH_NATIVE_PROOF_INVALID", "decode bough native land proof: %v", err)
	}
	if native.Schema != boughNativeLandSchema ||
		native.IntentSHA256 != intentSHA ||
		native.Bough != intent.Bough ||
		native.Candidate != intent.Candidate ||
		native.Expected != intent.ExpectedBough ||
		native.Bookmark != formation.Bookmark ||
		native.QualificationSHA256 != qualSpan.SHA256 {
		return newPortableError(ErrPortableSchema, "BOUGH_NATIVE_PROOF_MISMATCH", "bough native land proof disagrees with anchored intent or formation")
	}
	if native.Roots.Boughs != "" {
		input.LocalPaths = append(input.LocalPaths, native.Roots.Boughs)
	}
	if native.Roots.State != "" {
		input.LocalPaths = append(input.LocalPaths, native.Roots.State)
	}

	qualRaw, err := readBoughFrame(hf, fileSize, *qualSpan, 256<<10)
	if err != nil {
		return newPortableError(ErrPortableDigestMismatch, "BOUGH_QUALIFICATION_INVALID", "read bough qualification proof: %v", err)
	}
	var qual localExportBoughCheckRun
	if err := json.Unmarshal(qualRaw, &qual); err != nil {
		return newPortableError(ErrPortableInvalidJSON, "BOUGH_QUALIFICATION_INVALID", "decode bough qualification proof: %v", err)
	}
	if qual.Candidate.Commit != intent.Candidate || qual.Candidate.Tree != intent.CheckedTree ||
		qual.ProfileSHA256 != intent.ProfileSHA256 || qual.CheckProfileSHA256 != formation.QualificationPolicySHA256 {
		return newPortableError(ErrPortableSchema, "BOUGH_QUALIFICATION_MISMATCH", "bough qualification proof disagrees with intent or formation")
	}

	input.Operation = "bough_land"
	input.Terminal.State = "LANDED"
	input.Terminal.TimestampUTC = ""
	input.Terminal.TimestampStatus = PortableTimestampNotRecorded
	if err := assignConsistent(&input.Line, cleanBookmarkName(formation.Bookmark), "line"); err != nil {
		return err
	}
	if err := assignConsistent(&input.Base.Commit, intent.ExpectedBough, "base.commit"); err != nil {
		return err
	}
	if err := assignConsistent(&input.Candidate.Commit, intent.Candidate, "candidate.commit"); err != nil {
		return err
	}
	if err := assignConsistent(&input.Candidate.Tree, intent.CheckedTree, "candidate.tree"); err != nil {
		return err
	}
	if err := assignConsistent(&input.PolicySHA256, intent.ProfileSHA256, "policy_sha256"); err != nil {
		return err
	}
	if err := assignConsistent(&input.PolicySource, PortablePolicySourceLocalProfile, "policy_source"); err != nil {
		return err
	}
	return appendBoughCheckRun(qual, input)
}

func loadBoughNativeLandSource(terminalPath string, termRaw []byte, opts ExportOptions, input *PortableReceiptInput) error {
	var native localExportBoughNativeLand
	if err := json.Unmarshal(termRaw, &native); err != nil {
		return newPortableError(ErrPortableInvalidJSON, "BOUGH_NATIVE_PROOF_INVALID", "decode bough native land proof: %v", err)
	}
	if !portableHex(native.IntentSHA256, 64) || !portableHex(native.QualificationSHA256, 64) ||
		!portableHex(native.Expected, 40) || !portableHex(native.Candidate, 40) || native.Expected == native.Candidate {
		return newPortableError(ErrPortableSchema, "BOUGH_NATIVE_PROOF_INVALID", "bough native land proof fields are malformed")
	}
	if native.Roots.Boughs != "" {
		input.LocalPaths = append(input.LocalPaths, native.Roots.Boughs)
	}
	if native.Roots.State != "" {
		input.LocalPaths = append(input.LocalPaths, native.Roots.State)
	}
	if native.ProfileReference != "" {
		if p, _, ok := strings.Cut(native.ProfileReference, "@"); ok && p != "" {
			input.LocalPaths = append(input.LocalPaths, p)
		}
	}

	dir := filepath.Dir(terminalPath)
	for _, cand := range []string{
		filepath.Join(dir, native.IntentSHA256+".json"),
		filepath.Join(dir, "requests", native.IntentSHA256+".json"),
	} {
		info, err := os.Lstat(cand)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		intentRaw, rerr := readBoundedRegularFile(cand, 16<<10)
		if rerr != nil {
			return newPortableError(ErrPortableUnsupportedSource, "INTENT_READ_FAILED", "read sibling bough intent: %v", rerr)
		}
		if !hmac.Equal([]byte(sha256Hex(intentRaw)), []byte(native.IntentSHA256)) {
			return newPortableError(ErrPortableDigestMismatch, "INTENT_DIGEST_MISMATCH", "sibling bough intent digest does not match native intent_sha256")
		}
		var intent localExportBoughIntent
		if err := json.Unmarshal(intentRaw, &intent); err != nil {
			return newPortableError(ErrPortableInvalidJSON, "BOUGH_INTENT_JSON_INVALID", "decode sibling bough intent: %v", err)
		}
		if intent.Schema != boughIntentSchema || intent.Kind != "land" || intent.Bough != native.Bough ||
			intent.Candidate != native.Candidate || intent.ExpectedBough != native.Expected ||
			intent.ProfileSHA256 != native.ProfileSHA256 {
			return newPortableError(ErrPortableSchema, "INTENT_BINDING_MISMATCH", "sibling bough intent disagrees with native land proof")
		}
		if err := assignConsistent(&input.Candidate.Tree, intent.CheckedTree, "candidate.tree"); err != nil {
			return err
		}
		break
	}

	if opts.QualificationPath == "" {
		return newPortableError(ErrPortableUnsupportedSource, "BOUGH_QUALIFICATION_MISSING", "standalone bough native land proof requires --qualification pointing to the matching BoughCheckRun JSON")
	}
	qualRaw, err := readBoundedRegularFile(opts.QualificationPath, portableMaxLocalBytes)
	if err != nil {
		return newPortableError(ErrPortableUnsupportedSource, "QUALIFICATION_READ_FAILED", "read bough qualification proof: %v", err)
	}
	if absQual, aerr := filepath.Abs(opts.QualificationPath); aerr == nil {
		input.LocalPaths = append(input.LocalPaths, filepath.Dir(absQual))
	}
	if !hmac.Equal([]byte(sha256Hex(qualRaw)), []byte(native.QualificationSHA256)) {
		return newPortableError(ErrPortableDigestMismatch, "QUALIFICATION_DIGEST_MISMATCH", "bough qualification JSON digest does not match native qualification_sha256")
	}
	var qual localExportBoughCheckRun
	if err := json.Unmarshal(qualRaw, &qual); err != nil {
		return newPortableError(ErrPortableInvalidJSON, "BOUGH_QUALIFICATION_INVALID", "decode bough qualification proof: %v", err)
	}
	if qual.Candidate.Commit != native.Candidate || qual.ProfileSHA256 != native.ProfileSHA256 {
		return newPortableError(ErrPortableSchema, "BOUGH_QUALIFICATION_MISMATCH", "bough qualification proof disagrees with native land proof")
	}

	input.Operation = "bough_land"
	input.Terminal.State = "LANDED"
	input.Terminal.TimestampUTC = ""
	input.Terminal.TimestampStatus = PortableTimestampNotRecorded
	if err := assignConsistent(&input.Line, cleanBookmarkName(native.Bookmark), "line"); err != nil {
		return err
	}
	if err := assignConsistent(&input.Base.Commit, native.Expected, "base.commit"); err != nil {
		return err
	}
	if err := assignConsistent(&input.Candidate.Commit, native.Candidate, "candidate.commit"); err != nil {
		return err
	}
	if err := assignConsistent(&input.Candidate.Tree, qual.Candidate.Tree, "candidate.tree"); err != nil {
		return err
	}
	if err := assignConsistent(&input.PolicySHA256, native.ProfileSHA256, "policy_sha256"); err != nil {
		return err
	}
	if err := assignConsistent(&input.PolicySource, PortablePolicySourceLocalProfile, "policy_source"); err != nil {
		return err
	}
	return appendBoughCheckRun(qual, input)
}

func appendBoughCheckRun(qual localExportBoughCheckRun, input *PortableReceiptInput) error {
	if len(qual.Specs) == 0 || len(qual.Specs) != len(qual.Results) {
		return newPortableError(ErrPortableSchema, "BOUGH_QUALIFICATION_INCOMPLETE", "bough qualification must contain matching non-empty Specs and Results")
	}
	for i, sp := range qual.Specs {
		res := qual.Results[i]
		if res.Spec.ID != sp.ID || res.Spec.SHA256 != sp.SHA256 {
			return newPortableError(ErrPortableSchema, "BOUGH_QUALIFICATION_MISMATCH", "bough qualification result %d does not match spec", i)
		}
		if res.Dir != "" {
			input.LocalPaths = append(input.LocalPaths, res.Dir)
		}
		if res.InterpreterPath != "" {
			input.LocalPaths = append(input.LocalPaths, res.InterpreterPath)
		}
		var argv0 string
		if len(sp.Argv) > 0 {
			argv0 = sp.Argv[0]
		} else if len(res.ExecutedArgv) > 0 {
			argv0 = res.ExecutedArgv[0]
		}
		toolName := portableToolName(argv0)
		if toolName == "" {
			toolName = "check"
		}
		input.ChecksRun = append(input.ChecksRun, PortableCheckRun{
			ID:           sp.ID,
			ToolName:     toolName,
			ToolSHA256:   sp.SHA256,
			PolicySHA256: input.PolicySHA256,
			OutputSHA256: res.OutputSHA256,
			ExitCode:     res.RC,
			Outcome:      normalizeCheckOutcome(res.Code),
			Reused:       res.Reuse != nil,
		})
		if res.InterpreterSHA256 != "" && res.InterpreterPath != "" {
			input.ToolPins = append(input.ToolPins, PortableToolPin{
				Name:   portableToolName(res.InterpreterPath),
				SHA256: res.InterpreterSHA256,
				Role:   "interpreter",
			})
		}
	}
	return applyRecordedSourceOmissions(qual.OmissionsStatus, qual.ChecksOmitted, input.ChecksRun, input)
}

func applyRecordedSourceOmissions(status string, omitted []LocalCheckOmitted, checksRun []PortableCheckRun, input *PortableReceiptInput) error {
	switch status {
	case "", PortableOmissionsNotRecorded:
		if len(omitted) > 0 {
			return newPortableError(ErrPortableSchema, "SOURCE_OMISSIONS_STATUS_MISMATCH", "source record lists %d omitted check(s) without omissions_status=%q", len(omitted), PortableOmissionsRecorded)
		}
		return nil
	case PortableOmissionsRecorded:
	default:
		return newPortableError(ErrPortableSchema, "SOURCE_OMISSIONS_STATUS_INVALID", "source record omissions_status %q is invalid", status)
	}
	converted := make([]PortableCheckOmitted, 0, len(omitted))
	omittedIDs := make(map[string]bool, len(omitted))
	for _, o := range omitted {
		converted = append(converted, PortableCheckOmitted{ID: o.ID, Class: o.Class, Reason: o.Reason})
		omittedIDs[o.ID] = true
	}
	for _, ch := range checksRun {
		if ch.Reused && !omittedIDs[ch.ID] {
			return newPortableError(ErrPortableSchema, "SOURCE_OMISSIONS_INCONSISTENT", "source record marks omissions_status=%q but reused check %q is absent from checks_omitted", PortableOmissionsRecorded, ch.ID)
		}
	}
	merged, err := mergeChecksOmitted(input.ChecksOmitted, converted)
	if err != nil {
		return err
	}
	input.OmissionsStatus = PortableOmissionsRecorded
	input.ChecksOmitted = merged
	return nil
}

func mergeChecksOmitted(base, extra []PortableCheckOmitted) ([]PortableCheckOmitted, error) {
	if len(base) == 0 {
		return append([]PortableCheckOmitted(nil), extra...), nil
	}
	if len(extra) == 0 {
		return base, nil
	}
	byKey := make(map[string]PortableCheckOmitted, len(base)+len(extra))
	out := make([]PortableCheckOmitted, len(base))
	copy(out, base)
	for _, o := range base {
		byKey[o.ID+"\x00"+o.Class] = o
	}
	for _, o := range extra {
		key := o.ID + "\x00" + o.Class
		if existing, ok := byKey[key]; ok {
			if existing.Reason != o.Reason {
				return nil, newPortableError(ErrPortableSchema, "SOURCE_CONFLICT", "omitted check (%q, %q) reason disagrees across inputs (%q vs %q)", o.ID, o.Class, existing.Reason, o.Reason)
			}
			continue
		}
		byKey[key] = o
		out = append(out, o)
	}
	return out, nil
}

func readBoughFrame(f *os.File, fileSize uint64, sp localExportBoughSpan, limit uint64) ([]byte, error) {
	if sp.Offset < 8 || sp.Length == 0 || sp.Length > limit || !portableHex(sp.SHA256, 64) {
		return nil, errors.New("frame span out of bounds or invalid digest")
	}
	if sp.Offset > fileSize || sp.Length > fileSize-sp.Offset {
		return nil, errors.New("frame exceeds history length")
	}
	var hdr [8]byte
	if _, err := f.ReadAt(hdr[:], int64(sp.Offset-8)); err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint64(hdr[:]) != sp.Length {
		return nil, errors.New("frame length header mismatch")
	}
	buf := make([]byte, int(sp.Length))
	if _, err := f.ReadAt(buf, int64(sp.Offset)); err != nil {
		return nil, err
	}
	if !hmac.Equal([]byte(sha256Hex(buf)), []byte(sp.SHA256)) {
		return nil, errors.New("frame payload digest mismatch")
	}
	return buf, nil
}

func commandFirstToken(cmd string) string {
	s := strings.TrimLeft(cmd, " \t\r\n")
	if s == "" {
		return ""
	}
	var out strings.Builder
	i := 0
	for i < len(s) {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			break
		}
		switch {
		case c == '$' && i+1 < len(s) && s[i+1] == '\'':
			i += 2
			for i < len(s) && s[i] != '\'' {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				out.WriteByte(s[i])
				i++
			}
			if i < len(s) && s[i] == '\'' {
				i++
			}
		case c == '\'':
			i++
			for i < len(s) && s[i] != '\'' {
				out.WriteByte(s[i])
				i++
			}
			if i < len(s) && s[i] == '\'' {
				i++
			}
		case c == '"':
			i++
			for i < len(s) && s[i] != '"' {
				if s[i] == '\\' && i+1 < len(s) {
					switch s[i+1] {
					case '"', '\\', '$', '`':
						i++
					}
				}
				out.WriteByte(s[i])
				i++
			}
			if i < len(s) && s[i] == '"' {
				i++
			}
		case c == '\\' && i+1 < len(s):
			i++
			out.WriteByte(s[i])
			i++
		default:
			out.WriteByte(c)
			i++
		}
	}
	return out.String()
}

func portableVerificationToolName(cmd string) string {
	tok := commandFirstToken(cmd)
	if rest, ok := strings.CutPrefix(tok, "builtin:"); ok {
		rest = strings.TrimSpace(rest)
		if rest == "" {
			return "builtin"
		}
		return portableToolName("builtin-" + rest)
	}
	return portableToolName(tok)
}

func resolveSiblingIntentPath(terminalPath, tx string) string {
	dir := filepath.Dir(terminalPath)
	if strings.HasSuffix(terminalPath, ".terminal.json") {
		cand := strings.TrimSuffix(terminalPath, ".terminal.json") + ".intent.json"
		if info, err := os.Lstat(cand); err == nil && info.Mode().IsRegular() {
			return cand
		}
	}
	if tx != "" && !strings.ContainsAny(tx, `/\`) && tx != "." && tx != ".." {
		cand := filepath.Join(dir, tx+".intent.json")
		if info, err := os.Lstat(cand); err == nil && info.Mode().IsRegular() {
			return cand
		}
	}
	return ""
}

func assignConsistent(dst *string, val, field string) error {
	if val == "" {
		return nil
	}
	if *dst == "" {
		*dst = val
		return nil
	}
	if *dst != val {
		return newPortableError(ErrPortableSchema, "SOURCE_CONFLICT", "%s differs across input files (%q vs %q)", field, *dst, val)
	}
	return nil
}

func normalizeCheckReportPolicySource(source string) string {
	switch strings.TrimSpace(source) {
	case "base", PortablePolicySourceCommitted:
		return PortablePolicySourceCommitted
	case PortablePolicySourceLocalProfile:
		return PortablePolicySourceLocalProfile
	default:
		return strings.TrimSpace(source)
	}
}

func normalizeCheckOutcome(code string) string {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case "GREEN", "PASS", "PASSED", "OK", "CHECK_PASSED":
		return "GREEN"
	case "RED", "FAIL", "FAILED", "CHECK_FAILED":
		return "RED"
	case "SKIPPED", "OMITTED", "CHECK_SKIPPED":
		return "SKIPPED"
	case "UNAVAILABLE", "CHECK_UNAVAILABLE":
		return "UNAVAILABLE"
	case "ERROR", "TIMED_OUT", "TIMEOUT", "CHECK_TIMED_OUT":
		return "ERROR"
	default:
		return code
	}
}

func readBoundedRegularFile(filePath string, limit int64) ([]byte, error) {
	info, err := os.Lstat(filePath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return nil, fmt.Errorf("expected regular file of 1..%d bytes", limit)
	}
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit || len(data) == 0 {
		return nil, fmt.Errorf("file size outside 1..%d bytes", limit)
	}
	return data, nil
}

func decodeStrictPortableJSON(raw []byte, limit int, dst any) error {
	if len(raw) == 0 || len(raw) > limit {
		return newPortableError(ErrPortableInvalidJSON, "JSON_SIZE_INVALID", "receipt JSON must be 1..%d bytes", limit)
	}
	if !utf8.Valid(raw) {
		return newPortableError(ErrPortableInvalidJSON, "JSON_UTF8_INVALID", "receipt JSON must be valid UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	val, err := decodeNoDupValue(d, 0)
	if err != nil {
		return newPortableError(ErrPortableInvalidJSON, "JSON_SYNTAX_OR_DUP_KEY", "%v", err)
	}
	if tok, err := d.Token(); err != io.EOF {
		return newPortableError(ErrPortableInvalidJSON, "JSON_TRAILING_DATA", "unexpected trailing token %v", tok)
	}
	target := reflect.TypeOf(dst)
	if target == nil || target.Kind() != reflect.Pointer {
		return newPortableError(ErrPortableInvalidJSON, "JSON_TARGET_INVALID", "decode target must be pointer")
	}
	if err := checkExactPortableShape(val, target.Elem(), ""); err != nil {
		return newPortableError(ErrPortableSchema, "JSON_SCHEMA_MISMATCH", "%v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return newPortableError(ErrPortableInvalidJSON, "JSON_DECODE_FAILED", "%v", err)
	}
	return nil
}

func decodeNoDupValue(d *json.Decoder, depth int) (any, error) {
	if depth > 12 {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	tok, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			obj := map[string]any{}
			for d.More() {
				ktok, err := d.Token()
				if err != nil {
					return nil, err
				}
				key, ok := ktok.(string)
				if !ok {
					return nil, errors.New("JSON object key must be string")
				}
				if _, exists := obj[key]; exists {
					return nil, fmt.Errorf("duplicate JSON key %q", key)
				}
				child, err := decodeNoDupValue(d, depth+1)
				if err != nil {
					return nil, err
				}
				obj[key] = child
			}
			end, err := d.Token()
			if err != nil || end != json.Delim('}') {
				return nil, errors.New("unterminated JSON object")
			}
			return obj, nil
		case '[':
			arr := []any{}
			for d.More() {
				child, err := decodeNoDupValue(d, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, child)
			}
			end, err := d.Token()
			if err != nil || end != json.Delim(']') {
				return nil, errors.New("unterminated JSON array")
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("unexpected JSON delimiter %q", v)
		}
	default:
		return v, nil
	}
}

func checkExactPortableShape(val any, t reflect.Type, fieldPath string) error {
	if val == nil {
		return fmt.Errorf("%s: unexpected null", fieldPath)
	}
	switch t.Kind() {
	case reflect.Struct:
		obj, ok := val.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: expected object", fieldPath)
		}
		known := make(map[string]bool, t.NumField())
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			tagParts := strings.Split(f.Tag.Get("json"), ",")
			name := tagParts[0]
			if name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			optional := slices.Contains(tagParts[1:], "omitempty")
			known[name] = true
			child, present := obj[name]
			childPath := name
			if fieldPath != "" {
				childPath = fieldPath + "." + name
			}
			if !present {
				if optional {
					continue
				}
				return fmt.Errorf("missing required field %q", childPath)
			}
			if err := checkExactPortableShape(child, f.Type, childPath); err != nil {
				return err
			}
		}
		for k := range obj {
			if !known[k] {
				if fieldPath != "" {
					return fmt.Errorf("unknown field %q", fieldPath+"."+k)
				}
				return fmt.Errorf("unknown field %q", k)
			}
		}
	case reflect.Slice:
		arr, ok := val.([]any)
		if !ok {
			return fmt.Errorf("%s: expected array", fieldPath)
		}
		for i, elem := range arr {
			if err := checkExactPortableShape(elem, t.Elem(), fmt.Sprintf("%s[%d]", fieldPath, i)); err != nil {
				return err
			}
		}
	case reflect.String:
		if _, ok := val.(string); !ok {
			return fmt.Errorf("%s: expected string", fieldPath)
		}
	case reflect.Bool:
		if _, ok := val.(bool); !ok {
			return fmt.Errorf("%s: expected boolean", fieldPath)
		}
	case reflect.Int, reflect.Int64:
		num, ok := val.(json.Number)
		if !ok {
			return fmt.Errorf("%s: expected integer", fieldPath)
		}
		if _, err := num.Int64(); err != nil {
			return fmt.Errorf("%s: expected exact integer", fieldPath)
		}
	default:
		return fmt.Errorf("%s: unsupported type %s", fieldPath, t.Kind())
	}
	return nil
}
