// Package kukuhost journals candidate submissions at one designated Stones host.
package kukuhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/prismyard/kukunochi/internal/state"
)

type State string

const (
	Received   State = "RECEIVED"
	Admitted   State = "ADMITTED"
	Landed     State = "LANDED"
	Refused    State = "REFUSED"
	Uncertain  State = "UNCERTAIN"
	Reconciled State = "RECONCILED"

	MaxBundleSize int64 = 64 << 20
)

var (
	ErrRequestConflict = errors.New("request ID already binds different inputs")
	ErrLineHeld        = errors.New("designated line is held by an unresolved UNCERTAIN host outcome")
	ErrQueryAbsent     = errors.New("no record for the authorized query")
	ErrNotFound        = errors.New("request ID has no host record")
)

var ErrNothingToReconcile = errors.New("request is not UNCERTAIN; nothing to reconcile")

// RecoveryBasis names the durable evidence a local operator's reconciliation rests on.
type RecoveryBasis string

// ContainsCandidate: the repository durably shows the candidate as the line's current tip.
const ContainsCandidate RecoveryBasis = "CONTAINS_CANDIDATE"

// AtExpectedAbandoned: the repository durably shows the expected tip as current and the local operator
// explicitly abandoned the request.
const AtExpectedAbandoned RecoveryBasis = "AT_EXPECTED_ABANDONED"

// Recovery is the evidence left on a request whose landing attempt ended UNCERTAIN and was then reconciled by the
// local host operator. It is not a landing receipt and never stands in for one. The host-local facts behind it (the
// repository's physical identity and the reconciling account) stay in the journal record, not on the wire.
type Recovery struct {
	Basis    RecoveryBasis `json:"basis"`
	Observed string        `json:"observed"`
}

// LineBlocked says the designated line cannot take a request now because another request there is UNCERTAIN.
// It is a transient answer. It is never a journal record and never a Result.
type LineBlocked struct {
	Blocker string
	Count   int
}

func (b *LineBlocked) Error() string { return ErrLineHeld.Error() }

func (b *LineBlocked) Is(target error) bool { return target == ErrLineHeld }

// ReconcileDeferred says a reconciliation could not be proven. The request stays UNCERTAIN and nothing was written.
type ReconcileDeferred struct{ Reason string }

func (e *ReconcileDeferred) Error() string { return "reconciliation deferred: " + e.Reason }

// repositoryRecovery is the optional boundary a repository offers for reconciliation. A repository without it can
// neither bind an identity into a new intent nor give durable evidence, so its UNCERTAIN requests stay UNCERTAIN.
type repositoryRecovery interface {
	physicalIdentity() (string, error)
	// referenceLockPresent looks up Git's own lock file for the designated reference without following links.
	// An error means the lookup itself could not be made.
	referenceLockPresent() (bool, error)
	observeDurable(ctx context.Context) (repositoryObservation, error)
}

type repositoryObservation struct {
	Tip      string
	Identity string
}

// Repository and Line are configured logical names. The host resolves them to
// its own repository handle. No field specifies a shell command or a local path.
type Submission struct {
	RequestID    string `json:"request_id"`
	Actor        string `json:"actor"`
	Repository   string `json:"repository"`
	Line         string `json:"line"`
	Candidate    string `json:"candidate"`
	Expected     string `json:"expected"`
	BundleSize   int64  `json:"bundle_size"`
	BundleSHA256 string `json:"bundle_sha256"`
}

func (s Submission) Validate() error {
	if err := validateBinding(s.RequestID, s.Actor, s.Repository, s.Line); err != nil {
		return err
	}
	if !exactOID(s.Candidate) || !exactOID(s.Expected) || s.Candidate == s.Expected {
		return errors.New("expected distinct full 40-hex SHA-1 commit IDs")
	}
	if s.BundleSize < 1 || s.BundleSize > MaxBundleSize || !state.Hex(s.BundleSHA256, 64) {
		return errors.New("invalid bundle length or SHA-256")
	}
	return nil
}

// Fingerprint is independent of the chosen ID. Fixed struct order and an empty
// request_id field define the v1 canonical digest for logical input equality.
func (s Submission) Fingerprint() string {
	s.RequestID = ""
	raw, _ := json.Marshal(s)
	return state.Digest(raw)
}

// Admission is host-owned policy. It may stage candidate objects and run
// configured checks, and must be retryable after a crash. Only the repository
// CAS can move the designated line.
type Admission func(context.Context, Submission, []byte) error

type Result struct {
	Submission   Submission `json:"submission"`
	State        State      `json:"state"`
	Fingerprint  string     `json:"fingerprint"`
	PolicyDigest string     `json:"policy_digest,omitempty"`
	CheckIDs     []string   `json:"check_ids,omitempty"`
	Detail       string     `json:"detail"`
	Receipt      *Receipt   `json:"receipt"`
	Recovery     *Recovery  `json:"recovery,omitempty"`
}

func (r Result) isZero() bool {
	return r.Submission == (Submission{}) && r.State == "" && r.Fingerprint == "" &&
		r.PolicyDigest == "" && r.CheckIDs == nil && r.Detail == "" && r.Receipt == nil && r.Recovery == nil
}

type admissionPolicyEvidence struct {
	PolicyDigest string
	CheckIDs     []string
}

type admissionEvidenceKey struct{}

func withAdmissionEvidence(ctx context.Context) (context.Context, *admissionPolicyEvidence) {
	ev := &admissionPolicyEvidence{}
	return context.WithValue(ctx, admissionEvidenceKey{}, ev), ev
}

func recordAdmissionEvidence(ctx context.Context, policyDigest string, checkIDs []string) {
	if ev, ok := ctx.Value(admissionEvidenceKey{}).(*admissionPolicyEvidence); ok && ev != nil {
		ev.PolicyDigest = policyDigest
		ev.CheckIDs = append([]string(nil), checkIDs...)
	}
}

// The cleanup debt diagnostic has a closed grammar. A line is one debt,
//
//	kuku: STONES_CLEANUP_DEBT: stage=<canonical stage name> reason=<code>
//
// with a reason code of the closed set, or, only when more debts exist than
// are listed and always last, the remainder
//
//	kuku: STONES_CLEANUP_DEBT: more=<n>
//
// with n decimal, from 1 to maxStageRootScan, unsigned and without a leading
// zero. A line holds no carriage return, no newline and no trailing space,
// and is at most maxCleanupDebtLine bytes long.
const (
	cleanupDebtLinePrefix = "kuku: STONES_CLEANUP_DEBT: "
	maxCleanupDebtLine    = 128
)

// CleanupDebtReport collects the cleanup debt diagnostic of one submission:
// at most maxStageDebtRecords debts, each a canonical stage name and a reason
// code of the closed set, and the count of debts not listed. It holds nothing
// that the closed grammar cannot print. This package never prints it.
type CleanupDebtReport struct {
	debts    []admissionStageDebt
	unlisted int
}

type cleanupDebtReportKey struct{}

// WithCleanupDebtReport returns a context that carries a new, empty report,
// and that report. On the host, an admission under the context records the
// cleanup debt its recovery left behind; on the sender, a submit under it
// collects the closed-grammar lines of the remote diagnostic output.
func WithCleanupDebtReport(ctx context.Context) (context.Context, *CleanupDebtReport) {
	report := &CleanupDebtReport{}
	return context.WithValue(ctx, cleanupDebtReportKey{}, report), report
}

// Lines returns at most seventeen diagnostic lines in the closed grammar. A
// nil or empty report has none.
func (r *CleanupDebtReport) Lines() []string {
	if r == nil {
		return nil
	}
	var lines []string
	for _, debt := range r.debts {
		lines = append(lines, cleanupDebtLinePrefix+"stage="+debt.stage+" reason="+string(debt.reason))
	}
	if r.unlisted > 0 {
		lines = append(lines, cleanupDebtLinePrefix+"more="+strconv.Itoa(r.unlisted))
	}
	return lines
}

// recordCleanupDebt stores the cleanup debt of one recovery pass, its records
// and their total count, into the report ctx carries, replacing what that
// report held; without a report it does nothing. It stores at most
// maxStageDebtRecords records. A record whose stage name is not canonical or
// whose reason is not in the closed set is not stored and counts as not
// listed instead, so nothing outside the grammar can ever be printed. The
// count not listed is the total less the stored records, never below zero and
// never above maxStageRootScan.
func recordCleanupDebt(ctx context.Context, records []admissionStageDebt, total int) {
	report, ok := ctx.Value(cleanupDebtReportKey{}).(*CleanupDebtReport)
	if !ok || report == nil {
		return
	}
	report.debts, report.unlisted = nil, 0
	for _, debt := range records {
		if len(report.debts) == maxStageDebtRecords {
			break
		}
		if validAdmissionStageName(debt.stage) && knownStageDebtReason(debt.reason) {
			report.debts = append(report.debts, debt)
		}
	}
	report.unlisted = total - len(report.debts)
	if report.unlisted < 0 {
		report.unlisted = 0
	}
	if report.unlisted > maxStageRootScan {
		report.unlisted = maxStageRootScan
	}
}

// fillFromDiagnostic replaces what r holds with the closed-grammar lines of
// raw, the host diagnostic output a sender received. It splits raw on '\n'
// and accepts at most maxStageDebtRecords debt lines and at most one
// remainder line, the first one seen. Only a line ended by a newline counts:
// an unterminated tail may be a longer line cut short, and proves nothing.
// Every other line, including any line longer than maxCleanupDebtLine bytes,
// is not accepted. It stops accepting after seventeen lines. It returns raw
// without the accepted lines and nothing else removed: a line that was not
// accepted, the unterminated tail included, stays in what it returns.
func (r *CleanupDebtReport) fillFromDiagnostic(raw []byte) []byte {
	r.debts, r.unlisted = nil, 0
	var rest []byte
	accepted := 0
	for len(raw) > 0 {
		end := bytes.IndexByte(raw, '\n')
		if end < 0 || accepted == maxStageDebtRecords+1 {
			rest = append(rest, raw...)
			break
		}
		line := raw[:end]
		taken := false
		if len(line) <= maxCleanupDebtLine {
			if debt, more, ok := parseCleanupDebtLine(string(line)); ok {
				if more > 0 && r.unlisted == 0 {
					r.unlisted = more
					taken = true
				} else if more == 0 && len(r.debts) < maxStageDebtRecords {
					r.debts = append(r.debts, debt)
					taken = true
				}
			}
		}
		if taken {
			accepted++
		} else {
			rest = append(rest, raw[:end+1]...)
		}
		raw = raw[end+1:]
	}
	return rest
}

// parseCleanupDebtLine accepts one whole line, without its newline, only when
// it matches the closed grammar exactly. A debt line returns its record and a
// zero count; a remainder line returns a zero record and its count.
func parseCleanupDebtLine(line string) (admissionStageDebt, int, bool) {
	rest, ok := strings.CutPrefix(line, cleanupDebtLinePrefix)
	if !ok || len(line) > maxCleanupDebtLine {
		return admissionStageDebt{}, 0, false
	}
	if digits, found := strings.CutPrefix(rest, "more="); found {
		count, valid := parseCleanupDebtCount(digits)
		return admissionStageDebt{}, count, valid
	}
	rest, ok = strings.CutPrefix(rest, "stage=")
	if !ok {
		return admissionStageDebt{}, 0, false
	}
	stage, reason, ok := strings.Cut(rest, " reason=")
	if !ok || !validAdmissionStageName(stage) || !knownStageDebtReason(stageDebtReason(reason)) {
		return admissionStageDebt{}, 0, false
	}
	return admissionStageDebt{stage: stage, reason: stageDebtReason(reason)}, 0, true
}

// parseCleanupDebtCount accepts a remainder count: decimal digits only, with
// no sign and no leading zero, from 1 to maxStageRootScan.
func parseCleanupDebtCount(digits string) (int, bool) {
	if digits == "" || len(digits) > 4 || digits[0] == '0' {
		return 0, false
	}
	count := 0
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, false
		}
		count = count*10 + int(digits[i]-'0')
	}
	if count > maxStageRootScan {
		return 0, false
	}
	return count, true
}

// knownStageDebtReason reports whether reason is one of the six codes of the
// closed set.
func knownStageDebtReason(reason stageDebtReason) bool {
	switch reason {
	case stageDebtEntryUnopenable, stageDebtForeignDirectory, stageDebtDepthBound, stageDebtEntryBound, stageDebtDeviceChange, stageDebtUnlinkRefused:
		return true
	}
	return false
}
