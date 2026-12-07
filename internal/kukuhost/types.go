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

type RecoveryBasis string

const ContainsCandidate RecoveryBasis = "CONTAINS_CANDIDATE"

const AtExpectedAbandoned RecoveryBasis = "AT_EXPECTED_ABANDONED"

type Recovery struct {
	Basis    RecoveryBasis `json:"basis"`
	Observed string        `json:"observed"`
}

type LineBlocked struct {
	Blocker string
	Count   int
}

func (b *LineBlocked) Error() string { return ErrLineHeld.Error() }

func (b *LineBlocked) Is(target error) bool { return target == ErrLineHeld }

type ReconcileDeferred struct{ Reason string }

func (e *ReconcileDeferred) Error() string { return "reconciliation deferred: " + e.Reason }

type repositoryRecovery interface {
	physicalIdentity() (string, error)

	referenceLockPresent() (bool, error)
	observeDurable(ctx context.Context) (repositoryObservation, error)
}

type repositoryObservation struct {
	Tip      string
	Identity string
}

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

func (s Submission) Fingerprint() string {
	s.RequestID = ""
	raw, _ := json.Marshal(s)
	return state.Digest(raw)
}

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

const (
	cleanupDebtLinePrefix = "kuku: STONES_CLEANUP_DEBT: "
	maxCleanupDebtLine    = 128
)

type CleanupDebtReport struct {
	debts    []admissionStageDebt
	unlisted int
}

type cleanupDebtReportKey struct{}

func WithCleanupDebtReport(ctx context.Context) (context.Context, *CleanupDebtReport) {
	report := &CleanupDebtReport{}
	return context.WithValue(ctx, cleanupDebtReportKey{}, report), report
}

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

func knownStageDebtReason(reason stageDebtReason) bool {
	switch reason {
	case stageDebtEntryUnopenable, stageDebtForeignDirectory, stageDebtDepthBound, stageDebtEntryBound, stageDebtDeviceChange, stageDebtUnlinkRefused:
		return true
	}
	return false
}

