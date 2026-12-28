package plan

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

// RecordBudgetBytes is the bound of one qualification record. It equals the
// qualification package's MaxBytes; a test there holds the two together.
const RecordBudgetBytes = 1 << 20

// RecordEnvelopeReserveBytes is the selection-only allowance for fields outside
// its rows. Scope projections are captured separately: qualification must also
// admit the captured scope and measured execution metadata with its own encoder
// before dispatch. This allowance is not a bound on that actual envelope.
const RecordEnvelopeReserveBytes = 128 << 10

const RecordLeasePathBytes = 512

const RunnerReplyBudgetBytes = 32 << 20

// RunnerReplyEnvelopeReserveBytes covers a runner reply outside its check
// rows: the schema names, the request and bundle bindings, the node, toolchain
// and jj observations, the two timestamps and the v2 lease reference with
// both of its paths at the longest path the system admits, each character at
// its widest JSON escape. A test in the qualification package builds that
// envelope with the reply encoder and holds it under this reserve.
const RunnerReplyEnvelopeReserveBytes = 64 << 10

// The ordinary lane unit ID is 121 unescaped ASCII bytes. Its runtime
// spelling is unrelated to admission; the encoder test pins the width.
const recordLaneUnitIDBytes = 121

const (
	worstHex64      = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	worstUTC        = "2006-01-02T15:04:05Z"
	worstFailure    = "UNCLASSIFIED"
	worstPhase      = "bough_fold"
	worstLeaseID    = worstHex64 + "-" + "ffffffffffffffffffffffffffffffff"
	worstRC         = 255
	worstOutputSize = 262144
)

// The three row shapes mirror the record encoder's own types field for field.
// The qualification package cannot be imported here, so its tests compare
// these bytes with the bytes its encoder writes for the same values.
type worstArtifactRef struct {
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

type worstCheckRow struct {
	ID              string            `json:"id"`
	SHA256          string            `json:"sha256"`
	Argv            []string          `json:"argv"`
	RC              int               `json:"rc"`
	OutputSHA256    string            `json:"output_sha256"`
	OutputBytes     int64             `json:"output_bytes"`
	OutputTruncated bool              `json:"output_truncated"`
	FailureClass    *string           `json:"failure_class"`
	Phase           *string           `json:"phase"`
	StartedAt       *string           `json:"started_at"`
	FinishedAt      *string           `json:"finished_at"`
	OutputRef       *worstArtifactRef `json:"output_ref"`
}

type worstLeaseRef struct {
	Directory      string `json:"directory"`
	RequestSHA256  string `json:"request_sha256"`
	IntentSHA256   string `json:"intent_sha256"`
	TerminalSHA256 string `json:"terminal_sha256"`
	LeaseID        string `json:"lease_id"`
	ReceivedPath   string `json:"received_path"`
	UnitID         string `json:"unit_id"`
}

type worstLaneRow struct {
	CheckID      string        `json:"check_id"`
	ResultSHA256 string        `json:"result_sha256"`
	StartedAt    string        `json:"started_at"`
	FinishedAt   string        `json:"finished_at"`
	RunnerLease  worstLeaseRef `json:"runner_lease"`
}

// worstReplyRow mirrors the runner reply encoder's check row field for field.
// A test in the qualification package compares the size worked out here with
// the size its encoder gives for the same checks.
type worstReplyRow struct {
	ID              string   `json:"id"`
	SHA256          string   `json:"sha256"`
	Argv            []string `json:"argv"`
	RC              int      `json:"rc"`
	Output          []byte   `json:"output"`
	OutputTruncated bool     `json:"output_truncated"`
	FailureClass    *string  `json:"failure_class"`
	StartedAt       string   `json:"started_at"`
	FinishedAt      string   `json:"finished_at"`
}

// Saturate size sums so an unrepresentable publication always refuses.
func addSize(a, b int64) int64 {
	if a < 0 || b < 0 || b > math.MaxInt64-a {
		return math.MaxInt64
	}
	return a + b
}

// WorstCaseRunnerReplyBytes is the largest reply one request can draw: the
// envelope reserve and, for every check, its result row with the fixed-width
// fields at their maxima, the check's own id and argv, and a full output cap
// in base64. It depends only on the checks and the Profile's output cap.
func WorstCaseRunnerReplyBytes(checks []RequiredCheck, outputCapBytes int) (int64, error) {
	if outputCapBytes < 0 || outputCapBytes > 262144 {
		return 0, invalid("output cap is outside its byte budget")
	}
	failure := worstFailure
	encodedOutput := 4 * ((int64(outputCapBytes) + 2) / 3)
	total := int64(RunnerReplyEnvelopeReserveBytes)
	for _, check := range checks {
		row, err := json.Marshal(worstReplyRow{ID: check.ID, SHA256: check.SHA256, Argv: check.Argv, RC: worstRC, Output: []byte{}, FailureClass: &failure, StartedAt: worstUTC, FinishedAt: worstUTC})
		if err != nil {
			return 0, err
		}
		total = addSize(total, addSize(int64(len(row)), encodedOutput+1))
	}
	return total, nil
}

// WorstCaseRecordRows returns the largest rows one selected check can add to
// a record: its row in the record body, its row in a lane record and its row
// in a reuse record's execution block. Fixed-width fields are at their
// maxima; the id and the argv are the check's own, through the same encoder.
func WorstCaseRecordRows(check RequiredCheck) (body, lane, execution []byte, err error) {
	failure, phase, stamp := worstFailure, worstPhase, worstUTC
	body, err = json.Marshal(worstCheckRow{ID: check.ID, SHA256: worstHex64, Argv: check.Argv, RC: worstRC,
		OutputSHA256: worstHex64, OutputBytes: worstOutputSize, FailureClass: &failure, Phase: &phase,
		StartedAt: &stamp, FinishedAt: &stamp, OutputRef: &worstArtifactRef{SHA256: worstHex64, Bytes: RecordBudgetBytes}})
	if err != nil {
		return nil, nil, nil, err
	}
	lane, err = json.Marshal(worstLaneRow{CheckID: check.ID, ResultSHA256: worstHex64, StartedAt: worstUTC, FinishedAt: worstUTC,
		RunnerLease: worstLeaseRef{Directory: "/" + strings.Repeat("d", RecordLeasePathBytes-1), RequestSHA256: worstHex64,
			IntentSHA256: worstHex64, TerminalSHA256: worstHex64, LeaseID: worstLeaseID,
			ReceivedPath: "/" + strings.Repeat("r", RecordLeasePathBytes-1), UnitID: strings.Repeat("u", recordLaneUnitIDBytes)}})
	if err != nil {
		return nil, nil, nil, err
	}
	execution, err = json.Marshal(RequiredCheck{ID: check.ID, SHA256: worstHex64, Argv: check.Argv, Execution: check.Execution})
	if err != nil {
		return nil, nil, nil, err
	}
	return body, lane, execution, nil
}

// LaneRun reports whether a selection runs as lane units: a train (or the
// Daily) under a lane-unit Profile with at least one runner check. A fresh
// lane run holds every unit's output until writing the lane receipt.
func LaneRun(profile Profile, train bool, checks []RequiredCheck) bool {
	if !train || profile.Qualification == nil || !profile.Qualification.LaneUnits {
		return false
	}
	for _, check := range checks {
		if check.Execution == "runner" {
			return true
		}
	}
	return false
}

// WorstCaseRecordBytes sizes the selection's rows plus an envelope allowance.
// Qualification separately admits the actual envelope before dispatch. Rows
// include the body plus the lane row (a lane run) or execution row (reuse).
func WorstCaseRecordBytes(selection CheckSelection, lane, reuse bool) (int64, error) {
	// A lane miss writes v4. A hit writes v3, never both sets of rows in
	// one receipt. Count each form in the same pass over the selection.
	var laneBytes, reuseBytes int64
	total := int64(RecordEnvelopeReserveBytes)
	for _, class := range selection.Classes {
		raw, err := json.Marshal(class)
		if err != nil {
			return 0, err
		}
		total = addSize(total, addSize(int64(len(raw)), 1))
	}
	for _, check := range selection.Checks {
		body, laneRow, execution, err := WorstCaseRecordRows(check)
		if err != nil {
			return 0, err
		}
		total = addSize(total, addSize(int64(len(body)), 1))
		if lane {
			laneBytes = addSize(laneBytes, addSize(int64(len(laneRow)), 1))
		}
		if reuse {
			reuseBytes = addSize(reuseBytes, addSize(int64(len(execution)), 1))
		}
	}
	return addSize(total, max(laneBytes, reuseBytes)), nil
}

// admitSelection refuses a selection whose modeled sizes do not fit. It never
// changes the selection. The refusal names the bytes needed, the budget and
// the classes that selected the checks, and is the same on every run. A
// selection too large for one request is told to run as a train when the
// Profile has lane units.
func admitSelection(selection CheckSelection, profile Profile, train bool) error {
	if len(selection.Checks) == 0 {
		return invalid("qualification requires at least one exact check")
	}
	policy := profile.Qualification
	if policy == nil {
		return invalid("Profile has no qualification execution policy")
	}
	classes := make([]string, 0, len(selection.Classes))
	for _, class := range selection.Classes {
		classes = append(classes, class.Class)
	}
	lane := LaneRun(profile, train, selection.Checks)
	needed, err := WorstCaseRecordBytes(selection, lane, policy.GreenReuse != "")
	if err != nil {
		return err
	}
	if needed > RecordBudgetBytes {
		return invalid(fmt.Sprintf("qualification selection of %d checks needs %d bytes of record in the worst case; the budget is %d bytes; classes: %s; fix: land fewer classes at once",
			len(selection.Checks), needed, RecordBudgetBytes, strings.Join(classes, ", ")))
	}
	if lane {
		if retained := LaneRetainedOutputBytes(len(selection.Checks), policy.OutputCapBytes); retained > MaxLaneRetainedOutputBytes {
			return invalid(fmt.Sprintf("qualification selection of %d checks may retain %d bytes of output under lanes; the budget is %d bytes; classes: %s; fix: land fewer classes at once",
				len(selection.Checks), retained, MaxLaneRetainedOutputBytes, strings.Join(classes, ", ")))
		}
		return nil
	}

	reply, err := WorstCaseRunnerReplyBytes(selection.Checks, policy.OutputCapBytes)
	if err != nil {
		return err
	}
	if reply > RunnerReplyBudgetBytes {
		fix := "land fewer classes at once"
		if policy.LaneUnits && !train {
			fix = "run it as a train, where every check is its own lane request, or land fewer classes at once"
		}
		return invalid(fmt.Sprintf("qualification selection of %d checks needs %d bytes of runner reply in the worst case as one request; the budget is %d bytes; classes: %s; fix: %s",
			len(selection.Checks), reply, RunnerReplyBudgetBytes, strings.Join(classes, ", "), fix))
	}
	return nil
}
