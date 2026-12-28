package boughpublic

import "errors"

// InitState describes the currently observable public initialization bytes.
// Retry authority and the original setup intent belong to the setup journal.
type InitState string

const (
	InitNone                 InitState = "NONE"
	InitLegacyOnly           InitState = "LEGACY_ONLY"
	InitMarkerOnly           InitState = "MARKER_ONLY"
	InitExactBatchUnanchored InitState = "EXACT_BATCH_UNANCHORED"
	InitAnchoredSeq0Exact    InitState = "ANCHORED_SEQ0_EXACT"
	InitOther                InitState = "OTHER"
)

// ClassifyInit observes existing custody without publishing or repairing it.
// InitLegacyOnly recognizes the earlier pool layout without interpreting its
// records. A fault always returns InitOther. InitNone alone cannot establish
// freshness.
func ClassifyInit(roots Roots) (InitState, error) {
	state, _, err := captureInit(roots)
	return state, err
}

// ConfirmInitOrigin returns the captured initial checkpoint for the journal's
// exact original genesis. Setup owns retry chronology and duty decisions.
func ConfirmInitOrigin(roots Roots, original Genesis) (Checkpoint, error) {
	state, checkpoint, err := captureInit(roots)
	if err != nil {
		return Checkpoint{}, err
	}
	if state != InitAnchoredSeq0Exact || !checkpoint.valid {
		return Checkpoint{}, errors.New("exact anchored sequence-zero checkpoint required")
	}
	if checkpoint.genesis != original {
		return Checkpoint{}, errors.New("retained genesis differs from original setup attempt")
	}
	return checkpoint, nil
}
