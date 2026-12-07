package boughpublic

import "errors"

type InitState string

const (
	InitNone                 InitState = "NONE"
	InitLegacyOnly           InitState = "LEGACY_ONLY"
	InitMarkerOnly           InitState = "MARKER_ONLY"
	InitExactBatchUnanchored InitState = "EXACT_BATCH_UNANCHORED"
	InitAnchoredSeq0Exact    InitState = "ANCHORED_SEQ0_EXACT"
	InitOther                InitState = "OTHER"
)

func ClassifyInit(roots Roots) (InitState, error) {
	state, _, err := captureInit(roots)
	return state, err
}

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

