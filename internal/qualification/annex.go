package qualification

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
)

const AnnexSchema = "bifrost.guard-landing-annex.v1"

var annexTransaction = regexp.MustCompile(`^trunk-generation-[0-9]{8}T[0-9]{6}\.[0-9]{9}Z-[0-9a-f]{40}$`)

type AnnexReceipt struct {
	IntentPath     string `json:"intent_path"`
	IntentSHA256   string `json:"intent_sha256"`
	TerminalPath   string `json:"terminal_path"`
	TerminalSHA256 string `json:"terminal_sha256"`
	TerminalState  string `json:"terminal_state"`
}
type AnnexCarrier struct {
	LaneRef   *string `json:"lane_ref"`
	Workspace *string `json:"workspace"`
	Commit    string  `json:"commit"`
}
type AnnexTiming struct {
	UnderLockMS int64   `json:"under_lock_ms"`
	WalkMS      []int64 `json:"walk_ms"`
	TotalMS     int64   `json:"total_ms"`
}

// LandingAnnex is the exact Contract G fold record. Room closure and the rest
// of W6 remain separate consumers; this writer supplies only observed facts.
type LandingAnnex struct {
	Schema              string                 `json:"schema"`
	Authority           bool                   `json:"authority"`
	TransactionID       string                 `json:"transaction_id"`
	Receipt             AnnexReceipt           `json:"receipt"`
	Writer              Writer                 `json:"writer"`
	Form                string                 `json:"form"`
	Candidate           string                 `json:"candidate"`
	Base                string                 `json:"base"`
	Transitions         []jj.LandingTransition `json:"transitions"`
	TrainHeads          []string               `json:"train_heads"`
	Carriers            []AnnexCarrier         `json:"carriers"`
	JobID               *string                `json:"job_id"`
	AttemptID           string                 `json:"attempt_id"`
	PlanSHA256          *string                `json:"plan_sha256"`
	QualificationSHA256 *string                `json:"qualification_sha256"`
	Node                *string                `json:"node"`
	LandingRoom         *string                `json:"landing_room"`
	RoomsClosed         []string               `json:"rooms_closed"`
	Timing              AnnexTiming            `json:"timing"`
	Recovered           bool                   `json:"recovered"`
}

func DecodeAnnex(raw []byte) (LandingAnnex, error) {
	var a LandingAnnex
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if len(raw) > 64<<10 || decoder.Decode(&a) != nil {
		return a, ErrRecord
	}
	canonical, err := json.Marshal(a)
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) || a.Schema != AnnexSchema || a.Authority || !strings.HasPrefix(a.TransactionID, "trunk-generation-") || filepath.Base(a.TransactionID) != a.TransactionID || !recordHex(a.Candidate, 40) || !recordHex(a.Base, 40) || !recordHex(a.AttemptID, 32) || !oneOf(a.Form, "legacy", "plan", "train") || a.TrainHeads == nil || a.Carriers == nil || a.RoomsClosed == nil || a.Timing.WalkMS == nil || len(a.TrainHeads) < 1 || len(a.TrainHeads) > 64 || len(a.Carriers) > 128 || len(a.Transitions) > 8 || !recordHex(a.Receipt.IntentSHA256, 64) || !recordHex(a.Receipt.TerminalSHA256, 64) || !nullableHex(a.PlanSHA256, 64) || !nullableHex(a.QualificationSHA256, 64) {
		return a, ErrRecord
	}
	if a.Form == "train" && len(a.TrainHeads) > jj.MaxTrainHeads {
		return a, ErrRecord
	}
	if !annexTransaction.MatchString(a.TransactionID) || !strings.HasSuffix(a.TransactionID, "-"+a.Candidate) || a.Writer.Impl != "go" || !recordName(a.Writer.Version) || !recordHex(a.Writer.BinarySHA256, 64) || !nullableHex(a.Writer.ShimSHA256, 64) || !recordHex(a.Writer.ProfileSHA256, 64) || !oneOf(a.Writer.Confidence, "declared", "attested") || !oneOf(a.Receipt.TerminalState, "LANDED", "ABORTED_BEFORE_MUTATION", "UNKNOWN_AFTER_MUTATION_ATTEMPT", "PARTIAL") || a.Timing.UnderLockMS < 0 || a.Timing.TotalMS < 0 {
		return a, ErrRecord
	}
	if _, err := time.Parse("20060102T150405.000000000Z", strings.TrimPrefix(a.TransactionID, "trunk-generation-")[:26]); err != nil {
		return a, ErrRecord
	}
	if a.Transitions != nil && len(a.Transitions) == 0 || filepath.Dir(a.Receipt.IntentPath) != filepath.Dir(a.Receipt.TerminalPath) {
		return a, ErrRecord
	}
	for _, p := range []string{a.Receipt.IntentPath, a.Receipt.TerminalPath} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsRune(p, 0) || len(p) > 4096 {
			return a, ErrRecord
		}
	}
	if filepath.Base(a.Receipt.IntentPath) != a.TransactionID+".intent.json" || filepath.Base(a.Receipt.TerminalPath) != a.TransactionID+".terminal.json" {
		return a, ErrRecord
	}
	for _, ms := range a.Timing.WalkMS {
		if ms < 0 {
			return a, ErrRecord
		}
	}
	for _, name := range a.RoomsClosed {
		if !recordName(name) {
			return a, ErrRecord
		}
	}
	for _, name := range []*string{a.Node, a.LandingRoom, a.JobID} {
		if name != nil && !recordName(*name) {
			return a, ErrRecord
		}
	}
	for _, head := range a.TrainHeads {
		if !recordHex(head, 40) {
			return a, ErrRecord
		}
	}
	for _, c := range a.Carriers {
		if !recordHex(c.Commit, 40) || c.Workspace != nil && !recordName(*c.Workspace) || c.LaneRef != nil && !recordName(*c.LaneRef) {
			return a, ErrRecord
		}
	}
	for _, s := range a.Transitions {
		if !recordHex(s.Operation, 128) || !recordHex(s.LocalTrunk, 40) || !recordHex(s.GitTrunk, 40) || !recordHex(s.DefaultTarget, 40) {
			return a, ErrRecord
		}
	}
	return a, nil
}

func PublishAnnex(directory, repository, receiptRoot string, a LandingAnnex) (string, error) {
	raw, err := json.Marshal(a)
	if err != nil {
		return "", err
	}
	raw = append(raw, '\n')
	if _, err := DecodeAnnex(raw); err != nil {
		return "", err
	}
	store, err := state.OpenWriter(directory, []string{repository, receiptRoot})
	if err != nil {
		return "", err
	}
	defer store.Close()
	name := a.TransactionID + ".json"
	if err := store.Publish(name, raw); err != nil {
		return "", err
	}
	return filepath.Join(directory, name), nil
}

type pairPointers struct {
	Schema             string `json:"schema"`
	State              string `json:"state"`
	Candidate          string `json:"candidate"`
	QualifiedOperation string `json:"qualified_operation"`
	FinalOperation     string `json:"final_operation"`
	Expected           struct {
		LocalTrunk string `json:"local_trunk"`
	} `json:"expected"`
	ObservedAfter struct {
		LocalTrunk string `json:"local_trunk"`
		GitTrunk   string `json:"git_trunk"`
	} `json:"observed_after"`
	DefaultTarget struct {
		After string `json:"after"`
	} `json:"default_target"`
}

// ReadPredecessorAnnex validates every receipt before interpreting projections,
// then requires exactly one digest/path/transaction-bound member join. Stages
// are re-derived from actual operations; a canonical rehashed forgery refuses.
func ReadPredecessorAnnex(ctx context.Context, reader jj.Reader, directory string, snapshot receipt.RootSnapshot, policy receipt.ValidationPolicy, record *Record) (LandingAnnex, error) {
	fail := func() (LandingAnnex, error) {
		return LandingAnnex{}, errors.New("PREDECESSOR: missing, substituted or invalid LANDED evidence")
	}
	report := receipt.ValidateSnapshot(snapshot, policy)
	if report.PairState != receipt.PairClear {
		return fail()
	}
	pairs, err := receipt.ClassifyPairs(snapshot)
	if err != nil {
		return fail()
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return fail()
	}
	var found LandingAnnex
	count := 0
	v := record.View()
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		raw, err := state.Read(directory, entry.Name(), 64<<10)
		if err != nil {
			return fail()
		}
		a, err := DecodeAnnex(raw)
		if err != nil {
			return fail()
		}
		if entry.Name() != a.TransactionID+".json" {
			return fail()
		}
		if a.QualificationSHA256 == nil || *a.QualificationSHA256 != record.Digest() {
			continue
		}
		count++
		found = a
	}
	if count != 1 || found.PlanSHA256 == nil || *found.PlanSHA256 != v.PlanSHA256 || found.Candidate != v.Candidate || found.Base != v.Base || found.Writer.ProfileSHA256 != v.ProfileSHA256 || found.Transitions == nil || len(found.Transitions) == 0 || found.Receipt.TerminalState != "LANDED" {
		return fail()
	}
	matched := 0
	for _, pair := range pairs {
		if pair.Transaction != found.TransactionID {
			continue
		}
		matched++
		if pair.Family != receipt.FamilyTrunkGeneration || found.Receipt.IntentPath != filepath.Join(snapshot.Root, pair.Intent.Name) || found.Receipt.TerminalPath != filepath.Join(snapshot.Root, pair.Terminal.Name) || state.Digest(pair.Intent.Raw) != found.Receipt.IntentSHA256 || state.Digest(pair.Terminal.Raw) != found.Receipt.TerminalSHA256 {
			return fail()
		}
		var intent, terminal pairPointers
		if json.Unmarshal(pair.Intent.Raw, &intent) != nil || json.Unmarshal(pair.Terminal.Raw, &terminal) != nil || intent.Schema != "bifrost.trunk-generation-intent.v4" || terminal.Schema != "bifrost.trunk-generation-receipt.v4" || terminal.State != "LANDED" || intent.Candidate != v.Candidate || terminal.Candidate != v.Candidate || intent.Expected.LocalTrunk != v.Base || terminal.Expected.LocalTrunk != v.Base {
			return fail()
		}
		steps, err := reader.LandingTransitions(ctx, policy.RepositoryRoot, intent.QualifiedOperation, terminal.FinalOperation)
		if err != nil || !reflect.DeepEqual(steps, found.Transitions) {
			return fail()
		}
		last := steps[len(steps)-1]
		if last.LocalTrunk != terminal.ObservedAfter.LocalTrunk || last.GitTrunk != terminal.ObservedAfter.GitTrunk || last.DefaultTarget != terminal.DefaultTarget.After {
			return fail()
		}
	}
	if matched != 1 {
		return fail()
	}
	return found, nil
}
