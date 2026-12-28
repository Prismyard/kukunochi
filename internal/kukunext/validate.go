package kukunext

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/state"
)

const MaxSnapshotBytes = 2 << 20

func DecodeSnapshot(raw []byte) (Snapshot, error) {
	var s Snapshot
	if len(raw) > MaxSnapshotBytes || state.Decode(raw, &s) != nil {
		return Snapshot{}, errors.New("expected a closed kuku.next.snapshot.v1 JSON object")
	}
	if err := s.Validate(); err != nil {
		return Snapshot{}, err
	}
	return s, nil
}

func fingerprint(v any) string {

	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Digest is the canonical semantic input binding. It includes item order,
// projection details and evidence digests. It says nothing about the issuer.
func (s Snapshot) Digest() string { return fingerprint(s) }

func snapshotToken(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i, c := range s {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || i > 0 && strings.ContainsRune("._-", c) {
			continue
		}
		return false
	}
	return true
}
func snapshotPath(s string) bool {
	if s == "." || len(s) > 512 || !utf8.ValidString(s) || !fs.ValidPath(s) || strings.ContainsAny(s, "\\:") {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

func changeOK(c Change) bool {
	if !snapshotPath(c.Path) || (c.Kind != "rename" && c.From != "") {
		return false
	}
	if (c.Start == 0) != (c.End == 0) || c.Start < 0 || c.End < c.Start || c.End > 1_000_000_000 {
		return false
	}
	switch c.Kind {
	case "rename":
		return c.From != c.Path && snapshotPath(c.From)
	case "binary", "delete", "touch":
		return c.Start == 0
	case "edit", "add":
		return true
	}
	return false
}

func (s Snapshot) Validate() error {
	if s.Schema != SnapshotSchema || !state.Hex(s.Base, 40) || !state.Hex(s.Operation, 128) || !state.Hex(s.ProfileSHA256, 64) || !state.Hex(s.ToolchainSHA256, 64) {
		return errors.New("snapshot requires version, full base, operation, profile and toolchain pins")
	}
	if len(s.Items) == 0 || len(s.Items) > 64 {
		return errors.New("snapshot requires 1 to 64 queue items")
	}
	if err := s.Window.validate(s.Items); err != nil {
		return err
	}
	ids := map[string]bool{}
	for i, v := range s.Items {
		if !snapshotToken(v.ID) || ids[v.ID] {
			return fmt.Errorf("item %d has invalid or duplicate id", i+1)
		}
		ids[v.ID] = true
	}
	changes, revisions := 0, 0
	for i, v := range s.Items {
		if !state.Hex(v.Head, 40) || !state.Hex(v.Tree, 40) || !state.Hex(v.PlanSHA256, 64) || v.QualificationSHA256 != "" && !state.Hex(v.QualificationSHA256, 64) || v.HistorySHA256 != "" && !state.Hex(v.HistorySHA256, 64) || v.Revision < 1 || v.Revision > 99999999 || v.CostMS < 0 || v.CostMS > 86400000 {
			return fmt.Errorf("%s has invalid revision, identity or cost", v.ID)
		}
		if v.QueueSequence < 0 || i > 0 && !sequenceFollows(s.Items[i-1].QueueSequence, v.QueueSequence) {
			return fmt.Errorf("%s has a missing or out-of-order queue sequence", v.ID)
		}
		revisions += len(v.QueueStates)
		if revisions > 4096 || v.QueueStates != nil && !validQueueStates(v) {
			return fmt.Errorf("%s has inconsistent queue history", v.ID)
		}
		if v.ReportedDurationMS != nil && (v.QualificationSHA256 == "" || *v.ReportedDurationMS < 0 || *v.ReportedDurationMS > 86400000) {
			return fmt.Errorf("%s has an invalid reported duration", v.ID)
		}
		if v.ExecutionMode != "" && v.ExecutionMode != "fresh" && v.ExecutionMode != "reused" ||
			v.ExecutionMode != "" && v.QualificationSHA256 == "" ||
			v.ExecutionMode == "reused" && (v.State == "RED" || !state.Hex(v.SourceQualificationSHA256, 64) || v.SourceQualificationSHA256 == v.QualificationSHA256) ||
			v.ExecutionMode != "reused" && v.SourceQualificationSHA256 != "" {
			return fmt.Errorf("%s has inconsistent execution provenance", v.ID)
		}
		if v.DeliberateRed && (v.State != "RED" || v.ExecutionMode != "" || v.QualificationSHA256 == "") {
			return fmt.Errorf("%s has inconsistent deliberate red metadata", v.ID)
		}
		switch v.State {
		case "GREEN", "RED", "HOLD", "UNAVAILABLE", "CANCELLED", "STALE":
		default:
			return fmt.Errorf("%s has unknown observation", v.ID)
		}
		for _, relation := range []struct {
			name string
			ids  []string
		}{{"parent", v.Parents}, {"prerequisite", v.DependsOn}} {
			seen := map[string]bool{}
			for _, id := range relation.ids {
				if !snapshotToken(id) {
					return fmt.Errorf("%s has an invalid %s identifier", v.ID, relation.name)
				}
				if !ids[id] {
					return fmt.Errorf("%s has missing %s %s", v.ID, relation.name, id)
				}
				if seen[id] {
					return fmt.Errorf("%s repeats %s %s", v.ID, relation.name, id)
				}
				seen[id] = true
			}
		}
		if len(v.Requirements) > 64 {
			return fmt.Errorf("%s has more than 64 requirements", v.ID)
		}
		names := map[string]bool{}
		for _, r := range v.Requirements {
			if !snapshotToken(r.Name) || names[r.Name] || r.CheckSHA256 != "" && !state.Hex(r.CheckSHA256, 64) || r.EvidenceSHA256 != "" && !state.Hex(r.EvidenceSHA256, 64) || r.OutputTruncated && r.EvidenceSHA256 == "" {
				return fmt.Errorf("%s has invalid or duplicate requirement", v.ID)
			}
			names[r.Name] = true
			switch r.Status {
			case "SATISFIED", "FAILED", "MISSING", "CONFLICT", "NOT_APPLICABLE":
			default:
				return fmt.Errorf("%s has unknown requirement status", v.ID)
			}
		}
		changes += len(v.Changes)
		if len(v.Changes) > 64 || changes > 512 {
			return errors.New("too many changes, maximum 64 per item and 512 per snapshot")
		}
		for _, c := range v.Changes {
			if !changeOK(c) {
				return fmt.Errorf("%s has invalid change kind, relative path or inclusive line range", v.ID)
			}
		}
	}
	return nil
}

// Synthetic lists can omit sequence numbers altogether. Saved windows keep
// their original positions even when earlier history was not supplied.
func sequenceFollows(previous, current int) bool {
	return previous == 0 && current == 0 || previous > 0 && current > 0 && current-1 == previous
}

// Older and synthetic snapshots can omit this projection. When present,
// validate every transition before using the model state. A requeued
// preparation may acquire a late qualification without ever being admitted.
func validQueueStates(item Item) bool {
	states := item.QueueStates
	if item.QueueSequence == 0 || item.HistorySHA256 == "" || item.QualificationSHA256 == "" ||
		len(states) != item.Revision || len(states) < 2 || len(states) > 4096 || states[0] != "QUALIFYING" {
		return false
	}
	expected := ""
	for i := 1; i < len(states); i++ {
		if !possibleSuccessor(states[i-1], states[i]) {
			return false
		}
		switch states[i] {
		case "QUALIFIED":
			expected = "GREEN"
		case "HOLD":
			expected = "HOLD"
		case "REFUSED":
			expected = "UNAVAILABLE"
		case "RED":
			expected = "RED"
		case "REQUEUED":
			if expected == "GREEN" {
				expected = "STALE"
			}
		}
	}
	if expected == "" {
		return item.State == "STALE" || item.State == "RED"
	}
	return item.State == expected
}

// order returns the immutable order supplied by the caller. A preview may
// expose cycles, but an experiment must never silently reorder prerequisites.
func snapshotOrder(s Snapshot) error {
	seen := map[string]bool{}
	for _, item := range s.Items {
		for _, list := range [][]string{item.Parents, item.DependsOn} {
			for _, id := range list {
				if !seen[id] {
					return fmt.Errorf("%s needs %s earlier in queue order", item.ID, id)
				}
			}
		}
		seen[item.ID] = true
	}
	return nil
}
