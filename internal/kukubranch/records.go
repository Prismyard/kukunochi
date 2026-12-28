// Package kukubranch retains explicit purpose groups without making them protected lines.
package kukubranch

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/state"
)

const maxMembers = 64
const maxRecords = 4096
const maxRecordBytes = 2 << 20
const maxHistoryBytes = 32 << 20

var boughNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
var memberNamespacePattern = regexp.MustCompile(`^branch-member-[0-9]+$`)

// validWorksetName allows ergonomic JJ-friendly names (including '/', '.', '-',
// and '_') while rejecting traversal, leading/trailing separators or dots,
// .lock suffixes, whitespace/control bytes, and git/jj revision metacharacters.
func validWorksetName(name string) bool {
	if name == "" || len(name) > 128 || !utf8.ValidString(name) {
		return false
	}
	if strings.Contains(name, "..") || strings.Contains(name, "//") || strings.Contains(name, "@{") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '/' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	segments := strings.Split(name, "/")
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." || strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, ".lock") {
			return false
		}
		first := seg[0]
		if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || (first >= '0' && first <= '9')) {
			return false
		}
	}
	return true
}

func effectiveDestination(dest string) string {
	if dest == "" {
		return "trunk"
	}
	return dest
}

func validDestination(dest string) bool {
	if dest == "" || dest == "trunk" {
		return true
	}
	if !strings.HasPrefix(dest, "bough/") {
		return false
	}
	return boughNamePattern.MatchString(strings.TrimPrefix(dest, "bough/"))
}

func resolveDestination(destination, bough string) (string, error) {
	if destination != "" && bough != "" {
		if destination != "bough/"+bough {
			return "", fmt.Errorf("conflicting destination %q and --bough %q", destination, bough)
		}
	}
	if bough != "" {
		if !boughNamePattern.MatchString(bough) {
			return "", fmt.Errorf("invalid bough name %q", bough)
		}
		return "bough/" + bough, nil
	}
	if destination == "" || destination == "trunk" {
		return "trunk", nil
	}
	if strings.HasPrefix(destination, "bough/") {
		bName := strings.TrimPrefix(destination, "bough/")
		if !boughNamePattern.MatchString(bName) {
			return "", fmt.Errorf("invalid bough destination %q", destination)
		}
		return destination, nil
	}
	return "", fmt.Errorf("destination %q must be \"trunk\" or \"bough/<name>\"", destination)
}

func boughNameFromDestination(dest string) (string, bool) {
	eff := effectiveDestination(dest)
	if !strings.HasPrefix(eff, "bough/") {
		return "", false
	}
	return strings.TrimPrefix(eff, "bough/"), true
}

type Member struct {
	Commit   string `json:"commit"`
	Bookmark string `json:"bookmark"`
}

type Record struct {
	Schema          string          `json:"schema"`
	Authority       bool            `json:"authority"`
	Name            string          `json:"name"`
	Purpose         string          `json:"purpose"`
	Destination     string          `json:"destination,omitempty"`
	Repository      string          `json:"repository"`
	ProfileSHA256   string          `json:"profile_sha256"`
	Sequence        int             `json:"sequence"`
	PreviousSHA256  string          `json:"previous_sha256"`
	Action          string          `json:"action"`
	State           string          `json:"state"`
	AtUTC           string          `json:"at_utc"`
	Operation       string          `json:"operation"`
	Members         []Member        `json:"members"`
	Candidate       string          `json:"candidate,omitempty"`
	LandedCandidate string          `json:"landed_candidate,omitempty"`
	BoughReceipt    string          `json:"bough_receipt,omitempty"`
	Expected        string          `json:"expected,omitempty"`
	Actor           string          `json:"actor,omitempty"`
	Checks          []string        `json:"checks,omitempty"`
	Delegate        json.RawMessage `json:"delegate,omitempty"`
	DelegateExit    *int            `json:"delegate_exit,omitempty"`
	Composed        *ComposeRecord  `json:"composed,omitempty"`
	Survival        *SurvivalReport `json:"survival,omitempty"`
}

type history struct {
	latest Record
	digest string
	count  int
	bytes  int
}

func boundedText(value string, limit int) bool {
	return strings.TrimSpace(value) != "" && len(value) <= limit && utf8.ValidString(value) && !strings.ContainsAny(value, "\x00\r\n\t")
}

func prefix(name string) string { return "kuku-branch-" + state.Digest([]byte(name)) + "-" }
func recordName(name string, sequence int) string {
	return fmt.Sprintf("%s%08d.json", prefix(name), sequence)
}

func held(value string) bool {
	return value == "COLLECTING" || value == "PROMOTING" || value == "UNKNOWN"
}

func readHistory(store *state.Store, name, repository string) (history, error) {
	h := history{}
	names, err := store.List(prefix(name))
	if err != nil || len(names) > maxRecords {
		return h, errors.Join(err, errors.New("branch record inventory unavailable or exceeds its bound"))
	}
	retained := map[string][]byte{}
	for index, file := range names {
		if file != recordName(name, index) {
			return h, errors.New("branch record chain is incomplete or contains an unfamiliar file")
		}
		raw, err := store.Read(file, maxRecordBytes)
		if err != nil {
			return h, err
		}
		if len(raw) > maxHistoryBytes-h.bytes {
			return h, errors.New("branch lifecycle history exceeds its byte bound")
		}
		var record Record
		if err := state.Decode(raw, &record); err != nil {
			return h, err
		}
		canonical, err := state.Encode(record)
		if err != nil || !bytes.Equal(raw, canonical) {
			return h, errors.New("branch record is not exact encoded lifecycle evidence")
		}
		if record.Schema != "kuku.branch-record.v1" || record.Authority || record.Name != name || record.Repository != repository || record.Sequence != index || record.PreviousSHA256 != h.digest || !boundedText(record.Purpose, 1024) || !validDestination(record.Destination) || !state.Hex(record.ProfileSHA256, 64) || !state.Hex(record.Operation, 128) || record.Members == nil || len(record.Members) > maxMembers {
			return h, errors.New("branch record binding is invalid")
		}
		if record.LandedCandidate != "" && (!state.Hex(record.LandedCandidate, 40) || (record.State != "PROMOTED" && record.State != "CLOSED")) {
			return h, errors.New("branch landed candidate lacks a proven terminal promotion")
		}
		if record.BoughReceipt != "" && (effectiveDestination(record.Destination) == "trunk" || (record.State != "PROMOTED" && record.State != "CLOSED" && record.State != "UNKNOWN" && record.State != "REFUSED")) {
			return h, errors.New("branch bough receipt lacks a valid bough promotion state")
		}
		if record.Action == "compose" && (record.Composed == nil || !state.Hex(record.Composed.Candidate, 40) || !state.Hex(record.Composed.Expected, 40) || !state.Hex(record.Composed.Operation, 128) || len(record.Composed.MemberCopies) != len(record.Members) || record.Survival == nil) {
			return h, errors.New("branch compose record lacks exact composition or survival evidence")
		}
		at, err := time.Parse(time.RFC3339Nano, record.AtUTC)
		if err != nil || at.Location() != time.UTC {
			return h, errors.New("branch record time is invalid")
		}
		seen := map[string]bool{}
		bookmarks := map[string]bool{}
		for _, member := range record.Members {
			if !state.Hex(member.Commit, 40) || !validMemberBookmark(name, member.Bookmark, member.Commit) || seen[member.Commit] || bookmarks[member.Bookmark] {
				return h, errors.New("branch member binding is invalid or duplicated")
			}
			seen[member.Commit], bookmarks[member.Bookmark] = true, true
		}
		if index == 0 {
			if record.Action != "create" || record.State != "OPEN" || len(record.Members) != 0 {
				return h, errors.New("branch must begin with an explicit empty purpose group")
			}
		} else if err := validTransition(h.latest, record); err != nil {
			return h, err
		}
		h.latest, h.digest, h.count = record, state.Digest(raw), index+1
		h.bytes += len(raw)
		retained[file] = raw
	}
	if len(retained) != 0 {
		if err := store.ConfirmDurableRecords(retained); err != nil {
			return h, err
		}
	}
	return h, nil
}

func validTransition(before, after Record) error {
	if before.Purpose != after.Purpose || before.State == "CLOSED" {
		return errors.New("branch is closed or its purpose changed")
	}
	if effectiveDestination(before.Destination) != effectiveDestination(after.Destination) {
		return errors.New("branch destination cannot change after creation")
	}
	if before.State == "PROMOTED" && after.Action != "close" {
		return errors.New("branch is terminal or its purpose changed")
	}
	if after.Action != "reconcile" && before.State == "UNKNOWN" {
		return errors.New("branch is terminal or its purpose changed")
	}
	appendOnly := func() bool {
		return len(after.Members) >= len(before.Members) && reflect.DeepEqual(before.Members, after.Members[:len(before.Members)])
	}
	switch after.Action {
	case "collect":
		if !appendOnly() {
			return errors.New("branch members were removed or rewritten")
		}
		if !held(before.State) && after.State == "COLLECTING" && len(after.Members) > len(before.Members) {
			return nil
		}
		if before.Action == "collect" && before.State == "COLLECTING" && (after.State == "COLLECTED" || after.State == "UNKNOWN") && reflect.DeepEqual(before.Members, after.Members) {
			return nil
		}
	case "drop":
		if !held(before.State) && len(before.Members) > 0 && len(after.Members) == len(before.Members)-1 && after.Composed == nil && after.Survival == nil && after.Candidate == "" && after.Expected == "" && after.LandedCandidate == "" && after.BoughReceipt == "" {
			wantState := "COLLECTED"
			if len(after.Members) == 0 {
				wantState = "OPEN"
			}
			if after.State == wantState && removedExactlyOne(before.Members, after.Members) {
				return nil
			}
		}
	case "replace":
		if !held(before.State) && len(before.Members) > 0 && len(after.Members) == len(before.Members) && after.State == "COLLECTED" && after.Composed == nil && after.Survival == nil && after.Candidate == "" && after.Expected == "" && after.LandedCandidate == "" && after.BoughReceipt == "" {
			if replacedExactlyOne(before.Members, after.Members) {
				return nil
			}
		}
	case "close":
		if !held(before.State) && after.State == "CLOSED" && reflect.DeepEqual(before.Members, after.Members) && after.LandedCandidate == before.LandedCandidate && after.BoughReceipt == before.BoughReceipt && after.Composed == nil && after.Survival == nil && after.Candidate == "" && after.Expected == "" {
			return nil
		}
	case "compose":
		if !appendOnly() {
			return errors.New("branch members were removed or rewritten")
		}
		if !held(before.State) && after.State == "COMPOSED" && state.Hex(after.Candidate, 40) && state.Hex(after.Expected, 40) && after.Candidate != after.Expected && len(after.Members) > 0 && reflect.DeepEqual(before.Members, after.Members) && after.Composed != nil && after.Composed.Candidate == after.Candidate && after.Composed.Expected == after.Expected && after.Survival != nil && after.Survival.Candidate == after.Candidate && after.Survival.Expected == after.Expected {
			return nil
		}
	case "promote":
		if !appendOnly() {
			return errors.New("branch members were removed or rewritten")
		}
		if !state.Hex(after.Candidate, 40) || !state.Hex(after.Expected, 40) || after.Candidate == after.Expected || !boundedText(after.Actor, 128) || len(after.Members) == 0 || !reflect.DeepEqual(before.Members, after.Members) {
			break
		}
		if !held(before.State) && after.State == "PROMOTING" && after.LandedCandidate == "" && after.BoughReceipt == "" {
			return nil
		}
		if before.Action == "promote" && before.State == "PROMOTING" && before.Candidate == after.Candidate && before.Expected == after.Expected && before.Actor == after.Actor && reflect.DeepEqual(before.Checks, after.Checks) && (after.State == "PROMOTED" || after.State == "REFUSED" || after.State == "UNKNOWN") && after.DelegateExit != nil {
			return nil
		}
	case "reconcile":
		if !appendOnly() {
			return errors.New("branch members were removed or rewritten")
		}
		if before.Action != "promote" || before.State != "UNKNOWN" || before.LandedCandidate != "" {
			break
		}
		if before.DelegateExit == nil || len(before.Delegate) == 0 || !json.Valid(before.Delegate) || after.DelegateExit == nil || *after.DelegateExit != *before.DelegateExit || !bytes.Equal(before.Delegate, after.Delegate) {
			break
		}
		if after.ProfileSHA256 != before.ProfileSHA256 || !state.Hex(after.Candidate, 40) || !state.Hex(after.Expected, 40) || after.Candidate == after.Expected || !boundedText(after.Actor, 128) || len(after.Members) == 0 {
			break
		}
		if after.Candidate != before.Candidate || after.Expected != before.Expected || after.Actor != before.Actor || !reflect.DeepEqual(before.Checks, after.Checks) || !reflect.DeepEqual(before.Members, after.Members) {
			break
		}
		if (after.State == "PROMOTED" && state.Hex(after.LandedCandidate, 40)) || (after.State == "REFUSED" && after.LandedCandidate == "") {
			return nil
		}
	}
	return errors.New("branch lifecycle transition is invalid")
}

func removedExactlyOne(before, after []Member) bool {
	if len(after) != len(before)-1 {
		return false
	}
	skipped := false
	for i, b := range before {
		j := i
		if skipped {
			j = i - 1
		}
		if j < len(after) && b == after[j] {
			continue
		}
		if skipped {
			return false
		}
		skipped = true
	}
	return skipped
}

func replacedExactlyOne(before, after []Member) bool {
	if len(before) != len(after) || len(before) == 0 {
		return false
	}
	diffs := 0
	for i := range before {
		if before[i] != after[i] {
			if before[i].Commit == after[i].Commit {
				return false
			}
			diffs++
		}
	}
	return diffs == 1
}

func (h *history) append(store *state.Store, record Record) error {
	if h.count >= maxRecords {
		return errors.New("branch lifecycle record bound reached")
	}
	record.Schema, record.Authority = "kuku.branch-record.v1", false
	record.Sequence, record.PreviousSHA256 = h.count, h.digest
	record.AtUTC = time.Now().UTC().Format(time.RFC3339Nano)
	if h.count > 0 {
		if err := validTransition(h.latest, record); err != nil {
			return err
		}
	}
	raw, err := state.Encode(record)
	if err != nil || len(raw) > maxRecordBytes || len(raw) > maxHistoryBytes-h.bytes {
		return errors.Join(err, errors.New("branch lifecycle record exceeds its bound"))
	}
	if err := store.Publish(recordName(record.Name, h.count), raw); err != nil {
		return err
	}
	h.latest, h.digest, h.count = record, state.Digest(raw), h.count+1
	h.bytes += len(raw)
	return nil
}

func memberSuffix(name, commit string) string {
	return "/" + state.Digest([]byte(name))[:32] + "/" + commit
}

func validMemberBookmark(name, bookmark, commit string) bool {
	ending := memberSuffix(name, commit)
	if !strings.HasSuffix(bookmark, ending) {
		return false
	}
	start := strings.TrimSuffix(bookmark, ending)
	return start == "branch-member" || memberNamespacePattern.MatchString(start)
}
