package roompool

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"

	"github.com/prismyard/kukunochi/internal/state"
)

const ReturningSchema = "bifrost.room-pool-returning.v1"
const ReturnedSchema = "bifrost.room-pool-returned.v1"

// Returning preserves the original record bytes, not a re-encoding of Lease or
// Free. Existing shell publications use a different canonical field order.
type Returning struct {
	Schema          string           `json:"schema"`
	Authority       bool             `json:"authority"`
	PoolID          string           `json:"pool_id"`
	Root            string           `json:"root"`
	Mode            string           `json:"mode"`
	LeaseID         string           `json:"lease_id"`
	LeaseSHA256     *string          `json:"lease_sha256"`
	PooledSHA256    *string          `json:"pooled_sha256"`
	LastRecordBytes string           `json:"last_record_bytes"`
	Decision        string           `json:"decision"`
	Reason          string           `json:"reason"`
	Operation       string           `json:"operation"`
	Commit          string           `json:"commit"`
	Tree            string           `json:"tree"`
	Target          string           `json:"target"`
	Release         string           `json:"release"`
	Event           string           `json:"event"`
	ReservedBytes   int64            `json:"reserved_bytes"`
	Inspection      ReturnInspection `json:"inspection"`
}

type ReturnInspection struct {
	Schema              string        `json:"schema"`
	Root                string        `json:"root"`
	RootIdentity        string        `json:"root_identity"`
	JJIdentity          string        `json:"jj_identity"`
	JJRepoPointerSHA256 string        `json:"jj_repo_pointer_sha256"`
	StatSealSHA256      string        `json:"stat_seal_sha256"`
	Entries             int64         `json:"entries"`
	Bytes               int64         `json:"bytes"`
	ControlState        string        `json:"control_state"`
	Process             ReturnProcess `json:"process"`
	Extras              []ReturnExtra `json:"extras"`
	Cleanable           bool          `json:"cleanable"`
}

type ReturnProcess struct {
	State             string `json:"state"`
	Reason            string `json:"reason"`
	OtherUIDProcesses *int   `json:"other_uid_processes,omitempty"`
}

type ReturnExtra struct {
	Path  string  `json:"path"`
	Type  string  `json:"type"`
	Class *string `json:"class"`
	Bytes int64   `json:"bytes"`
}

type ReturnSync struct {
	From        string `json:"from"`
	To          string `json:"to"`
	Operation   string `json:"op"`
	Seconds     int64  `json:"seconds"`
	Added       *int64 `json:"added"`
	Modified    *int64 `json:"modified"`
	Removed     *int64 `json:"removed"`
	CountsScope string `json:"counts_scope"`
}

type Returned struct {
	Schema        string          `json:"schema"`
	Authority     bool            `json:"authority"`
	PoolID        string          `json:"pool_id"`
	Root          string          `json:"root"`
	LeaseID       string          `json:"lease_id"`
	LeaseBytes    string          `json:"lease_bytes"`
	LeaseSHA256   string          `json:"lease_sha256"`
	Disposition   string          `json:"disposition"`
	Reason        string          `json:"reason"`
	Cleaned       json.RawMessage `json:"cleaned"`
	Free          Free            `json:"free"`
	Sync          *ReturnSync     `json:"sync"`
	ReturnedAtUTC string          `json:"returned_at_utc"`
}

func returnText(s string, limit int, empty bool) bool {
	if len(s) > limit || !empty && strings.TrimSpace(s) == "" {
		return false
	}
	for _, c := range s {
		if c < 32 || c == 127 {
			return false
		}
	}
	return true
}

func (v ReturnInspection) Validate() error {
	if v.Schema != "bifrost.room-pool-inspection.v1" || !boundName(filepath.Base(v.Root), v.Root) || !identityPattern.MatchString(v.RootIdentity) || !identityPattern.MatchString(v.JJIdentity) || !state.Hex(v.JJRepoPointerSHA256, 64) || !state.Hex(v.StatSealSHA256, 64) || v.Bytes < 0 || v.Entries < 0 || v.Entries > 250000 || v.ControlState != "CLEAR" || (v.Process.State != "CLEAR" && v.Process.State != "BUSY" && v.Process.State != "UNKNOWN") || !returnText(v.Process.Reason, 4096, true) || v.Process.OtherUIDProcesses != nil && *v.Process.OtherUIDProcesses < 0 || len(v.Extras) > 250000 {
		return errors.New("invalid return inspection")
	}
	seen, cleanable := make(map[string]bool), true
	for _, extra := range v.Extras {
		if extra.Path == "." || extra.Path == ".." || !returnText(extra.Path, 4096, false) || filepath.IsAbs(extra.Path) || filepath.Clean(extra.Path) != extra.Path || strings.HasPrefix(extra.Path, "../") || extra.Path == ".jj" || strings.HasPrefix(extra.Path, ".jj/") || strings.Contains(extra.Path, "\\") || seen[extra.Path] || (extra.Type != "d" && extra.Type != "l" && extra.Type != "f") || extra.Bytes < 0 || extra.Class != nil && *extra.Class != "C0" && *extra.Class != "C2" {
			return errors.New("invalid return extra")
		}
		seen[extra.Path] = true
		cleanable = cleanable && extra.Class != nil
	}
	if v.Cleanable != cleanable {
		return errors.New("return cleanup classification differs")
	}
	return nil
}

func (v Returning) Validate() error {
	if v.Schema != ReturningSchema || v.Authority || !boundName(v.PoolID, v.Root) || !state.Hex(v.LeaseID, 32) || (v.Decision != "RECYCLE" && v.Decision != "BURY") || !returnText(v.Reason, 256, false) || !state.Hex(v.Operation, 128) || !hexID(v.Commit) || !treeID(v.Tree) || !hexID(v.Target) || !returnText(v.Event, 256, true) || v.ReservedBytes < 0 || len(v.LastRecordBytes) > 4<<20 || v.Inspection.Root != v.Root || v.Inspection.Validate() != nil {
		return errors.New("invalid return reservation")
	}
	if (v.Decision == "RECYCLE" && v.ReservedBytes != v.Inspection.Bytes) || (v.Decision == "BURY" && v.ReservedBytes != 0) {
		return errors.New("return reservation bytes differ")
	}
	switch v.Release {
	case "", "BURY_UNLANDED", "BURY_PAYLOAD", "QUARANTINED", "STANDING_LANE", "CARD_LINEAGE", "NO_CARD":
	default:
		return errors.New("invalid return release")
	}
	if v.Release != "" && v.Event == "" {
		return errors.New("return release lacks event")
	}
	switch v.Mode {
	case "return":
		if v.LeaseSHA256 == nil || v.PooledSHA256 != nil || !state.Hex(*v.LeaseSHA256, 64) || state.Digest([]byte(v.LastRecordBytes)) != *v.LeaseSHA256 {
			return errors.New("return lease bytes differ")
		}
		lease, err := DecodeLease([]byte(v.LastRecordBytes))
		if err != nil || lease.PoolID != v.PoolID || lease.Root != v.Root || lease.LeaseID != v.LeaseID {
			return errors.New("return lease binding differs")
		}
	case "trim":
		if v.PooledSHA256 == nil || v.LeaseSHA256 != nil || !state.Hex(*v.PooledSHA256, 64) || state.Digest([]byte(v.LastRecordBytes)) != *v.PooledSHA256 || v.Decision != "BURY" || v.Event == "" {
			return errors.New("trim bytes differ")
		}
		free, err := DecodeFree([]byte(v.LastRecordBytes))
		if err != nil || free.PoolID != v.PoolID || free.Root != v.Root || free.LastLeaseID != v.LeaseID {
			return errors.New("trim binding differs")
		}
	default:
		return errors.New("invalid return mode")
	}
	return nil
}

func validCleanup(raw json.RawMessage) bool {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("[]")) {
		return true
	}
	var v struct {
		C0    *int64 `json:"C0"`
		C2    *int64 `json:"C2"`
		Bytes *int64 `json:"bytes"`
	}
	return state.Decode(raw, &v) == nil && v.C0 != nil && v.C2 != nil && v.Bytes != nil && *v.C0 >= 0 && *v.C2 >= 0 && *v.Bytes >= 0
}

func (v ReturnSync) Validate() error {
	if !hexID(v.From) || !hexID(v.To) || v.From == v.To || !state.Hex(v.Operation, 128) || v.Seconds < 0 || v.Added != nil || v.Modified != nil || v.Removed != nil || v.CountsScope != "jj-output-not-parsed" {
		return errors.New("invalid return sync diagnostic")
	}
	return nil
}

func (v Returned) Validate() error {
	if v.Schema != ReturnedSchema || v.Authority || !boundName(v.PoolID, v.Root) || !state.Hex(v.LeaseID, 32) || !state.Hex(v.LeaseSHA256, 64) || state.Digest([]byte(v.LeaseBytes)) != v.LeaseSHA256 || v.Disposition != "RECYCLE" || !returnText(v.Reason, 256, false) || !validCleanup(v.Cleaned) || v.Free.Validate() != nil || v.Free.PoolID != v.PoolID || v.Free.Root != v.Root || v.Free.LastLeaseID != v.LeaseID || v.ReturnedAtUTC != v.Free.ReturnedAtUTC || v.Sync != nil && v.Sync.Validate() != nil {
		return errors.New("invalid returned lease")
	}
	lease, err := DecodeLease([]byte(v.LeaseBytes))
	if err != nil || lease.PoolID != v.PoolID || lease.Root != v.Root || lease.LeaseID != v.LeaseID || lease.CardSHA256 != v.Free.CardSHA256 {
		return errors.New("returned lease binding differs")
	}
	var sync *ReturnSync
	if len(v.Free.ReturnSync) != 0 && !bytes.Equal(bytes.TrimSpace(v.Free.ReturnSync), []byte("null")) && state.Decode(v.Free.ReturnSync, &sync) != nil {
		return errors.New("free sync diagnostic differs")
	}
	a, _ := json.Marshal(sync)
	b, _ := json.Marshal(v.Sync)
	if !bytes.Equal(a, b) || len(v.Free.ReturnCleaned) != 0 && !sameCleanup(v.Free.ReturnCleaned, v.Cleaned) {
		return errors.New("returned diagnostics differ")
	}
	return nil
}

func sameCleanup(a, b json.RawMessage) bool {
	if !validCleanup(a) || !validCleanup(b) {
		return false
	}
	xEmpty := bytes.Equal(bytes.TrimSpace(a), []byte("[]"))
	yEmpty := bytes.Equal(bytes.TrimSpace(b), []byte("[]"))
	if xEmpty || yEmpty {
		return xEmpty == yEmpty
	}
	type cleanup struct {
		C0    int64 `json:"C0"`
		C2    int64 `json:"C2"`
		Bytes int64 `json:"bytes"`
	}
	var x, y cleanup
	return state.Decode(a, &x) == nil && state.Decode(b, &y) == nil && x == y
}

func DecodeReturning(raw []byte) (Returning, error) {
	var v Returning
	if len(raw) > 4<<20 {
		return v, errors.New("pool record bound")
	}
	if err := state.Decode(raw, &v); err != nil {
		return v, err
	}
	return v, v.Validate()
}

func DecodeReturned(raw []byte) (Returned, error) {
	var v Returned
	if len(raw) > 4<<20 {
		return v, errors.New("pool record bound")
	}
	if err := state.Decode(raw, &v); err != nil {
		return v, err
	}
	return v, v.Validate()
}

func ReadReturning(path string) (Returning, error) {
	raw, err := readRecord(path)
	if err != nil {
		return Returning{}, err
	}
	return DecodeReturning(raw)
}

func ReadReturned(path string) (Returned, error) {
	raw, err := readRecord(path)
	if err != nil {
		return Returned{}, err
	}
	return DecodeReturned(raw)
}
