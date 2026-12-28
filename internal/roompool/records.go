// Package roompool contains filesystem-only room reuse proofs. It grants no
// lifecycle authority and performs no Jujutsu operations.
package roompool

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/state"
)

const LeaseSchema = "bifrost.room-pool-lease.v1"
const FreeSchema = "bifrost.room-pool-free.v1"

var poolName = regexp.MustCompile(`^pool-h-[0-9a-f]{8}$`)

func ValidName(name string) bool { return poolName.MatchString(name) }

type Lease struct {
	Schema                   string  `json:"schema"`
	Authority                bool    `json:"authority"`
	LeaseID                  string  `json:"lease_id"`
	PoolID                   string  `json:"pool_id"`
	Root                     string  `json:"root"`
	Label                    string  `json:"label"`
	CreatedBy                string  `json:"created_by"`
	Purpose                  string  `json:"purpose"`
	LifecycleIntentBasis     string  `json:"lifecycle_intent_basis"`
	BorrowedAtUTC            string  `json:"borrowed_at_utc"`
	Mode                     string  `json:"mode"`
	SourceRevisionExpression string  `json:"source_revision_expression"`
	SourceCommit             string  `json:"source_commit"`
	WorkingCopyCommit        string  `json:"working_copy_commit"`
	RecordedTree             string  `json:"recorded_tree"`
	BoundOperation           string  `json:"bound_operation"`
	FinalOperation           string  `json:"final_operation"`
	PooledSHA256             *string `json:"pooled_sha256"`
	CardSHA256               string  `json:"card_sha256"`
}

type Free struct {
	Schema              string          `json:"schema"`
	Authority           bool            `json:"authority"`
	PoolID              string          `json:"pool_id"`
	Root                string          `json:"root"`
	RootIdentity        string          `json:"root_identity"`
	JJIdentity          string          `json:"jj_identity"`
	JJRepoPointerSHA256 string          `json:"jj_repo_pointer_sha256"`
	BaseCommit          string          `json:"base_commit"`
	WorkingCopyCommit   string          `json:"working_copy_commit"`
	RecordedTree        string          `json:"recorded_tree"`
	Conflict            bool            `json:"conflict"`
	Sparse              string          `json:"sparse"`
	Operation           string          `json:"operation"`
	Bytes               int64           `json:"bytes"`
	Entries             int64           `json:"entries"`
	StatSealSHA256      string          `json:"stat_seal_sha256"`
	ReturnedAtUTC       string          `json:"returned_at_utc"`
	ReturnCount         int             `json:"return_count"`
	LastLeaseID         string          `json:"last_lease_id"`
	CardSHA256          string          `json:"card_sha256"`
	ReturnSync          json.RawMessage `json:"return_sync,omitempty"`
	ReturnCleaned       json.RawMessage `json:"return_cleaned,omitempty"`
}

var identityPattern = regexp.MustCompile(`^[0-9]+:[0-9]+$`)

func hexID(v string) bool { return state.Hex(v, 40) || state.Hex(v, 64) || state.Hex(v, 128) }
func treeID(v string) bool {
	parts := strings.Split(v, "+")
	if len(parts) > 64 {
		return false
	}
	for _, part := range parts {
		if !hexID(part) {
			return false
		}
	}
	return true
}
func boundName(name, root string) bool {
	return ValidName(name) && filepath.IsAbs(root) && filepath.Clean(root) == root && filepath.Base(root) == name
}
func stamp(s string) bool { _, e := time.Parse(time.RFC3339Nano, s); return e == nil }
func (v Lease) Validate() error {
	if v.Schema != LeaseSchema || v.Authority || !boundName(v.PoolID, v.Root) || !state.Hex(v.LeaseID, 32) || (v.Mode != "FRESH" && v.Mode != "RECYCLED") || !stamp(v.BorrowedAtUTC) || !hexID(v.SourceCommit) || !hexID(v.WorkingCopyCommit) || !treeID(v.RecordedTree) || !state.Hex(v.BoundOperation, 128) || !state.Hex(v.FinalOperation, 128) || !state.Hex(v.CardSHA256, 64) || (v.PooledSHA256 != nil && !state.Hex(*v.PooledSHA256, 64)) || (v.Mode == "RECYCLED" && v.PooledSHA256 == nil) {
		return errors.New("invalid pool lease binding")
	}
	return nil
}
func (v Free) Validate() error {
	if v.Schema != FreeSchema || v.Authority || !boundName(v.PoolID, v.Root) || !identityPattern.MatchString(v.RootIdentity) || !identityPattern.MatchString(v.JJIdentity) || !state.Hex(v.JJRepoPointerSHA256, 64) || !hexID(v.BaseCommit) || !hexID(v.WorkingCopyCommit) || !treeID(v.RecordedTree) || !state.Hex(v.Operation, 128) || v.Sparse != "." || v.Bytes < 0 || v.Entries < 0 || v.ReturnCount < 1 || !state.Hex(v.StatSealSHA256, 64) || !stamp(v.ReturnedAtUTC) || !state.Hex(v.LastLeaseID, 32) || !state.Hex(v.CardSHA256, 64) {
		return errors.New("invalid free pool binding")
	}
	return nil
}
func DecodeFree(raw []byte) (Free, error) {
	var v Free
	if len(raw) > 4<<20 {
		return v, errors.New("pool record bound")
	}
	if e := state.Decode(raw, &v); e != nil {
		return v, e
	}
	return v, v.Validate()
}
func DecodeLease(raw []byte) (Lease, error) {
	var v Lease
	if len(raw) > 4<<20 {
		return v, errors.New("pool record bound")
	}
	if e := state.Decode(raw, &v); e != nil {
		return v, e
	}
	return v, v.Validate()
}
func readRecord(path string) ([]byte, error) {
	r, _, e := state.OpenReadRoot(filepath.Dir(path))
	if e != nil {
		return nil, e
	}
	defer r.Close()
	i, e := r.Lstat(filepath.Base(path))
	if e != nil {
		return nil, e
	}
	if !safeRecord(i) {
		return nil, errors.New("unsafe pool record")
	}
	raw, e := r.ReadFile(filepath.Base(path))
	if e != nil {
		return nil, e
	}
	after, e := r.Lstat(filepath.Base(path))
	if e != nil || !os.SameFile(i, after) || !safeRecord(after) || i.Size() != after.Size() || i.ModTime() != after.ModTime() {
		return nil, errors.New("pool record changed")
	}
	return raw, nil
}
func ReadFree(path string) (Free, error) {
	raw, e := readRecord(path)
	if e != nil {
		return Free{}, e
	}
	return DecodeFree(raw)
}
func ReadLease(path string) (Lease, error) {
	raw, e := readRecord(path)
	if e != nil {
		return Lease{}, e
	}
	return DecodeLease(raw)
}
