package room

import (
	"errors"
	"slices"

	"github.com/prismyard/kukunochi/internal/state"
)

const LedgerSchema = "bifrost.guard-room-ledger.v1"

// LedgerRecord is the producer's exact ledger shape. A row identifies a
// decision; its digest and repeated fields still require the closure join.
type LedgerRecord = roomLedger

func ReadLedgerRecord(raw []byte) (LedgerRecord, error) {
	var row LedgerRecord
	if len(raw) > ContractMaxBytes {
		return row, errors.New("ledger record byte bound")
	}
	if err := state.Decode(raw, &row); err != nil {
		return row, err
	}
	if row.Schema != LedgerSchema || row.Authority || !validReference(row.Decision) || row.Key != state.Digest([]byte(row.TransactionID+"\x00"+row.Workspace)) || !slices.Contains([]string{"CLOSED", "HELD", "UNKNOWN_AFTER_MUTATION_ATTEMPT"}, row.State) {
		return row, errors.New("ledger declaration/binding invalid")
	}
	return row, nil
}
