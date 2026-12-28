package receipt

import (
	"errors"
	"strings"
)

// ValidatePendingGenerationIntent exposes the existing generation-intent law
// to read-only retention consumers. It proves no completion or mutation right.
// Other maintenance families remain unsupported and must fail closed.
func ValidatePendingGenerationIntent(record RootRecord, policy ValidationPolicy) error {
	family, transaction, kind, ok := classifyRecordName(record.Name)
	if !ok || family != FamilyTrunkGeneration || kind != IntentRecord || !isSafeTransaction(transaction, "trunk-generation-") {
		return errors.New("unsupported pending intent family or filename")
	}
	ops := jqSubstrate{}
	raw, err := ops.decode(record.Raw, true)
	if err != nil {
		return err
	}
	intent := jsonView{ops: ops, raw: raw}
	schema, _ := fieldString(intent, "schema")
	version, terminalSchema := generationSchemas(schema)
	declared, _ := fieldString(intent, "expected_terminal", "path")
	if version == 0 || !stringIs(intent, transaction, "transaction_id") || !stringIs(intent, terminalSchema, "expected_terminal", "schema") || !pathBindsTransaction(strings.TrimRight(declared, "\n"), transaction, TerminalRecord, policy) {
		return errors.New("pending generation intent envelope differs")
	}
	primary, alias, err := policy.PrimaryBinding()
	if err != nil {
		return err
	}
	if _, err = validateGenerationIntent(Pair{Family: family, Transaction: transaction, Intent: record}, intent, version, primary, alias); err != nil {
		return err
	}
	if version == 4 {
		return validateV4VectorDigest(intent)
	}
	return nil
}
