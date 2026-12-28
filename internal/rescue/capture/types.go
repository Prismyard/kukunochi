// Package capture preserves one present regular file outside the checkout.
// The caller supplies established repository bindings, a private store, and
// independent custody of the returned pin. No operation registers a workspace,
// invokes a VCS, writes back to the source, or authorizes repair.
package capture

import "errors"

const (
	Schema       = "kuku.rescue-capture.v1"
	ExportSchema = "kuku.rescue-export.v1"
	EraseSchema  = "kuku.rescue-erase.v1"
)

// Binding names the original comparison. ExpectedAbsent describes Path in
// ExpectedTree. A missing physical file can never produce a capture.
type Binding struct {
	RepoID, Base, ExpectedTree, Operation, Generation, Path string
	ExpectedAbsent                                          bool
}

// Receipt uses ordinary POSIX permission bits, including the executable bits.
// The pin is SHA256 of the exact canonical JSON encoding with no trailing LF.
type Receipt struct {
	Schema  string
	Binding Binding
	Mode    uint32
	Size    int64
	SHA256  string
	Nonce   string
}

// ExportReceipt is private metadata stored beside the files directory.
type ExportReceipt struct {
	Schema  string
	Pin     string
	Name    string
	Receipt Receipt
}

// EraseReceipt links the private record to one pin without disclosing
// repository identity, path, payload digest or other captured metadata.
type EraseReceipt struct {
	Schema string
	Pin    string
}

var (
	// ErrStageUncertain means a private stage was created but its ownership
	// or durable removal could not be confirmed. Reconcile before retrying.
	ErrStageUncertain = errors.New("private stage requires reconciliation")

	// ErrPublished means rename succeeded and a later check failed. Preserve
	// the named object for reconciliation. Never infer durable success.
	ErrPublished = errors.New("published, durability or custody unconfirmed")

	// ErrEraseUncertain means removal started and may be partial. Reconcile
	// quarantine, erased marker and original pin before any further action.
	ErrEraseUncertain = errors.New("capture removal incomplete or uncertain")
)
