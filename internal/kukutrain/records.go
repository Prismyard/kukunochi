package kukutrain

import "github.com/prismyard/kukunochi/internal/kukutrain/journal"

// Keep the driver API while allowing earlier admission paths to inspect
// durable debt without depending on the driver or any landing machinery.
type (
	Identity = journal.Identity
	Journal  = journal.Journal
	Ticket   = journal.Ticket
	Step     = journal.Step
	Status   = journal.Status
)

var (
	ErrTrainBusy     = journal.ErrTrainBusy
	ErrTrainFull     = journal.ErrTrainFull
	ErrTrainConflict = journal.ErrTrainConflict
	ErrTrainStale    = journal.ErrTrainStale
	ErrTrainEvidence = journal.ErrTrainEvidence
)

func JournalRoot(receiptRoot string) string { return journal.JournalRoot(receiptRoot) }

func Consent(expected, first, second string) string { return journal.Consent(expected, first, second) }

func VerifyExport(data []byte, expectedID, expectedHead string) (Status, error) {
	return journal.VerifyExport(data, expectedID, expectedHead)
}
