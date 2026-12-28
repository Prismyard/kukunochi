package sqlstore

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/prismyard/kukunochi/internal/roomarchive"
	"github.com/prismyard/kukunochi/internal/state"
)

// BackupSchema identifies the portable NDJSON backup/export stream format.
const BackupSchema = "kuku.room-archive-backup.v1"

// BackupSummary reports the verified counts and digest produced by ExportBackup.
type BackupSummary struct {
	Schema            string `json:"schema"`
	RecordCount       int64  `json:"record_count"`
	EpochCount        int64  `json:"epoch_count"`
	ReceiptCount      int64  `json:"receipt_count"`
	ContentRootSHA256 string `json:"content_root_sha256"`
	ExportedAtUTC     string `json:"exported_at_utc"`
}

// RestoreSummary reports the verified counts produced by RestoreBackup.
type RestoreSummary struct {
	RecordsIngested   int64  `json:"records_ingested"`
	RecordsExisting   int64  `json:"records_existing"`
	RecordsVerified   int64  `json:"records_verified"`
	ContentRootSHA256 string `json:"content_root_sha256"`
}

type backupLine struct {
	Type    string                     `json:"type"`
	Schema  string                     `json:"schema,omitempty"`
	Header  *backupHeader              `json:"header,omitempty"`
	Record  *backupRecord              `json:"record,omitempty"`
	Epoch   *roomarchive.Epoch         `json:"epoch,omitempty"`
	Receipt *roomarchive.RemoteReceipt `json:"receipt,omitempty"`
	Footer  *BackupSummary             `json:"footer,omitempty"`
}

type backupHeader struct {
	Schema        string `json:"schema"`
	Backend       string `json:"backend"`
	ExportedAtUTC string `json:"exported_at_utc"`
}

type backupRecord struct {
	Seq                int64           `json:"seq"`
	Key                roomarchive.Key `json:"key"`
	ContentSHA256      string          `json:"content_sha256"`
	SourceSchema       string          `json:"source_schema"`
	WorkspaceName      string          `json:"workspace_name,omitempty"`
	RepositoryID       string          `json:"repository_id,omitempty"`
	NodeName           string          `json:"node_name,omitempty"`
	EventID            string          `json:"event_id,omitempty"`
	LandingTxID        string          `json:"landing_tx_id,omitempty"`
	CandidateCommit    string          `json:"candidate_commit,omitempty"`
	WorkingCopyCommit  string          `json:"working_copy_commit,omitempty"`
	TreeID             string          `json:"tree_id,omitempty"`
	BookmarkName       string          `json:"bookmark_name,omitempty"`
	CardSHA256         string          `json:"card_sha256,omitempty"`
	GraveEntryID       string          `json:"grave_entry_id,omitempty"`
	OriginalFilename   string          `json:"original_filename,omitempty"`
	OriginalFileSHA256 string          `json:"original_file_sha256,omitempty"`
	OccurredAtUTC      string          `json:"occurred_at_utc"`
	PayloadText        string          `json:"payload_text"`
}

// ExportBackup writes a deterministic, self-verifying NDJSON backup stream of
// all committed records, epochs, and remote receipts. Every record's payload
// digest is re-verified before export; any corruption fails closed with
// roomarchive.ErrArchiveCorrupt.
func (s *Store) ExportBackup(ctx context.Context, w io.Writer) (BackupSummary, error) {
	if err := s.checkOpen(); err != nil {
		return BackupSummary{}, err
	}
	if w == nil {
		return BackupSummary{}, fmt.Errorf("%w: nil writer", roomarchive.ErrArchiveInvalid)
	}

	exportedAt := s.utcNow()
	writeLine := func(line backupLine) error {
		encoded, err := state.Encode(line)
		if err != nil {
			return err
		}
		_, err = w.Write(encoded)
		return err
	}

	if err := writeLine(backupLine{
		Type: "header",
		Header: &backupHeader{
			Schema:        BackupSchema,
			Backend:       s.backend,
			ExportedAtUTC: exportedAt,
		},
	}); err != nil {
		return BackupSummary{}, err
	}

	var digestLines []string
	var recordCount int64
	rows, err := s.db.QueryContext(ctx, `SELECT
		seq, kind, canonical_key, content_sha256, source_schema,
		workspace_name, repository_id, node_name, event_id,
		landing_tx_id, candidate_commit, working_copy_commit, tree_id,
		bookmark_name, card_sha256, grave_entry_id, original_filename,
		original_file_sha256, occurred_at_utc, payload_json
	FROM archive_records ORDER BY seq ASC`)
	if err != nil {
		return BackupSummary{}, fmt.Errorf("%w: query export records: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	for rows.Next() {
		var br backupRecord
		var kind string
		if err := rows.Scan(
			&br.Seq, &kind, &br.Key.CanonicalKey, &br.ContentSHA256, &br.SourceSchema,
			&br.WorkspaceName, &br.RepositoryID, &br.NodeName, &br.EventID,
			&br.LandingTxID, &br.CandidateCommit, &br.WorkingCopyCommit, &br.TreeID,
			&br.BookmarkName, &br.CardSHA256, &br.GraveEntryID, &br.OriginalFilename,
			&br.OriginalFileSHA256, &br.OccurredAtUTC, &br.PayloadText,
		); err != nil {
			_ = rows.Close()
			return BackupSummary{}, fmt.Errorf("%w: scan export record: %v", roomarchive.ErrArchiveUnavailable, err)
		}
		br.Key.Kind = roomarchive.Kind(kind)
		if state.Digest([]byte(br.PayloadText)) != br.ContentSHA256 {
			_ = rows.Close()
			return BackupSummary{}, roomarchive.ErrArchiveCorrupt
		}
		if err := writeLine(backupLine{Type: "record", Record: &br}); err != nil {
			_ = rows.Close()
			return BackupSummary{}, err
		}
		digestLines = append(digestLines, string(br.Key.Kind)+"|"+br.Key.CanonicalKey+"|"+br.ContentSHA256+"\n")
		recordCount++
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return BackupSummary{}, fmt.Errorf("%w: iterate export records: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	_ = rows.Close()

	var epochCount int64
	eRows, err := s.db.QueryContext(ctx, `SELECT epoch_id, seq_from, seq_to, record_count, root_sha256, sealed_at_utc, state, compacted_at_utc FROM archive_epochs ORDER BY seq_from ASC`)
	if err != nil {
		return BackupSummary{}, fmt.Errorf("%w: query export epochs: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	for eRows.Next() {
		var ep roomarchive.Epoch
		if err := eRows.Scan(&ep.EpochID, &ep.SeqFrom, &ep.SeqTo, &ep.RecordCount, &ep.RootSHA256, &ep.SealedAtUTC, &ep.State, &ep.CompactedAtUTC); err != nil {
			_ = eRows.Close()
			return BackupSummary{}, fmt.Errorf("%w: scan export epoch: %v", roomarchive.ErrArchiveUnavailable, err)
		}
		if err := writeLine(backupLine{Type: "epoch", Epoch: &ep}); err != nil {
			_ = eRows.Close()
			return BackupSummary{}, err
		}
		epochCount++
	}
	if err := eRows.Err(); err != nil {
		_ = eRows.Close()
		return BackupSummary{}, fmt.Errorf("%w: iterate export epochs: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	_ = eRows.Close()

	var receiptCount int64
	rRows, err := s.db.QueryContext(ctx, `SELECT epoch_id, seq_from, seq_to, record_count, root_sha256, remote_endpoint, remote_commit_ref, receipt_sha256, verified_at_utc FROM archive_remote_receipts ORDER BY epoch_id ASC`)
	if err != nil {
		return BackupSummary{}, fmt.Errorf("%w: query export receipts: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	for rRows.Next() {
		var rr roomarchive.RemoteReceipt
		if err := rRows.Scan(&rr.EpochID, &rr.SeqFrom, &rr.SeqTo, &rr.RecordCount, &rr.RootSHA256, &rr.RemoteEndpoint, &rr.RemoteCommitRef, &rr.ReceiptSHA256, &rr.VerifiedAtUTC); err != nil {
			_ = rRows.Close()
			return BackupSummary{}, fmt.Errorf("%w: scan export receipt: %v", roomarchive.ErrArchiveUnavailable, err)
		}
		if err := writeLine(backupLine{Type: "receipt", Receipt: &rr}); err != nil {
			_ = rRows.Close()
			return BackupSummary{}, err
		}
		receiptCount++
	}
	if err := rRows.Err(); err != nil {
		_ = rRows.Close()
		return BackupSummary{}, fmt.Errorf("%w: iterate export receipts: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	_ = rRows.Close()

	summary := BackupSummary{
		Schema:            BackupSchema,
		RecordCount:       recordCount,
		EpochCount:        epochCount,
		ReceiptCount:      receiptCount,
		ContentRootSHA256: computeBackupContentRoot(digestLines),
		ExportedAtUTC:     exportedAt,
	}
	if err := writeLine(backupLine{Type: "footer", Footer: &summary}); err != nil {
		return BackupSummary{}, err
	}
	return summary, nil
}

// RestoreBackup streams an NDJSON backup into dst idempotently, preserving exact
// payload bytes, running Store.Verify(ctx, ack) for every record, and proving
// exact agreement with the footer's record count and ContentRootSHA256.
func RestoreBackup(ctx context.Context, dst roomarchive.Store, r io.Reader) (RestoreSummary, error) {
	if dst == nil {
		return RestoreSummary{}, roomarchive.ErrArchiveUnavailable
	}
	if r == nil {
		return RestoreSummary{}, fmt.Errorf("%w: nil reader", roomarchive.ErrArchiveInvalid)
	}

	const maxLineBytes = roomarchive.MaxPayloadBytes + (256 << 10)
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), maxLineBytes)

	var (
		sawHeader   bool
		sawFooter   bool
		summary     RestoreSummary
		digestLines []string
		footer      BackupSummary
	)

	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return summary, err
		}
		rawLine := bytes.TrimSpace(scanner.Bytes())
		if len(rawLine) == 0 {
			continue
		}
		var line backupLine
		if err := json.Unmarshal(rawLine, &line); err != nil {
			return summary, fmt.Errorf("%w: malformed backup line: %v", roomarchive.ErrArchiveInvalid, err)
		}
		if sawFooter {
			return summary, fmt.Errorf("%w: trailing content after backup footer", roomarchive.ErrArchiveInvalid)
		}

		switch line.Type {
		case "header":
			if sawHeader || line.Header == nil || line.Header.Schema != BackupSchema {
				return summary, fmt.Errorf("%w: invalid or duplicate backup header", roomarchive.ErrArchiveInvalid)
			}
			sawHeader = true

		case "record":
			if !sawHeader || line.Record == nil {
				return summary, fmt.Errorf("%w: record before backup header", roomarchive.ErrArchiveInvalid)
			}
			br := line.Record
			payload := []byte(br.PayloadText)
			if state.Digest(payload) != br.ContentSHA256 {
				return summary, fmt.Errorf("%w: backup record digest mismatch for %s/%s", roomarchive.ErrArchiveCorrupt, br.Key.Kind, br.Key.CanonicalKey)
			}
			rec := roomarchive.Record{
				Key:                br.Key,
				ContentSHA256:      br.ContentSHA256,
				SourceSchema:       br.SourceSchema,
				WorkspaceName:      br.WorkspaceName,
				RepositoryID:       br.RepositoryID,
				NodeName:           br.NodeName,
				EventID:            br.EventID,
				LandingTxID:        br.LandingTxID,
				CandidateCommit:    br.CandidateCommit,
				WorkingCopyCommit:  br.WorkingCopyCommit,
				TreeID:             br.TreeID,
				BookmarkName:       br.BookmarkName,
				CardSHA256:         br.CardSHA256,
				GraveEntryID:       br.GraveEntryID,
				OriginalFilename:   br.OriginalFilename,
				OriginalFileSHA256: br.OriginalFileSHA256,
				OccurredAtUTC:      br.OccurredAtUTC,
				Payload:            payload,
			}
			ack, err := dst.Ingest(ctx, rec)
			if err != nil {
				return summary, err
			}
			if err := dst.Verify(ctx, ack); err != nil {
				return summary, err
			}
			if ack.AlreadyPresent {
				summary.RecordsExisting++
			} else {
				summary.RecordsIngested++
			}
			summary.RecordsVerified++
			digestLines = append(digestLines, string(br.Key.Kind)+"|"+br.Key.CanonicalKey+"|"+br.ContentSHA256+"\n")

		case "epoch":
			if !sawHeader || line.Epoch == nil {
				return summary, fmt.Errorf("%w: invalid epoch entry in backup", roomarchive.ErrArchiveInvalid)
			}

		case "receipt":
			if !sawHeader || line.Receipt == nil {
				return summary, fmt.Errorf("%w: invalid receipt entry in backup", roomarchive.ErrArchiveInvalid)
			}
			if err := roomarchive.ValidateRemoteReceipt(*line.Receipt); err != nil {
				return summary, err
			}

		case "footer":
			if !sawHeader || line.Footer == nil || line.Footer.Schema != BackupSchema {
				return summary, fmt.Errorf("%w: invalid backup footer", roomarchive.ErrArchiveInvalid)
			}
			footer = *line.Footer
			sawFooter = true

		default:
			return summary, fmt.Errorf("%w: unknown backup line type %q", roomarchive.ErrArchiveInvalid, line.Type)
		}
	}
	if err := scanner.Err(); err != nil {
		return summary, fmt.Errorf("%w: scan backup stream: %v", roomarchive.ErrArchiveInvalid, err)
	}
	if !sawHeader || !sawFooter {
		return summary, fmt.Errorf("%w: truncated backup stream", roomarchive.ErrArchiveCorrupt)
	}

	gotRoot := computeBackupContentRoot(digestLines)
	if int64(len(digestLines)) != footer.RecordCount || gotRoot != footer.ContentRootSHA256 {
		return summary, fmt.Errorf("%w: backup footer commitment mismatch (records=%d want=%d, root=%s want=%s)",
			roomarchive.ErrArchiveCorrupt, len(digestLines), footer.RecordCount, gotRoot, footer.ContentRootSHA256)
	}
	summary.ContentRootSHA256 = gotRoot
	return summary, nil
}

func computeBackupContentRoot(lines []string) string {
	sorted := append([]string(nil), lines...)
	sort.Strings(sorted)
	var buf bytes.Buffer
	for _, line := range sorted {
		buf.WriteString(line)
	}
	return state.Digest(buf.Bytes())
}
