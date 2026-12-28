package roomarchive

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/jqjson"
	"github.com/prismyard/kukunochi/internal/state"
)

// ValidKind reports whether k is one of the 5 closed archive record kinds.
func ValidKind(k Kind) bool {
	switch k {
	case KindRetiredCard, KindGraveyardHeadstone, KindLandedTrainBookmark, KindBuriedBookmark, KindRoomEvent:
		return true
	default:
		return false
	}
}

// ClampBacklogLimit normalizes a Backlog limit into [1, MaxBacklogLimit].
func ClampBacklogLimit(limit int) int {
	if limit <= 0 {
		return DefaultBacklogLimit
	}
	if limit > MaxBacklogLimit {
		return MaxBacklogLimit
	}
	return limit
}

// ValidateKey checks that k names a closed Kind and a safe, bounded CanonicalKey.
func ValidateKey(k Key) error {
	if !ValidKind(k.Kind) {
		return fmt.Errorf("%w: unsupported kind %q", ErrArchiveInvalid, k.Kind)
	}
	if !safeString(k.CanonicalKey, 1, MaxCanonicalKeyLen) {
		return fmt.Errorf("%w: invalid canonical_key", ErrArchiveInvalid)
	}
	return nil
}

// NormalizeUTC validates an RFC3339/RFC3339Nano timestamp (or formats fallback
// when ts is empty and fallback is non-zero) and returns canonical UTC RFC3339Nano.
func NormalizeUTC(ts string, fallback time.Time) (string, error) {
	if ts == "" {
		if fallback.IsZero() {
			return "", fmt.Errorf("%w: missing occurred_at_utc", ErrArchiveInvalid)
		}
		return fallback.UTC().Format(time.RFC3339Nano), nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return "", fmt.Errorf("%w: invalid RFC3339 timestamp %q", ErrArchiveInvalid, ts)
	}
	return parsed.UTC().Format(time.RFC3339Nano), nil
}

// Canonicalize validates rec, enforces UTF-8 duplicate-free JSON and MaxPayloadBytes,
// populates or verifies ContentSHA256 == state.Digest(rec.Payload) directly over
// exact raw bytes (preserving original whitespace and trailing LF without re-encoding),
// and normalizes OccurredAtUTC.
func Canonicalize(rec Record, now time.Time) (Record, error) {
	if err := ValidateKey(rec.Key); err != nil {
		return Record{}, err
	}
	if !safeString(rec.SourceSchema, 1, MaxSourceSchemaLen) {
		return Record{}, fmt.Errorf("%w: invalid source_schema", ErrArchiveInvalid)
	}
	if len(rec.Payload) == 0 || len(rec.Payload) > MaxPayloadBytes {
		return Record{}, fmt.Errorf("%w: payload length %d outside 1..%d", ErrArchiveInvalid, len(rec.Payload), MaxPayloadBytes)
	}
	if !utf8.Valid(rec.Payload) {
		return Record{}, fmt.Errorf("%w: payload is not valid UTF-8", ErrArchiveInvalid)
	}
	if bytes.IndexByte(rec.Payload, 0) >= 0 {
		return Record{}, fmt.Errorf("%w: payload contains NUL byte", ErrArchiveInvalid)
	}
	if !json.Valid(rec.Payload) {
		return Record{}, fmt.Errorf("%w: payload is not valid JSON", ErrArchiveInvalid)
	}
	if _, err := jqjson.DecodeDuplicateFreeObject(rec.Payload); err != nil {
		return Record{}, fmt.Errorf("%w: payload must be a duplicate-free JSON object: %v", ErrArchiveInvalid, err)
	}

	raw := bytes.Clone(rec.Payload)
	digest := state.Digest(raw)
	if rec.ContentSHA256 == "" {
		rec.ContentSHA256 = digest
	} else if !state.Hex(rec.ContentSHA256, 64) || rec.ContentSHA256 != digest {
		return Record{}, fmt.Errorf("%w: content_sha256 does not match exact payload digest", ErrArchiveInvalid)
	}

	if err := validateOptionalHex(rec.CardSHA256, 64, 64, "card_sha256"); err != nil {
		return Record{}, err
	}
	if err := validateOptionalHex(rec.GraveEntryID, 64, 64, "grave_entry_id"); err != nil {
		return Record{}, err
	}
	if err := validateOptionalHex(rec.OriginalFileSHA256, 64, 64, "original_file_sha256"); err != nil {
		return Record{}, err
	}
	if err := validateOptionalHex(rec.CandidateCommit, 40, 128, "candidate_commit"); err != nil {
		return Record{}, err
	}
	if err := validateOptionalHex(rec.WorkingCopyCommit, 40, 128, "working_copy_commit"); err != nil {
		return Record{}, err
	}

	for name, val := range map[string]struct {
		v   string
		max int
	}{
		"workspace_name":    {rec.WorkspaceName, 256},
		"repository_id":     {rec.RepositoryID, 512},
		"node_name":         {rec.NodeName, 256},
		"event_id":          {rec.EventID, 256},
		"landing_tx_id":     {rec.LandingTxID, 256},
		"tree_id":           {rec.TreeID, 512},
		"bookmark_name":     {rec.BookmarkName, 512},
		"original_filename": {rec.OriginalFilename, 1024},
	} {
		if val.v != "" && !safeString(val.v, 1, val.max) {
			return Record{}, fmt.Errorf("%w: invalid %s", ErrArchiveInvalid, name)
		}
	}

	occurred, err := NormalizeUTC(rec.OccurredAtUTC, now)
	if err != nil {
		return Record{}, err
	}
	rec.OccurredAtUTC = occurred
	rec.Payload = raw
	return rec, nil
}

// ValidateAck validates an Ack before Verify or RecordPrune.
func ValidateAck(ack Ack) error {
	if err := ValidateKey(ack.Key); err != nil {
		return err
	}
	if !state.Hex(ack.ContentSHA256, 64) {
		return fmt.Errorf("%w: invalid ack content_sha256", ErrArchiveInvalid)
	}
	if ack.Sequence < 1 {
		return fmt.Errorf("%w: invalid ack sequence %d", ErrArchiveInvalid, ack.Sequence)
	}
	if _, err := NormalizeUTC(ack.CommittedAtUTC, time.Time{}); err != nil {
		return fmt.Errorf("%w: invalid ack committed_at_utc", ErrArchiveInvalid)
	}
	if !safeString(ack.Backend, 1, 64) {
		return fmt.Errorf("%w: invalid ack backend", ErrArchiveInvalid)
	}
	return nil
}

// ValidatePruneProof validates a PruneProof before recording it in the audit log.
func ValidatePruneProof(proof PruneProof) error {
	if err := ValidateAck(proof.Ack); err != nil {
		return err
	}
	if !safeString(proof.PrunedPath, 1, 1024) {
		return fmt.Errorf("%w: invalid pruned_path", ErrArchiveInvalid)
	}
	if !state.Hex(proof.PrunedFileSHA256, 64) {
		return fmt.Errorf("%w: invalid pruned_file_sha256", ErrArchiveInvalid)
	}
	if _, err := NormalizeUTC(proof.VerifiedAtUTC, time.Time{}); err != nil {
		return fmt.Errorf("%w: invalid verified_at_utc", ErrArchiveInvalid)
	}
	if _, err := NormalizeUTC(proof.PrunedAtUTC, time.Time{}); err != nil {
		return fmt.Errorf("%w: invalid pruned_at_utc", ErrArchiveInvalid)
	}
	return nil
}

// ComputeEpochRoot computes the deterministic SHA-256 commitment over ordered
// rows formatted as "<seq>|<kind>|<canonical_key>|<content_sha256>\n".
func ComputeEpochRoot(rows []EpochRow) (string, error) {
	if len(rows) == 0 {
		return "", fmt.Errorf("%w: epoch requires at least one row", ErrEpochInvalid)
	}
	var buf bytes.Buffer
	var prevSeq int64
	for _, row := range rows {
		if row.Seq < 1 || row.Seq <= prevSeq {
			return "", fmt.Errorf("%w: epoch rows must have strictly ascending positive sequence numbers", ErrEpochInvalid)
		}
		if err := ValidateKey(Key{Kind: row.Kind, CanonicalKey: row.CanonicalKey}); err != nil {
			return "", fmt.Errorf("%w: %v", ErrEpochInvalid, err)
		}
		if !state.Hex(row.ContentSHA256, 64) {
			return "", fmt.Errorf("%w: invalid row content_sha256", ErrEpochInvalid)
		}
		buf.WriteString(strconv.FormatInt(row.Seq, 10))
		buf.WriteByte('|')
		buf.WriteString(string(row.Kind))
		buf.WriteByte('|')
		buf.WriteString(row.CanonicalKey)
		buf.WriteByte('|')
		buf.WriteString(row.ContentSHA256)
		buf.WriteByte('\n')
		prevSeq = row.Seq
	}
	return state.Digest(buf.Bytes()), nil
}

// FormatEpochID builds the deterministic epoch identifier for bounds and root digest.
func FormatEpochID(seqFrom, seqTo int64, rootSHA256 string) string {
	prefix := rootSHA256
	if len(prefix) > 16 {
		prefix = prefix[:16]
	}
	return fmt.Sprintf("epoch-%d-%d-%s", seqFrom, seqTo, prefix)
}

func validateEpochMetadata(e Epoch) error {
	if e.SeqFrom < 1 || e.SeqTo < e.SeqFrom || e.RecordCount < 1 || e.RecordCount > e.SeqTo-e.SeqFrom+1 {
		return fmt.Errorf("%w: invalid epoch bounds [%d,%d] count=%d", ErrEpochInvalid, e.SeqFrom, e.SeqTo, e.RecordCount)
	}
	if !state.Hex(e.RootSHA256, 64) {
		return fmt.Errorf("%w: invalid epoch root_sha256", ErrEpochInvalid)
	}
	if e.EpochID != FormatEpochID(e.SeqFrom, e.SeqTo, e.RootSHA256) {
		return fmt.Errorf("%w: epoch_id mismatch", ErrEpochInvalid)
	}
	if _, err := NormalizeUTC(e.SealedAtUTC, time.Time{}); err != nil {
		return fmt.Errorf("%w: invalid sealed_at_utc", ErrEpochInvalid)
	}
	if e.State != EpochStateSealed && e.State != EpochStateCompacted {
		return fmt.Errorf("%w: invalid epoch state %q", ErrEpochInvalid, e.State)
	}
	if e.State == EpochStateCompacted {
		if _, err := NormalizeUTC(e.CompactedAtUTC, time.Time{}); err != nil {
			return fmt.Errorf("%w: invalid compacted_at_utc", ErrEpochInvalid)
		}
	}
	return nil
}

type remoteReceiptBody struct {
	EpochID         string `json:"epoch_id"`
	SeqFrom         int64  `json:"seq_from"`
	SeqTo           int64  `json:"seq_to"`
	RecordCount     int64  `json:"record_count"`
	RootSHA256      string `json:"root_sha256"`
	RemoteEndpoint  string `json:"remote_endpoint"`
	RemoteCommitRef string `json:"remote_commit_ref"`
	VerifiedAtUTC   string `json:"verified_at_utc"`
}

// ComputeRemoteReceiptDigest computes state.Digest over the canonical JSON
// encoding of receipt excluding ReceiptSHA256.
func ComputeRemoteReceiptDigest(r RemoteReceipt) (string, error) {
	body := remoteReceiptBody{
		EpochID:         r.EpochID,
		SeqFrom:         r.SeqFrom,
		SeqTo:           r.SeqTo,
		RecordCount:     r.RecordCount,
		RootSHA256:      r.RootSHA256,
		RemoteEndpoint:  r.RemoteEndpoint,
		RemoteCommitRef: r.RemoteCommitRef,
		VerifiedAtUTC:   r.VerifiedAtUTC,
	}
	encoded, err := state.Encode(body)
	if err != nil {
		return "", err
	}
	return state.Digest(encoded), nil
}

// SanitizeEndpoint validates a remote archive endpoint URL and ensures it
// carries no embedded userinfo, query parameters, fragments, or control characters.
func SanitizeEndpoint(raw string) (string, error) {
	if !safeString(raw, 1, 512) || strings.ContainsAny(raw, " \t\r\n") {
		return "", fmt.Errorf("%w: invalid remote endpoint", ErrArchiveInvalid)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("%w: remote endpoint must include scheme and host", ErrArchiveInvalid)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%w: remote endpoint must not embed credentials, query, or fragment", ErrArchiveInvalid)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "libsql", "https", "http":
	default:
		return "", fmt.Errorf("%w: unsupported remote endpoint scheme %q", ErrArchiveInvalid, u.Scheme)
	}
	clean := scheme + "://" + strings.ToLower(u.Host) + strings.TrimRight(u.EscapedPath(), "/")
	return clean, nil
}

// ValidateRemoteCustodyAcceptance verifies that a provider-attested durability
// acceptance carries a canonical sanitized remote endpoint, valid epoch ID and
// 64-hex digest, positive record count, non-empty durable commit reference, and
// a valid RFC3339/RFC3339Nano timestamp.
func ValidateRemoteCustodyAcceptance(a RemoteCustodyAcceptance) error {
	sanitized, err := SanitizeEndpoint(a.Endpoint)
	if err != nil || sanitized != a.Endpoint {
		return fmt.Errorf("%w: remote custody acceptance endpoint must be canonical and sanitized", ErrRemoteReceiptRequired)
	}
	if !safeString(a.EpochID, 1, 128) {
		return fmt.Errorf("%w: invalid remote custody acceptance epoch_id", ErrRemoteReceiptRequired)
	}
	if !state.Hex(a.EpochDigest, 64) {
		return fmt.Errorf("%w: invalid remote custody acceptance epoch_digest", ErrRemoteReceiptRequired)
	}
	if a.RecordCount < 1 {
		return fmt.Errorf("%w: invalid remote custody acceptance record_count %d", ErrRemoteReceiptRequired, a.RecordCount)
	}
	if !safeString(a.DurableCommitRef, 1, 256) || strings.TrimSpace(a.DurableCommitRef) != a.DurableCommitRef {
		return fmt.Errorf("%w: invalid remote custody acceptance durable_commit_ref", ErrRemoteReceiptRequired)
	}
	if _, err := NormalizeUTC(a.ConfirmedAtUTC, time.Time{}); err != nil {
		return fmt.Errorf("%w: invalid remote custody acceptance confirmed_at_utc", ErrRemoteReceiptRequired)
	}
	return nil
}

// ValidateRemoteReceipt verifies all structural bounds, endpoint hygiene, and
// ReceiptSHA256 self-commitment on r.
func ValidateRemoteReceipt(r RemoteReceipt) error {
	if r.SeqFrom < 1 || r.SeqTo < r.SeqFrom || r.RecordCount < 1 || r.RecordCount > r.SeqTo-r.SeqFrom+1 {
		return fmt.Errorf("%w: invalid receipt bounds", ErrEpochInvalid)
	}
	if !state.Hex(r.RootSHA256, 64) {
		return fmt.Errorf("%w: invalid receipt root_sha256", ErrEpochInvalid)
	}
	if r.EpochID != FormatEpochID(r.SeqFrom, r.SeqTo, r.RootSHA256) {
		return fmt.Errorf("%w: receipt epoch_id mismatch", ErrEpochInvalid)
	}
	sanitized, err := SanitizeEndpoint(r.RemoteEndpoint)
	if err != nil || sanitized != r.RemoteEndpoint {
		return fmt.Errorf("%w: remote_endpoint must be canonical and sanitized", ErrEpochInvalid)
	}
	if !safeString(r.RemoteCommitRef, 1, 256) || strings.TrimSpace(r.RemoteCommitRef) != r.RemoteCommitRef {
		return fmt.Errorf("%w: invalid remote_commit_ref", ErrEpochInvalid)
	}
	if _, err := NormalizeUTC(r.VerifiedAtUTC, time.Time{}); err != nil {
		return fmt.Errorf("%w: invalid verified_at_utc", ErrEpochInvalid)
	}
	if !state.Hex(r.ReceiptSHA256, 64) {
		return fmt.Errorf("%w: invalid receipt_sha256", ErrEpochInvalid)
	}
	want, err := ComputeRemoteReceiptDigest(r)
	if err != nil || want != r.ReceiptSHA256 {
		return fmt.Errorf("%w: receipt_sha256 mismatch", ErrEpochInvalid)
	}
	return nil
}

// RepositoryIdentityDigest returns a deterministic 64-hex digest identifying a
// canonical repository path or descriptor without embedding raw host paths.
func RepositoryIdentityDigest(canonicalRepo string) string {
	return state.Digest([]byte(canonicalRepo))
}

// RetiredCardKey builds "card:<workspace>:<card_sha256>".
func RetiredCardKey(workspace, cardSHA256 string) (Key, error) {
	if !safeSegment(workspace) || !state.Hex(cardSHA256, 64) {
		return Key{}, fmt.Errorf("%w: invalid retired card key inputs", ErrArchiveInvalid)
	}
	k := Key{Kind: KindRetiredCard, CanonicalKey: "card:" + workspace + ":" + cardSHA256}
	return k, ValidateKey(k)
}

// AllocatorCardKey builds "card:allocator:<workspace>:<generation_sha256>".
func AllocatorCardKey(workspace, generationSHA256 string) (Key, error) {
	if !safeSegment(workspace) || !state.Hex(generationSHA256, 64) {
		return Key{}, fmt.Errorf("%w: invalid allocator card key inputs", ErrArchiveInvalid)
	}
	k := Key{Kind: KindRetiredCard, CanonicalKey: "card:allocator:" + workspace + ":" + generationSHA256}
	return k, ValidateKey(k)
}

// CardHeadstoneKey builds "headstone:card:<workspace>:<final_operation>:<card_sha256_or_nocard>".
func CardHeadstoneKey(workspace, finalOperation, cardSHA256 string) (Key, error) {
	if !safeSegment(workspace) || !safeSegment(finalOperation) {
		return Key{}, fmt.Errorf("%w: invalid card headstone key inputs", ErrArchiveInvalid)
	}
	cardPart := "nocard"
	if cardSHA256 != "" {
		if !state.Hex(cardSHA256, 64) {
			return Key{}, fmt.Errorf("%w: invalid card_sha256", ErrArchiveInvalid)
		}
		cardPart = cardSHA256
	}
	k := Key{Kind: KindGraveyardHeadstone, CanonicalKey: "headstone:card:" + workspace + ":" + finalOperation + ":" + cardPart}
	return k, ValidateKey(k)
}

// LeafHeadstoneKey builds "headstone:leaf:<workspace>:<operation>".
func LeafHeadstoneKey(workspace, operation string) (Key, error) {
	if !safeSegment(workspace) || !safeSegment(operation) {
		return Key{}, fmt.Errorf("%w: invalid leaf headstone key inputs", ErrArchiveInvalid)
	}
	k := Key{Kind: KindGraveyardHeadstone, CanonicalKey: "headstone:leaf:" + workspace + ":" + operation}
	return k, ValidateKey(k)
}

// GraveBuriedKey builds "headstone:grave:<entry_id>:buried".
func GraveBuriedKey(entryID string) (Key, error) {
	if !state.Hex(entryID, 64) {
		return Key{}, fmt.Errorf("%w: invalid grave entry_id", ErrArchiveInvalid)
	}
	k := Key{Kind: KindGraveyardHeadstone, CanonicalKey: "headstone:grave:" + entryID + ":buried"}
	return k, ValidateKey(k)
}

// GravePurgedKey builds "headstone:grave:<entry_id>:purged".
func GravePurgedKey(entryID string) (Key, error) {
	if !state.Hex(entryID, 64) {
		return Key{}, fmt.Errorf("%w: invalid grave entry_id", ErrArchiveInvalid)
	}
	k := Key{Kind: KindGraveyardHeadstone, CanonicalKey: "headstone:grave:" + entryID + ":purged"}
	return k, ValidateKey(k)
}

// LandedTrainBookmarkKey builds "bookmark:landed:<bookmark_name>:<target_commit>:<landing_tx_id>".
func LandedTrainBookmarkKey(bookmarkName, targetCommit, landingTxID string) (Key, error) {
	if !safeSegment(bookmarkName) || !validHexRange(targetCommit, 40, 128) || !safeSegment(landingTxID) {
		return Key{}, fmt.Errorf("%w: invalid landed bookmark key inputs", ErrArchiveInvalid)
	}
	k := Key{Kind: KindLandedTrainBookmark, CanonicalKey: "bookmark:landed:" + bookmarkName + ":" + targetCommit + ":" + landingTxID}
	return k, ValidateKey(k)
}

// BuriedBookmarkKey builds "bookmark:buried:<bookmark_name>:<target_commit>".
func BuriedBookmarkKey(bookmarkName, targetCommit string) (Key, error) {
	if !safeSegment(bookmarkName) || !validHexRange(targetCommit, 40, 128) {
		return Key{}, fmt.Errorf("%w: invalid buried bookmark key inputs", ErrArchiveInvalid)
	}
	k := Key{Kind: KindBuriedBookmark, CanonicalKey: "bookmark:buried:" + bookmarkName + ":" + targetCommit}
	return k, ValidateKey(k)
}

// RoomEventKey builds "event:<event_type>:<event_id>".
func RoomEventKey(eventType, eventID string) (Key, error) {
	if !safeSegment(eventType) || !safeString(eventID, 1, 200) || strings.ContainsAny(eventID, " \t\r\n") {
		return Key{}, fmt.Errorf("%w: invalid room event key inputs", ErrArchiveInvalid)
	}
	k := Key{Kind: KindRoomEvent, CanonicalKey: "event:" + eventType + ":" + eventID}
	return k, ValidateKey(k)
}

// ReturnLedgerEventKey builds the collision-free canonical key for a pool return
// ledger event binding repository identity, pool ID, full 32-hex lease ID, and
// 64-hex terminal ledger digest (never a 12-char truncated filename).
func ReturnLedgerEventKey(repoIdentity, poolID, leaseID, ledgerSHA256 string) (Key, error) {
	if !safeSegment(repoIdentity) {
		return Key{}, fmt.Errorf("%w: invalid repository identity for return ledger event key", ErrArchiveInvalid)
	}
	if !safeSegment(poolID) {
		return Key{}, fmt.Errorf("%w: invalid pool_id for return ledger event key", ErrArchiveInvalid)
	}
	if !state.Hex(leaseID, 32) {
		return Key{}, fmt.Errorf("%w: lease_id must be full 32-char lowercase hex", ErrArchiveInvalid)
	}
	if !state.Hex(ledgerSHA256, 64) {
		return Key{}, fmt.Errorf("%w: terminal ledger digest must be 64-char lowercase hex", ErrArchiveInvalid)
	}
	k := Key{
		Kind:         KindRoomEvent,
		CanonicalKey: "event:return_ledger:" + repoIdentity + ":" + poolID + ":" + leaseID + ":" + ledgerSHA256,
	}
	return k, ValidateKey(k)
}

func safeString(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen || !utf8.ValidString(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func safeSegment(s string) bool {
	if !safeString(s, 1, 128) {
		return false
	}
	return !strings.ContainsAny(s, ": \t\r\n")
}

func validHexRange(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen {
		return false
	}
	return state.Hex(s, len(s))
}

func validateOptionalHex(s string, minLen, maxLen int, field string) error {
	if s == "" {
		return nil
	}
	if !validHexRange(s, minLen, maxLen) {
		return fmt.Errorf("%w: invalid %s", ErrArchiveInvalid, field)
	}
	return nil
}
