package room

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
)

const ReportSchema = "bifrost.guard-rooms-report.v1"

var reportPoolName = regexp.MustCompile(`^pool-h-[0-9a-f]{8}$`)

// This projection never widens AdmitCard's lifecycle eligibility for closure.
func reportPoolCard(card Card, gate string) bool {
	return gate == "LIFECYCLE" && card.Lifecycle == "POOLED_ROOM" &&
		reportPoolName.MatchString(card.Workspace) &&
		card.Owner == "house" && card.ReleaseAuthority == "house" &&
		card.LifecycleBasis == "house room pool, class H" && len(card.Blockers) == 0
}

type Report struct {
	Schema          string      `json:"schema"`
	Authority       bool        `json:"authority"`
	OwnerGrouping   string      `json:"owner_grouping"`
	ClosureEvidence string      `json:"closure_evidence"`
	ObservedAt      time.Time   `json:"observed_at"`
	Observation     Rooms       `json:"observation"`
	Complete        bool        `json:"complete"`
	Holds           []string    `json:"holds"`
	Rooms           []ReportRow `json:"rooms"`
}

type ReportRow struct {
	Class              string            `json:"class,omitempty"`
	PoolState          string            `json:"pool_state,omitempty"`
	LeaseLabel         string            `json:"lease_label,omitempty"`
	Workspace          string            `json:"workspace"`
	OwnerBeing         *string           `json:"owner_being"`
	Attribution        string            `json:"attribution_status"`
	Lifecycle          *string           `json:"lifecycle"`
	Card               *state.Reference  `json:"card"`
	CardStatus         string            `json:"card_status"`
	CreatedAt          *time.Time        `json:"created_at_utc"`
	AgeSeconds         *int64            `json:"age_seconds"`
	SevenDayStatus     string            `json:"seven_day_status"`
	GuardLanded        GuardLandedReport `json:"guard_landed"`
	SecondLaneStatus   string            `json:"second_lane_status"`
	SecondLanes        []string          `json:"second_lanes"`
	Issues             []string          `json:"issues"`
	TransactionClosure *ReportClosure    `json:"transaction_closure,omitempty"`
	closed             bool
}

type ReportClosure struct {
	TransactionID          string          `json:"transaction_id"`
	State                  string          `json:"state"`
	CurrentMaterialization bool            `json:"current_materialization"`
	FailedGate             *string         `json:"failed_gate"`
	Decision               state.Reference `json:"decision"`
}

// ApplyReportClosure is called only after a complete fleet/annex/history join.
// It augments the governance wrapper, never rewrites the frozen observation.
func ApplyReportClosure(report *Report, workspace string, closure ReportClosure, landed GuardLandedReport) {
	for i := range report.Rooms {
		row := &report.Rooms[i]
		if row.Workspace != workspace {
			continue
		}
		row.TransactionClosure = &closure
		row.GuardLanded = landed
		row.closed = false
		for _, observed := range report.Observation.Rooms {
			if observed.Workspace == workspace && observed.Sparse != nil && *observed.Sparse == "EMPTY" && observed.Materialization == "BARE" {
				row.closed = closure.State == "CLOSED" && closure.CurrentMaterialization
			}
		}
	}
	finishSecondLanes(report.Rooms)
}

type GuardLandedReport struct {
	Status        string           `json:"status"`
	TransactionID *string          `json:"transaction_id"`
	Candidate     *string          `json:"candidate"`
	Intent        *state.Reference `json:"intent"`
	Terminal      *state.Reference `json:"terminal"`
	Reason        string           `json:"reason"`
}

type ReportProfile struct {
	Reader                                  jj.Reader
	Repository, Pool, CardRoot, ReceiptRoot string
	ClosureRoot                             string
	Policy                                  receipt.ValidationPolicy
}

type reportCardInspection struct {
	row           int
	root          *os.Root
	directory     string
	directoryInfo os.FileInfo
	name          string
	info          os.FileInfo
	digest        string
	poolRecords   []reportPoolRecord
}

type reportPoolRecord struct {
	name                string
	info                os.FileInfo
	digest              string
	raw                 []byte
	missing, unreadable bool
}

// ObserveReport uses only operation-pinned Reader queries and descriptor-rooted
// reads. In particular it never opens a writer, snapshots a working copy, or
// manufactures a receipt/annex when no exact standalone join exists. Train
// membership and integrated close accounting remain the W7b consumer's work.
func ObserveReport(ctx context.Context, p ReportProfile, releases []state.Reference, joins []ClosureJoin) (Report, error) {
	report := Report{Schema: ReportSchema, OwnerGrouping: ReportOwnerGroupingNone, ClosureEvidence: "NOT_PROVIDED", ObservedAt: time.Now().UTC(), Holds: []string{}, Rooms: []ReportRow{}}
	if p.Reader.Dir != p.Repository || !canonicalPath(p.Repository) || !canonicalPath(p.Pool) || p.CardRoot != filepath.Join(p.Pool, ".cards") || !canonicalPath(p.ReceiptRoot) || p.ClosureRoot != "" && !canonicalPath(p.ClosureRoot) || p.ClosureRoot != "" && len(joins) > 0 {
		return report, errors.New("rooms report profile binding unavailable")
	}
	closureKnown := false
	var closureErr error
	if p.ClosureRoot != "" {
		joins, closureKnown, closureErr = readReportClosureJoins(p.ClosureRoot)
		switch {
		case closureErr != nil:
			report.ClosureEvidence = "UNKNOWN"
			report.Holds = append(report.Holds, "HOLD_CLOSURE_HISTORY:"+closureErr.Error())
		case !closureKnown:
			report.ClosureEvidence = "UNOBSERVED_ROOT_ABSENT"
		default:
			report.ClosureEvidence = "VALIDATED_WHOLE_HISTORY"
		}
	} else if len(joins) > 0 {
		report.ClosureEvidence = "EXPLICIT_JOINS"
	}
	observation, err := ObserveRoomsWithEvidence(ctx, p.Reader, p.Repository, p.Pool, p.CardRoot, releases, joins)
	report.Observation = observation
	report.Holds = append(report.Holds, observation.Holds...)
	if err != nil {
		return report, err
	}
	report.ObservedAt = time.Now().UTC()
	rows, inspected := reportCardRows(observation, p.Pool, p.CardRoot, report.ObservedAt)
	defer closeReportCards(inspected)
	report.Rooms = rows
	snapshot, snapshotErr := receipt.ReadRootSnapshot(p.ReceiptRoot, 0)
	if snapshotErr != nil {
		report.Holds = append(report.Holds, "HOLD_RECEIPT_OBSERVATION:"+snapshotErr.Error())
	} else {
		policy := p.Policy
		policy.ReceiptRoot = p.ReceiptRoot
		transactions, indexErr := ReadStandaloneTransactions(snapshot, policy)
		for i, row := range observation.Rooms {
			if rows[i].CardStatus == "VALID" {
				if indexErr != nil {
					rows[i].GuardLanded = GuardLandedReport{Status: "UNKNOWN", Reason: "RECEIPT_SCAN_NOT_CLEAR_OR_NO_LOCAL_EVIDENCE"}
				} else {
					rows[i].GuardLanded = reportLandedWithTransactions(ctx, p, observation, row, transactions)
				}
			}
		}
		validation := receipt.ValidateSnapshot(snapshot, policy)
		if validation.PairState != receipt.PairClear && validation.PairState != receipt.PairNoLocalEvidence {
			report.Holds = append(report.Holds, "HOLD_RECEIPT_SCAN:"+string(validation.PairState))
		}
	}

	recheckReportCards(rows, inspected)
	after, afterErr := receipt.ReadRootSnapshot(p.ReceiptRoot, 0)
	if snapshotErr != nil || afterErr != nil || !reflect.DeepEqual(snapshot, after) {
		invalidateReportLanding(rows, "RECEIPT_WINDOW_CHANGED_OR_UNOBSERVABLE")
		report.Holds = append(report.Holds, "HOLD_RECEIPT_WINDOW")
	}
	op, opErr := p.Reader.CaptureOperation(ctx, p.Repository)
	stableOperation := opErr == nil && observation.Operation != nil && observation.FinalOperation != nil && op == *observation.Operation && op == *observation.FinalOperation
	if !stableOperation {
		invalidateReportLanding(rows, "OPERATION_CHANGED_OR_UNOBSERVABLE")
		report.Holds = append(report.Holds, "HOLD_REPORT_OPERATION_WINDOW")
	}
	if p.ClosureRoot != "" && closureErr == nil {
		finalJoins, finalKnown, finalErr := readReportClosureJoins(p.ClosureRoot)
		if finalErr != nil || finalKnown != closureKnown || !reflect.DeepEqual(joins, finalJoins) {
			report.ClosureEvidence = "UNKNOWN"
			report.Holds = append(report.Holds, "HOLD_CLOSURE_HISTORY_WINDOW")
			for i := range report.Observation.Rooms {
				observed := &report.Observation.Rooms[i]
				if observed.Readiness == "RECLAIMED" {
					observed.Readiness = "HELD"
					gate := "CLOSURE_HISTORY_WINDOW"
					observed.FailedGate = &gate
					observed.CloseID = nil
					observed.ClosureStatement = nil
					rows[i].closed = false
					rows[i].Issues = append(rows[i].Issues, "CLOSURE_HISTORY_WINDOW")
				}
			}
			report.Observation.Complete = false
		}
	}
	for _, row := range rows {
		if len(row.Issues) > 0 {
			report.Holds = append(report.Holds, "HOLD_REPORT_ROW:"+row.Workspace)
		}
	}
	finishSecondLanes(rows)
	report.Complete = report.Observation.Complete && len(report.Holds) == 0
	return report, nil
}

func reportCardRows(observation Rooms, pool, cards string, now time.Time) ([]ReportRow, []reportCardInspection) {
	rows := make([]ReportRow, len(observation.Rooms))
	for i, observed := range observation.Rooms {
		rows[i] = ReportRow{Workspace: observed.Workspace, Attribution: "unknown", CardStatus: "UNKNOWN", SevenDayStatus: "UNKNOWN", GuardLanded: GuardLandedReport{Status: "UNKNOWN", Reason: "NO_EXACT_STANDALONE_RECEIPT_OR_TRAIN_MEMBERSHIP_UNOBSERVED"}, SecondLaneStatus: "UNKNOWN", SecondLanes: []string{}, Issues: []string{}, closed: observed.Readiness == "RECLAIMED"}
	}
	cardRoot, cardRootInfo, err := state.OpenReadRoot(cards)
	if err != nil {
		for i := range rows {
			rows[i].Issues = append(rows[i].Issues, "CARD_ROOT_UNOBSERVABLE")
		}
		return rows, nil
	}
	inspected := []reportCardInspection{}
	for i, observed := range observation.Rooms {
		row := &rows[i]
		if !ValidName(observed.Workspace) || observed.Workspace == "default" || observed.Root == nil || *observed.Root != filepath.Join(pool, observed.Workspace) {
			row.Issues = append(row.Issues, "CARD_ROOM_BINDING_UNAVAILABLE")
			continue
		}
		name := observed.Workspace + ".json"
		raw, info, err := readBoundRegular(cardRoot, name, 1<<20)
		if err != nil {
			row.Issues = append(row.Issues, "IMMUTABLE_CARD_UNOBSERVABLE")
			continue
		}
		identity, err := fileIdentity(info)
		if err != nil || info.Mode().Perm() != 0444 || identity.UID != uint32(os.Geteuid()) || identity.Links != 1 {
			row.Issues = append(row.Issues, "IMMUTABLE_CARD_CUSTODY")
			continue
		}
		card, gate := AdmitCard(raw, observed.Workspace, *observed.Root)
		poolCard := reportPoolCard(card, gate)
		if gate != "" && gate != "BLOCKERS" && !(gate == "LIFECYCLE" && card.Lifecycle == "STANDING_LANE") && !poolCard {
			row.Issues = append(row.Issues, "CARD_"+gate)
			continue
		}
		if strings.TrimSpace(card.LifecycleBasis) == "" || len(card.LifecycleBasis) > 512 || strings.ContainsAny(card.LifecycleBasis, "\r\n\t") {
			row.Issues = append(row.Issues, "CARD_LIFECYCLE_BASIS")
			continue
		}
		created, err := utc(card.CreatedAt)
		if err != nil {
			row.Issues = append(row.Issues, "CARD_CREATED_AT_INVALID")
			continue
		}
		ref := state.Reference{Path: filepath.Join(cards, name), SHA256: state.Digest(raw)}
		row.Card = &ref
		row.CardStatus = "VALID"
		var poolRecords []reportPoolRecord
		if poolCard {
			row.Class = "POOL"
			row.PoolState, row.LeaseLabel, poolRecords = reportPoolCustody(cardRoot, observed.Workspace, *observed.Root, state.Digest(raw))
		}
		row.OwnerBeing = &card.Owner
		row.Lifecycle = &card.Lifecycle
		row.Attribution = "self_declared"
		row.CreatedAt = &created
		if created.After(now) {
			row.SevenDayStatus = "CLOCK_BEFORE_CREATION"
			row.Issues = append(row.Issues, "CLOCK_BEFORE_CREATION")
		} else {
			seconds := now.Unix() - created.Unix()
			row.AgeSeconds = &seconds
			row.SevenDayStatus = "UNDER_SEVEN_DAYS"
			if seconds >= 7*24*60*60 {
				row.SevenDayStatus = "SEVEN_DAYS_OR_MORE"
			}
		}
		inspected = append(inspected, reportCardInspection{row: i, root: cardRoot, directory: cards, directoryInfo: cardRootInfo, name: name, info: info, digest: ref.SHA256, poolRecords: poolRecords})
	}
	if len(inspected) == 0 {
		cardRoot.Close()
	}
	return rows, inspected
}

func reportPoolCustody(cards *os.Root, name, root, digest string) (string, string, []reportPoolRecord) {
	var sampled []reportPoolRecord
	bySuffix := map[string]reportPoolRecord{}
	for _, suffix := range []string{".retiring", ".returning", ".hold", ".retired", ".lease", ".pooled"} {
		record := reportPoolRecord{name: name + suffix}
		raw, info, err := readBoundRegular(cards, record.name, 4<<20)
		if os.IsNotExist(err) {
			record.missing = true
		} else if err != nil {
			record.unreadable = true
		} else {
			id, identityErr := fileIdentity(info)
			if identityErr != nil || info.Mode().Perm() != 0444 || id.UID != uint32(os.Geteuid()) || id.Links != 1 {
				record.unreadable = true
			} else {
				record.info, record.digest, record.raw = info, state.Digest(raw), raw
			}
		}
		sampled = append(sampled, record)
		bySuffix[suffix] = record
	}
	for _, record := range sampled {
		if record.unreadable {
			return "UNKNOWN", "", sampled
		}
	}
	for _, item := range []struct{ suffix, state string }{{".retiring", "RETIRING"}, {".returning", "RETURNING"}, {".hold", "HELD"}} {
		if !bySuffix[item.suffix].missing {
			return item.state, "", sampled
		}
	}
	if !bySuffix[".retired"].missing {
		return "INCONSISTENT", "", sampled
	}
	read := func(suffix, schema string) (map[string]any, error) {
		record := bySuffix[suffix]
		if record.missing {
			return nil, os.ErrNotExist
		}
		var v map[string]any
		if err := state.Decode(record.raw, &v); err != nil {
			return nil, err
		}
		if v["schema"] != schema || v["authority"] != false || v["pool_id"] != name || v["root"] != root || v["card_sha256"] != digest {
			return nil, errors.New("pool record binding")
		}
		return v, nil
	}
	lease, leaseErr := read(".lease", "bifrost.room-pool-lease.v1")
	_, freeErr := read(".pooled", "bifrost.room-pool-free.v1")
	if leaseErr == nil && os.IsNotExist(freeErr) {
		label, ok := lease["label"].(string)
		id, _ := lease["lease_id"].(string)
		if ok && len(label) > 0 && len(label) <= 128 && !strings.ContainsAny(label, "\x00\r\n\t") && state.Hex(id, 32) {
			return "LEASED", label, sampled
		}
	}
	if freeErr == nil && os.IsNotExist(leaseErr) {
		return "FREE", "", sampled
	}
	return "INCONSISTENT", "", sampled
}

func reportPoolWindow(cards *os.Root, records []reportPoolRecord) bool {
	for _, record := range records {
		if record.unreadable {
			return false
		}
		if record.missing {
			if _, err := cards.Lstat(record.name); !os.IsNotExist(err) {
				return false
			}
			continue
		}
		raw, info, err := readBoundRegular(cards, record.name, 4<<20)
		if err != nil || !sameMetadata(record.info, info) || state.Digest(raw) != record.digest {
			return false
		}
	}
	return true
}

func recheckReportCards(rows []ReportRow, inspections []reportCardInspection) {
	for _, inspected := range inspections {
		raw, info, err := readBoundRegular(inspected.root, inspected.name, 1<<20)
		current, currentInfo, directoryErr := state.OpenReadRoot(inspected.directory)
		if current != nil {
			current.Close()
		}
		if err == nil && directoryErr == nil && sameMetadata(info, inspected.info) && sameMetadata(currentInfo, inspected.directoryInfo) && state.Digest(raw) == inspected.digest {
			if !reportPoolWindow(inspected.root, inspected.poolRecords) {
				row := &rows[inspected.row]
				row.PoolState = "UNKNOWN"
				row.LeaseLabel = ""
				row.Issues = append(row.Issues, "POOL_CUSTODY_WINDOW_CHANGED_OR_UNOBSERVABLE")
			}
			continue
		}
		row := &rows[inspected.row]
		row.OwnerBeing = nil
		row.Lifecycle = nil
		row.Attribution = "unknown"
		row.Card = nil
		row.CardStatus = "UNKNOWN"
		row.Class = ""
		row.PoolState = ""
		row.LeaseLabel = ""
		row.CreatedAt = nil
		row.AgeSeconds = nil
		row.SevenDayStatus = "UNKNOWN"
		row.GuardLanded = GuardLandedReport{Status: "UNKNOWN", Reason: "CARD_WINDOW_CHANGED_OR_UNOBSERVABLE"}
		row.Issues = append(row.Issues, "CARD_WINDOW_CHANGED_OR_UNOBSERVABLE")
	}
}

func closeReportCards(inspections []reportCardInspection) {
	closed := map[*os.Root]bool{}
	for _, inspected := range inspections {
		if !closed[inspected.root] {
			inspected.root.Close()
			closed[inspected.root] = true
		}
	}
}

func reportLanded(ctx context.Context, p ReportProfile, observed Rooms, row RoomRow, snapshot receipt.RootSnapshot) GuardLandedReport {
	policy := p.Policy
	policy.ReceiptRoot = p.ReceiptRoot
	transactions, err := ReadStandaloneTransactions(snapshot, policy)
	if err != nil {
		return GuardLandedReport{Status: "UNKNOWN", Reason: "RECEIPT_SCAN_NOT_CLEAR_OR_NO_LOCAL_EVIDENCE"}
	}
	return reportLandedWithTransactions(ctx, p, observed, row, transactions)
}

func reportLandedWithTransactions(ctx context.Context, p ReportProfile, observed Rooms, row RoomRow, transactions StandaloneTransactions) GuardLandedReport {
	unknown := func(reason string) GuardLandedReport {
		return GuardLandedReport{Status: "UNKNOWN", Reason: reason}
	}
	if row.Error != nil || observed.Operation == nil || observed.FinalOperation == nil || *observed.Operation != *observed.FinalOperation || len(row.Parents) != 1 || !state.Hex(row.Target, 40) || !state.Hex(row.Parents[0], 40) || !ValidName(row.Workspace) {
		return unknown("STANDALONE_OPERATION_OR_TARGET_UNBOUND")
	}
	carrier, err := p.Reader.RoomBookmark(ctx, p.Repository, *observed.Operation, "candidate/"+row.Workspace)
	if err != nil || carrier != row.Parents[0] {
		return unknown("CARRIER_BOOKMARK_NOT_EXACT")
	}
	landed, err := transactions.Find(row.Workspace, row.Target, carrier)
	if err != nil {
		return unknown("NO_EXACT_STANDALONE_RECEIPT_OR_TRAIN_MEMBERSHIP_UNOBSERVED")
	}
	trunk, err := p.Reader.RoomBookmark(ctx, p.Repository, *observed.Operation, "trunk")
	if err != nil {
		return unknown("TRUNK_UNOBSERVABLE")
	}
	if _, err := p.Reader.RoomAncestry(ctx, p.Repository, *observed.Operation, trunk, carrier, 1024); err != nil {
		return unknown("LANDED_CANDIDATE_NOT_PROVEN_ON_CURRENT_TRUNK")
	}
	return GuardLandedReport{Status: "LANDED", TransactionID: &landed.TransactionID, Candidate: &landed.Candidate, Intent: &landed.Intent, Terminal: &landed.Terminal, Reason: "EXACT_STANDALONE_PAIR_AND_CURRENT_TRUNK_ANCESTRY"}
}

func invalidateReportLanding(rows []ReportRow, reason string) {
	for i := range rows {
		rows[i].GuardLanded = GuardLandedReport{Status: "UNKNOWN", Reason: reason}
	}
}

// ReportOwnerGroupingNone and SecondLaneNoOwners are the report's no-owners
// values: rooms are never grouped by a name on their card.
const (
	ReportOwnerGroupingNone = "none"
	SecondLaneNoOwners      = "NO_OWNERS"
)

// finishSecondLanes never groups rooms by owner: there are no owners, so no
// lane is anyone's second. A closed room keeps its closure status.
func finishSecondLanes(rows []ReportRow) {
	for i := range rows {
		row := &rows[i]
		row.SecondLanes = []string{}
		row.SecondLaneStatus = SecondLaneNoOwners
		if row.closed {
			row.SecondLaneStatus = "CLOSED_PER_RECORD"
		}
	}
}

// WriteReport quotes every data-bearing cell, so card/workspace content cannot
// manufacture a new terminal row. The machine interface is the Report JSON.
func WriteReport(w io.Writer, report Report) error {
	if _, err := fmt.Fprintln(w, "WORKSPACE\tCARD_LANE_OWNER (HISTORY ONLY; NO OWNERS)\tAGE_SECONDS\tSEVEN_DAY_STATUS\tGUARD_LANDED\tSECOND_LANES\tEVIDENCE\tCLASS\tPOOL_STATE\tLEASE_LABEL"); err != nil {
		return err
	}
	for _, row := range report.Rooms {
		owner, age := "UNKNOWN", "UNKNOWN"
		if row.OwnerBeing != nil {
			owner = *row.OwnerBeing
		}
		if row.AgeSeconds != nil {
			age = strconv.FormatInt(*row.AgeSeconds, 10)
		}
		evidence := row.GuardLanded.Reason
		if row.TransactionClosure != nil {
			evidence += ":CLOSURE=" + row.TransactionClosure.State
			if row.TransactionClosure.FailedGate != nil {
				evidence += ":GATE=" + *row.TransactionClosure.FailedGate
			}
		}
		if row.GuardLanded.TransactionID != nil {
			evidence += ":" + *row.GuardLanded.TransactionID
		}
		second := row.SecondLaneStatus
		if len(row.SecondLanes) > 0 {
			second += ":" + strings.Join(row.SecondLanes, ",")
		}
		if _, err := fmt.Fprintf(w, "%q\t%q\t%q\t%q\t%q\t%q\t%q\t%q\t%q\t%q\n", row.Workspace, owner, age, row.SevenDayStatus, row.GuardLanded.Status, second, evidence, row.Class, row.PoolState, row.LeaseLabel); err != nil {
			return err
		}
	}
	return nil
}
