package room

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/prismyard/kukunochi/internal/state"
	"os"
	"reflect"
	"slices"
)

func (e Engine) decisionRef(record CloseRecord, raw []byte) state.Reference {
	return state.Reference{Path: e.State.Path() + "/room-close-" + record.Key + "-" + record.ID + ".json", SHA256: state.Digest(raw)}
}
func (e Engine) finish(record CloseRecord, cause error) (CloseRecord, error) {
	record.DecidedAt = e.now()
	if e.State == nil {
		return record, errors.Join(cause, errors.New("external record store unavailable"))
	}
	// Every emitted outcome joins an immutable intent, including early HELD.
	// Null before is an unestablished observation, never a fabricated one.
	var intentErr error
	if record.PendingSHA256 == nil {
		pending := Pending{Schema: PendingSchema, AttemptID: record.AttemptID, DecisionID: record.ID, Key: record.Key, TransactionID: record.TransactionID, Workspace: record.Workspace, Root: record.Request.Root, Repository: record.Request.Repository, Release: record.Release, Before: record.Before, At: record.StartedAt}
		raw, err := state.Encode(pending)
		if err != nil {
			return record, errors.Join(cause, err)
		}
		intentErr = e.State.Publish("room-pending-"+record.Key+"-"+record.AttemptID+".json", raw)
		publication := publicationStatus(intentErr)
		record.PendingPublication = &publication
		if publication.Published {
			sha := state.Digest(raw)
			record.PendingSHA256 = &sha
		}
	}
	raw, err := state.Encode(record)
	if err != nil {
		return record, errors.Join(cause, err)
	}
	name := "room-close-" + record.Key + "-" + record.ID + ".json"
	var decisionErr error
	if record.PendingSHA256 == nil {
		decisionErr = errors.Join(intentErr, errors.New("outcome not published without an immutable intent join"))
	} else {
		decisionErr = e.State.Publish(name, raw)
	}
	status := publicationStatus(decisionErr)
	var decision *state.Reference
	if status.Published {
		ref := e.decisionRef(record, raw)
		decision = &ref
	}
	var ledgerErr error
	var ledgerStatus *PublicationStatus
	if decisionErr == nil {
		ledgerErr = e.ledger(record, raw, false)
		status := publicationStatus(ledgerErr)
		ledgerStatus = &status
	}
	attempt := AttemptRecord{Schema: "bifrost.guard-attempt.v2", ID: record.AttemptID, CloseID: record.ID, Workspace: record.Workspace, TransactionID: nil, IntentSHA256: record.PendingSHA256, Verb: "close-room", Outcome: record.State, Decision: decision, DecisionPublication: status, LedgerPublication: ledgerStatus, Writer: record.Writer, StartedAt: record.StartedAt, FinishedAt: record.DecidedAt}
	attemptRaw, err := state.Encode(attempt)
	if err == nil {
		err = e.State.Publish("room-attempt-"+record.AttemptID+".json", attemptRaw)
	}
	return record, errors.Join(cause, intentErr, decisionErr, ledgerErr, err)
}

// RecordStore's contract preserves no-replace publication uncertainty. Generic
// errors are pre-link failures; linked errors must carry PublicationError.
func publicationStatus(err error) PublicationStatus {
	if err == nil {
		return PublicationStatus{Published: true, Durable: true}
	}
	message := err.Error()
	var linked *state.PublicationError
	published := errors.As(err, &linked) && linked.Published
	return PublicationStatus{Published: published, Error: &message}
}

type roomLedger struct {
	Schema        string          `json:"schema"`
	Authority     bool            `json:"authority"`
	Decision      state.Reference `json:"decision"`
	Key           string          `json:"transaction_room_key"`
	TransactionID string          `json:"transaction_id"`
	Workspace     string          `json:"workspace"`
	State         string          `json:"state" enum:"CLOSED|HELD|UNKNOWN_AFTER_MUTATION_ATTEMPT"`
}

func (e Engine) ledger(record CloseRecord, raw []byte, repair bool) error {
	row := roomLedger{Schema: "bifrost.guard-room-ledger.v1", Decision: e.decisionRef(record, raw), Key: record.Key, TransactionID: record.TransactionID, Workspace: record.Workspace, State: record.State}
	expected, err := state.Encode(row)
	if err != nil {
		return err
	}
	name := "room-ledger-" + record.ID + ".json"
	if repair {
		existing, re := e.State.Read(name, 1<<20)
		if re == nil {
			if !bytes.Equal(existing, expected) {
				return errors.New("retained ledger differs from exact decision")
			}
			return e.State.PublishContent(name, expected)
		}
		if !errors.Is(re, os.ErrNotExist) {
			return re
		}
	}
	if err = e.State.Publish(name, expected); err != nil {
		return fmt.Errorf("decision retained; ledger gap: %w", err)
	}
	return nil
}
func (e Engine) history(r Request, key string) (*CloseRecord, *state.Reference, error) {
	names, err := e.State.List("room-close-" + key + "-")
	if err != nil {
		return nil, nil, err
	}
	terminals := map[string]CloseRecord{}
	var closed *CloseRecord
	var unknown *state.Reference
	for _, name := range names {
		raw, err := e.State.Read(name, 1<<20)
		if err != nil {
			return nil, nil, err
		}
		var record CloseRecord
		if err = state.Decode(raw, &record); err != nil {
			return nil, nil, err
		}
		canonical, _ := state.Encode(record)
		if !bytes.Equal(canonical, raw) || record.Schema != CloseSchema || record.Authority || !state.Hex(record.ID, 32) || !state.Hex(record.AttemptID, 32) || record.Key != key || record.TransactionID != r.TransactionID || record.Workspace != r.Workspace || name != "room-close-"+key+"-"+record.ID+".json" || record.DecidedAt.Before(record.StartedAt) {
			return nil, nil, errors.New("retained decision binding/shape invalid")
		}
		binding := RequestBinding{Workspace: r.Workspace, Root: r.Root, Repository: r.Repository, GitDirectory: r.GitDirectory, TransactionID: r.TransactionID, Role: r.Role}
		if record.Request.Workspace != record.Workspace || record.Request.TransactionID != record.TransactionID || record.Request.Role != record.Role {
			return nil, nil, errors.New("retained internal request binding invalid")
		}
		matches := record.Request == binding && reflect.DeepEqual(record.Accounting, r.Accounting)
		failed := ""
		if record.FailedGate != nil {
			failed = *record.FailedGate
		}
		if !reflect.DeepEqual(record.Preconditions, conditions(failed)) || (record.State != "CLOSED" && !slices.Contains(gateOrder, failed)) {
			return nil, nil, errors.New("retained ordered gates invalid")
		}
		if _, exists := terminals[record.AttemptID]; exists {
			return nil, nil, errors.New("duplicate decision for attempt")
		}
		terminals[record.AttemptID] = record
		switch record.State {
		case "CLOSED":
			if !matches {
				return nil, nil, errors.New("retained CLOSED request binding differs")
			}
			if closed != nil || record.FailedGate != nil || record.After == nil || record.Before == nil || record.Revalidated == nil || record.MutationAttempted == nil || !validWriter(record.Writer) || (record.Action != "SPARSE_CLEARED" && record.Action != "ALREADY_EMPTY") {
				return nil, nil, errors.New("duplicate or invalid CLOSED record")
			}
			if record.PendingSHA256 == nil || !state.Hex(*record.PendingSHA256, 64) || record.PendingPublication == nil || !record.PendingPublication.Published || !record.PendingPublication.Durable || record.PendingPublication.Error != nil || *record.MutationAttempted != (record.Action == "SPARSE_CLEARED") || record.After.Patterns == nil || len(*record.After.Patterns) != 0 || record.After.Physical == nil || record.After.Physical.Kind != "ONLY_JJ" || !sameStable(record.Before, record.Revalidated, true) || !sameStable(record.Before, record.After, false) {
				return nil, nil, errors.New("CLOSED retained postcheck/pending evidence invalid")
			}
			want := conditions("")
			expected, _ := state.Encode(struct {
				Rows []GateResult `json:"rows"`
			}{want})
			actual, _ := state.Encode(struct {
				Rows []GateResult `json:"rows"`
			}{record.Preconditions})
			if !bytes.Equal(expected, actual) {
				return nil, nil, errors.New("CLOSED gates incomplete")
			}
			copy := record
			closed = &copy
		case "UNKNOWN_AFTER_MUTATION_ATTEMPT":
			ref := e.decisionRef(record, raw)
			unknown = &ref
		case "HELD":
			if record.MutationAttempted == nil || *record.MutationAttempted || record.FailedGate == nil || record.Action != "NONE" {
				return nil, nil, errors.New("HELD decision may not hide mutation")
			}
		default:
			return nil, nil, errors.New("unknown closure state")
		}
	}
	pendingNames, err := e.State.List("room-pending-" + key + "-")
	if err != nil {
		return nil, nil, err
	}
	for _, name := range pendingNames {
		raw, err := e.State.Read(name, 1<<20)
		if err != nil {
			return nil, nil, err
		}
		var pending Pending
		if err = state.Decode(raw, &pending); err != nil {
			return nil, nil, err
		}
		canonical, _ := state.Encode(pending)
		terminal, exists := terminals[pending.AttemptID]
		refusal := exists && terminal.State == "HELD" && terminal.Action == "NONE" && terminal.MutationAttempted != nil && !*terminal.MutationAttempted && terminal.Before == nil && terminal.Revalidated == nil && terminal.After == nil && terminal.FailedGate != nil && *terminal.FailedGate == "ARGUMENT" && terminal.ID == pending.DecisionID && terminal.PendingSHA256 != nil && *terminal.PendingSHA256 == state.Digest(raw) && terminal.Release == pending.Release
		if !bytes.Equal(canonical, raw) || pending.Schema != PendingSchema || pending.Authority || pending.Key != key || pending.TransactionID != r.TransactionID || pending.Workspace != r.Workspace || ((!canonicalPath(pending.Root) || !canonicalPath(pending.Repository)) && !refusal) || !state.Hex(pending.AttemptID, 32) || !state.Hex(pending.DecisionID, 32) || name != "room-pending-"+key+"-"+pending.AttemptID+".json" {
			return nil, nil, errors.New("pending evidence binding invalid")
		}
		if exists && (terminal.Request.Root != pending.Root || terminal.Request.Repository != pending.Repository) {
			return nil, nil, errors.New("pending/terminal internal binding differs")
		}
		if (!exists || terminal.State != "HELD") && pending.Before != nil && (pending.Before.Workspace == nil || *pending.Before.Workspace != pending.Workspace || pending.Before.Root == nil || *pending.Before.Root != pending.Root || pending.Before.Binding == nil || pending.Before.Binding.Repository != pending.Repository) {
			return nil, nil, errors.New("pending observation binding invalid")
		}
		digest := state.Digest(raw)
		if !exists || terminal.ID != pending.DecisionID || terminal.PendingSHA256 == nil || *terminal.PendingSHA256 != digest {
			ref := state.Reference{Path: e.State.Path() + "/" + name, SHA256: digest}
			unknown = &ref
		}
	}
	if closed != nil && unknown != nil {
		return nil, nil, errors.New("CLOSED coexists with unresolved mutation evidence")
	}
	return closed, unknown, nil
}
