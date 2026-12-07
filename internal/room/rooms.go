package room

import (
	"context"
	"errors"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/state"
	"os"
	"path/filepath"
	"slices"
	"time"
)

type RoomRow struct {
	Workspace        string           `json:"workspace"`
	Root             *string          `json:"root"`
	Target           string           `json:"target_commit"`
	Parents          []string         `json:"parents"`
	OwnerBeing       *string          `json:"owner_being"`
	LaneRef          *string          `json:"lane_ref"`
	Lifecycle        *string          `json:"lifecycle"`
	Card             *state.Reference `json:"card"`
	Materialization  string           `json:"materialization" enum:"FULL|BARE|CUSTOM|ROOT_ABSENT|UNKNOWN"`
	Sparse           *string          `json:"sparse" enum:"FULL|EMPTY|CUSTOM"`
	Readiness        string           `json:"readiness" enum:"RECLAIMED|CLOSE_READY|HELD|UNKNOWN"`
	FailedGate       *string          `json:"failed_gate"`
	CloseID          *string          `json:"close_id"`
	ClosureStatement *string          `json:"closure_statement"`
	From             time.Time        `json:"observed_from"`
	To               time.Time        `json:"observed_to"`
	InventorySHA256  *string          `json:"inventory_sha256"`
	Error            *string          `json:"error"`
}
type Rooms struct {
	Schema           string    `json:"schema"`
	Authority        bool      `json:"authority"`
	Operation        *string   `json:"operation"`
	FinalOperation   *string   `json:"final_operation"`
	Repository       string    `json:"repository_root"`
	SharedRepository *string   `json:"shared_repository"`
	GitDirectory     *string   `json:"git_directory"`
	From             time.Time `json:"observed_from"`
	To               time.Time `json:"observed_to"`
	Complete         bool      `json:"complete"`
	Holds            []string  `json:"holds"`
	Rooms            []RoomRow `json:"rooms" nullable:"true"`
}
type ClosureJoin struct {
	Decision state.Reference `json:"decision"`
	Intent   state.Reference `json:"intent"`
	Ledger   state.Reference `json:"ledger"`
}

func ReadClosureJoin(join ClosureJoin) (CloseRecord, error) {
	return readClosureJoin(join, true)
}
func readClosureJoin(join ClosureJoin, single bool) (CloseRecord, error) {
	raw, err := join.Decision.Read(ContractMaxBytes)
	if err != nil {
		return CloseRecord{}, err
	}
	record, err := ReadCloseRecord(raw)
	if err != nil {
		return record, err
	}
	intent, err := join.Intent.Read(ContractMaxBytes)
	if err != nil {
		return record, err
	}
	if record.PendingSHA256 == nil || *record.PendingSHA256 != join.Intent.SHA256 {
		return record, errors.New("close intent SHA join differs")
	}
	if single {
		_, err = JoinCloseEvidence(map[string][]byte{join.Intent.SHA256: intent}, [][]byte{raw}, nil)
	}
	if err != nil {
		return record, err
	}
	ledger, err := join.Ledger.Read(ContractMaxBytes)
	if err != nil {
		return record, err
	}
	row, err := ReadLedgerRecord(ledger)
	if err != nil {
		return record, err
	}
	if row.Schema != "bifrost.guard-room-ledger.v1" || row.Authority || row.Decision != join.Decision || row.Key != record.Key || row.Workspace != record.Workspace || row.TransactionID != record.TransactionID || row.State != record.State {
		return record, errors.New("closure ledger join differs")
	}
	return record, nil
}
func ReadRooms(raw []byte) (Rooms, error) {
	var result Rooms
	if len(raw) > 1<<20 {
		return result, errors.New("rooms envelope requires shards")
	}
	if err := state.Decode(raw, &result); err != nil {
		return result, err
	}
	if result.Schema != "bifrost.guard-rooms.v2" || result.Authority || result.To.Before(result.From) {
		return result, errors.New("rooms schema/window invalid")
	}
	for _, row := range result.Rooms {
		if !slices.Contains([]string{"FULL", "BARE", "CUSTOM", "ROOT_ABSENT", "UNKNOWN"}, row.Materialization) || !slices.Contains([]string{"RECLAIMED", "CLOSE_READY", "HELD", "UNKNOWN"}, row.Readiness) || row.To.Before(row.From) {
			return result, errors.New("rooms enum/window invalid")
		}
		if row.Sparse != nil && !slices.Contains([]string{"FULL", "EMPTY", "CUSTOM"}, *row.Sparse) {
			return result, errors.New("unknown sparse enum")
		}
		if row.Readiness == "RECLAIMED" && (row.CloseID == nil || row.ClosureStatement == nil || *row.ClosureStatement != "closed per record "+*row.CloseID) {
			return result, errors.New("RECLAIMED lacks declared closure join")
		}
	}
	return result, nil
}
func ObserveRooms(ctx context.Context, r jj.Reader, repo, pool, cards string, releases []state.Reference) (Rooms, error) {
	return ObserveRoomsWithEvidence(ctx, r, repo, pool, cards, releases, nil)
}
func ObserveRoomsWithEvidence(ctx context.Context, r jj.Reader, repo, pool, cards string, releases []state.Reference, joins []ClosureJoin) (result Rooms, returned error) {
	return observeRoomsWithEvidence(ctx, r, repo, pool, cards, releases, joins, nil)
}
func observeRoomsWithEvidence(ctx context.Context, r jj.Reader, repo, pool, cards string, releases []state.Reference, joins []ClosureJoin, afterPhysical func(string)) (result Rooms, returned error) {
	result = Rooms{Schema: "bifrost.guard-rooms.v2", Repository: repo, From: time.Now().UTC(), Holds: []string{}}
	defer func() { result.To = time.Now().UTC() }()
	if r.Dir != repo || !canonicalPath(repo) || !canonicalPath(pool) || cards != filepath.Join(pool, ".cards") {
		return result, errors.New("rooms profile binding unavailable")
	}
	control, _, err := state.OpenReadRoot(filepath.Join(repo, ".jj"))
	if err != nil {
		return result, err
	}
	info, err := control.Lstat("repo")
	if err != nil {
		control.Close()
		return result, err
	}
	shared := filepath.Join(repo, ".jj", "repo")
	if !info.IsDir() {
		raw, _, e := readBoundRegular(control, "repo", 4096)
		if e != nil {
			control.Close()
			return result, e
		}
		shared = resolveLocator(repo, raw)
	}
	control.Close()
	sharedRoot, _, err := state.OpenReadRoot(shared)
	if err != nil {
		return result, err
	}
	sharedRoot.Close()
	result.SharedRepository = &shared
	op, err := r.CaptureOperation(ctx, repo)
	if err != nil || !state.Hex(op, 128) {
		return result, errors.Join(err, errors.New("operation unavailable"))
	}
	result.Operation = &op
	raw, diag, err := r.QueryWithDiagnostics(ctx, repo, op, "git", "root")
	if err != nil || len(diag) > 0 || len(raw) < 2 || raw[len(raw)-1] != '\n' {
		return result, errors.Join(err, errors.New("anchor Git binding unavailable"))
	}
	git := string(raw[:len(raw)-1])
	gitRoot, _, err := state.OpenReadRoot(git)
	if err != nil {
		return result, err
	}
	gitRoot.Close()
	result.GitDirectory = &git
	registered, err := r.RegisteredRooms(ctx, repo, op)
	if err != nil {
		return result, err
	}
	result.Rooms = []RoomRow{}
	admitted := []CloseRecord{}
	allRecords := [][]byte{}
	allIntents := map[string][]byte{}
	historyInvalid := false
	for _, join := range joins {
		record, e := readClosureJoin(join, false)
		if e != nil {
			historyInvalid = true
			result.Holds = append(result.Holds, "HOLD_CLOSURE_JOIN:"+e.Error())
			continue
		}
		admitted = append(admitted, record)
		raw, e := join.Decision.Read(ContractMaxBytes)
		if e != nil {
			historyInvalid = true
			continue
		}
		allRecords = append(allRecords, raw)
		raw, e = join.Intent.Read(ContractMaxBytes)
		if e != nil {
			historyInvalid = true
			continue
		}
		allIntents[join.Intent.SHA256] = raw
	}
	if !historyInvalid {
		var e error
		admitted, e = JoinCloseEvidence(allIntents, allRecords, nil)
		if e != nil {
			historyInvalid = true
			result.Holds = append(result.Holds, "HOLD_CLOSURE_HISTORY:"+e.Error())
		}
	}
	if historyInvalid {
		admitted = nil
	}
	for _, item := range registered {
		row := RoomRow{Workspace: item.Name, Root: item.Root, Target: item.Target, Parents: item.Parents, Materialization: "UNKNOWN", Readiness: "UNKNOWN", From: time.Now().UTC()}
		gate := "OBSERVATION"
		row.FailedGate = &gate
		observe := func() (observationErr error) {
			if item.Root == nil {
				gate = "ROOT_UNKNOWN"
				return nil
			}
			root := *item.Root
			if !ValidName(item.Name) || root != filepath.Join(pool, item.Name) {
				gate = "OUT_OF_POOL"
				row.Readiness = "HELD"
				return nil
			}
			physical, _, e := physicalRoot(root)
			if errors.Is(e, os.ErrNotExist) {
				row.Materialization = "ROOT_ABSENT"
				gate = "ROOT_ABSENT"
				return nil
			}
			if e != nil {
				return e
			}
			physical.Close()
			inspection := &Standalone{}
			defer inspection.end()
			defer func() {
				if observationErr == nil {
					observationErr = inspection.recheckLeaves()
					if observationErr == nil {
						observationErr = inspection.recheckRoots()
					}
				}
			}()
			controlRoot, _, e := inspection.retain(filepath.Join(root, ".jj"))
			if e != nil {
				return e
			}
			if _, _, e = inspection.retainLeaf(controlRoot, "repo", 4096); e != nil {
				return e
			}
			wc, _, e := inspection.retain(filepath.Join(root, ".jj", "working_copy"))
			if e != nil {
				return e
			}
			for _, leaf := range []string{"checkout", "tree_state", "type"} {
				if _, _, e = inspection.retainLeaf(wc, leaf, 64<<20); e != nil {
					return e
				}
			}
			gitControl, _, e := inspection.retain(git)
			if e != nil {
				return e
			}
			if _, _, e = inspection.retainLeaf(gitControl, "config", 1<<20); e != nil {
				return e
			}
			ctl, _, e := state.OpenReadRoot(filepath.Join(root, ".jj"))
			if e != nil {
				return e
			}
			defer ctl.Close()
			locator, _, e := readBoundRegular(ctl, "repo", 4096)
			if e != nil {
				return e
			}
			if resolveLocator(root, locator) != shared {
				gate = "REPOSITORY_MISMATCH"
				row.Readiness = "HELD"
				return nil
			}

			for _, q := range []struct {
				args []string
				want string
			}{{[]string{"root"}, root}, {[]string{"git", "root"}, git}} {
				raw, d, e := r.QueryWithDiagnostics(ctx, root, op, q.args...)
				if e != nil {
					return e
				}
				if len(d) > 0 || string(raw) != q.want+"\n" {
					return errors.New("physical root/Git mismatch")
				}
			}
			current, e := r.RoomCurrent(ctx, root, op)
			if e != nil {
				return e
			}
			if current.Commit != item.Target || !slices.Equal(current.Workspaces, []string{item.Name}) {
				return errors.New("physical workspace identity mismatch")
			}
			working, e := r.RoomWorkingCopy(ctx, root, op)
			if e != nil {
				return e
			}
			sparse := "CUSTOM"
			row.Materialization = "CUSTOM"
			if len(working.Patterns) == 0 {
				sparse = "EMPTY"
				row.Materialization = "BARE"
			} else if slices.Equal(working.Patterns, []string{"."}) {
				sparse = "FULL"
				row.Materialization = "FULL"
			}
			row.Sparse = &sparse
			inventory, e := PhysicalInventory(root, 100000, 64<<20)
			if e != nil {
				return e
			}
			row.InventorySHA256 = &inventory
			if afterPhysical != nil {
				afterPhysical(root)
			}
			cardRaw, e := state.Read(cards, item.Name+".json", 1<<20)
			if e != nil {
				gate = "CARD"
				row.Readiness = "HELD"
				return nil
			}
			card, g := AdmitCard(cardRaw, item.Name, root)
			digest := state.Digest(cardRaw)
			row.Card = &state.Reference{Path: filepath.Join(cards, item.Name+".json"), SHA256: digest}
			if card.Owner != "" {
				row.OwnerBeing = &card.Owner
			}
			if card.Lifecycle != "" {
				row.Lifecycle = &card.Lifecycle
			}
			if g != "" {
				gate = g
				row.Readiness = "HELD"
				return nil
			}
			cardRoot, _, e := state.OpenReadRoot(cards)
			if e != nil {
				return e
			}
			retainedCards, _, e := inspection.retain(cards)
			if e != nil {
				return e
			}
			retainedCard, _, e := inspection.retainLeaf(retainedCards, item.Name+".json", 1<<20)
			if e != nil {
				return e
			}
			if state.Digest(retainedCard) != digest {
				return errors.New("creation card changed during report")
			}
			e = reconciliationClear(cardRoot, item.Name)
			cardRoot.Close()
			if e != nil {
				gate = "RECONCILIATION_HOLD"
				row.Readiness = "HELD"
				return nil
			}
			if sparse == "EMPTY" {
				if _, e := InspectPhysical(root, map[string]Tracked{}, true); e != nil {
					return e
				}
				matches := []CloseRecord{}
				for _, close := range admitted {
					if close.State == "CLOSED" && close.Workspace == item.Name && close.Request.Root == root && close.After != nil && close.After.Target != nil && close.After.Target.Commit == item.Target && close.After.Card != nil && close.After.Card.Reference.SHA256 == digest && close.After.Binding != nil && close.After.Binding.Repository == shared && close.After.Binding.GitDirectory == git && slices.Equal(close.After.Target.Parents, item.Parents) {
						matches = append(matches, close)
					}
				}
				if len(matches) == 1 {
					id := matches[0].ID
					statement := "closed per record " + id
					row.CloseID = &id
					row.ClosureStatement = &statement
					row.Readiness = "RECLAIMED"
					row.FailedGate = nil
					return nil
				}
				gate = "CLOSURE_RECEIPT_REQUIRED"
				if len(matches) > 1 {
					gate = "AMBIGUOUS_CLOSURE_JOIN"
				}
				row.Readiness = "HELD"
				return nil
			}
			matches := 0
			for _, ref := range releases {
				raw, e := ref.Read(1 << 20)
				if e != nil {
					result.Holds = append(result.Holds, "HOLD_RELEASE_READ:"+e.Error())
					continue
				}
				release, e := ParseRelease(raw, time.Now().UTC())
				if e != nil {
					continue
				}
				if _, e = release.Admit(item.Name, item.Target, digest, card); e == nil {
					matches++
				}
			}
			gate = "RELEASE"
			if matches == 1 {
				gate = "PROCESS_VISIBILITY"
			} else if matches > 1 {
				gate = "DUPLICATE_RELEASE"
			}
			row.Readiness = "HELD"
			return nil
		}
		if e := observe(); e != nil {
			message := e.Error()
			row.Error = &message
			row.Readiness = "UNKNOWN"
			row.CloseID = nil
			row.ClosureStatement = nil
			result.Holds = append(result.Holds, "HOLD_ROOM:"+row.Workspace+":"+message)
		}

		if row.InventorySHA256 != nil && row.Root != nil {
			end, err := PhysicalInventory(*row.Root, 100000, 64<<20)
			if err != nil || end != *row.InventorySHA256 {
				message := "physical inventory changed during room observation"
				if err != nil {
					message = err.Error()
				}
				row.Error = &message
				row.Readiness = "UNKNOWN"
				row.CloseID = nil
				row.ClosureStatement = nil
				result.Holds = append(result.Holds, "HOLD_ROOM_PHYSICAL_WINDOW:"+row.Workspace)
			}
		}
		row.To = time.Now().UTC()
		if row.Materialization == "UNKNOWN" || row.Readiness == "UNKNOWN" {
			result.Holds = append(result.Holds, "HOLD_ROOM_PARTIAL:"+row.Workspace)
		}
		result.Rooms = append(result.Rooms, row)
	}
	after, err := r.CaptureOperation(ctx, repo)
	if err == nil && state.Hex(after, 128) {
		result.FinalOperation = &after
		if after != op {
			result.Holds = append(result.Holds, "HOLD_OPERATION_CHANGED")
		}
	} else {
		result.Holds = append(result.Holds, "HOLD_FINAL_OPERATION_UNKNOWN")
	}
	result.Complete = len(result.Holds) == 0
	return result, err
}

