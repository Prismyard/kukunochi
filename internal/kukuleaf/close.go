package kukuleaf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"time"

	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/registrar"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
	"github.com/prismyard/kukunochi/internal/state"
)

const maxRetirementBytes = 64 << 20

type retirementIntent struct {
	Schema                 string                  `json:"schema"`
	Name                   string                  `json:"name"`
	Repository             string                  `json:"repository"`
	SettingsSHA256         string                  `json:"settings_sha256"`
	Observer               string                  `json:"observer"`
	Before                 observation             `json:"before"`
	CreatedAt              string                  `json:"created_at"`
	ProcessAcknowledgments []processAcknowledgment `json:"process_acknowledgments,omitempty"`
}

type retirementHeadstone struct {
	Schema        string             `json:"schema"`
	State         string             `json:"state"`
	Intent        state.Reference    `json:"intent"`
	Retirement    retirementIntent   `json:"retirement"`
	Operation     string             `json:"operation"`
	Observer      processObservation `json:"observer"`
	FolderRemoved bool               `json:"folder_removed"`
	CandidateKept string             `json:"candidate_kept,omitempty"`
	RetiredAt     string             `json:"retired_at"`
}

func closeLeaf(ctx context.Context, bound *kukulocal.Binding, request Request, result Result, asJSON bool, streams guardruntime.Streams, generations *receipt.Store, generation *os.File) int {
	d := bound.Configuration.View()
	result.Registered = true
	held := func(code string, err error) int {
		result.State, result.Code, result.Message = "HELD", code, err.Error()
		result.Fix = "preserve the leaf and its retirement evidence; resolve the named condition before retrying this exact leaf"
		return writeResult(result, asJSON, streams)
	}
	release, creation, err := registrar.AcquireWithFile(ctx, filepath.Join(d.Roots.State, "registrar"), d.Roots.Repository, d.Roots.Workspaces)
	if err != nil {
		return held("LEAF_REGISTRAR_LOCK_REFUSED", err)
	}
	defer release()
	cards, err := state.OpenCardsWriter(filepath.Join(d.Roots.Workspaces, ".cards"), []string{d.Roots.Repository})
	if err != nil {
		return held("LEAF_CARD_STORE_REFUSED", err)
	}
	defer cards.Close()
	intentName, headstoneName := request.Name+".retiring", request.Name+".retired"
	requestedAcks, err := requestedAcknowledgments(request)
	if err != nil {
		return held("LEAF_PROCESS_ACK_REFUSED", err)
	}
	if raw, readErr := cards.Read(headstoneName, maxRetirementBytes); readErr == nil {
		var headstone retirementHeadstone
		if state.Decode(raw, &headstone) != nil || !validRetirementHeadstone(headstone) || headstone.State != "RETIRED" || !headstone.FolderRemoved || headstone.Retirement.Name != request.Name || headstone.Retirement.Repository != d.Roots.Repository || headstone.Retirement.Before.Root != result.Root || headstone.Retirement.Observer != observerScope {
			return held("LEAF_HEADSTONE_REFUSED", errors.New("existing retirement headstone is not this exact leaf"))
		}
		if request.cardPin != "" && (headstone.Retirement.SettingsSHA256 != bound.Configuration.Digest() || headstone.Retirement.Before.Card.SHA256 != request.cardPin) {
			return held("LEAF_MEMBERSHIP_HELD", errors.New("headstone differs from attached card"))
		}
		if err := cards.ConfirmDurable(headstoneName, raw); err != nil {
			return held("LEAF_HEADSTONE_UNCERTAIN", err)
		}
		if _, err := os.Lstat(result.Root); !errors.Is(err, os.ErrNotExist) {
			return held("LEAF_RETIRED_ROOT_PRESENT", errors.New("retired leaf name has a present or unreadable root; no file was removed"))
		}
		if err := finishEvidence(cards, headstone.Retirement, headstone.Intent); err != nil {
			return held("LEAF_RETIREMENT_CLEANUP_HELD", err)
		}
		result.State, result.Registered, result.Revision = "RETIRED", false, headstone.Retirement.Before.Target.Commit
		result.CloseReceipt = &state.Reference{Path: filepath.Join(cards.Path(), headstoneName), SHA256: state.Digest(raw)}
		return writeResult(result, asJSON, streams)
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return held("LEAF_HEADSTONE_REFUSED", readErr)
	}
	var intent retirementIntent
	intentRaw, err := cards.Read(intentName, maxRetirementBytes)
	resuming := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return held("LEAF_RETIREMENT_INTENT_REFUSED", err)
	}
	if resuming {
		if state.Decode(intentRaw, &intent) != nil || (intent.Schema != "kuku.leaf-retirement-intent.v1" && intent.Schema != "kuku.leaf-retirement-intent.v2") || intent.Name != request.Name || intent.Repository != d.Roots.Repository || intent.SettingsSHA256 != bound.Configuration.Digest() || intent.Observer != observerScope || intent.Before.Root != result.Root || !state.Hex(intent.Before.Target.Commit, 40) || !state.Hex(intent.Before.Primary, 40) || state.Digest(intent.Before.CardBytes) != intent.Before.Card.SHA256 || intent.Before.Card.Path != filepath.Join(cards.Path(), request.Name+".json") {
			return held("LEAF_RETIREMENT_INTENT_REFUSED", errors.New("retirement intent is not bound to this immutable profile, leaf and card"))
		}
		if request.cardPin != "" && (intent.Before.Card.SHA256 != request.cardPin || len(intent.ProcessAcknowledgments) > 0) {
			return held("LEAF_MEMBERSHIP_HELD", errors.New("intent differs from unacknowledged attached card"))
		}
		if len(requestedAcks) != 0 && !reflect.DeepEqual(requestedAcks, intent.ProcessAcknowledgments) {
			return held("LEAF_PROCESS_ACK_REFUSED", errors.New("a resumed retirement cannot change its durable process acknowledgment"))
		}
		if intent.Schema == "kuku.leaf-retirement-intent.v1" && len(intent.ProcessAcknowledgments) != 0 {
			return held("LEAF_PROCESS_ACK_REFUSED", errors.New("v1 intent cannot carry a v2 process acknowledgment"))
		}
	} else {
		if err := bound.Recheck(ctx); err != nil {
			return held("LEAF_ADMISSION_REFUSED", err)
		}
		before, err := observe(ctx, bound, request.Name)
		if err != nil {
			return held("LEAF_CLASSIFICATION_HELD", err)
		}
		if request.cardPin != "" && before.Card.SHA256 != request.cardPin {
			return held("LEAF_MEMBERSHIP_HELD", errors.New("attached card changed"))
		}
		fresh, err := observe(ctx, bound, request.Name)
		if err != nil || !reflect.DeepEqual(before, fresh) {
			return held("LEAF_REVALIDATION_HELD", errors.Join(err, errors.New("leaf classification changed before the retirement intent")))
		}
		processes, err := observeAcknowledgedProcesses(ctx, before.Root, requestedAcks)
		if err != nil {
			return held("LEAF_PROCESS_HELD", err)
		}
		if err := validateNewAcknowledgments(processes, requestedAcks); err != nil {
			return held("LEAF_PROCESS_ACK_REFUSED", err)
		}
		intent = retirementIntent{Schema: "kuku.leaf-retirement-intent.v2", Name: request.Name, Repository: d.Roots.Repository, SettingsSHA256: bound.Configuration.Digest(), Observer: observerScope, Before: before, CreatedAt: time.Now().UTC().Format(time.RFC3339Nano), ProcessAcknowledgments: requestedAcks}
		intentRaw, err = state.Encode(intent)
		if err != nil || len(intentRaw) > maxRetirementBytes {
			return held("LEAF_RETIREMENT_INTENT_REFUSED", errors.Join(err, errors.New("retirement intent exceeds its complete evidence bound")))
		}
		if err := cards.Publish(intentName, intentRaw); err != nil {
			return held("LEAF_RETIREMENT_INTENT_UNCERTAIN", err)
		}
	}
	intentRef := state.Reference{Path: filepath.Join(cards.Path(), intentName), SHA256: state.Digest(intentRaw)}
	result.CloseIntent, result.Card, result.Revision = &intentRef, &intent.Before.Card, intent.Before.Target.Commit
	if err := cards.ConfirmDurable(intentName, intentRaw); err != nil {
		return held("LEAF_RETIREMENT_INTENT_UNCERTAIN", err)
	}
	op, err := bound.Reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil {
		return held("LEAF_RETIREMENT_OBSERVATION_HELD", err)
	}
	rooms, err := bound.Reader.RegisteredRooms(ctx, d.Roots.Repository, op)
	if err != nil {
		return held("LEAF_RETIREMENT_OBSERVATION_HELD", err)
	}
	registered := false
	forgetBookmarks := intent.Before.Bookmarks
	for _, row := range rooms {
		if row.Name == request.Name {
			registered = true
			if row.Root == nil || *row.Root != intent.Before.Root || row.Target != intent.Before.Target.Commit {
				return held("LEAF_RETIREMENT_BINDING_CHANGED", errors.New("the intent's registered leaf target/root changed; nothing was forgotten"))
			}
		}
	}
	if registered {
		fresh, err := observe(ctx, bound, request.Name)
		if err != nil || !sameRetirementInput(intent.Before, fresh) {
			return held("LEAF_REVALIDATION_HELD", errors.Join(err, errors.New("the intent's leaf content or custody changed; no mutation was retried")))
		}
		if _, _, err := remainingPayload(fresh); err != nil {
			return held("LEAF_PHYSICAL_BOUNDARY_HELD", err)
		}
		forgetBookmarks = fresh.Bookmarks
		if err := bound.Recheck(ctx); err != nil {
			return held("LEAF_ADMISSION_REFUSED", err)
		}
		processes, err := observeAcknowledgedProcesses(ctx, intent.Before.Root, intent.ProcessAcknowledgments)
		if err != nil || len(processes.Leases) != 0 {
			return held("LEAF_PROCESS_HELD", errors.Join(err, fmt.Errorf("%s observed %d leases", observerScope, len(processes.Leases))))
		}
		if _, err := generations.HeldFile(); err != nil || cards.Recheck() != nil || ctx.Err() != nil {
			return held("LEAF_FINAL_BOUNDARY_HELD", errors.Join(err, ctx.Err(), errors.New("retirement lock or evidence binding changed")))
		}
		if err := mutate(ctx, bound, childFiles(generation, creation), "workspace", "forget", request.Name); err != nil {
			result.State = "UNKNOWN_AFTER_MUTATION_ATTEMPT"
			result.Code, result.Message, result.Fix = "LEAF_FORGET_UNCERTAIN", err.Error(), "retain the retirement intent and inspect the exact workspace registry; retry this leaf only to resume from observed state"
			return writeResult(result, asJSON, streams)
		}
	}
	result.Registered = false
	postOp, err := bound.Reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil {
		return held("LEAF_FORGET_POSTCHECK_HELD", err)
	}
	postRooms, err := bound.Reader.RegisteredRooms(ctx, d.Roots.Repository, postOp)
	if err != nil || !reflect.DeepEqual(withoutRoom(rooms, request.Name), postRooms) {
		return held("LEAF_FORGET_POSTCHECK_HELD", errors.Join(err, errors.New("workspace forget did not preserve every unrelated registered workspace")))
	}
	bookmarks, err := bookmarkCensus(ctx, bound, postOp)
	if err != nil {
		return held("LEAF_REFERENCE_POSTCHECK_HELD", err)
	}
	if registered && bookmarks != forgetBookmarks {
		return held("LEAF_REFERENCE_POSTCHECK_HELD", errors.New("workspace forget changed a bookmark; retirement retained without deleting any folder"))
	}
	if err := proveLanded(ctx, bound, postOp, intent.Before); err != nil {
		return held("LEAF_LANDING_PROOF_HELD", err)
	}

	processes, err := retireFolderAcknowledged(ctx, bound, intent.Before, intent.ProcessAcknowledgments)
	if err != nil {
		return held("LEAF_FOLDER_RETAINED", err)
	}
	finalOp, err := bound.Reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil {
		return held("LEAF_RETIREMENT_POSTCHECK_HELD", err)
	}
	finalRooms, err := bound.Reader.RegisteredRooms(ctx, d.Roots.Repository, finalOp)
	if err != nil || !reflect.DeepEqual(postRooms, finalRooms) {
		return held("LEAF_RETIREMENT_POSTCHECK_HELD", errors.Join(err, errors.New("unrelated workspace bindings changed during folder retirement")))
	}
	finalBookmarks, err := bookmarkCensus(ctx, bound, finalOp)
	if err != nil || finalBookmarks != bookmarks {
		return held("LEAF_RETIREMENT_POSTCHECK_HELD", errors.Join(err, errors.New("bookmark bindings changed during folder retirement")))
	}
	schema := "kuku.leaf-retirement.v2"
	if intent.Schema == "kuku.leaf-retirement-intent.v1" {
		schema = "kuku.leaf-retirement.v1"
		processes.Evidence = nil
		processes.Acknowledgments = nil
	}
	headstone := retirementHeadstone{Schema: schema, State: "RETIRED", Intent: intentRef, Retirement: intent, Operation: finalOp, Observer: processes, FolderRemoved: true, CandidateKept: intent.Before.OwnCandidate, RetiredAt: time.Now().UTC().Format(time.RFC3339Nano)}
	raw, err := state.Encode(headstone)
	if err != nil || len(raw) > maxRetirementBytes {
		return held("LEAF_HEADSTONE_UNWRITTEN", errors.Join(err, errors.New("headstone exceeds its complete evidence bound")))
	}
	if err := cards.Publish(headstoneName, raw); err != nil {
		return held("LEAF_HEADSTONE_UNCERTAIN", err)
	}
	result.CloseReceipt = &state.Reference{Path: filepath.Join(cards.Path(), headstoneName), SHA256: state.Digest(raw)}
	if err := finishEvidence(cards, intent, intentRef); err != nil {
		return held("LEAF_RETIREMENT_CLEANUP_HELD", err)
	}
	result.State = "RETIRED"
	return writeResult(result, asJSON, streams)
}

func validRetirementSchemas(headstone, intent string) bool {
	return headstone == "kuku.leaf-retirement.v1" && intent == "kuku.leaf-retirement-intent.v1" || headstone == "kuku.leaf-retirement.v2" && intent == "kuku.leaf-retirement-intent.v2"
}

func validRetirementHeadstone(h retirementHeadstone) bool {
	if !validRetirementSchemas(h.Schema, h.Retirement.Schema) || h.Observer.Scope != observerScope || len(h.Observer.Leases) != 0 {
		return false
	}
	if h.Schema == "kuku.leaf-retirement.v1" {
		return h.Observer.Complete && h.Observer.Evidence == nil && len(h.Observer.Acknowledgments) == 0 && len(h.Retirement.ProcessAcknowledgments) == 0
	}
	v := h.Observer.Evidence
	if v == nil || v.Complete != h.Observer.Complete || len(v.Leases) != 0 || len(v.Problems) != 0 || len(v.Processes) == 0 || len(v.BootID) != 36 || !reflect.DeepEqual(h.Observer.Acknowledgments, h.Retirement.ProcessAcknowledgments) {
		return false
	}
	acks := map[int]processAcknowledgment{}
	for _, a := range h.Observer.Acknowledgments {
		if a.PID < 1 || a.BootID != v.BootID || a.StartTicks == "" || acks[a.PID].PID != 0 {
			return false
		}
		acks[a.PID] = a
	}
	seen := map[int]bool{}
	unknown := false
	for _, p := range v.Processes {
		n, err := strconv.ParseUint(p.StartTicks, 10, 64)
		if p.PID < 1 || seen[p.PID] || err != nil || strconv.FormatUint(n, 10) != p.StartTicks {
			return false
		}
		seen[p.PID] = true
		switch p.State {
		case "VERIFIED_NON_HOLDER":
			if p.Uninspectable {
				return false
			}
		case "UNKNOWN":
			unknown = true
			if !p.Uninspectable || acks[p.PID].StartTicks != p.StartTicks {
				return false
			}
		default:
			return false
		}
	}
	return v.Complete != unknown
}

func mutate(ctx context.Context, bound *kukulocal.Binding, files []*os.File, args ...string) error {
	d := bound.Configuration.View()
	argv := append([]string{"--ignore-working-copy", "--config", "snapshot.auto-update-stale=false", "-R", d.Roots.Repository}, args...)
	result := helpers.RunProcess(ctx, helpers.ProcessSpec{Path: bound.Reader.Executable, Args: argv, Dir: d.Roots.Repository, Env: bound.Reader.Env, ExtraFiles: files})
	if result.Err != nil || result.Exit != 0 {
		return fmt.Errorf("leaf mutation outcome is uncertain (exit %d): %w", result.Exit, errors.Join(result.Err, errors.New(strconv.QuoteToASCII(string(result.Stderr)))))
	}
	return nil
}

func sameRetirementInput(a, b observation) bool {
	a.Operation, b.Operation = "", ""
	a.Bookmarks, b.Bookmarks = "", ""
	a.Rooms, b.Rooms = nil, nil
	a.Primary, b.Primary = "", ""
	return reflect.DeepEqual(a, b)
}

func withoutRoom(rows []jj.RegisteredRoom, name string) []jj.RegisteredRoom {
	result := []jj.RegisteredRoom{}
	for _, row := range rows {
		if row.Name != name {
			result = append(result, row)
		}
	}
	return result
}

func proveLanded(ctx context.Context, bound *kukulocal.Binding, op string, before observation) error {
	d := bound.Configuration.View()
	primary, err := selected(ctx, bound, op, "bookmarks(exact:"+strconv.Quote(d.Lines().Primary)+")", false)
	if err != nil {
		return err
	}
	if _, err := bound.Reader.RoomAncestry(ctx, d.Roots.Repository, op, primary, before.Primary, 1024); err != nil {
		return errors.New("selected protected line no longer descends from the intent's landed generation")
	}
	for _, parent := range before.Target.Parents {
		if _, err := bound.Reader.RoomAncestry(ctx, d.Roots.Repository, op, primary, parent, 1024); err != nil {
			return err
		}
	}
	if before.OwnCandidate != "" {
		if _, err := bound.Reader.RoomAncestry(ctx, d.Roots.Repository, op, primary, before.OwnCandidate, 1024); err != nil {
			return err
		}
	}
	candidateName := "candidate/" + filepath.Base(before.Root)
	candidate, err := selected(ctx, bound, op, "bookmarks(exact:"+strconv.Quote(candidateName)+")", true)
	if err != nil || candidate != before.OwnCandidate {
		return errors.Join(err, errors.New("the leaf candidate reference changed after the exact retirement intent"))
	}
	return nil
}

func finishEvidence(store *state.Store, intent retirementIntent, ref state.Reference) error {
	root, _, err := state.OpenReadRoot(store.Path())
	if err != nil {
		return err
	}
	defer root.Close()
	for _, file := range []struct {
		name string
		raw  []byte
	}{{intent.Name + ".json", intent.Before.CardBytes}, {intent.Before.CreationName, intent.Before.CreationBytes}} {
		if file.name == "" {
			continue
		}
		current, err := store.Read(file.name, maxRetirementBytes)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !bytes.Equal(current, file.raw) {
			return errors.Join(err, errors.New("retained card or creation receipt changed; cleanup refused"))
		}
		if err := root.Remove(file.name); err != nil {
			return err
		}
	}
	name := intent.Name + ".retiring"
	current, err := store.Read(name, maxRetirementBytes)
	if errors.Is(err, os.ErrNotExist) {
		return syncRoot(root)
	}
	if err != nil || state.Digest(current) != ref.SHA256 || filepath.Join(store.Path(), name) != ref.Path {
		return errors.Join(err, errors.New("retirement intent changed; cleanup refused"))
	}
	if err := syncRoot(root); err != nil {
		return err
	}
	if err := root.Remove(name); err != nil {
		return err
	}
	return syncRoot(root)
}

func syncRoot(root *os.Root) error {
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}

