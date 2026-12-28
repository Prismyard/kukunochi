package registrar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/room"
	"github.com/prismyard/kukunochi/internal/roompool"
	"github.com/prismyard/kukunochi/internal/state"
)

type ReturnRequest struct {
	Workspace string
	LeaseID   string
}

// Return borrows custody in generation -> registrar order. The caller retains
// both release functions; no helper can recursively acquire or release them.
type ReturnGeneration interface {
	Recheck() error
	File() *os.File
	BoundToRoot(string) bool
}

type ReturnCapabilities struct {
	Generation ReturnGeneration
	Registrar  *HeldLease
	Processes  func(context.Context, string) (room.ProcessObservation, error)
	Now        func() time.Time
}

type ReturnOutcome struct {
	Disposition, Code    string
	Workspace, LeaseID   string
	Intent, Free, Ledger *state.Reference
}

// ReturnHeld admits an already clean, full-sparse, empty checkout whose sole
// parent is on the protected line. No JJ mutation or payload deletion is needed
// for this fast path. Unsupported cleanup/release cases retain their custody.
func ReturnHeld(ctx context.Context, cfg Config, request ReturnRequest, c ReturnCapabilities) ReturnOutcome {
	return returnHeld(ctx, cfg, request, c, false)
}

// RecoverReturnHeld finishes only this native no-effect reservation or a proven
// FREE publication tail. It never repeats an unproven shell sync or cleanup.
func RecoverReturnHeld(ctx context.Context, cfg Config, request ReturnRequest, c ReturnCapabilities) ReturnOutcome {
	return returnHeld(ctx, cfg, request, c, true)
}

func returnHeld(ctx context.Context, cfg Config, request ReturnRequest, c ReturnCapabilities, recoverOnly bool) ReturnOutcome {
	o := ReturnOutcome{Disposition: "HELD", Code: "REQUEST", Workspace: request.Workspace, LeaseID: request.LeaseID}
	fail := func(code string) ReturnOutcome { o.Code = code; return o }
	r := Request{Name: request.Workspace, Revision: cfg.ProtectedBookmark, CreatedBy: "guard", Lifecycle: "EPHEMERAL_CARRIER", LifecycleBasis: "pool return", Purpose: "pool return"}
	if !roompool.ValidName(request.Workspace) || !state.Hex(request.LeaseID, 32) || validate(cfg, &r) != nil || cfg.Pool == nil || !cfg.Pool.Enabled || cfg.Pool.ValidateForCapacity(cfg.Capacity != nil) != nil {
		return fail("REQUEST")
	}
	held := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if c.Generation == nil || c.Generation.File() == nil || !c.Generation.BoundToRoot(cfg.ReceiptRoot) || cfg.GenerationLease != c.Generation.File() || c.Registrar == nil || c.Registrar.File() == nil || c.Processes == nil || !c.Registrar.BoundToRoot(cfg.LockRoot) {
			return errors.New("pool return capabilities unavailable")
		}
		if err := c.Generation.Recheck(); err != nil {
			return err
		}
		return c.Registrar.Recheck()
	}
	if held() != nil {
		return fail("CAPABILITY")
	}
	sha, err := qualification.ExecutableDigest(cfg.JJBinary)
	if err != nil || sha != cfg.JJSHA256 {
		return fail("JJ_PIN")
	}
	cards, err := state.OpenCardsWriter(filepath.Join(cfg.WorkspaceRoot, ".cards"), []string{cfg.Repository})
	if err != nil {
		return fail("CARD_ROOT")
	}
	defer cards.Close()
	name, root := request.Workspace, filepath.Join(cfg.WorkspaceRoot, request.Workspace)
	for _, suffix := range []string{".hold", ".retiring", ".retired"} {
		found, err := exists(filepath.Join(cards.Path(), name+suffix))
		if err != nil || found {
			return fail("RECONCILIATION")
		}
	}
	intentName, ledgerName := name+".returning", name+".returned-"+request.LeaseID[:12]
	intentRaw, err := cards.Read(intentName, 4<<20)
	var intent roompool.Returning
	if err == nil {
		intent, err = roompool.DecodeReturning(intentRaw)
		if err != nil || intent.PoolID != name || intent.Root != root || intent.LeaseID != request.LeaseID || intent.Mode != "return" || intent.Decision != "RECYCLE" || intent.Release != "" {
			return fail("INTENT")
		}
		o.Intent = &state.Reference{Path: filepath.Join(cards.Path(), intentName), SHA256: state.Digest(intentRaw)}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fail("INTENT")
	}
	leaseRaw, err := cards.Read(name+".lease", 4<<20)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fail("LEASE")
	}
	if intentRaw != nil {
		if leaseRaw != nil && !bytes.Equal(leaseRaw, []byte(intent.LastRecordBytes)) {
			return fail("LEASE")
		}
		leaseRaw = []byte(intent.LastRecordBytes)
	} else if leaseRaw == nil {

		raw, err := cards.Read(ledgerName, 4<<20)
		ledger, decodeErr := roompool.DecodeReturned(raw)
		if err != nil || decodeErr != nil || ledger.PoolID != name || ledger.Root != root || ledger.LeaseID != request.LeaseID {
			return fail("LEASE")
		}
		leaseRaw = []byte(ledger.LeaseBytes)
	}
	lease, err := roompool.DecodeLease(leaseRaw)
	if err != nil || lease.PoolID != name || lease.Root != root || lease.LeaseID != request.LeaseID {
		return fail("LEASE")
	}
	if prior, err := cards.Read(ledgerName, 4<<20); err == nil {
		v, err := roompool.DecodeReturned(prior)
		if err != nil || v.PoolID != name || v.Root != root || v.LeaseID != request.LeaseID || v.LeaseBytes != string(leaseRaw) {
			return fail("LEDGER")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fail("LEDGER")
	}
	cardRaw, err := cards.Read(name+".json", 1<<20)
	if err != nil || state.Digest(cardRaw) != lease.CardSHA256 {
		return fail("CARD")
	}
	card, err := poolCard(cardRaw, name, root)
	if err != nil {
		return fail("CARD")
	}
	creationRaw, err := cards.Read(name+".creation-op", 1<<20)
	if err != nil || !poolBirthReceipt(creationRaw, card.Schema, name, root, lease.CardSHA256, card.Source) {
		return fail("CREATION")
	}
	op, err := operation(ctx, cfg)
	if err != nil {
		return fail("OPERATION")
	}
	rows, err := workspaceRows(ctx, cfg, op)
	if err != nil {
		return fail("REGISTRY")
	}
	current, ok := rows[name]
	if !ok || current.root != root || current.empty != "empty" || current.conflict != "clean" || !hex40.MatchString(current.parents) {
		return fail("ROOM")
	}
	for other, row := range rows {
		if other != name && row.commit == current.commit {
			return fail("SHARED_TARGET")
		}
	}
	protected, err := commit(ctx, cfg, op, `bookmarks(exact:"`+cfg.ProtectedBookmark+`")`)
	if err != nil || !ancestor(ctx, cfg, op, current.parents, protected) || !ancestor(ctx, cfg, op, card.Source, current.parents) {
		return fail("UNLANDED")
	}
	unowned, err := read(ctx, cfg, cfg.Repository, op, "log", "--no-graph", "-r", "(descendants(commit_id("+current.commit+")) ~ commit_id("+current.commit+")) | (commit_id("+current.commit+") & (bookmarks() | remote_bookmarks() | tags()))", "-T", `commit_id ++ "\n"`)
	if err != nil || len(unowned) != 0 {
		return fail("RETAINED_TARGET")
	}
	patterns, err := read(ctx, cfg, root, op, "sparse", "list")
	if err != nil || string(patterns) != ".\n" {
		return fail("SPARSE")
	}
	inspection, err := roompool.Inspect(root)
	if err != nil || inspection.ControlState != "CLEAR" {
		return fail("PHYSICAL")
	}
	tree, err := commitTree(ctx, cfg, op, current.parents)
	if err != nil || poolDiskClean(ctx, cfg, root, op, current.commit, tree) != nil {
		return fail("PAYLOAD")
	}
	boundary := func() error {
		if err := held(); err != nil {
			return err
		}
		if err := cards.Recheck(); err != nil {
			return err
		}
		now, err := roompool.Inspect(root)
		if err != nil || now != inspection {
			return errors.New("pool physical generation changed")
		}
		p, err := c.Processes(ctx, root)
		if err != nil || !p.Complete || len(p.Leases) != 0 || len(p.Diagnostics) != 0 {
			return errors.New("complete idle process observation required")
		}
		end, err := operation(ctx, cfg)
		if err != nil || end != op {
			return errors.New("pool operation changed")
		}
		for _, suffix := range []string{".hold", ".retiring", ".retired"} {
			found, err := exists(filepath.Join(cards.Path(), name+suffix))
			if err != nil || found {
				return errors.New("pool custody changed")
			}
		}
		if err := cards.ConfirmDurableRecords(map[string][]byte{name + ".json": cardRaw, name + ".creation-op": creationRaw}); err != nil {
			return err
		}
		after, err := roompool.Inspect(root)
		if err != nil || after != inspection {
			return errors.New("pool changed during boundary observation")
		}
		return held()
	}
	if boundary() != nil {
		return fail("BOUNDARY")
	}
	freeRaw, err := cards.Read(name+".pooled", 4<<20)
	var free roompool.Free
	if err == nil {
		free, err = roompool.DecodeFree(freeRaw)
		if err != nil || free.PoolID != name || free.Root != root || free.LastLeaseID != request.LeaseID || free.WorkingCopyCommit != current.commit || free.BaseCommit != current.parents || free.RecordedTree != tree || free.CardSHA256 != lease.CardSHA256 || !matchesFree(inspection, free) {
			return fail("FREE")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fail("FREE")
	}
	if err = returnCapacity(cfg, cards, rows, name, inspection.Bytes); err != nil {
		return fail("POOL_CAPACITY")
	}
	if freeRaw == nil {
		if intentRaw == nil && recoverOnly {
			return fail("NO_PENDING_RETURN")
		}
		if intentRaw != nil && (intent.Reason != "NATIVE_CLEAN" || intent.Operation != op || intent.Commit != current.commit || intent.Target != current.parents || intent.Tree != tree || !sameReturnInspection(intent.Inspection, inspection)) {
			return fail("NATIVE_EFFECT_UNPROVEN")
		}
		count, err := returnCount(cards, name)
		if err != nil || count == math.MaxInt {
			return fail("HISTORY")
		}
		if intentRaw == nil {
			digest := state.Digest(leaseRaw)
			intent = roompool.Returning{Schema: roompool.ReturningSchema, PoolID: name, Root: root, Mode: "return", LeaseID: request.LeaseID, LeaseSHA256: &digest, LastRecordBytes: string(leaseRaw), Decision: "RECYCLE", Reason: "NATIVE_CLEAN", Operation: op, Commit: current.commit, Tree: tree, Target: current.parents, ReservedBytes: inspection.Bytes,
				Inspection: roompool.ReturnInspection{Schema: "bifrost.room-pool-inspection.v1", Root: root, RootIdentity: inspection.RootIdentity, JJIdentity: inspection.JJIdentity, JJRepoPointerSHA256: inspection.JJRepoPointerSHA256, StatSealSHA256: inspection.StatSealSHA256, Entries: inspection.Entries, Bytes: inspection.Bytes, ControlState: inspection.ControlState, Process: roompool.ReturnProcess{State: "CLEAR", Reason: "source-owned complete process observation"}, Extras: []roompool.ReturnExtra{}, Cleanable: true}}
			intentRaw, err = state.Encode(intent)
			if err != nil || intent.Validate() != nil || cards.Publish(intentName, intentRaw) != nil {
				return fail("INTENT_PUBLICATION")
			}
			o.Intent = &state.Reference{Path: filepath.Join(cards.Path(), intentName), SHA256: state.Digest(intentRaw)}
		}
		now := time.Now().UTC()
		if c.Now != nil {
			now = c.Now().UTC()
		}
		free = roompool.Free{Schema: roompool.FreeSchema, PoolID: name, Root: root, RootIdentity: inspection.RootIdentity, JJIdentity: inspection.JJIdentity, JJRepoPointerSHA256: inspection.JJRepoPointerSHA256, BaseCommit: current.parents, WorkingCopyCommit: current.commit, RecordedTree: tree, Sparse: ".", Operation: op, Bytes: inspection.Bytes, Entries: inspection.Entries, StatSealSHA256: inspection.StatSealSHA256, ReturnedAtUTC: now.Format(time.RFC3339), ReturnCount: count + 1, LastLeaseID: request.LeaseID, CardSHA256: lease.CardSHA256, ReturnSync: json.RawMessage("null"), ReturnCleaned: json.RawMessage("[]")}
		freeRaw, err = state.Encode(free)
		if err != nil || free.Validate() != nil || boundary() != nil || cards.ConfirmDurableRecords(map[string][]byte{intentName: intentRaw, name + ".lease": leaseRaw}) != nil || cards.Publish(name+".pooled", freeRaw) != nil {
			return fail("FREE_PUBLICATION")
		}
	}
	o.Free = &state.Reference{Path: filepath.Join(cards.Path(), name+".pooled"), SHA256: state.Digest(freeRaw)}
	ledgerRaw, err := cards.Read(ledgerName, 4<<20)
	if err == nil {
		ledger, err := roompool.DecodeReturned(ledgerRaw)
		a, _ := state.Encode(ledger.Free)
		b, _ := state.Encode(free)
		if err != nil || ledger.PoolID != name || ledger.Root != root || ledger.LeaseID != request.LeaseID || ledger.LeaseBytes != string(leaseRaw) || !bytes.Equal(a, b) {
			return fail("LEDGER")
		}
	} else if !errors.Is(err, os.ErrNotExist) || intentRaw == nil {
		return fail("LEDGER")
	} else {
		var sync *roompool.ReturnSync
		if len(free.ReturnSync) != 0 && !bytes.Equal(bytes.TrimSpace(free.ReturnSync), []byte("null")) && state.Decode(free.ReturnSync, &sync) != nil {
			return fail("LEDGER")
		}
		cleaned := free.ReturnCleaned
		if len(cleaned) == 0 {
			cleaned = json.RawMessage("[]")
		}
		ledger := roompool.Returned{Schema: roompool.ReturnedSchema, PoolID: name, Root: root, LeaseID: request.LeaseID, LeaseBytes: string(leaseRaw), LeaseSHA256: state.Digest(leaseRaw), Disposition: "RECYCLE", Reason: intent.Reason, Cleaned: cleaned, Free: free, Sync: sync, ReturnedAtUTC: free.ReturnedAtUTC}
		ledgerRaw, err = state.Encode(ledger)
		if err != nil || ledger.Validate() != nil || boundary() != nil || cards.ConfirmDurableRecords(map[string][]byte{intentName: intentRaw, name + ".pooled": freeRaw}) != nil || cards.Publish(ledgerName, ledgerRaw) != nil {
			return fail("LEDGER_PUBLICATION")
		}
	}
	o.Ledger = &state.Reference{Path: filepath.Join(cards.Path(), ledgerName), SHA256: state.Digest(ledgerRaw)}
	if boundary() != nil || cards.ConfirmDurableRecords(map[string][]byte{ledgerName: ledgerRaw, name + ".pooled": freeRaw}) != nil {
		return fail("DURABILITY")
	}
	for _, suffix := range []string{".lease", ".returning"} {
		expected := leaseRaw
		if suffix == ".returning" {
			expected = intentRaw
		}
		found, err := exists(filepath.Join(cards.Path(), name+suffix))
		if err != nil || found && (expected == nil || clearOwnHold(cards, name+suffix, expected) != nil) {
			return fail("TAIL_CLEANUP")
		}
	}
	o.Disposition, o.Code = "RETURNED", "RECYCLED"
	if intentRaw == nil {
		o.Disposition, o.Code = "ALREADY_RETURNED", "ALREADY_RETURNED"
	}
	return o
}

func sameReturnInspection(v roompool.ReturnInspection, i roompool.Inspection) bool {
	return v.RootIdentity == i.RootIdentity && v.JJIdentity == i.JJIdentity && v.JJRepoPointerSHA256 == i.JJRepoPointerSHA256 && v.StatSealSHA256 == i.StatSealSHA256 && v.Bytes == i.Bytes && v.Entries == i.Entries && v.ControlState == i.ControlState && len(v.Extras) == 0
}

func returnCount(cards *state.Store, name string) (int, error) {
	names, err := cards.List(name + ".returned-")
	if err != nil || len(names) > 4096 {
		return 0, errors.New("return history bound or read failure")
	}
	count := 0
	for _, filename := range names {
		raw, err := cards.Read(filename, 4<<20)
		v, decodeErr := roompool.DecodeReturned(raw)
		if err != nil || decodeErr != nil || v.PoolID != name || filename != name+".returned-"+v.LeaseID[:12] {
			return 0, errors.New("return history binding differs")
		}
		if v.Free.ReturnCount > count {
			count = v.Free.ReturnCount
		}
	}
	return count, nil
}

func returnCapacity(cfg Config, cards *state.Store, rows map[string]row, exclude string, candidate int64) error {
	names, err := cards.List("")
	if err != nil || len(names) > 100000 {
		return errors.New("pool capacity listing bound")
	}
	reservations := map[string]int64{}
	free := map[string]int64{}
	for _, filename := range names {
		name := strings.TrimSuffix(strings.TrimSuffix(filename, ".pooled"), ".returning")
		if name == exclude || !roompool.ValidName(name) || name == filename {
			continue
		}
		raw, err := cards.Read(filename, 4<<20)
		if err != nil {
			return err
		}
		if strings.HasSuffix(filename, ".pooled") {
			v, err := roompool.DecodeFree(raw)
			if err != nil || v.PoolID != name || v.Root != filepath.Join(cfg.WorkspaceRoot, name) {
				return errors.New("pool FREE capacity binding differs")
			}
			free[name] = v.Bytes
		} else {
			v, err := roompool.DecodeReturning(raw)
			if err != nil || v.PoolID != name || v.Root != filepath.Join(cfg.WorkspaceRoot, name) {
				return errors.New("pool return capacity binding differs")
			}
			if v.Decision == "RECYCLE" {
				reservations[name] = v.ReservedBytes
			} else {
				delete(free, name)
			}
		}
	}
	for name, n := range reservations {
		free[name] = n
	}
	if len(free) >= cfg.Pool.FreeTarget || candidate < 0 {
		return errors.New("pool target reached")
	}
	total := candidate
	for _, n := range free {
		if n > math.MaxInt64-total {
			return errors.New("pool capacity sum overflow")
		}
		total += n
	}
	limit := cfg.Pool.MaxBytes
	if cfg.Capacity != nil {
		budget, err := automaticBudget(cfg, rows, cards.Path())
		if err != nil {
			return err
		}
		if budget.Headroom > uint64(math.MaxInt64-total) {
			return errors.New("pool capacity headroom overflow")
		}
		dynamic := total + int64(budget.Headroom)
		if limit == 0 || dynamic < limit {
			limit = dynamic
		}
	}
	if total > limit {
		return errors.New("pool byte ceiling reached")
	}
	return nil
}
