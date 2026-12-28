package registrar

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/room"
	"github.com/prismyard/kukunochi/internal/roompool"
	"github.com/prismyard/kukunochi/internal/state"
)

var poolName = regexp.MustCompile(`^pool-h-[0-9a-f]{8}$`)

type poolBirth struct{ Label, LeaseID string }

func randomHex(bytes int) (string, error) {
	raw := make([]byte, bytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func freshPoolLease(b poolBirth, request Request, result Result, working, tree, bound, final string) ([]byte, error) {
	return state.Encode(roompool.Lease{
		Schema: "bifrost.room-pool-lease.v1", LeaseID: b.LeaseID, PoolID: request.Name,
		Root: result.Root, Label: b.Label, CreatedBy: request.CreatedBy, Purpose: request.Purpose,
		LifecycleIntentBasis: request.LifecycleBasis, BorrowedAtUTC: time.Now().UTC().Format(time.RFC3339),
		Mode: "FRESH", SourceRevisionExpression: request.Revision, SourceCommit: result.SourceCommit,
		WorkingCopyCommit: working, RecordedTree: tree, BoundOperation: bound, FinalOperation: final,
		CardSHA256: result.CardSHA256,
	})
}

// Open is the only pool-aware creation entrypoint. Create intentionally keeps
// its named-room semantics for leaf and other lifecycle callers.
func Open(ctx context.Context, cfg Config, request Request) (Result, error) {
	return open(ctx, cfg, request, roompool.Observe)
}

func open(ctx context.Context, cfg Config, request Request, observe func(context.Context, string) roompool.ProcessObservation) (Result, error) {
	if err := validate(cfg, &request); err != nil {
		return Result{}, err
	}
	if cfg.Pool == nil || !cfg.Pool.Enabled || request.Lifecycle != "EPHEMERAL_CARRIER" {
		return Create(ctx, cfg, request)
	}
	if err := cfg.Pool.ValidateForCapacity(cfg.Capacity != nil); err != nil {
		return Result{}, fail("INVALID_PROFILE", err)
	}
	defer func() {
		if cfg.GenerationLease != nil && cfg.ReleaseGeneration != nil {
			_ = cfg.ReleaseGeneration()
		}
	}()
	var warnings []string
	if result, found, err := borrow(ctx, &cfg, request, observe); err != nil || found {
		if err == nil {
			return result, nil
		}
		var f *Failure
		if !found || !errors.As(err, &f) || f.Code != "POOL_BORROW_HELD" {
			return result, err
		}
		warnings = append(warnings, f.Detail)
		if cfg.GenerationLease == nil && cfg.ReacquireGeneration != nil {
			cfg.GenerationLease, cfg.ReleaseGeneration, err = cfg.ReacquireGeneration(ctx)
			if err != nil {
				return result, fail("POOL_FALLBACK_GENERATION", err)
			}
		}
		if cfg.generationUnverified {

			if e := cfg.RecheckGeneration(ctx); e != nil {
				return result, fail("POOL_FALLBACK_GENERATION", e)
			}
			cfg.generationUnverified = false
		}
	}
	name, err := randomHex(4)
	if err != nil {
		return Result{}, fail("POOL_ID", err)
	}
	id, err := randomHex(16)
	if err != nil {
		return Result{}, fail("LEASE_ID", err)
	}
	birth := &poolBirth{Label: request.Name, LeaseID: id}
	request.Name = "pool-h-" + name
	result, err := create(ctx, cfg, request, birth)
	result.PoolHolds = warnings
	return result, err
}

func poolHold(name, root, op, reason, cardSchema string) ([]byte, error) {
	node, err := os.Hostname()
	if err != nil {
		return nil, err
	}
	req := Request{Name: name}
	if cardSchema != "" {
		req.CardSchema = cardSchema
		req.CreationOpSchema = room.CreationOpSchemaFor(cardSchema)
		req.HoldSchema = room.HoldSchemaFor(cardSchema)
	}
	raw, err := holdRecord(req, root, op, node)
	if err != nil {
		return nil, err
	}
	var record map[string]any
	if err = json.Unmarshal(raw, &record); err != nil {
		return nil, err
	}
	record["subject"] = "borrow of " + name
	record["failures"] = []string{reason}
	return state.Encode(record)
}

func poolCard(raw []byte, name, root string) (room.Card, error) {
	card, gate := room.AdmitCard(raw, name, root)
	housePair := card.Owner == room.HouseValue && card.ReleaseAuthority == room.HouseValue
	projectPair := card.Owner == room.ProjectValue && card.ReleaseAuthority == room.ProjectValue
	if gate != "LIFECYCLE" || card.Lifecycle != "POOLED_ROOM" || !poolName.MatchString(name) ||
		(!housePair && !projectPair) || card.LifecycleBasis != "house room pool, class H" || len(card.Blockers) != 0 {
		return card, errors.New("invalid immutable pool card")
	}
	return card, nil
}

func ancestor(ctx context.Context, cfg Config, op, source, target string) bool {
	raw, err := read(ctx, cfg, cfg.Repository, op, "log", "--no-graph", "-r", "commit_id("+source+") & ::commit_id("+target+")", "-T", `commit_id ++ "\n"`)
	return err == nil && oneLine(raw) == source
}

func matchesFree(ins roompool.Inspection, free roompool.Free) bool {
	return ins.ControlState == "CLEAR" && ins.RootIdentity == free.RootIdentity && ins.JJIdentity == free.JJIdentity &&
		ins.JJRepoPointerSHA256 == free.JJRepoPointerSHA256 && ins.StatSealSHA256 == free.StatSealSHA256 &&
		ins.Entries == free.Entries && ins.Bytes == free.Bytes
}

// UNKNOWN is the accepted process-view residual, not a physical admission.
func poolProcessAccepted(observation roompool.ProcessObservation) bool {
	return observation.State == "CLEAR" || observation.State == "UNKNOWN"
}

var poolRecordedEntry = regexp.MustCompile(`^(Normal \{ exec_bit: ExecBit\((true|false)\) \}|Symlink) +([0-9]+) +([0-9]+) +(.+)$`)

// poolDiskClean applies JJ's stat model without reading or hashing payload.
// The tracked set is independent of ignores; even ignored extras must refuse.
func poolDiskClean(ctx context.Context, cfg Config, root, op, commitID, tree string) error {
	listed, err := read(ctx, cfg, cfg.Repository, op, "file", "list", "-r", "commit_id("+commitID+")", "-T", `json(path) ++ "\n"`)
	if err != nil {
		return err
	}
	tracked := map[string]bool{}
	directories := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(listed), "\n"), "\n") {
		if line == "" && len(listed) == 0 {
			continue
		}
		var name string
		if err = json.Unmarshal([]byte(line), &name); err != nil {
			return errors.New("tracked path list is unreadable")
		}
		if name == "" || name == "." || filepath.IsAbs(name) || filepath.Clean(name) != name || strings.HasPrefix(name, "../") || name == ".jj" || strings.HasPrefix(name, ".jj/") || strings.ContainsAny(name, "\x00\r\n") || tracked[name] {
			return errors.New("unsafe tracked path")
		}
		tracked[name] = true
		if len(tracked) > 250000 {
			return errors.New("tracked path bound")
		}
		for parent := filepath.Dir(name); parent != "."; parent = filepath.Dir(parent) {
			directories[parent] = true
		}
	}
	recorded, err := read(ctx, cfg, root, op, "debug", "local-working-copy")
	if err != nil {
		return err
	}
	got, err := treeIDs(recorded, true)
	if err != nil || got != tree {
		return errors.New("recorded working-copy tree differs")
	}
	type fileStat struct {
		kind        string
		size, mtime int64
	}
	states := map[string]fileStat{}
	for _, line := range strings.Split(strings.TrimSuffix(string(recorded), "\n"), "\n") {
		if line == "" || strings.HasPrefix(line, "Current operation: ") || strings.HasPrefix(line, "Current tree: ") {
			continue
		}
		parts := poolRecordedEntry.FindStringSubmatch(line)
		if parts == nil {
			return fmt.Errorf("unrecognized recorded file state: %s", line)
		}
		quoted := parts[5]
		if strings.HasPrefix(quoted, "None ") {
			quoted = strings.TrimSpace(strings.TrimPrefix(quoted, "None "))
		}
		name, err := strconv.Unquote(quoted)
		if err != nil || !tracked[name] {
			return fmt.Errorf("recorded path %q is not in the resolved tracked tree: %v", parts[5], err)
		}
		if _, duplicate := states[name]; duplicate {
			return errors.New("duplicate recorded path")
		}
		size, err := strconv.ParseInt(parts[3], 10, 64)
		if err != nil {
			return err
		}
		mtime, err := strconv.ParseInt(parts[4], 10, 64)
		if err != nil {
			return err
		}
		kind := "f"
		if parts[1] == "Symlink" {
			kind = "l"
		} else if parts[2] == "true" {
			kind = "x"
		}
		states[name] = fileStat{kind, size, mtime}
	}
	if len(states) != len(tracked) {
		return errors.New("tracked paths missing from working-copy record")
	}
	bound, _, err := state.OpenReadRoot(root)
	if err != nil {
		return err
	}
	defer bound.Close()
	seen := map[string]bool{}
	count := 0
	err = fs.WalkDir(bound.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if name == "." {
			return nil
		}
		if name == ".jj" {
			return fs.SkipDir
		}
		count++
		if count > 250000 {
			return errors.New("physical stat entry bound")
		}
		info, err := bound.Lstat(name)
		if err != nil {
			return err
		}
		if info.IsDir() {
			if !directories[name] {
				return fmt.Errorf("extra directory %s", name)
			}
			return nil
		}
		want, ok := states[name]
		if !ok {
			return fmt.Errorf("extra ignored or untracked payload %s", name)
		}
		kind := "f"
		if info.Mode()&os.ModeSymlink != 0 {
			kind = "l"
		} else if !info.Mode().IsRegular() {
			return fmt.Errorf("special payload %s", name)
		} else if info.Mode().Perm()&0111 != 0 {
			kind = "x"
		}
		if kind != want.kind || info.Size() != want.size || info.ModTime().UnixMilli() != want.mtime {
			return fmt.Errorf("tracked stat drift %s", name)
		}
		seen[name] = true
		return nil
	})
	if err != nil {
		return err
	}
	if len(seen) != len(states) {
		return errors.New("tracked payload missing on disk")
	}
	after, err := read(ctx, cfg, root, op, "debug", "local-working-copy")
	if err != nil || string(after) != string(recorded) {
		return errors.New("working-copy record changed during stat admission")
	}
	return nil
}

func poolBirthReceipt(raw []byte, cardSchema, name, root, cardSHA, source string) bool {
	var receipt map[string]any
	if state.Decode(raw, &receipt) != nil {
		return false
	}
	receiptSchema, _ := receipt["schema"].(string)
	okSchema := receiptSchema != "" && receiptSchema == room.CreationOpSchemaFor(cardSchema)
	if !okSchema || receipt["record_kind"] != "creation_operation" || receipt["authority"] != false || receipt["workspace_name"] != name || receipt["workspace_root"] != root || receipt["card_sha256"] != cardSHA || receipt["source_commit"] != source {
		return false
	}
	for _, key := range []string{"bound_operation", "registered_operation", "final_operation"} {
		value, _ := receipt[key].(string)
		if !state.Hex(value, 128) {
			return false
		}
	}
	working, _ := receipt["working_copy_commit"].(string)
	return state.Hex(working, 40)
}

func borrow(ctx context.Context, cfg *Config, request Request, observe func(context.Context, string) roompool.ProcessObservation) (Result, bool, error) {
	sha, err := qualification.ExecutableDigest(cfg.JJBinary)
	if err != nil || sha != cfg.JJSHA256 {
		return Result{}, false, fail("JJ_PIN", errors.New("Jujutsu executable pin unavailable or changed"))
	}

	if found, err := exists(cfg.WorkspaceRoot); err != nil {
		return Result{}, false, fail("WORKSPACE_ROOT", err)
	} else if !found {
		return Result{}, false, nil
	}
	reservation, err := lock(ctx, *cfg)
	if err != nil {
		return Result{}, false, fail("LOCK", err)
	}
	defer func() {
		if reservation != nil {
			reservation.Close()
		}
	}()
	cards, err := state.OpenCardsWriter(filepath.Join(cfg.WorkspaceRoot, ".cards"), []string{cfg.Repository})
	if err != nil {
		return Result{}, false, fail("CARD_ROOT", err)
	}
	defer cards.Close()
	entries, err := os.ReadDir(cards.Path())
	if err != nil {
		return Result{}, false, fail("CARD_ROOT", err)
	}
	op, err := operation(ctx, *cfg)
	if err != nil {
		return Result{}, false, fail("OPERATION", err)
	}
	resolved, err := commit(ctx, *cfg, op, request.Revision)
	if err != nil {
		return Result{}, false, refuse("REVISION", err.Error())
	}
	rows, err := workspaceRows(ctx, *cfg, op)
	if err != nil {
		return Result{}, false, fail("REGISTRY", err)
	}
	if cfg.Capacity != nil {
		budget, err := automaticBudget(*cfg, rows, cards.Path())
		if err != nil {
			return Result{}, false, fail("ROOM_CAPACITY_UNKNOWN", err)
		}

		if budget.Headroom < budget.Checkout {
			return Result{}, false, refuse("ROOM_STORAGE_RESERVE", fmt.Sprintf("rooms=%d free_bytes=%d reserve_bytes=%d checkout_bytes=%d in_flight_bytes=%d", budget.Rooms, budget.Available, budget.Reserve, budget.Checkout, budget.Reservations))
		}
	}
	type candidate struct {
		name      string
		raw       []byte
		free      roompool.Free
		decodeErr error
	}
	var candidates []candidate
	for _, entry := range entries {
		name := strings.TrimSuffix(entry.Name(), ".pooled")
		if entry.Name() == name || !poolName.MatchString(name) {
			continue
		}
		raw, err := cards.Read(entry.Name(), 4<<20)
		if err != nil {
			continue
		}
		free, err := roompool.DecodeFree(raw)
		candidates = append(candidates, candidate{name, raw, free, err})
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i].free, candidates[j].free
		if (a.BaseCommit == resolved) != (b.BaseCommit == resolved) {
			return a.BaseCommit == resolved
		}
		return a.ReturnedAtUTC < b.ReturnedAtUTC
	})
	for _, candidate := range candidates {
		name := candidate.name
		if !poolName.MatchString(name) {
			continue
		}
		blocked := false
		for _, suffix := range []string{".hold", ".lease", ".returning", ".retiring", ".retired"} {
			found, e := exists(filepath.Join(cards.Path(), name+suffix))
			if e != nil || found {
				blocked = true
				break
			}
		}
		if blocked {
			continue
		}
		freeRaw, free := candidate.raw, candidate.free
		if candidate.decodeErr != nil || free.PoolID != name || free.Root != filepath.Join(cfg.WorkspaceRoot, name) {
			hold, e := poolHold(name, filepath.Join(cfg.WorkspaceRoot, name), op, "FREE_ROOM_TOUCHED: invalid FREE record", "")
			if e != nil {
				return Result{}, false, fail("POOL_QUARANTINE", e)
			}
			if e = cards.Publish(name+".hold", hold); e != nil {
				return Result{}, false, fail("POOL_QUARANTINE", e)
			}
			continue
		}
		returned, e := time.Parse(time.RFC3339, free.ReturnedAtUTC)
		if e != nil || time.Since(returned) < 120*time.Second {
			continue
		}
		root := free.Root
		cardRaw, e := cards.Read(name+".json", 1<<20)
		if e != nil {
			continue
		}
		card, e := poolCard(cardRaw, name, root)
		if e != nil || state.Digest(cardRaw) != free.CardSHA256 {
			continue
		}
		receiptRaw, e := cards.Read(name+".creation-op", 1<<20)
		if e != nil || !poolBirthReceipt(receiptRaw, card.Schema, name, root, state.Digest(cardRaw), card.Source) {
			continue
		}
		if !ancestor(ctx, *cfg, op, card.Source, free.BaseCommit) || !ancestor(ctx, *cfg, op, card.Source, resolved) {
			continue
		}
		if free.Conflict || free.Sparse != "." || rows[name] != (row{name, root, free.WorkingCopyCommit, "empty", "clean", free.BaseCommit}) {
			continue
		}
		sharedTarget := false
		for other, registered := range rows {
			if other != name && registered.commit == free.WorkingCopyCommit {
				sharedTarget = true
				break
			}
		}
		if sharedTarget {
			continue
		}
		if ancestor(ctx, *cfg, op, free.WorkingCopyCommit, resolved) {
			continue
		}
		unowned, e := read(ctx, *cfg, cfg.Repository, op, "log", "--no-graph", "-r", "(descendants(commit_id("+free.WorkingCopyCommit+")) ~ commit_id("+free.WorkingCopyCommit+")) | (bookmarks() & commit_id("+free.WorkingCopyCommit+"))", "-T", `commit_id ++ "\n"`)
		if e != nil || len(unowned) != 0 {
			continue
		}
		baseTree, e := commitTree(ctx, *cfg, op, free.BaseCommit)
		if e != nil || baseTree != free.RecordedTree {
			continue
		}
		patterns, e := read(ctx, *cfg, root, op, "sparse", "list")
		if e != nil || string(patterns) != ".\n" {
			continue
		}
		inspection, e := roompool.Inspect(root)
		if e != nil {
			var f *roompool.Failure
			if !errors.As(e, &f) || f.Kind != "MISMATCH" {
				continue
			}
		}
		if e == nil && inspection.ControlState == "BUSY" {
			continue
		}
		if e != nil || !matchesFree(inspection, free) {
			hold, err := poolHold(name, root, op, "FREE_ROOM_TOUCHED: stat seal or control identity mismatch", card.Schema)
			if err != nil {
				return Result{}, false, fail("POOL_QUARANTINE", err)
			}
			if err = cards.Publish(name+".hold", hold); err != nil {
				return Result{}, false, fail("POOL_QUARANTINE", err)
			}
			continue
		}
		process := observe(ctx, root)
		if !poolProcessAccepted(process) {
			continue
		}
		pointer, e := os.ReadFile(filepath.Join(root, ".jj", "repo"))
		if e != nil || len(pointer) > 4096 || strings.ContainsAny(string(pointer), "\x00\r\n") {
			continue
		}
		shared := string(pointer)
		if !filepath.IsAbs(shared) {
			shared = filepath.Join(root, ".jj", shared)
		}
		if filepath.Clean(shared) != filepath.Join(cfg.Repository, ".jj", "repo") {
			continue
		}
		changes, e := read(ctx, *cfg, cfg.Repository, op, "diff", "--from", "commit_id("+free.BaseCommit+")", "--to", "commit_id("+resolved+")", "--name-only")
		if e != nil || strings.Count(string(changes), "\n") > cfg.Pool.MaxSyncPaths {
			continue
		}
		id, e := randomHex(16)
		if e != nil {
			return Result{}, false, fail("LEASE_ID", e)
		}
		hold, e := poolHold(name, root, op, "BORROW_INTERRUPTED: reserved generation "+id, card.Schema)
		if e != nil {
			return Result{}, false, fail("POOL_RESERVATION", e)
		}
		if e = cards.Publish(name+".hold", hold); e != nil {
			return Result{}, false, fail("POOL_RESERVATION", e)
		}
		if e = cards.ConfirmDurableRecords(map[string][]byte{name + ".hold": hold, name + ".pooled": freeRaw, name + ".json": cardRaw, name + ".creation-op": receiptRaw}); e != nil {
			return Result{}, false, fail("POOL_RESERVATION", e)
		}
		return syncBorrow(ctx, cfg, request, free, freeRaw, cardRaw, receiptRaw, hold, id, op, resolved, &reservation, cards, observe)
	}
	return Result{}, false, nil
}

func syncBorrow(ctx context.Context, cfg *Config, request Request, free roompool.Free, freeRaw, cardRaw, receiptRaw, hold []byte, id, bound, resolved string, reservation **creationLease, cards *state.Store, observe func(context.Context, string) roompool.ProcessObservation) (Result, bool, error) {
	name, root := free.PoolID, free.Root
	out := Result{Workspace: name, Root: root, SourceCommit: resolved, CardPath: filepath.Join(cards.Path(), name+".json"), CardSHA256: state.Digest(cardRaw), LeaseID: id, Mode: "RECYCLED", Label: request.Name}
	out.CreationReceiptPath = filepath.Join(cards.Path(), name+".creation-op")
	out.CreationReceiptSHA256 = state.Digest(receiptRaw)
	hard := func(e error) (Result, bool, error) {
		return out, true, fail("POOL_BORROW_HELD", fmt.Errorf("FREE target W=%s: %w", free.WorkingCopyCommit, e))
	}
	processAccepted := func() bool { return poolProcessAccepted(observe(ctx, root)) }

	unverified := func(e error) (Result, bool, error) {
		return out, true, fail("POOL_BORROW_GENERATION_HELD", fmt.Errorf("FREE target W=%s: %w", free.WorkingCopyCommit, e))
	}
	if cfg.GenerationLease != nil && cfg.RecheckGeneration == nil {
		return unverified(errors.New("a borrow under a generation lease requires its held recheck"))
	}
	before, err := roompool.Inspect(root)
	if err != nil || !matchesFree(before, free) || !processAccepted() {
		return hard(errors.New("FREE room changed before sync"))
	}
	sha, pinErr := qualification.ExecutableDigest(cfg.JJBinary)
	if pinErr != nil || sha != cfg.JJSHA256 {
		return hard(errors.New("Jujutsu pin changed before sync"))
	}

	marker := "bifrost-pool-" + id + "-free"
	tag := "bifrost-pool-" + id[:12]
	bookmarks, err := poolBookmarkBindings(ctx, *cfg, bound)
	if err != nil || poolBookmarkNamed(bookmarks, marker) {
		return hard(errors.New("FREE protection bookmark is unavailable or already exists"))
	}
	priorRows, err := workspaceRows(ctx, *cfg, bound)
	if err != nil {
		return hard(err)
	}
	if op, e := operation(ctx, *cfg); e != nil || op != bound {
		return hard(errors.New("operation changed before FREE protection"))
	}
	cfg.childLocks = []*os.File{(*reservation).file}
	if cfg.GenerationLease != nil {
		cfg.childLocks = append(cfg.childLocks, cfg.GenerationLease)
	}
	if _, err = run(ctx, *cfg, cfg.AllocatorRoot, "--ignore-working-copy", "--at-operation", "@", "--config", "operation.username="+tag, "bookmark", "create", marker, "-r", "commit_id("+free.WorkingCopyCommit+")"); err != nil {
		return hard(err)
	}
	protected, err := operation(ctx, *cfg)
	if err != nil || !poolTaggedSuccessor(ctx, *cfg, protected, bound, tag) {
		return hard(errors.New("FREE protection operation attribution differs"))
	}
	protectedBookmarks, err := poolBookmarkBindings(ctx, *cfg, protected)
	if err != nil || !poolOwnBookmark(protectedBookmarks, marker, free.WorkingCopyCommit) {
		return hard(errors.New("FREE protection target differs"))
	}
	withoutMarker := poolWithoutBookmark(protectedBookmarks, marker)
	if !reflect.DeepEqual(bookmarks, withoutMarker) {
		return hard(errors.New("FREE protection changed other bookmarks"))
	}
	protectedRows, err := workspaceRows(ctx, *cfg, protected)
	if err != nil || !reflect.DeepEqual(priorRows, protectedRows) {
		return hard(errors.New("FREE protection changed workspace registrations"))
	}
	(*reservation).Close()
	*reservation = nil
	cfg.childLocks = nil

	writer := *cfg
	if cfg.GenerationLease != nil {
		writer.childLocks = []*os.File{cfg.GenerationLease}
	}
	local := *cfg
	local.childLocks = nil
	cfg.generationUnverified = cfg.GenerationLease != nil
	_, err = run(ctx, writer, root, "--at-operation", "@", "--config", "operation.username="+tag, "--config", "snapshot.auto-update-stale=false", "new", "commit_id("+resolved+")")
	if err != nil {
		return hard(err)
	}
	if cfg.GenerationLease != nil {

		if err = cfg.RecheckGeneration(ctx); err != nil {
			return unverified(fmt.Errorf("held generation recheck after the checkout: %w", err))
		}
		cfg.generationUnverified = false
	}
	*reservation, err = lock(ctx, *cfg)
	if err != nil {
		return hard(err)
	}
	final, err := operation(ctx, *cfg)
	if err != nil {
		return hard(err)
	}

	if !poolTaggedSuccessor(ctx, *cfg, final, protected, tag) {
		return hard(errors.New("pool sync operation attribution differs"))
	}
	syncedBookmarks, err := poolBookmarkBindings(ctx, *cfg, final)
	if err != nil || !reflect.DeepEqual(syncedBookmarks, protectedBookmarks) {
		return hard(errors.New("pool sync changed bookmark custody"))
	}
	visible, err := read(ctx, *cfg, cfg.Repository, final, "log", "--no-graph", "-r", "commit_id("+free.WorkingCopyCommit+") & ::visible_heads()", "-T", `commit_id ++ "\x1f" ++ if(empty, "empty", "nonempty") ++ "\n"`)
	if err != nil || oneLine(visible) != free.WorkingCopyCommit+"\x1fempty" {
		return hard(errors.New("FREE target was rewritten or snapshotted"))
	}
	rows, err := workspaceRows(ctx, *cfg, final)
	if err != nil {
		return hard(err)
	}
	current := rows[name]
	if current.root != root || current.empty != "empty" || current.conflict != "clean" || current.parents != resolved {
		return hard(errors.New("recycled room target differs"))
	}
	for workspace, prior := range priorRows {
		if workspace != name && rows[workspace] != prior {
			return hard(errors.New("pool sync changed another workspace"))
		}
	}
	if len(rows) != len(priorRows) {
		return hard(errors.New("pool sync changed workspace registrations"))
	}
	if err = verifyRoomAuthor(ctx, *cfg, final, current.commit, request.ExpectedAuthor); err != nil {

		return Result{}, true, fail("POOL_BORROW_AUTHOR_HELD", err)
	}
	patterns, err := read(ctx, *cfg, root, final, "sparse", "list")
	if err != nil || string(patterns) != ".\n" {
		return hard(errors.New("recycled sparse patterns differ"))
	}
	tree, err := commitTree(ctx, *cfg, final, resolved)
	if err != nil {
		return hard(err)
	}
	got, err := checkoutTree(ctx, *cfg, final, root)
	if err != nil || got != tree {
		return hard(errors.New("recycled checkout tree differs"))
	}
	snapshot, err := run(ctx, local, root, "--at-operation", "@", "--no-integrate-operation", "--config", "snapshot.auto-update-stale=false", "log", "--no-graph", "-r", "@", "-T", `commit_id ++ "\n"`)
	if err != nil || oneLine(snapshot) != current.commit {
		return hard(errors.New("recycled checkout has unrecorded bytes"))
	}
	post, err := roompool.Inspect(root)
	if err != nil || post.ControlState != "CLEAR" || post.RootIdentity != free.RootIdentity || post.JJIdentity != free.JJIdentity || post.JJRepoPointerSHA256 != free.JJRepoPointerSHA256 {
		return hard(errors.New("recycled physical admission differs"))
	}
	if err = poolDiskClean(ctx, *cfg, root, final, resolved, tree); err != nil {
		return hard(fmt.Errorf("post-sync tracked stat admission: %w", err))
	}
	stable, err := roompool.Inspect(root)
	if err != nil || stable != post {
		return hard(errors.New("post-sync stat seal moved during tracked admission"))
	}
	if !processAccepted() {
		return hard(errors.New("recycled room process view is BUSY or invalid"))
	}

	dependent, err := read(ctx, *cfg, cfg.Repository, final, "log", "--no-graph", "-r", "(descendants(commit_id("+free.WorkingCopyCommit+")) ~ commit_id("+free.WorkingCopyCommit+")) | ((bookmarks() ~ bookmarks(exact:"+strconv.Quote(marker)+")) & commit_id("+free.WorkingCopyCommit+")) | ((remote_bookmarks() | tags()) & commit_id("+free.WorkingCopyCommit+"))", "-T", `commit_id ++ "\n"`)
	if err != nil || len(dependent) != 0 {
		return hard(errors.New("former FREE target acquired descendants or bookmark"))
	}
	for _, registered := range rows {
		if registered.commit == free.WorkingCopyCommit {
			return hard(errors.New("former FREE target is still a registered working copy"))
		}
	}
	cfg.childLocks = []*os.File{(*reservation).file}
	if cfg.GenerationLease != nil {
		cfg.childLocks = append(cfg.childLocks, cfg.GenerationLease)
	}
	if !processAccepted() {
		return hard(errors.New("room process view changed before helper abandonment"))
	}
	if op, e := operation(ctx, *cfg); e != nil || op != final {
		return hard(errors.New("operation changed before FREE unprotection"))
	}
	if _, err = run(ctx, *cfg, cfg.AllocatorRoot, "--ignore-working-copy", "--at-operation", "@", "--config", "operation.username="+tag, "bookmark", "delete", marker); err != nil {
		return hard(err)
	}
	unprotected, err := operation(ctx, *cfg)
	if err != nil || !poolTaggedSuccessor(ctx, *cfg, unprotected, final, tag) {
		return hard(errors.New("FREE unprotection operation attribution differs"))
	}
	remainingBookmarks, err := poolBookmarkBindings(ctx, *cfg, unprotected)
	if err != nil || !reflect.DeepEqual(remainingBookmarks, bookmarks) {
		return hard(errors.New("FREE unprotection changed bookmark custody"))
	}
	unprotectedRows, err := workspaceRows(ctx, *cfg, unprotected)
	if err != nil || !reflect.DeepEqual(rows, unprotectedRows) {
		return hard(errors.New("FREE unprotection changed workspace registrations"))
	}
	final = unprotected
	_, err = run(ctx, *cfg, cfg.AllocatorRoot, "--ignore-working-copy", "--at-operation", "@", "--config", "operation.username="+tag, "abandon", "-r", "commit_id("+free.WorkingCopyCommit+")")
	if err != nil {
		return hard(err)
	}
	syncOp := final
	final, err = operation(ctx, *cfg)
	if err != nil {
		return hard(err)
	}
	abandonProof, err := read(ctx, *cfg, cfg.Repository, final, "op", "log", "--no-graph", "-n", "1", "-T", `id ++ "\x1f" ++ parents.map(|p| p.id()).join(",") ++ "\x1f" ++ user ++ "\n"`)
	abandonParts := strings.Split(oneLine(abandonProof), "\x1f")
	if err != nil || len(abandonParts) != 3 || abandonParts[0] != final || abandonParts[1] != syncOp || !strings.HasPrefix(abandonParts[2], tag+"@") {
		return hard(errors.New("helper abandonment operation attribution differs"))
	}
	afterRows, err := workspaceRows(ctx, *cfg, final)
	if err != nil || !reflect.DeepEqual(rows, afterRows) {
		return hard(errors.New("helper abandonment changed workspace registrations"))
	}
	afterBookmarks, err := poolBookmarkBindings(ctx, *cfg, final)
	if err != nil || !reflect.DeepEqual(afterBookmarks, bookmarks) {
		return hard(errors.New("helper abandonment changed bookmark custody"))
	}
	finalInspection, err := roompool.Inspect(root)
	if err != nil || finalInspection != stable {
		return hard(errors.New("final physical admission changed after helper abandonment"))
	}
	if err = poolDiskClean(ctx, *cfg, root, final, resolved, tree); err != nil {
		return hard(fmt.Errorf("final tracked stat admission: %w", err))
	}
	finalStable, err := roompool.Inspect(root)
	if err != nil || finalStable != stable {
		return hard(errors.New("final stat seal changed during admission"))
	}
	if !processAccepted() {
		return hard(errors.New("room process view changed before lease publication"))
	}
	settled, err := operation(ctx, *cfg)
	if err != nil || settled != final {
		return hard(errors.New("operation changed before lease publication"))
	}
	digest := state.Digest(freeRaw)
	lease := roompool.Lease{Schema: "bifrost.room-pool-lease.v1", LeaseID: id, PoolID: name, Root: root, Label: request.Name, CreatedBy: request.CreatedBy, Purpose: request.Purpose, LifecycleIntentBasis: request.LifecycleBasis, BorrowedAtUTC: time.Now().UTC().Format(time.RFC3339), Mode: "RECYCLED", SourceRevisionExpression: request.Revision, SourceCommit: resolved, WorkingCopyCommit: current.commit, RecordedTree: tree, BoundOperation: bound, FinalOperation: final, PooledSHA256: &digest, CardSHA256: state.Digest(cardRaw)}
	raw, err := state.Encode(lease)
	if err != nil {
		return hard(err)
	}
	if err = cards.ConfirmDurableRecords(map[string][]byte{name + ".hold": hold, name + ".pooled": freeRaw, name + ".json": cardRaw, name + ".creation-op": receiptRaw}); err != nil {
		return hard(err)
	}
	if err = cards.Publish(name+".lease", raw); err != nil {
		return hard(err)
	}
	if err = cards.ConfirmDurable(name+".lease", raw); err != nil {
		return hard(err)
	}
	if err = clearOwnHold(cards, name+".pooled", freeRaw); err != nil {
		return hard(err)
	}
	if err = clearOwnHold(cards, name+".hold", hold); err != nil {
		return hard(err)
	}
	out.WorkingCopyCommit = current.commit
	return out, true, nil
}

type poolBookmark struct {
	Name     string   `json:"name"`
	Remote   *string  `json:"remote"`
	Present  bool     `json:"present"`
	Conflict bool     `json:"conflict"`
	Target   *string  `json:"normal_target"`
	Removed  []string `json:"removed_targets"`
	Added    []string `json:"added_targets"`
	Tracked  bool     `json:"tracked"`
}

func poolBookmarkBindings(ctx context.Context, cfg Config, op string) (map[string]poolBookmark, error) {
	const template = `"{\"name\":" ++ json(name) ++ ",\"remote\":" ++ if(remote, json(remote), "null") ++ ",\"present\":" ++ json(present) ++ ",\"conflict\":" ++ json(conflict) ++ ",\"normal_target\":" ++ if(normal_target, json(normal_target.commit_id()), "null") ++ ",\"removed_targets\":" ++ json(removed_targets.map(|c| c.commit_id())) ++ ",\"added_targets\":" ++ json(added_targets.map(|c| c.commit_id())) ++ ",\"tracked\":" ++ json(tracked) ++ "}\n"`
	raw, err := read(ctx, cfg, cfg.Repository, op, "bookmark", "list", "--all-remotes", "--sort", "name", "-T", template)
	if err != nil {
		return nil, err
	}
	rows := map[string]poolBookmark{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line == "" && len(raw) == 0 {
			break
		}
		var row poolBookmark
		if json.Unmarshal([]byte(line), &row) != nil || row.Name == "" {
			return nil, errors.New("invalid pool bookmark census")
		}
		key := strconv.Quote(row.Name) + "@"
		if row.Remote != nil {
			key += strconv.Quote(*row.Remote)
		}
		if _, duplicate := rows[key]; duplicate {
			return nil, errors.New("duplicate pool bookmark census")
		}
		rows[key] = row
	}
	return rows, nil
}

func poolBookmarkNamed(rows map[string]poolBookmark, name string) bool {
	for _, row := range rows {
		if row.Name == name {
			return true
		}
	}
	return false
}

func poolOwnBookmark(rows map[string]poolBookmark, name, target string) bool {
	row, ok := rows[strconv.Quote(name)+"@"]
	return ok && row.Remote == nil && row.Present && !row.Conflict && !row.Tracked && row.Target != nil && *row.Target == target && len(row.Removed) == 0 && len(row.Added) == 1 && row.Added[0] == target
}

func poolWithoutBookmark(rows map[string]poolBookmark, name string) map[string]poolBookmark {
	copy := make(map[string]poolBookmark, len(rows))
	local := strconv.Quote(name) + "@"
	for key, row := range rows {
		if key != local {
			copy[key] = row
		}
	}
	return copy
}

func poolTaggedSuccessor(ctx context.Context, cfg Config, op, parent, tag string) bool {
	raw, err := read(ctx, cfg, cfg.Repository, op, "op", "log", "--no-graph", "-n", "1", "-T", `id ++ "\x1f" ++ parents.map(|p| p.id()).join(",") ++ "\x1f" ++ user ++ "\n"`)
	parts := strings.Split(oneLine(raw), "\x1f")
	return err == nil && len(parts) == 3 && parts[0] == op && parts[1] == parent && strings.HasPrefix(parts[2], tag+"@")
}
