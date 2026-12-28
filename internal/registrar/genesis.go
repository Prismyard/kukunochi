package registrar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

type checkoutPart struct {
	Name   string
	Mode   os.FileMode
	Size   int64
	Device uint64
	Inode  uint64
	MTime  syscall.Timespec
	CTime  syscall.Timespec
	SHA256 string
}
type checkoutFrame struct {
	Device, Inode uint64
	Parts         []checkoutPart
}

// checkoutState observes the default's physical working-copy state without
// running a snapshotting jj command in it. It pins file bytes and identity.
func checkoutState(repository string) (checkoutFrame, error) {
	var result checkoutFrame
	root, info, err := state.OpenReadRoot(filepath.Join(repository, ".jj", "working_copy"))
	if err != nil {
		return result, err
	}
	defer root.Close()
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return result, errors.New("default checkout identity unavailable")
	}
	result.Device, result.Inode = uint64(st.Dev), st.Ino
	d, err := root.Open(".")
	if err != nil {
		return result, err
	}
	entries, err := d.ReadDir(-1)
	err = errors.Join(err, d.Close())
	if err != nil {
		return result, err
	}

	for _, entry := range entries {
		before, err := root.Lstat(entry.Name())
		if err != nil || !before.Mode().IsRegular() || before.Size() < 0 || before.Size() > 256<<20 {
			return result, errors.New("default checkout state is not bounded regular files")
		}
		f, err := root.OpenFile(entry.Name(), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return result, err
		}
		opened, err := f.Stat()
		if err != nil || !os.SameFile(before, opened) {
			f.Close()
			return result, errors.New("default checkout file changed before reading")
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(f, (256<<20)+1))
		after, statErr := f.Stat()
		closeErr := f.Close()
		if err != nil || statErr != nil || closeErr != nil || n != before.Size() || !os.SameFile(before, after) || before.Size() != after.Size() || before.Mode() != after.Mode() || !before.ModTime().Equal(after.ModTime()) {
			return result, errors.New("default checkout file changed while reading")
		}
		fileStat, ok := before.Sys().(*syscall.Stat_t)
		if !ok {
			return result, errors.New("default checkout file identity unavailable")
		}
		result.Parts = append(result.Parts, checkoutPart{entry.Name(), before.Mode(), before.Size(), uint64(fileStat.Dev), fileStat.Ino, sysport.Mtim(fileStat), sysport.Ctim(fileStat), hex.EncodeToString(h.Sum(nil))})
	}

	sortCheckout(result.Parts)
	return result, nil
}
func sortCheckout(parts []checkoutPart) {
	for i := 1; i < len(parts); i++ {
		for j := i; j > 0 && parts[j].Name < parts[j-1].Name; j-- {
			parts[j], parts[j-1] = parts[j-1], parts[j]
		}
	}
}

// genesisAllocator runs only with the outer generation lock and registrar lock
// held. It never snapshots the existing default checkout. Any partial effect
// keeps a durable HOLD and requires explicit reconciliation.
func genesisAllocator(ctx context.Context, c Config, bound string, rows map[string]row, cards *state.Store, pool os.FileInfo) (string, map[string]row, error) {
	refuseGenesis := func(e error) (string, map[string]row, error) { return "", nil, fail("ALLOCATOR_GENESIS", e) }
	name := allocatorName(c)
	d, ok := rows["default"]
	if !ok || len(rows) != 1 || d.root != c.Repository {
		return refuseGenesis(errors.New("allocator genesis requires exactly the configured default workspace"))
	}
	for _, suffix := range []string{".json", ".hold", ".creation-op", ".retired", ".retiring"} {
		present, e := exists(filepath.Join(cards.Path(), name+suffix))
		if e != nil {
			return refuseGenesis(e)
		}
		if present {
			return refuseGenesis(errors.New("allocator has a retained card, hold, receipt or retirement"))
		}
	}
	present, e := exists(c.AllocatorRoot)
	if e != nil {
		return refuseGenesis(e)
	}
	if present {
		return refuseGenesis(errors.New("allocator destination already exists"))
	}
	protected, e := trunk(ctx, c, bound)
	if e != nil {
		return refuseGenesis(e)
	}
	oldCheckout, e := checkoutState(c.Repository)
	if e != nil {
		return refuseGenesis(e)
	}
	node, e := os.Hostname()
	if e != nil || !validText(node, 255) {
		return refuseGenesis(errors.New("node identity unavailable"))
	}
	req := Request{Name: name, Revision: "root()", CreatedBy: "registrar", Lifecycle: "STANDING_LANE", LifecycleBasis: "configured registrar genesis", Purpose: "root-parented sparse allocator"}
	holdBytes, e := holdRecord(req, c.AllocatorRoot, bound, node)
	if e != nil {
		return refuseGenesis(e)
	}
	if e = cards.Publish(name+".hold", holdBytes); e != nil {
		return refuseGenesis(e)
	}
	held := func(cause error) (string, map[string]row, error) {
		return "", nil, fail("ALLOCATOR_RECONCILIATION_HOLD", cause)
	}
	card := struct {
		Schema      string `json:"schema"`
		Kind        string `json:"record_kind"`
		Attribution string `json:"attribution_status"`
		Name        string `json:"workspace_name"`
		Root        string `json:"workspace_root"`
		Created     string `json:"created_at_utc"`
		Node        string `json:"node"`
		Creator     string `json:"created_by"`
		Owner       string `json:"lane_owner"`
		Lifecycle   string `json:"lifecycle_intent"`
		Basis       string `json:"lifecycle_intent_basis"`
		Purpose     string `json:"purpose"`
		Expression  string `json:"source_revision_expression"`
		Source      string `json:"source_commit"`
		Release     string `json:"release_authority"`
		Authority   bool   `json:"authority"`
	}{"bifrost.jj-workspace-card.v1", "creation", "self_declared", name, c.AllocatorRoot, time.Now().UTC().Format(time.RFC3339), node, "registrar", "house", "STANDING_LANE", req.LifecycleBasis, req.Purpose, "root()", strings.Repeat("0", 40), "house", false}
	raw, e := json.Marshal(card)
	if e != nil {
		return held(e)
	}
	cardBytes := append(raw, '\n')
	if e = cards.Publish(name+".json", cardBytes); e != nil {
		return held(e)
	}
	if e = ctx.Err(); e != nil {
		return held(e)
	}
	if e = os.Mkdir(c.AllocatorRoot, 0700); e != nil {
		return held(e)
	}
	_, e = run(ctx, c, c.Repository, "--ignore-working-copy", "workspace", "add", "--name", name, "--revision", "root()", "--sparse-patterns", "full", "--message", "ALLOCATOR: "+name+" (cooperative guide-rail; same-UID race; not an authorization boundary)", c.AllocatorRoot)
	if e != nil {
		return held(fmt.Errorf("allocator workspace add: %w", e))
	}

	control, e := os.OpenFile(filepath.Join(c.AllocatorRoot, ".jj"), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return held(e)
	}
	info, e := control.Stat()
	if e != nil {
		control.Close()
		return held(e)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || !info.IsDir() {
		control.Close()
		return held(errors.New("allocator control directory identity differs"))
	}
	e = errors.Join(control.Chmod(0700), control.Close())
	if e != nil {
		return held(e)
	}
	registered, e := operation(ctx, c)
	if e != nil {
		return held(e)
	}
	registeredRows, e := workspaceRows(ctx, c, registered)
	if e != nil {
		return held(e)
	}
	created, ok := registeredRows[name]
	if !ok || created.root != c.AllocatorRoot || created.parents != strings.Repeat("0", 40) || created.empty != "empty" || created.conflict != "clean" {
		return held(errors.New("allocator registration differs"))
	}
	_, e = run(ctx, c, c.AllocatorRoot, "--config", "snapshot.auto-update-stale=false", "sparse", "set", "--clear")
	if e != nil {
		return held(fmt.Errorf("allocator sparse clear: %w", e))
	}
	final, e := operation(ctx, c)
	if e != nil {
		return held(e)
	}
	finalRows, e := workspaceRows(ctx, c, final)
	if e != nil {
		return held(e)
	}
	a, e := allocator(ctx, c, final, finalRows)
	if e != nil {
		return held(fmt.Errorf("created allocator did not verify: %w", e))
	}
	if a != created {
		return held(errors.New("created allocator registration changed"))
	}
	if finalRows["default"] != d {
		return held(errors.New("default moved during allocator genesis"))
	}
	newProtected, e := trunk(ctx, c, final)
	if e != nil || newProtected != protected {
		return held(errors.New("protected bookmark moved during allocator genesis"))
	}
	newCheckout, e := checkoutState(c.Repository)
	if e != nil || !reflect.DeepEqual(oldCheckout, newCheckout) {
		return held(errors.New("default checkout changed during allocator genesis"))
	}
	if e = cards.Recheck(); e != nil {
		return held(e)
	}
	if e = samePool(c.WorkspaceRoot, pool); e != nil {
		return held(e)
	}
	if e = cards.ConfirmDurable(name+".json", cardBytes); e != nil {
		return held(fmt.Errorf("allocator card changed: %w", e))
	}
	if e = clearOwnHold(cards, name+".hold", holdBytes); e != nil {
		return held(e)
	}
	return final, finalRows, nil
}
