// Package kukuleaf owns explicit, profile-bound workspace lifecycles.
package kukuleaf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/registrar"
	"github.com/prismyard/kukunochi/internal/room"
	"github.com/prismyard/kukunochi/internal/roommaintenance"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

type Request struct {
	Action, Name, Revision, Purpose, AttachBough string
	cardPin                                      string
	AckBoot                                      string
	Acknowledge                                  []string
}

type Result struct {
	Schema          string           `json:"schema"`
	Action          string           `json:"action"`
	Name            string           `json:"name"`
	Root            string           `json:"root,omitempty"`
	State           string           `json:"state"`
	Registered      bool             `json:"registered"`
	SettingsSHA256  string           `json:"settings_sha256,omitempty"`
	Primary         string           `json:"primary,omitempty"`
	Revision        string           `json:"revision,omitempty"`
	Card            *state.Reference `json:"card,omitempty"`
	CreationReceipt *state.Reference `json:"creation_receipt,omitempty"`
	CloseIntent     *state.Reference `json:"close_intent,omitempty"`
	CloseReceipt    *state.Reference `json:"close_receipt,omitempty"`
	Code            string           `json:"code,omitempty"`
	Message         string           `json:"message,omitempty"`
	Fix             string           `json:"fix,omitempty"`
}

var leafName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func validRequest(r Request) bool {
	if r.AttachBough != "" && (r.Action != "open" || r.Revision != "" || !leafName.MatchString(r.AttachBough)) {
		return false
	}
	if !leafName.MatchString(r.Name) || r.Name == "default" {
		return false
	}
	if r.Action != "close" && (r.AckBoot != "" || len(r.Acknowledge) != 0) {
		return false
	}
	if _, err := requestedAcknowledgments(r); err != nil {
		return false
	}
	switch r.Action {
	case "open":
		return len(r.Revision) <= 512 && len(r.Purpose) > 0 && len(r.Purpose) <= 512 && strings.TrimSpace(r.Purpose) != "" && !strings.ContainsAny(r.Revision+r.Purpose, "\x00\r\n\t")
	case "inspect", "close":
		return r.Revision == "" && r.Purpose == ""
	}
	return false
}

// Run admits one immutable profile. No caller name grants workspace authority.
// The optional admission factory is source composition for installed custody.
func Run(ctx context.Context, reference string, request Request, asJSON bool, streams guardruntime.Streams, admit kukulocal.AdmissionFactory, landed ...roommaintenance.LandedRecovery) int {
	result := Result{Schema: "kuku.leaf-result.v1", Action: request.Action, Name: request.Name, State: "REFUSED"}
	refuse := func(code string, err error, fix string) int {
		result.Code, result.Message, result.Fix = code, err.Error(), fix
		return writeResult(result, asJSON, streams)
	}
	if ctx == nil || !validRequest(request) {
		return refuse("LEAF_ARGUMENT_INVALID", errors.New("leaf needs a neutral name and an explicit open, inspect or close request"), "use leaf open NAME --purpose TEXT, leaf inspect NAME, or leaf close NAME")
	}
	ref, err := state.ParseReference(reference)
	if err != nil {
		return refuse("LEAF_PROFILE_REFUSED", err, "supply an immutable profile FILE@SHA256")
	}
	configuration, err := settings.Load(ref)
	if err != nil {
		return refuse("LEAF_PROFILE_REFUSED", err, "inspect the exact retained profile")
	}
	d := configuration.View()
	if request.Name == filepath.Base(d.AllocatorRoot()) {
		return refuse("LEAF_ARGUMENT_INVALID", errors.New("leaf name is reserved for the selected profile's allocator"), "choose a distinct neutral workspace name")
	}
	result.Root = filepath.Join(d.Roots.Workspaces, request.Name)
	result.SettingsSHA256, result.Primary = configuration.Digest(), d.Lines().Primary
	if request.Action == "close" && d.LeafObserver != settings.SameUIDProcObserver {
		return refuse("LEAF_OBSERVER_UNAVAILABLE", errors.New("leaf retirement requires the explicit same-UID /proc cwd and fd observer setting; no closure was attempted"), "configure leaf_observer=same-uid-proc-cwd-fd-v1 on a supported Linux host")
	}

	admittedFresh := admit == nil
	if admit == nil {
		admit = func(ctx context.Context, _ settings.Configuration, ref state.Reference) (*kukulocal.Binding, error) {
			return kukulocal.Open(ctx, ref.Path+"@"+ref.SHA256)
		}
	}
	bound, err := admit(ctx, configuration, ref)
	if err != nil {
		return refuse("LEAF_ADMISSION_REFUSED", err, "inspect the selected repository, tool pins and immutable profile")
	}
	if bound == nil || bound.Close == nil || bound.Recheck == nil || bound.Configuration.Digest() != configuration.Digest() || bound.Reader.Executable != d.JJ.Binary {
		if bound != nil && bound.Close != nil {
			_ = bound.Close()
		}
		return refuse("LEAF_ADMISSION_REFUSED", errors.New("admission does not bind the exact profile and lifetime"), "use the source-owned admission for this profile")
	}
	defer bound.Close()
	if !admittedFresh {
		if err := bound.Recheck(ctx); err != nil {
			return refuse("LEAF_ADMISSION_REFUSED", err, "inspect changed repository or profile bindings")
		}
	}
	if request.Action == "inspect" {
		observation, err := observe(ctx, bound, request.Name)
		if err != nil {
			return refuse("LEAF_INSPECTION_HELD", err, "preserve the leaf and inspect its exact held condition")
		}
		result.State, result.Registered, result.Revision, result.Card = "OPEN", true, observation.Target.Commit, &observation.Card
		return writeResult(result, asJSON, streams)
	}
	store, err := receipt.OpenStore(d.Roots.Receipts)
	if err != nil {
		return refuse("LEAF_GENERATION_LOCK_REFUSED", err, "inspect the configured receipt root without relocating it")
	}
	defer store.Close()
	release, cancelled, err := acquireWaiting(ctx, store, streams.Stderr)
	if cancelled {
		return refuse("LEAF_CANCELLED", ctx.Err(), "retry only after inspecting the retained lifecycle evidence")
	}
	if err != nil {
		return refuse("LEAF_GENERATION_LOCK_REFUSED", err, "inspect the configured generation lock")
	}
	defer release()
	lease, err := store.HeldFile()
	if err != nil {
		return refuse("LEAF_GENERATION_LOCK_REFUSED", err, "inspect the configured generation lock")
	}
	if request.Action == "close" {
		return closeLeaf(ctx, bound, request, result, asJSON, streams, store, lease)
	}
	basis := "explicit purpose-bound leaf"
	var membership *state.Store
	var member boughMember
	if request.AttachBough != "" {
		fail := func(err error) int {
			return refuse("LEAF_BOUGH_HELD", err, "select an exact completed local Bough with Stones off")
		}
		roots, snap, err := kukulocal.PublicBoughSnapshot(ctx, configuration)
		if err != nil {
			return fail(err)
		}
		var row boughpublic.Live
		for _, r := range snap.Generations() {
			if r.Formation.Name == request.AttachBough {
				row = r
				break
			}
		}
		if row.Event.Phase != "complete" || !state.Hex(row.Event.Head, 40) || d.StonesMode() != settings.StonesOff || d.Mode() != settings.LandingLocal || d.Policy != "wild" || d.LeafObserver != settings.SameUIDProcObserver {
			return fail(errors.New("completed OFF generation and process observation required"))
		}

		op, err := boughpublic.AcquireOperation(roots, row.Key)
		if err != nil {
			return fail(err)
		}
		defer op.Close()

		releaseRegistrar, _, err := registrar.AcquireWithFile(ctx, filepath.Join(d.Roots.State, "registrar"), d.Roots.Repository, d.Roots.Workspaces)
		if err != nil {
			return fail(err)
		}
		releaseRegistrar()
		membership, err = state.OpenExistingWriter(d.Roots.State, forbidden(d))
		if err != nil {
			return fail(err)
		}
		defer membership.Close()
		member = boughMember{Schema: memberSchema, Formation: row.Key.FormationSHA256, Profile: configuration.Digest(), Name: request.Name, Source: row.Event.Head}
		names, err := membership.List(member.prefix())
		if err != nil || len(names) >= 256 {
			return fail(errors.Join(err, errors.New("attachment census unavailable or full")))
		}
		request.Revision = "commit_id(" + member.Source + ")"
		basis = member.basis()
	}
	if request.Revision == "" {
		request.Revision = "bookmarks(exact:" + strconv.Quote(d.Lines().Primary) + ")"
	}
	cap := 256
	var capacity *settings.RoomCapacity
	if d.Registrar != nil {
		cap = d.Registrar.RoomCap
		capacity = d.Registrar.Capacity
	}
	if err = bound.Recheck(ctx); err != nil {
		return refuse("LEAF_ADMISSION_REFUSED", err, "inspect the changed profile before retrying")
	}
	if d.RoomMaintenance != nil && d.RoomMaintenance.Enabled && bound.CheckDefaultNow == nil {
		return refuse("LEAF_DEFAULT_CHECK_REFUSED", errors.New("maintenance requires a source-owned physical default check"), "use the source-owned admission for this profile")
	}
	if bound.CheckDefaultNow != nil {
		if err = bound.CheckDefaultNow(ctx); err != nil {
			return refuse("LEAF_DEFAULT_CHECK_REFUSED", err, "inspect the configured default checkout and resolve the reported mismatch before retrying")
		}
	}
	if _, err := roommaintenance.RunConfigurationHeld(ctx, configuration, bound.Reader, store, landed...); err != nil {
		return refuse("LEAF_MAINTENANCE_HELD", err, "preserve lifecycle journals and inspect the exact configured maintenance bounds and capabilities")
	}
	if d.RoomMaintenance != nil && d.RoomMaintenance.Enabled {
		if err := bound.Recheck(ctx); err != nil {
			return refuse("LEAF_ADMISSION_REFUSED", err, "inspect the changed profile after room maintenance")
		}
		if bound.CheckDefaultNow == nil {
			return refuse("LEAF_DEFAULT_CHECK_REFUSED", errors.New("maintenance requires a source-owned physical default check"), "use the source-owned admission for this profile")
		}
		if err := bound.CheckDefaultNow(ctx); err != nil {
			return refuse("LEAF_DEFAULT_CHECK_REFUSED", err, "inspect the physical default after room maintenance")
		}
	}
	created, err := registrar.Create(ctx, registrar.Config{Repository: d.Roots.Repository, WorkspaceRoot: d.Roots.Workspaces, AllocatorRoot: d.AllocatorRoot(), LockRoot: filepath.Join(d.Roots.State, "registrar"), JJBinary: bound.Reader.Executable, JJSHA256: d.JJ.BinarySHA256, JJEnv: append([]string{}, bound.Reader.Env...), Cap: cap, Capacity: capacity, DefaultLifecycle: "EPHEMERAL_CARRIER", ProtectedBookmark: d.Lines().Primary, GenerationLease: lease}, registrar.Request{Name: request.Name, Revision: request.Revision, CreatedBy: "local", Lifecycle: "EPHEMERAL_CARRIER", LifecycleBasis: basis, Purpose: request.Purpose})
	if err != nil {
		return refuse("LEAF_OPEN_FAILED", err, "inspect the retained card, creation receipt and any reconciliation hold; do not reuse a reserved name")
	}
	result.State, result.Registered, result.Revision = "OPEN", true, created.SourceCommit
	result.Card = &state.Reference{Path: created.CardPath, SHA256: created.CardSHA256}
	result.CreationReceipt = &state.Reference{Path: created.CreationReceiptPath, SHA256: created.CreationReceiptSHA256}
	if membership != nil {
		member.Card = created.CardSHA256
		raw, err := state.Encode(member)
		if err == nil && created.SourceCommit == member.Source {
			err = membership.Publish(member.filename(), raw)
		} else {
			err = errors.Join(err, errors.New("attached source changed"))
		}
		if err != nil {
			result.State = "HELD"
			return refuse("LEAF_MEMBERSHIP_HELD", err, "preserve this registered leaf and resolve its membership before retiring")
		}
	}
	return writeResult(result, asJSON, streams)
}

func writeResult(result Result, asJSON bool, streams guardruntime.Streams) int {
	status := 0
	if result.Code != "" {
		status = 1
	}
	if asJSON {
		if streams.Stdout == nil || json.NewEncoder(streams.Stdout).Encode(result) != nil {
			return 1
		}
		return status
	}
	if status != 0 {
		if streams.Stderr != nil {
			_, _ = fmt.Fprintf(streams.Stderr, "kuku: %s: %s\nfix: %s\n", result.Code, strconv.QuoteToGraphic(result.Message), result.Fix)
		}
		return status
	}
	if streams.Stdout == nil {
		return 1
	}
	_, err := fmt.Fprintf(streams.Stdout, "leaf %s %s at %s\n", result.Name, result.State, result.Root)
	if err == nil && result.CloseReceipt != nil {
		_, err = fmt.Fprintf(streams.Stdout, "close_receipt=%s@%s\n", result.CloseReceipt.Path, result.CloseReceipt.SHA256)
	}
	if err != nil {
		return 1
	}
	return 0
}

func forbidden(d settings.DTO) []string {
	return []string{d.Roots.Repository, d.Roots.Workspaces, d.Roots.Receipts, d.Roots.Install, d.Roots.Boughs}
}

func childFiles(generation, registrar *os.File) []*os.File {
	return []*os.File{generation, registrar}
}

// acquireWaiting takes the shared generation lock, waiting while another
// guarded command holds it. The wait can last as long as that command's
// checks, so the first refusal says once what is being waited for.
func acquireWaiting(ctx context.Context, store *receipt.Store, diagnostics io.Writer) (release func() error, cancelled bool, err error) {
	announced := false
	for {
		release, err = store.Acquire(ctx)
		if !errors.Is(err, receipt.ErrLockHeld) {

			return release, errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded), err
		}
		if !announced && diagnostics != nil {
			_, _ = fmt.Fprintln(diagnostics, "kuku leaf: waiting for another guarded command to release this profile's receipt lock; interrupt to stop waiting, nothing has been changed")
		}
		announced = true
		select {
		case <-ctx.Done():
			return nil, true, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// A membership is immutable and generation-specific. No name prefix, path,
// purpose string or shared commit alone authorizes closing another leaf.
const memberSchema = "kuku.bough-leaf.v1"

type boughMember struct{ Schema, Formation, Profile, Name, Source, Card string }

func (m boughMember) prefix() string   { return "attached-" + m.Formation + "-" }
func (m boughMember) filename() string { return m.prefix() + m.Name + ".json" }
func (m boughMember) basis() string    { return "attached Bough " + m.Formation }

// CloseAttached runs only under the caller's generation and operation leases.
// Individual closes keep their normal intent, process fence and headstone.
func CloseAttached(ctx context.Context, cfg settings.Configuration, reference, formation string, store *receipt.Store, cascade bool) (err error) {
	d := cfg.View()
	if ctx == nil || store == nil || store.Root() != d.Roots.Receipts || !state.Hex(formation, 64) || d.StonesMode() != settings.StonesOff || d.Mode() != settings.LandingLocal || d.Policy != "wild" {
		return errors.New("local OFF generation required")
	}
	generation, err := store.HeldFile()
	if err != nil {
		return err
	}
	records, err := state.OpenExistingWriter(d.Roots.State, forbidden(d))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, records.Close()) }()
	names, err := records.List(boughMember{Formation: formation}.prefix())
	if err != nil || len(names) > 256 {
		return errors.Join(err, errors.New("attachment census unavailable or excessive"))
	}
	cards := filepath.Join(d.Roots.Workspaces, ".cards")
	if err := checkAttachmentIndex(cards, formation, names); err != nil {
		return err
	}
	if len(names) == 0 {
		return nil
	}
	if d.LeafObserver != settings.SameUIDProcObserver {
		return errors.New("attached leaves require process observer")
	}
	bound, err := kukulocal.Open(ctx, reference)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, bound.Close()) }()
	if bound.Configuration.Digest() != cfg.Digest() {
		return errors.New("leaf profile changed")
	}
	var pending []boughMember
	for _, filename := range names {
		var m boughMember
		raw, e := records.Read(filename, 4096)
		if e != nil || state.Decode(raw, &m) != nil || m.Schema != memberSchema || m.Profile != cfg.Digest() || m.Formation != formation || !leafName.MatchString(m.Name) || m.Name == "default" || m.Name == filepath.Base(d.AllocatorRoot()) || m.filename() != filename || !state.Hex(m.Source, 40) || !state.Hex(m.Card, 64) {
			return errors.Join(e, errors.New("invalid Bough leaf membership"))
		}
		root := filepath.Join(d.Roots.Workspaces, m.Name)
		card, e := state.Read(cards, m.Name+".json", 1<<20)
		if errors.Is(e, os.ErrNotExist) {
			var stone retirementHeadstone
			raw, e = state.Read(cards, m.Name+".retired", maxRetirementBytes)
			if e != nil || state.Decode(raw, &stone) != nil || !validRetirementHeadstone(stone) || stone.State != "RETIRED" || !stone.FolderRemoved || stone.Retirement.SettingsSHA256 != m.Profile || stone.Retirement.Repository != d.Roots.Repository || stone.Retirement.Name != m.Name || stone.Retirement.Before.Root != root || stone.Retirement.Before.Card.SHA256 != m.Card {
				return errors.Join(e, errors.New("missing exact attached retirement headstone"))
			}
			if _, e = os.Lstat(root); !errors.Is(e, os.ErrNotExist) {
				return errors.New("retired leaf root reappeared")
			}

			if _, e = os.Lstat(filepath.Join(cards, m.Name+".retiring")); e == nil {
				if !cascade {
					return errors.New("unfinished leaf cleanup requires cascade")
				}
				pending = append(pending, m)
			} else if !errors.Is(e, os.ErrNotExist) {
				return e
			}
			continue
		}
		admitted, gate := room.AdmitCard(card, m.Name, root)
		if e != nil || gate != "" || state.Digest(card) != m.Card || admitted.LifecycleBasis != m.basis() || admitted.Source != m.Source || admitted.Lifecycle != "EPHEMERAL_CARRIER" {
			return errors.Join(e, errors.New("attached card differs from membership"))
		}
		if !cascade {
			return errors.New("attached leaves require --cascade with the exact formation SHA256")
		}
		if _, e = os.Lstat(filepath.Join(cards, m.Name+".retiring")); errors.Is(e, os.ErrNotExist) {
			before, e := observe(ctx, bound, m.Name)
			if e != nil || before.Card.SHA256 != m.Card {
				return errors.Join(e, fmt.Errorf("LEAF_CLASSIFICATION_HELD %s", m.Name))
			}
			if _, e = observeProcesses(ctx, root); e != nil {
				return fmt.Errorf("LEAF_PROCESS_HELD %s: %w", m.Name, e)
			}
		} else if e != nil {
			return e
		}
		pending = append(pending, m)
	}
	for _, m := range pending {
		if err = bound.Recheck(ctx); err != nil {
			return err
		}
		var out bytes.Buffer
		r := Result{Schema: "kuku.leaf-result.v1", Action: "close", Name: m.Name, Root: filepath.Join(d.Roots.Workspaces, m.Name), SettingsSHA256: m.Profile, Primary: d.Lines().Primary}
		code := closeLeaf(ctx, bound, Request{Action: "close", Name: m.Name, cardPin: m.Card}, r, true, guardruntime.Streams{Stdout: &out, Stderr: io.Discard}, store, generation)
		var result Result
		if state.Decode(out.Bytes(), &result) != nil || code != 0 || result.State != "RETIRED" || result.CloseReceipt == nil {
			return fmt.Errorf("attached leaf %s held %s %s", m.Name, result.Code, result.Message)
		}
	}
	return records.Recheck()
}

// A registrar crash can leave a creation card before the membership record
// is durable. Such a leaf blocks retirement and can only be closed explicitly.
func checkAttachmentIndex(cards, formation string, names []string) error {
	root, _, err := state.OpenReadRoot(cards)
	if errors.Is(err, os.ErrNotExist) && len(names) == 0 {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	files, err := dir.Readdirnames(16385)
	if err != nil && !errors.Is(err, io.EOF) || len(files) > 16384 {
		return errors.Join(err, errors.New("leaf card directory unavailable or excessive"))
	}
	known := map[string]bool{}
	for _, name := range names {
		known[name] = true
	}
	var total int
	for _, file := range files {
		if !strings.HasSuffix(file, ".json") {
			continue
		}
		member := boughMember{Formation: formation, Name: strings.TrimSuffix(file, ".json")}
		raw, err := state.Read(cards, file, 1<<20)
		total += len(raw)
		var card map[string]any
		if err != nil || total > 16<<20 || state.Decode(raw, &card) != nil {
			return errors.Join(err, errors.New("unreadable leaf card census"))
		}
		if card["lifecycle_intent_basis"] == member.basis() && !known[member.filename()] {
			return fmt.Errorf("unindexed attached leaf %q requires explicit close", member.Name)
		}
	}
	return nil
}
