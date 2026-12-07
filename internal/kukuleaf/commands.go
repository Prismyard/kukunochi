package kukuleaf

import (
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

	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/registrar"
	"github.com/prismyard/kukunochi/internal/roommaintenance"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

type Request struct {
	Action, Name, Revision, Purpose string
	AckBoot                         string
	Acknowledge                     []string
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
	created, err := registrar.Create(ctx, registrar.Config{Repository: d.Roots.Repository, WorkspaceRoot: d.Roots.Workspaces, AllocatorRoot: d.AllocatorRoot(), LockRoot: filepath.Join(d.Roots.State, "registrar"), JJBinary: bound.Reader.Executable, JJSHA256: d.JJ.BinarySHA256, JJEnv: append([]string{}, bound.Reader.Env...), Cap: cap, Capacity: capacity, DefaultLifecycle: "EPHEMERAL_CARRIER", ProtectedBookmark: d.Lines().Primary, GenerationLease: lease}, registrar.Request{Name: request.Name, Revision: request.Revision, CreatedBy: "local", Lifecycle: "EPHEMERAL_CARRIER", LifecycleBasis: "explicit purpose-bound leaf", Purpose: request.Purpose})
	if err != nil {
		return refuse("LEAF_OPEN_FAILED", err, "inspect the retained card, creation receipt and any reconciliation hold; do not reuse a reserved name")
	}
	result.State, result.Registered, result.Revision = "OPEN", true, created.SourceCommit
	result.Card = &state.Reference{Path: created.CardPath, SHA256: created.CardSHA256}
	result.CreationReceipt = &state.Reference{Path: created.CreationReceiptPath, SHA256: created.CreationReceiptSHA256}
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

