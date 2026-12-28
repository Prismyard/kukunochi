package roommaintenance

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/registrar"
	"github.com/prismyard/kukunochi/internal/room"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

type profileGeneration struct {
	*receipt.GenerationLease
	file *os.File
}

func (g profileGeneration) File() *os.File { return g.file }

// RunConfigurationHeld is the portable creation adapter. Admission and physical
// default checks remain the caller's responsibility immediately before this call.
// It borrows the profile's generation lease and acquires only the registrar lock.
func RunConfigurationHeld(ctx context.Context, configuration settings.Configuration, reader jj.Reader, store *receipt.Store, native ...LandedRecovery) (Report, error) {
	o := Report{Schema: "kuku.room-maintenance.v1", State: "DISABLED", Rows: []Row{}}
	d := configuration.View()
	if d.RoomMaintenance == nil || !d.RoomMaintenance.Enabled {
		return o, nil
	}
	fail := func(code string) (Report, error) {
		o.State, o.Code = "INCOMPLETE", code
		return o, errors.New("room maintenance held: " + code)
	}
	if len(native) > 1 {
		return fail("PROFILE_BACKEND")
	}
	options, err := d.RoomMaintenance.Normalized()
	if err != nil || !state.Hex(configuration.Digest(), 64) || d.RoomClose == nil || d.Registrar == nil || store == nil {
		return fail("PROFILE_BINDING")
	}
	lease, err := store.HeldLease()
	if err != nil || !lease.BoundToRoot(d.Roots.Receipts) {
		return fail("GENERATION")
	}
	file, err := store.HeldFile()
	if err != nil {
		return fail("GENERATION")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(options.TimeoutMS)*time.Millisecond)
	defer cancel()
	r := d.Registrar
	lockRoot := filepath.Join(d.Roots.State, "registrar")
	drop, held, err := registrar.AcquireHeld(ctx, lockRoot, d.Roots.Repository, d.Roots.Workspaces)
	if err != nil {
		return fail("REGISTRAR")
	}
	defer drop()
	node, err := os.Hostname()
	if err != nil {
		return fail("NODE")
	}
	close := d.RoomClose
	processes := room.ProcessProfile{Executable: close.ProcessObserver.Path, SHA256: close.ProcessObserver.SHA256, StableDir: close.ObserverDirectory, Environment: append([]string{}, close.ObserverEnvironment...)}
	cfg := Config{Repository: d.Roots.Repository, Workspaces: d.Roots.Workspaces, Receipts: d.Roots.Receipts, State: d.Roots.State, Plans: d.Roots.Plans, SettingsSHA256: configuration.Digest(), Node: node, Options: options, Registrar: registrar.Config{ReceiptRoot: d.Roots.Receipts, Repository: d.Roots.Repository, WorkspaceRoot: d.Roots.Workspaces, AllocatorRoot: d.AllocatorRoot(), LockRoot: lockRoot, JJBinary: d.JJ.Binary, JJSHA256: d.JJ.BinarySHA256, JJEnv: append([]string{}, reader.Env...), Cap: r.RoomCap, Capacity: r.Capacity, DefaultLifecycle: r.DefaultLifecycle, ProtectedBookmark: r.ProtectedRef, Pool: r.Pool, GenerationLease: file}}
	capabilities := Capabilities{Generation: profileGeneration{lease, file}, Registrar: held, Reader: reader, Processes: processes.ObserveForClose}
	if len(native) == 1 {
		capabilities.Landed = native[0]
	}
	o = RunHeld(ctx, cfg, capabilities)
	if o.State != "COMPLETE" && o.State != "DISABLED" {
		return o, errors.New("room maintenance held: " + o.Code)
	}
	return o, nil
}
