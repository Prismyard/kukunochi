// Package roommaintenance repairs retained native lifecycle facts under borrowed
// profile-bound custody. It does not infer release from room names or idleness.
package roommaintenance

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/registrar"
	"github.com/prismyard/kukunochi/internal/room"
	"github.com/prismyard/kukunochi/internal/roompool"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

type Config struct {
	Repository, Workspaces, Receipts, State, Plans string
	SettingsSHA256, Node                           string
	Registrar                                      registrar.Config
	Options                                        settings.RoomMaintenance
}

type Capabilities struct {
	Generation registrar.ReturnGeneration
	Registrar  *registrar.HeldLease
	Reader     jj.Reader
	Processes  func(context.Context, string) (room.ProcessObservation, error)
	Now        func() time.Time
	Landed     LandedRecovery
}

// LandedRecovery is a source-injected native protocol adapter. Its methods are
// sealed to this package; absence never means that retained work is empty.
type LandedRecovery interface {
	intent([]byte, string, string) (string, error)
	headstone([]byte) (string, error)
	repair(context.Context, Config, Capabilities, candidate, *int64, bool) (string, string)
}

type Row struct {
	Workspace   string `json:"workspace"`
	Kind        string `json:"kind"`
	Disposition string `json:"disposition"`
	Code        string `json:"code"`
}

type Report struct {
	Schema    string `json:"schema"`
	State     string `json:"state"`
	Code      string `json:"code,omitempty"`
	Scanned   int    `json:"scanned"`
	Attempted int    `json:"attempted"`
	Remaining int    `json:"remaining"`
	Rows      []Row  `json:"rows"`
}

type candidate struct {
	name, kind, landing, source, lease, code string
}

func canonical(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/" && !strings.ContainsAny(path, "\x00\r\n")
}

// RunHeld acquires neither lease and never releases them. Callers must run it
// before their own registrar acquisition, or lend that exact acquisition here.
func RunHeld(ctx context.Context, cfg Config, c Capabilities) Report {
	o := Report{Schema: "kuku.room-maintenance.v1", State: "DISABLED", Rows: []Row{}}
	if !cfg.Options.Enabled {
		return o
	}
	fail := func(code string) Report { o.State, o.Code = "INCOMPLETE", code; return o }
	options, err := cfg.Options.Normalized()
	if err != nil {
		return fail("PROFILE")
	}
	cfg.Options = options
	for _, path := range []string{cfg.Repository, cfg.Workspaces, cfg.Receipts, cfg.State, cfg.Plans, cfg.Registrar.LockRoot} {
		if !canonical(path) {
			return fail("ROOTS")
		}
	}
	if cfg.Registrar.Repository != cfg.Repository || cfg.Registrar.WorkspaceRoot != cfg.Workspaces || cfg.Registrar.ReceiptRoot != cfg.Receipts || !state.Hex(cfg.SettingsSHA256, 64) || cfg.Node == "" || strings.ContainsAny(cfg.Node, "\x00\r\n") || cfg.Options.RecoverLandedTrains && cfg.Registrar.ProtectedBookmark != "trunk" || c.Reader.Dir != cfg.Repository || c.Reader.Executable != cfg.Registrar.JJBinary || len(c.Reader.Env) == 0 || !slices.Equal(c.Reader.Env, cfg.Registrar.JJEnv) || c.Generation == nil || c.Generation.File() == nil || !c.Generation.BoundToRoot(cfg.Receipts) || cfg.Registrar.GenerationLease != c.Generation.File() || c.Registrar == nil || !c.Registrar.BoundToRoot(cfg.Registrar.LockRoot) || c.Processes == nil {
		return fail("BINDING")
	}
	if options.RecoverLandedTrains && c.Landed == nil {
		return fail("LANDED_BACKEND_UNAVAILABLE")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(options.TimeoutMS)*time.Millisecond)
	defer cancel()
	held := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := c.Generation.Recheck(); err != nil {
			return err
		}
		return c.Registrar.Recheck()
	}
	if held() != nil {
		return fail("CAPABILITY")
	}
	digest, err := qualification.ExecutableDigest(cfg.Registrar.JJBinary)
	if err != nil || digest != cfg.Registrar.JJSHA256 {
		return fail("JJ_PIN")
	}
	cards := filepath.Join(cfg.Workspaces, ".cards")
	root, info, err := state.OpenReadRoot(cards)
	if err != nil {
		return fail("CARD_ROOT")
	}
	defer root.Close()
	pathStable := func() error {
		physical, current, err := state.OpenReadRoot(cards)
		if err != nil {
			return err
		}
		physical.Close()
		if !os.SameFile(info, current) {
			return errors.New("maintenance card pathname changed")
		}
		return held()
	}
	entries, err := boundedNames(root, options.MaxEntries)
	if err != nil {
		return fail("ENTRY_BOUND")
	}
	o.Scanned = len(entries)
	var used int64
	read := func(name string) ([]byte, error) {
		if err := pathStable(); err != nil {
			return nil, err
		}
		if used >= options.MaxBytes {
			return nil, errors.New("maintenance scan byte bound")
		}
		raw, err := state.Read(cards, name, min(int64(4<<20), options.MaxBytes-used))
		used += int64(len(raw))
		if err == nil {
			err = pathStable()
		}
		return raw, err
	}
	pending := map[string]candidate{}
	for _, filename := range entries {
		if held() != nil {
			return fail("SCAN_CANCELLED")
		}
		switch {
		case strings.HasSuffix(filename, ".retiring") && options.RecoverLandedTrains:
			name := strings.TrimSuffix(filename, ".retiring")
			if !room.ValidName(name) || name == "default" {
				return fail("INTENT_NAME")
			}
			raw, err := read(filename)
			if err != nil {
				return fail("INTENT_READ")
			}
			var envelope map[string]json.RawMessage
			if state.Decode(raw, &envelope) != nil {
				return fail("INTENT_READ")
			}
			landing, decodeErr := c.Landed.intent(raw, name, filepath.Join(cfg.Workspaces, name))
			if decodeErr != nil {
				pending["retire:"+name] = candidate{name: name, kind: "retire", code: "UNSUPPORTED_RETAINED_INTENT"}
				continue
			}
			pending["retire:"+name] = candidate{name: name, kind: "retire", landing: landing}
		case strings.HasSuffix(filename, ".returning") && options.RecoverPoolReturns:
			name := strings.TrimSuffix(filename, ".returning")
			if !roompool.ValidName(name) {
				continue
			}
			raw, err := read(filename)
			i, decodeErr := roompool.DecodeReturning(raw)
			if err != nil || decodeErr != nil || i.PoolID != name || i.Root != filepath.Join(cfg.Workspaces, name) {
				if err != nil {
					return fail("RETURN_INTENT_READ")
				}
				pending["return:"+name] = candidate{name: name, kind: "return", code: "UNSUPPORTED_RETAINED_INTENT"}
				continue
			}
			pending["return:"+name] = candidate{name: name, kind: "return", lease: i.LeaseID}
		}
	}

	if options.RecoverLandedTrains {
		for _, filename := range entries {
			if !strings.HasSuffix(filename, ".json") {
				continue
			}
			name := strings.TrimSuffix(filename, ".json")

			if !strings.HasPrefix(name, "train-") || !state.Hex(strings.TrimPrefix(name, "train-"), 32) {
				continue
			}
			if _, ok := pending["retire:"+name]; ok {
				continue
			}
			raw, err := read(filename)
			if err != nil {
				return fail("CARD_READ")
			}
			card, gate := room.AdmitCard(raw, name, filepath.Join(cfg.Workspaces, name))
			if gate != "" || card.Creator != "guard-train" {
				continue
			}
			v := candidate{name: name, kind: "retire", source: card.Source}
			if slices.Contains(entries, name+".retired") {
				raw, err := read(name + ".retired")
				landing, decodeErr := c.Landed.headstone(raw)
				if err != nil || decodeErr != nil {
					return fail("HEADSTONE")
				}
				v.landing = landing
			}
			pending["retire:"+name] = v
		}
	}
	after, err := boundedNames(root, options.MaxEntries)
	now, statErr := root.Stat(".")
	if err != nil || statErr != nil || !os.SameFile(info, now) || !slices.Equal(entries, after) || pathStable() != nil {
		return fail("SCAN_MOVED")
	}
	keys := make([]string, 0, len(pending))
	for key := range pending {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	if len(keys) == 0 {
		o.State = "COMPLETE"
		return o
	}
	last, err := readCursor(cfg)
	if err != nil {
		return fail("CURSOR")
	}
	start, _ := slices.BinarySearch(keys, last)
	for start < len(keys) && keys[start] <= last {
		start++
	}
	if start == len(keys) {
		start = 0
	}
	count := min(options.MaxCandidates, len(keys))
	previous := last
	for n := 0; n < count; n++ {
		if pathStable() != nil {
			return fail("WORK_CANCELLED")
		}
		key := keys[(start+n)%len(keys)]
		v := pending[key]
		row := Row{Workspace: v.name, Kind: v.kind, Disposition: "HELD", Code: "BINDING"}

		if writeCursor(cfg, key) != nil {
			return fail("CURSOR_PUBLICATION")
		}
		if v.code != "" {
			row.Code = v.code
		} else if v.kind == "return" {
			result := registrar.RecoverReturnHeld(ctx, cfg.Registrar, registrar.ReturnRequest{Workspace: v.name, LeaseID: v.lease}, registrar.ReturnCapabilities{Generation: c.Generation, Registrar: c.Registrar, Processes: c.Processes, Now: c.Now})
			row.Disposition, row.Code = result.Disposition, result.Code
		} else {
			disposition, code := c.Landed.repair(ctx, cfg, c, v, &used, slices.Contains(entries, v.name+".retiring") || slices.Contains(entries, v.name+".retired"))
			if code == "READ_BOUND" && o.Attempted > 0 {

				if pathStable() != nil || writeCursor(cfg, previous) != nil {
					return fail("CURSOR_PUBLICATION")
				}
				break
			}
			row.Disposition, row.Code = disposition, code
		}
		o.Rows = append(o.Rows, row)
		o.Attempted++
		previous = key
		if pathStable() != nil {
			return fail("WORK_BOUNDARY")
		}
		if row.Code == "READ_BOUND" {

			break
		}
	}
	o.State, o.Remaining = "COMPLETE", len(keys)-o.Attempted
	return o
}

func boundedNames(root *os.Root, limit int) ([]string, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(limit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > limit {
		return nil, errors.New("maintenance entry bound")
	}
	slices.Sort(names)
	return names, nil
}

func validLanding(s string) bool {
	return strings.HasPrefix(s, "trunk-generation-") && len(s) <= 255 && filepath.Base(s) == s && !strings.ContainsAny(s, "/\\\x00\r\n\t ")
}
