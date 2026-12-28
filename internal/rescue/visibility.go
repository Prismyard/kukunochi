package rescue

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/room"
	"github.com/prismyard/kukunochi/internal/state"
)

type TaskPin = room.RescueTaskPin

// VisibilityPolicy belongs to the trusted admission adapter, never the request.
// The zero value is the standalone same-UID route. AllUsers selects the pinned,
// already installed host-qualified helper. A failure cannot switch routes.
type VisibilityPolicy struct {
	AllUsers *room.ProcessProfile `json:"-"`
	Allow    []TaskPin            `json:"-"`
}

// Compare the whole proof on both sides of a repair under the generation lock.
// This is evidence at observation time. A future opener is outside the proof.
type VisibilityProof struct {
	Route  string `json:"route"`
	Digest string `json:"digest"`
}

var errVisibility = errors.New("repair process exclusion unproven")

const maxIsolatedTasks = 16

// The installed process observer has a fixed name followed by the digest
// in the signed permission. Neither a user nor a grant can select a path.
const rescueObserverPrefix = "/etc/kukunochi/room-process/bifrost-room-process-"

type visibilityTarget struct {
	Path, BootID       string
	Device, Inode      uint64
	Owner, Group, Mode uint32
	UID                int
	Namespaces         [3]uint64
}

func readVisibilityTarget(path string) (visibilityTarget, error) {
	root, info, err := state.OpenReadRoot(path)
	if err != nil {
		return visibilityTarget{}, errVisibility
	}

	s, ok := info.Sys().(*syscall.Stat_t)
	if root.Close() != nil || !ok || !info.IsDir() || s.Ino == 0 || s.Dev == 0 || os.Getuid() != os.Geteuid() {
		return visibilityTarget{}, errVisibility
	}
	boot, _, err := room.ProcessIdentity(os.Getpid())
	if err != nil {
		return visibilityTarget{}, errVisibility
	}
	target := visibilityTarget{Path: path, BootID: boot, Device: uint64(s.Dev), Inode: s.Ino, Owner: s.Uid, Group: s.Gid, Mode: uint32(s.Mode), UID: os.Geteuid()}

	for i, kind := range [...]string{"pid", "user", "mnt"} {
		info, err := os.Stat("/proc/self/ns/" + kind)
		if err != nil {
			return visibilityTarget{}, errVisibility
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Ino == 0 {
			return visibilityTarget{}, errVisibility
		}
		target.Namespaces[i] = st.Ino
	}
	return target, nil
}

// Only the production methods below choose authority. Tests supply synthetic
// observations to the private decision method without opening a process.
type visibilityOps struct {
	target  func(string) (visibilityTarget, error)
	local   func(context.Context, string, int) room.ProcessVisibility
	all     func(room.ProcessProfile, context.Context, string) (room.ProcessObservation, error)
	witness func(context.Context, TaskPin, uint64) (string, error)
}

func (v VisibilityPolicy) Observe(ctx context.Context, checkout string) (VisibilityProof, error) {
	if runtime.GOOS != "linux" {
		return VisibilityProof{}, errVisibility
	}
	return v.inspect(ctx, checkout, visibilityOps{readVisibilityTarget, room.ObserveProcessVisibility, room.ProcessProfile.Observe, room.VerifyRescueTask})
}

func visibilityPath(path string) bool {
	return len(path) > 1 && len(path) <= 4096 && utf8.ValidString(path) && filepath.IsAbs(path) &&
		filepath.Clean(path) == path && !strings.ContainsAny(path, "\x00\r\n")
}

func validTick(s string) bool {
	n, err := strconv.ParseUint(s, 10, 64)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == s
}

func (v VisibilityPolicy) inspect(ctx context.Context, checkout string, ops visibilityOps) (VisibilityProof, error) {
	if ctx == nil || ctx.Err() != nil || !visibilityPath(checkout) || len(v.Allow) > maxIsolatedTasks ||
		(v.AllUsers != nil && v.Allow != nil) || (v.Allow != nil && len(v.Allow) == 0) {
		return VisibilityProof{}, errVisibility
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	target, err := ops.target(checkout)
	boot := target.BootID
	if err != nil || target.Path != checkout || target.UID < 0 || target.Device == 0 || target.Inode == 0 || slices.Contains(target.Namespaces[:], uint64(0)) || len(boot) != 36 ||
		boot[8] != '-' || boot[13] != '-' || boot[18] != '-' || boot[23] != '-' || !state.Hex(strings.ReplaceAll(boot, "-", ""), 32) {
		return VisibilityProof{}, errVisibility
	}

	evidence := struct {
		Schema, Route string
		Target        visibilityTarget
		Observer      *room.ProcessProfile
		Pins          []TaskPin
		Isolation     []string
		Exceptions    []room.ProcessState
	}{Schema: "kuku.rescue-visibility.v1", Route: "same-uid", Target: target, Pins: slices.Clone(v.Allow)}
	if v.AllUsers != nil {
		profile := *v.AllUsers
		if !state.Hex(profile.SHA256, 64) || profile.Executable != rescueObserverPrefix+profile.SHA256 ||
			!visibilityPath(profile.StableDir) || len(profile.Environment) != 0 {
			return VisibilityProof{}, errVisibility
		}

		profile.Environment = []string{}
		evidence.Route, evidence.Observer = "all-users", &profile
		observation, err := ops.all(profile, ctx, checkout)
		parsed := room.ParseProcessObservation(observation.Raw, observation.Diagnostics)
		if err != nil || !observation.Complete || observation.Leases == nil || len(observation.Leases) != 0 ||
			!parsed.Complete || len(parsed.Leases) != 0 {
			return VisibilityProof{}, errVisibility
		}
	} else {
		pins := evidence.Pins
		if len(pins) > 0 {
			evidence.Route = "same-uid-allowlist"
			for i, p := range pins {
				if p.TID < 1 || p.PID < 1 || p.TID > 1<<31-1 || p.PID > 1<<31-1 || p.BootID != boot || int(p.UID) != target.UID ||
					i > 0 && pins[i-1].TID >= p.TID || !validTick(p.StartTicks) || !validTick(p.LeaderStartTicks) ||
					p.PID == p.TID && p.StartTicks != p.LeaderStartTicks || !visibilityPath(p.Executable) ||
					strings.HasSuffix(p.Executable, " (deleted)") || !state.Hex(p.ExecutableSHA256, 64) {
					return VisibilityProof{}, errVisibility
				}
				digest, err := ops.witness(ctx, p, target.Device)
				if err != nil || !state.Hex(digest, 64) || ctx.Err() != nil {
					return VisibilityProof{}, errVisibility
				}
				evidence.Isolation = append(evidence.Isolation, digest)
			}
		}
		scan := ops.local(ctx, checkout, target.UID)
		if ctx.Err() != nil || !visibilityClear(scan, target, pins) {
			return VisibilityProof{}, errVisibility
		}
		for _, p := range scan.Processes {
			if p.Uninspectable {
				evidence.Exceptions = append(evidence.Exceptions, p)
			}
		}
		for i, p := range pins {
			digest, err := ops.witness(ctx, p, target.Device)
			if err != nil || digest != evidence.Isolation[i] || ctx.Err() != nil {
				return VisibilityProof{}, errVisibility
			}
		}
	}
	after, err := ops.target(checkout)
	if err != nil || after != target || ctx.Err() != nil {
		return VisibilityProof{}, errVisibility
	}
	raw, err := json.Marshal(evidence)
	if err != nil {
		return VisibilityProof{}, errVisibility
	}
	return VisibilityProof{Route: evidence.Route, Digest: state.Digest(raw)}, nil
}

// A permission-only task defect can be discharged exclusively by the paired,
// independent object witnesses above. Every other diagnostic, duplicate,
// missing pin, holder, mixed cause or unmatched count holds the operation.
func visibilityClear(scan room.ProcessVisibility, target visibilityTarget, pins []TaskPin) bool {
	if scan.BootID != target.BootID || scan.Leases == nil || len(scan.Leases) != 0 || len(scan.Problems) != 0 ||
		len(scan.Processes) == 0 || len(scan.Processes) > 131072 {
		return false
	}
	var expected room.ProcessDiagnosticCounts
	last, matched, unknown := 0, 0, 0
	for _, p := range scan.Processes {
		if p.PID <= last || !validTick(p.StartTicks) {
			return false
		}
		last = p.PID
		pinned := matched < len(pins) && pins[matched].TID == p.PID
		if pinned {
			if p.StartTicks != pins[matched].StartTicks {
				return false
			}
			matched++
		}
		if p.State == room.ProcessNonHolder && !p.Uninspectable && p.Reason == "" {
			continue
		}
		if p.State != room.ProcessUnknown || !pinned || !p.Uninspectable {
			return false
		}
		switch p.Reason {
		case "task snapshot unavailable":
			expected.Namespace++
		case "reference":
			expected.Reference++
		case "mapping":
			expected.Mapping++
		default:
			return false
		}
		unknown++
	}
	for _, pin := range pins {
		i, ok := slices.BinarySearchFunc(scan.Processes, pin.PID, func(p room.ProcessState, pid int) int { return p.PID - pid })
		if !ok || scan.Processes[i].StartTicks != pin.LeaderStartTicks {
			return false
		}
	}
	return matched == len(pins) && unknown < len(scan.Processes) && scan.Complete == (unknown == 0) && scan.Counts == expected
}
