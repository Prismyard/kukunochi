package kukuleaf

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/prismyard/kukunochi/internal/room"
)

const observerScope = "same-UID /proc cwd and fd"

type processAcknowledgment struct {
	BootID     string `json:"boot_id"`
	PID        int    `json:"pid"`
	StartTicks string `json:"start_ticks"`
}

type processObservation struct {
	Scope           string                  `json:"scope"`
	UID             int                     `json:"uid"`
	Complete        bool                    `json:"complete"`
	Leases          []room.ProcessLease     `json:"leases"`
	Evidence        *room.ProcessVisibility `json:"evidence,omitempty"`
	Acknowledgments []processAcknowledgment `json:"acknowledgments,omitempty"`
}

func observeProcesses(ctx context.Context, target string) (processObservation, error) {
	return observeAcknowledgedProcesses(ctx, target, nil)
}

func observeAcknowledgedProcesses(ctx context.Context, target string, acks []processAcknowledgment) (processObservation, error) {
	v := room.ObserveProcessVisibility(ctx, target, os.Geteuid())
	out := processObservation{Scope: observerScope, UID: os.Geteuid(), Complete: v.Complete, Leases: v.Leases, Evidence: &v, Acknowledgments: append([]processAcknowledgment(nil), acks...)}
	if len(v.Leases) != 0 {
		return out, fmt.Errorf("observed %d process leases", len(v.Leases))
	}
	if len(v.Problems) != 0 {
		return out, errors.New(strings.Join(v.Problems, "; "))
	}
	byPID := map[int]processAcknowledgment{}
	for _, ack := range acks {
		if ack.BootID != v.BootID || ack.PID < 1 || ack.StartTicks == "" || byPID[ack.PID].PID != 0 {
			return out, errors.New("process acknowledgment boot or identity invalid")
		}
		boot, start, err := room.ProcessIdentity(ack.PID)
		if err != nil || boot != ack.BootID || start != ack.StartTicks {
			return out, errors.New("process acknowledgment is stale; operation held")
		}
		byPID[ack.PID] = ack
	}
	unknown := 0
	missing := []string{}
	for _, p := range v.Processes {
		if p.State == room.ProcessHolder {
			return out, errors.New("observed holder always overrides acknowledgment")
		}
		if p.State != room.ProcessUnknown {
			continue
		}
		unknown++
		ack, ok := byPID[p.PID]
		if !p.Uninspectable {
			return out, fmt.Errorf("process %d@%s remains UNKNOWN (%s); this condition cannot be acknowledged", p.PID, p.StartTicks, p.Reason)
		}
		if !ok || p.StartTicks != ack.StartTicks {
			missing = append(missing, fmt.Sprintf("--ack-uninspectable %d@%s", p.PID, p.StartTicks))
		}
	}
	if len(missing) != 0 {
		return out, fmt.Errorf("process inspection is permission-denied; inspect these generations or explicitly repeat this close with --ack-boot %s %s", v.BootID, strings.Join(missing, " "))
	}
	if !v.Complete && unknown == 0 {
		return out, errors.New("process observation incomplete outside acknowledged process inspection")
	}

	return out, nil
}

func requestedAcknowledgments(r Request) ([]processAcknowledgment, error) {
	if len(r.Acknowledge) == 0 {
		if r.AckBoot != "" {
			return nil, errors.New("ack boot requires a process identity")
		}
		return nil, nil
	}
	if len(r.AckBoot) != 36 {
		return nil, errors.New("acknowledgment needs the exact observed boot ID")
	}
	acks := []processAcknowledgment{}
	seen := map[int]bool{}
	for _, value := range r.Acknowledge {
		parts := strings.Split(value, "@")
		if len(parts) != 2 {
			return nil, errors.New("acknowledgment must be PID@START_TICKS")
		}
		pid, err := strconv.Atoi(parts[0])
		if err != nil || pid < 1 || strconv.Itoa(pid) != parts[0] || seen[pid] {
			return nil, errors.New("acknowledgment PID invalid or duplicate")
		}
		n, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil || strconv.FormatUint(n, 10) != parts[1] {
			return nil, errors.New("acknowledgment start ticks invalid")
		}
		seen[pid] = true
		acks = append(acks, processAcknowledgment{r.AckBoot, pid, parts[1]})
	}
	slices.SortFunc(acks, func(a, b processAcknowledgment) int { return a.PID - b.PID })
	return acks, nil
}

func validateNewAcknowledgments(v processObservation, acks []processAcknowledgment) error {
	for _, ack := range acks {
		found := false
		if v.Evidence == nil {
			return errors.New("process evidence unavailable")
		}
		for _, p := range v.Evidence.Processes {
			if p.PID == ack.PID && p.StartTicks == ack.StartTicks && p.State == room.ProcessUnknown && p.Uninspectable && v.Evidence.BootID == ack.BootID {
				found = true
			}
		}
		if !found {
			return errors.New("acknowledgment is permitted only for a currently observed uninspectable process")
		}
	}
	return nil
}

func recheckAcknowledgments(acks []processAcknowledgment) error {
	for _, ack := range acks {
		boot, start, err := room.ProcessIdentity(ack.PID)
		if err != nil || boot != ack.BootID || start != ack.StartTicks {
			return errors.New("durable process acknowledgment no longer identifies its observed generation")
		}
	}
	return nil
}

