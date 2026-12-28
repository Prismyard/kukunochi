package qualification

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/state"
)

// ObserveRunnerLeases samples both reservation namespaces below an existing
// trunk-guard root. Caller holds the generation fence throughout. Missing
// optional directories are allowed. No recovery, durability sync or send.
// Active IDs are relative namespace/request SHA pairs in directory/name
// order. Side lock names are opaque. Return only a digest for correlation.
func ObserveRunnerLeases(ctx context.Context, stateRoot string) (total int, activeIDs []string, err error) {
	if err = ctx.Err(); err != nil {
		return 0, nil, err
	}
	root, identity, err := busyRoot(stateRoot)
	if err != nil {
		return 0, nil, err
	}
	defer root.Close()
	var dirs []*busyDirectory
	var absent []string
	for _, label := range []string{"runner-leases", "nightly/runner-leases"} {
		path := filepath.Join(stateRoot, label)
		r, initial, e := busyRoot(path)
		if errors.Is(e, os.ErrNotExist) {
			absent = append(absent, path)
			continue
		}
		if e != nil {
			return 0, nil, e
		}
		defer r.Close()
		d, e := busyPin(ctx, r, MaxBytes)
		if e != nil {
			return 0, nil, observationError(e)
		}
		if !stableBusyDir(initial, d.info) {
			return 0, nil, ErrStore
		}
		dirs = append(dirs, d)
		count, ids, e := d.runnerInventory(ctx, label)
		if e != nil {
			if ctx.Err() != nil {
				return 0, nil, ctx.Err()
			}
			return 0, nil, fmt.Errorf("%s: %w", label, observationError(e))
		}
		total += count
		activeIDs = append(activeIDs, ids...)
	}
	for _, d := range dirs {
		if err = d.verify(ctx); err != nil {
			return 0, nil, err
		}
		if err = checkArtifactDirectory(d.root.Name(), d.root, d.info); err != nil {
			return 0, nil, err
		}
	}
	for _, path := range absent {
		r, _, e := busyRoot(path)
		if r != nil {
			r.Close()
		}
		if !errors.Is(e, os.ErrNotExist) {
			return 0, nil, ErrStore
		}
	}
	now, e := root.Stat(".")
	if e != nil || !stableBusyDir(identity, now) || checkArtifactDirectory(stateRoot, root, identity) != nil {
		return 0, nil, ErrStore
	}
	if err = ctx.Err(); err != nil {
		return 0, nil, err
	}
	return total, activeIDs, nil
}

// Probe only the pinned inode, never create or truncate. The request
// reservation itself is the sender's lock. Open one descriptor at a time.
func (d *busyDirectory) probe(name string) (bool, error) {
	f, err := d.root.OpenFile(name, os.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false, err
	}
	defer f.Close()
	pin := d.pins[name]
	st, err := f.Stat()
	if err != nil || !(requestIdentity(pin, st) || sameExistingQueueLock(pin, st)) {
		return false, ErrStore
	}
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}

func (d *busyDirectory) runnerInventory(ctx context.Context, label string) (int, []string, error) {
	var requests, active []string
	used := make(map[string]bool)
	for _, name := range d.names {
		if err := ctx.Err(); err != nil {
			return 0, nil, err
		}
		if strings.HasSuffix(name, ".lock") {
			held, err := d.probe(name)
			if err != nil {
				return 0, nil, err
			}
			if held {
				active = append(active, label+"/lock-"+state.Digest([]byte(name)))
			}
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			return 0, nil, ErrRecord
		}
		kind, sha, ok := strings.Cut(strings.TrimSuffix(name, ".json"), "-")
		if kind == "cargo" {
			kind = "cargo-cleanup"
			sha, ok = strings.CutPrefix(sha, "cleanup-")
		}
		if !ok || !runnerHex(sha, 64) || !oneOf(kind, "request", "intent", "terminal", "evidence", "cargo-cleanup") {
			return 0, nil, ErrRecord
		}
		if kind == "request" {
			requests = append(requests, sha)
		}
	}

	read := func(name string) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pin, ok := d.pins[name]
		if !ok {
			return nil, os.ErrNotExist
		}
		if used[name] || pin.Size() == 0 {
			return nil, ErrRecord
		}
		used[name] = true
		raw, err := state.Read(d.root.Name(), name, pin.Size())
		if err != nil || int64(len(raw)) != pin.Size() {
			return nil, ErrStore
		}
		return raw, nil
	}
	for _, sha := range requests {
		if err := ctx.Err(); err != nil {
			return 0, nil, err
		}
		request := leaseName("request", sha)
		held, err := d.probe(request)
		if err != nil {
			return 0, nil, err
		}
		if d.pins[leaseName("intent", sha)] == nil {
			raw, err := read(request)
			if err != nil || runnerDigest(raw) != sha {
				return 0, nil, ErrRecord
			}
			req, err := DecodeRunnerRequest(raw)
			if err != nil || validateBusyRequest(req) != nil {
				return 0, nil, ErrRecord
			}
			active = append(active, label+"/"+sha)
			continue
		}
		joined, err := readRunnerLeaseRecords(d.root.Name(), sha, read, func(map[string][]byte) error { return ctx.Err() })
		if err != nil {
			return 0, nil, fmt.Errorf("lease %s: %w", sha, err)
		}
		if err = validateBusyRequest(joined.Request); err != nil {
			return 0, nil, err
		}
		if len(joined.Intent.ReceivedPath) > maxRunnerLeasePathBytes {
			return 0, nil, ErrLimit
		}
		if name := leaseName("cargo-cleanup", sha); d.pins[name] != nil {
			raw, err := read(name)
			if err != nil {
				return 0, nil, err
			}
			if err = validateBusyCargo(raw, joined); err != nil {
				return 0, nil, err
			}
		}
		if held || joined.Terminal == nil || joined.Terminal.Cleanup != "ABSENT" {
			active = append(active, label+"/"+sha)
		}
	}
	for _, name := range d.names {
		if !strings.HasSuffix(name, ".lock") && !used[name] {
			return 0, nil, leaseError("unjoined runner record")
		}
	}
	return len(requests), active, nil
}

// Profile-independent fields only. Old requests need not match today's
// compiled profile. DecodeRunnerRequest already verifies the daily binding.
func validateBusyRequest(r RunnerRequest) error {
	if r.Schema != RunnerRequestSchema || !runnerHex(r.PlanSHA256, 64) || !runnerHex(r.ProfileSHA256, 64) ||
		!runnerHex(r.CheckSetSHA256, 64) || !runnerHex(r.Commit, 40) || !runnerHex(r.Tree, 40) ||
		!runnerHex(r.Bundle.ManifestSHA256, 64) || r.Bundle.Paths < 1 || r.Bundle.Bytes < 0 ||
		r.OutputCapBytes < 1 || len(r.Checks) < 1 || (r.LaneUnit && len(r.Checks) != 1) {
		return ErrRecord
	}
	seen := make(map[string]bool, len(r.Checks))
	for _, check := range r.Checks {
		if !recordName(check.ID) || seen[check.ID] || !runnerHex(check.SHA256, 64) || !recordArgv(check.Argv) ||
			!oneOf(check.Execution, "runner", "local-static") {
			return ErrRecord
		}
		seen[check.ID] = true
	}
	return admitRunnerReply(r.Checks, r.OutputCapBytes)
}

func validateBusyCargo(raw []byte, l RunnerLease) error {
	var c runnerCargoCleanup
	if decodeLease(raw, &c) != nil || c.Schema != "bifrost.guard-cargo-cleanup.v1" || c.Request != l.Ref.RequestSHA256 ||
		c.Intent != l.Ref.IntentSHA256 || c.Unit != l.Intent.UnitID || c.Received != l.Intent.ReceivedPath ||
		len(c.NodeEvidence) == 0 || len(c.NodeEvidence) > 6*4096 {
		return ErrRecord
	}

	n := len(c.NodeEvidence)
	for i := 0; i+1 < len(c.NodeEvidence); i++ {
		if c.NodeEvidence[i] != '\\' {
			continue
		}
		i++
		if c.NodeEvidence[i] != 'u' || i+5 > len(c.NodeEvidence) {
			continue
		}
		switch string(c.NodeEvidence[i+1 : i+5]) {
		case "003c", "003e", "0026":
			n -= 5
		case "2028", "2029":
			n -= 3
		}
		i += 4
	}
	if n > 4096 {
		return ErrLimit
	}
	return nil
}
