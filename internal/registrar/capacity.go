package registrar

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/roomcapacity"
)

// checkoutBytes estimates only files tracked in the repository's current
// recorded working-copy tree. It does not snapshot the working copy, traverse
// ignored data, or claim a reservation or exact future revision size.
func checkoutBytes(c Config) (uint64, error) {
	info, err := os.Lstat(c.Repository)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return 0, fmt.Errorf("checkout root is not a physical directory")
	}
	digest, err := qualification.ExecutableDigest(c.JJBinary)
	if err != nil || digest != c.JJSHA256 {
		return 0, fmt.Errorf("checkout estimator Jujutsu pin unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw, err := run(ctx, c, c.Repository, "--at-operation", "@", "--ignore-working-copy", "file", "list", "-r", "@", "-T", `path ++ "\0"`)
	if err != nil {
		return 0, err
	}
	if len(raw) == 0 || raw[len(raw)-1] != 0 {
		return 0, fmt.Errorf("checkout tree listing is empty or incomplete")
	}
	var total uint64
	entries := bytes.Split(raw[:len(raw)-1], []byte{0})
	if len(entries) > 1_000_000 {
		return 0, fmt.Errorf("checkout tree exceeds entry limit")
	}
	for _, entry := range entries {
		name := string(entry)
		if !filepath.IsLocal(name) {
			return 0, fmt.Errorf("checkout tree contains unsafe path")
		}
		item, err := os.Lstat(filepath.Join(c.Repository, name))
		if err != nil {
			return 0, fmt.Errorf("tracked checkout path unavailable: %w", err)
		}
		if !item.Mode().IsRegular() && item.Mode()&os.ModeSymlink == 0 {
			return 0, fmt.Errorf("tracked checkout path is not a file or symlink")
		}
		if item.Size() < 0 || uint64(item.Size()) > math.MaxUint64-total {
			return 0, fmt.Errorf("checkout estimate overflow")
		}
		total += uint64(item.Size())
	}
	if total == 0 {
		return 0, fmt.Errorf("checkout estimate is empty")
	}
	return total, nil
}

func automaticBudget(c Config, rows map[string]row, cardsPath string) (roomcapacity.Budget, error) {
	var disk syscall.Statfs_t
	if err := syscall.Statfs(c.WorkspaceRoot, &disk); err != nil {
		return roomcapacity.Budget{}, err
	}
	if disk.Bsize <= 0 || disk.Blocks > math.MaxUint64/uint64(disk.Bsize) || disk.Bavail > math.MaxUint64/uint64(disk.Bsize) {
		return roomcapacity.Budget{}, fmt.Errorf("filesystem capacity overflow")
	}
	checkout := c.Capacity.CheckoutBytes
	if checkout == 0 {
		var err error
		checkout, err = checkoutBytes(c)
		if err != nil {
			return roomcapacity.Budget{}, err
		}
	}
	entries, err := os.ReadDir(cardsPath)
	if err != nil {
		return roomcapacity.Budget{}, err
	}
	var reservations uint64
	for _, entry := range entries {

		if !strings.HasSuffix(entry.Name(), ".hold") && !strings.HasSuffix(entry.Name(), ".returning") {
			continue
		}
		if checkout > math.MaxUint64-reservations {
			return roomcapacity.Budget{}, fmt.Errorf("reservation sum overflow")
		}
		reservations += checkout
	}
	rooms := 0
	for name := range rows {
		if name != "default" && name != allocatorName(c) {
			rooms++
		}
	}
	return roomcapacity.Compute(roomcapacity.Input{Total: disk.Blocks * uint64(disk.Bsize), Available: disk.Bavail * uint64(disk.Bsize), Checkout: checkout, Reservations: reservations, Rooms: rooms, ReservePercent: c.Capacity.ReservePercent, RoomOverride: c.Cap})
}

func checkAutomaticCapacity(c Config, rows map[string]row, cardsPath string) error {
	budget, err := automaticBudget(c, rows, cardsPath)
	if err != nil {
		return fail("ROOM_CAPACITY_UNKNOWN", err)
	}
	if budget.Rooms >= budget.RoomCap {
		return refuse("ROOM_CAP_REACHED", fmt.Sprintf("rooms=%d cap=%d free_bytes=%d reserve_bytes=%d checkout_bytes=%d in_flight_bytes=%d", budget.Rooms, budget.RoomCap, budget.Available, budget.Reserve, budget.Checkout, budget.Reservations))
	}
	return nil
}

// ObserveCapacity is a read-only sample for pool status and admission. Callers
// must sample again under the same pool lock before using the result to mutate.
func ObserveCapacity(c Config) (roomcapacity.Budget, error) {
	if c.Capacity == nil {
		return roomcapacity.Budget{}, fmt.Errorf("automatic capacity is not configured")
	}
	return automaticBudget(c, nil, filepath.Join(c.WorkspaceRoot, ".cards"))
}
