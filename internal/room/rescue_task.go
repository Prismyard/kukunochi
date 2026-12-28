package room

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/procview"
	"github.com/prismyard/kukunochi/internal/state"
)

// RescueTaskPin is trusted policy input. PID is the group leader, TID the
// particular task. A leader pin never covers its siblings.
type RescueTaskPin struct {
	PID, TID                             int
	BootID, LeaderStartTicks, StartTicks string
	UID                                  uint32
	Executable, ExecutableSHA256         string
}

var errTaskUnproven = errors.New("isolated task proof unavailable")

// VerifyRescueTask returns a private domain digest only. No process can be
// exempted on the basis of its name, executable, or namespace alone. A partial
// mount table, even from a task with a different root, cannot prove absence.
func VerifyRescueTask(ctx context.Context, pin RescueTaskPin, device uint64) (string, error) {
	if runtime.GOOS != "linux" || ctx == nil || ctx.Err() != nil || device == 0 ||
		pin.PID <= 0 || pin.TID <= 0 || int(pin.UID) != os.Geteuid() ||
		!canonicalPath(pin.Executable) || !utf8.ValidString(pin.Executable) || strings.HasSuffix(pin.Executable, " (deleted)") ||
		!state.Hex(pin.ExecutableSHA256, 64) {
		return "", errTaskUnproven
	}
	boot, err := processBootID()
	if err != nil || boot != pin.BootID {
		return "", errTaskUnproven
	}
	base := filepath.Join("/proc", strconv.Itoa(pin.PID))
	leader, err := retainProcessDirectory(base)
	if err != nil {
		return "", errTaskUnproven
	}
	defer leader.Close()
	anchor := fmt.Sprintf("/proc/self/fd/%d", leader.Fd())
	before, err := readProcessIdentity(anchor, pin.PID)
	uids := [4]uint32{pin.UID, pin.UID, pin.UID, pin.UID}
	if err != nil || processIdentityTerminal(before) || before.UIDs != uids || before.Start != pin.LeaderStartTicks {
		return "", errTaskUnproven
	}
	leaf := filepath.Join("task", strconv.Itoa(pin.TID))
	dir, err := retainProcessDirectory(filepath.Join(anchor, leaf))
	if err != nil {
		return "", errTaskUnproven
	}
	defer dir.Close()
	holds := map[string]*os.File{}
	defer func() {
		for _, file := range holds {
			_ = file.Close()
		}
	}()
	task, err := openProcessTaskSnapshot(dir, filepath.Join(base, leaf), pin.TID, holds)
	if err != nil || processIdentityTerminal(task.Identity) || task.Identity.UIDs != uids || task.Identity.Start != pin.StartTicks || ctx.Err() != nil {
		return "", errTaskUnproven
	}
	root, err := os.Stat("/")
	rootKey, keyErr := processObjectID(root)
	if err != nil || keyErr != nil || !isolatedMounts(task, rootKey, device) {
		return "", errTaskUnproven
	}
	exe, err := task.Reference("exe", "")
	if err != nil || exe.Path != pin.Executable || exe.Object.Kind != syscall.S_IFREG || exe.Object.Dev == device || exe.Links == 0 {
		return "", errTaskUnproven
	}
	if _, err := exactProcessMount(task.Mounts, exe.MountID, exe.Object.Dev); err != nil {
		return "", errTaskUnproven
	}

	binary, err := os.Open(filepath.Join(task.Path, "exe"))
	if err != nil {
		return "", errTaskUnproven
	}
	defer binary.Close()
	info, err := binary.Stat()
	key, keyErr := processObjectID(info)
	if err != nil || keyErr != nil || key != exe.Object || info.Size() < 1 || info.Size() > 128<<20 {
		return "", errTaskUnproven
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(binary, info.Size()+1))
	if err != nil || n != info.Size() || hex.EncodeToString(h.Sum(nil)) != pin.ExecutableSHA256 || ctx.Err() != nil {
		return "", errTaskUnproven
	}
	if !isolatedReferences(ctx, task, device) || task.Recheck() != nil {
		return "", errTaskUnproven
	}
	again, err := task.Reference("exe", "")
	after, statErr := binary.Stat()
	if err != nil || statErr != nil || again != exe || !sameMetadata(info, after) {
		return "", errTaskUnproven
	}
	last, err := readProcessIdentity(anchor, pin.PID)
	held, heldErr := leader.Stat()
	current, namedErr := os.Lstat(base)
	end, bootErr := processBootID()
	if err != nil || heldErr != nil || namedErr != nil || bootErr != nil || end != boot || !stableProcess(before, last) ||
		!os.SameFile(held, current) || ctx.Err() != nil {
		return "", errTaskUnproven
	}
	return state.Digest([]byte(fmt.Sprintf("%s %s %s %s %d %d %d", task.Namespaces["pid"], task.Namespaces["user"], task.Namespaces["mnt"],
		state.Digest(task.MountRaw), exe.Object.Dev, exe.Object.Ino, exe.MountID))), nil
}

func isolatedMounts(task *processTaskSnapshot, root processObjectKey, device uint64) bool {
	if !task.FullMountView(root) || root.Dev == device {
		return false
	}
	major, minor := procview.LinuxDevicePair(device)
	for _, m := range task.Mounts {
		if m.Type == "nsfs" || m.Major == major && m.Minor == minor {
			return false
		}
	}
	m, err := exactProcessMount(task.Mounts, task.RootBefore.MountID, root.Dev)
	return err == nil && m.Point == "/"
}

func isolatedReference(task *processTaskSnapshot, r processReferenceInfo, device uint64) bool {
	if r.Object.Dev == device || r.Object.Ino == 0 {
		return false
	}
	_, hit, err := classifyProcessReference(processObjectCensus{Device: device}, task.Mounts, r, true)
	return err == nil && !hit
}

func isolatedMappings(ctx context.Context, maps []byte, device uint64) bool {
	if len(maps) == 0 || maps[len(maps)-1] != '\n' {
		return false
	}
	major, minor := procview.LinuxDevicePair(device)
	for line := range strings.SplitSeq(string(maps[:len(maps)-1]), "\n") {
		m, err := parseProcessMap(line)
		if err != nil || ctx.Err() != nil || m.Major == major && m.Minor == minor {
			return false
		}
		if _, hit, err := classifyProcessMap(processObjectCensus{Device: device}, nil, m, true); err != nil || hit {
			return false
		}
	}
	return true
}

// No covering mount does not exclude inherited descriptors or mappings.
// Reject the entire device, even for deleted objects. Use the same retained
// O_PATH + fdinfo checks and map grammar as the ordinary census.
func isolatedReferences(ctx context.Context, task *processTaskSnapshot, device uint64) bool {
	refs := func() ([]string, []processReferenceInfo, error) {
		names, err := numericNames(filepath.Join(task.Path, "fd"))
		if err != nil || len(names) > 4096 {
			return nil, nil, errTaskUnproven
		}
		observed := make([]processReferenceInfo, 0, len(names)+2)
		for _, leaf := range append([]string{"root", "cwd"}, names...) {
			if ctx.Err() != nil {
				return nil, nil, errTaskUnproven
			}
			fd := ""
			if leaf != "root" && leaf != "cwd" {
				fd, leaf = leaf, "fd/"+leaf
			}
			r, err := task.Reference(leaf, fd)
			if err != nil || !isolatedReference(task, r, device) {
				return nil, nil, errTaskUnproven
			}
			observed = append(observed, r)
		}
		end, err := numericNames(filepath.Join(task.Path, "fd"))
		if err != nil || !slices.Equal(names, end) {
			return nil, nil, errTaskUnproven
		}
		return names, observed, nil
	}
	fds, first, err := refs()
	if err != nil || first[0] != *task.RootBefore {
		return false
	}
	mapsPath := filepath.Join(task.Path, "maps")
	maps, err := procText(mapsPath, 16<<20)
	if err != nil || !isolatedMappings(ctx, maps, device) {
		return false
	}
	end, second, err := refs()
	if err != nil || !slices.Equal(fds, end) || !slices.Equal(first, second) {
		return false
	}
	after, err := procText(mapsPath, 16<<20)
	return err == nil && bytes.Equal(maps, after) && ctx.Err() == nil
}
