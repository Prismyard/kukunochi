package receipt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"

	"github.com/prismyard/kukunochi/internal/generationlock"
	"github.com/prismyard/kukunochi/internal/state"
)

func AcquireExistingGenerationLease(ctx context.Context, path string) (*GenerationLease, func() error, error) {
	if ctx == nil {
		return nil, nil, fmt.Errorf("%w: nil lease acquisition context", ErrStore)
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	before, err := sampleExistingLease(path)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrStore, err)
	}
	held, err := generationlock.AcquireExisting(path)
	if errors.Is(err, generationlock.ErrHeld) {
		return nil, nil, ErrLockHeld
	}
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrStore, err)
	}

	lease := &GenerationLease{existing: held, existingRoot: path}
	if err := ctx.Err(); err != nil {
		return nil, nil, errors.Join(err, held.Close())
	}
	after, err := sampleExistingLease(path)
	if err == nil && before != after {
		err = errors.New("receipt root or generation lock identity changed during acquisition")
	}
	if err == nil {
		err = lease.Recheck()
	}
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("%w: %w", ErrStore, err), held.Close())
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, errors.Join(err, held.Close())
	}
	return lease, held.Close, nil
}

type existingLeaseIdentity struct {
	storeIdentity
	gid          uint32
	size         int64
	mtime, ctime syscall.Timespec
}

type existingLeaseSample struct {
	root, lock existingLeaseIdentity
}

func existingLeaseObject(info os.FileInfo, mode os.FileMode) (existingLeaseIdentity, bool) {
	id, ok := identityOf(info)
	if !ok || info.Mode() != mode || id.uid != uint32(os.Geteuid()) {
		return existingLeaseIdentity{}, false
	}
	st := info.Sys().(*syscall.Stat_t)
	return existingLeaseIdentity{id, st.Gid, st.Size, st.Mtim, st.Ctim}, true
}

func sampleExistingLease(path string) (sample existingLeaseSample, err error) {
	root, info, err := state.OpenReadRoot(path)
	if err != nil {
		return sample, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	var ok bool
	if sample.root, ok = existingLeaseObject(info, os.ModeDir|0700); !ok {
		return sample, errors.New("receipt lease requires a caller-owned 0700 directory")
	}
	lock, err := root.Lstat(".generation.lock")
	if err != nil {
		return sample, err
	}
	if sample.lock, ok = existingLeaseObject(lock, 0600); !ok || sample.lock.nlink != 1 {
		return sample, errors.New("receipt lease requires a caller-owned single-link 0600 regular generation lock")
	}
	return sample, nil
}

