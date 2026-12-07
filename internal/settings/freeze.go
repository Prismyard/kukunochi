package settings

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/prismyard/kukunochi/internal/state"
)

func FreezeDraft(path, destination string) (state.Reference, error) {
	if !absolute(path) || !absolute(destination) {
		return state.Reference{}, errors.New("freeze requires exact absolute draft and store paths")
	}
	c, err := ValidateDraft(path)
	if err != nil {
		return state.Reference{}, err
	}
	return freezeConfiguration(c, destination)
}

func ValidateDraft(path string) (Configuration, error) {
	if !absolute(path) {
		return Configuration{}, errors.New("validation requires an exact absolute draft path")
	}
	root, _, err := state.OpenReadRoot(filepath.Dir(path))
	if err != nil {
		return Configuration{}, err
	}
	defer root.Close()
	name := filepath.Base(path)
	before, err := root.Lstat(name)
	if err != nil {
		return Configuration{}, err
	}
	s, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || before.Mode().Perm()&0022 != 0 || s.Uid != uint32(os.Geteuid()) || s.Nlink != 1 || before.Size() < 1 || before.Size() > MaxBytes {
		return Configuration{}, errors.New("unsafe settings draft")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Configuration{}, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return Configuration{}, errors.New("settings draft replaced")
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxBytes+1))
	if err != nil {
		return Configuration{}, err
	}
	after, err := f.Stat()
	named, namedErr := root.Lstat(name)
	if err != nil || namedErr != nil || !sameSettingsSnapshot(opened, after) || !os.SameFile(after, named) || after.Size() != int64(len(raw)) || len(raw) > MaxBytes {
		return Configuration{}, errors.New("settings draft changed during read")
	}
	var d DTO
	if err := state.Decode(raw, &d); err != nil {
		return Configuration{}, err
	}
	if d.Mode() == LandingLocal {
		if d.ConfigHome != "" && d.ConfigHomeIdentity == nil {
			pin, err := CaptureConfigHomeIdentity(d.ConfigHome)
			if err != nil {
				return Configuration{}, err
			}
			d.ConfigHomeIdentity = &pin
		}
		if d.ConfigHome != "" || d.ConfigHomeIdentity != nil {
			if err := VerifyConfigHome(d); err != nil {
				return Configuration{}, err
			}
		}
		if d.RepositoryIdentity == nil {
			identity, err := CaptureRepositoryIdentity(d.Roots.Repository)
			if err != nil {
				return Configuration{}, err
			}
			d.RepositoryIdentity = &identity
		}
		if err := VerifyRepositoryIdentity(d.Roots.Repository, *d.RepositoryIdentity); err != nil {
			return Configuration{}, err
		}
	}
	return New(d)
}

func ConfigureRegistrar(base state.Reference, destination string, requested Registrar) (state.Reference, error) {
	c, err := Load(base)
	if err != nil {
		return state.Reference{}, err
	}
	d := c.View()
	d.Roots.Repository = requested.Repository
	d.Roots.Workspaces = requested.Rooms
	d.Qualification.TrainAllocatorRoot = d.AllocatorRoot()
	d.Registrar = &requested
	c, err = New(d)
	if err != nil {
		return state.Reference{}, err
	}
	return freezeConfiguration(c, destination)
}

func ConfigureStones(base state.Reference, destination string, mode StonesMode) (state.Reference, error) {
	if mode !=
		StonesOff {
		return state.Reference{}, errors.New("stones must be off; multi-machine Stones providers are not shipped")
	}

	c, err := Load(base)
	if err != nil {
		return state.Reference{}, err
	}
	d := c.View()
	d.Stones = mode
	c, err = New(d)
	if err != nil {
		return state.Reference{}, err
	}
	return freezeConfiguration(c, destination)
}

func freezeConfiguration(c Configuration, destination string) (state.Reference, error) {
	if !absolute(destination) {
		return state.Reference{}, errors.New("freeze requires an exact absolute store path")
	}
	d := c.View()
	if d.ConfigHome != "" || d.ConfigHomeIdentity != nil {
		if err := VerifyConfigHome(d); err != nil {
			return state.Reference{}, err
		}
	}
	if err := EnsurePrivateRoot(destination, []string{d.Roots.Repository, d.Roots.Receipts, d.Roots.Workspaces, d.Roots.Install, d.Roots.Boughs}); err != nil {
		return state.Reference{}, err
	}
	store, err := state.OpenWriter(destination, []string{d.Roots.Repository, d.Roots.Receipts, d.Roots.Workspaces, d.Roots.Install, d.Roots.Boughs})
	if err != nil {
		return state.Reference{}, err
	}
	defer store.Close()
	file := c.Digest() + ".json"
	if err := store.PublishContent(file, c.Bytes()); err != nil {
		return state.Reference{}, err
	}
	ref := state.Reference{Path: filepath.Join(destination, file), SHA256: c.Digest()}
	if _, err := Load(ref); err != nil {
		return state.Reference{}, err
	}
	return ref, nil
}

func Freeze(c Configuration, destination string) (state.Reference, error) {
	checked, err := New(c.View())
	if err != nil || checked.Digest() != c.Digest() {
		return state.Reference{}, errors.New("freeze requires a complete canonical configuration")
	}
	return freezeConfiguration(c, destination)
}

