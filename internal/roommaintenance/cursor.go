package roommaintenance

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"syscall"

	"github.com/prismyard/kukunochi/internal/state"
)

const cursorName = "room-maintenance.cursor"

type cursor struct {
	Schema         string `json:"schema"`
	Repository     string `json:"repository"`
	Workspaces     string `json:"workspaces"`
	SettingsSHA256 string `json:"settings_sha256"`
	Last           string `json:"last"`
}

// The cursor is scheduling metadata only. It never proves a room empty or
// authorizes a lifecycle effect; every selected room is freshly re-admitted.
func readCursor(cfg Config) (string, error) {
	raw, err := state.ReadPrivate(cfg.Registrar.LockRoot, cursorName, 8192)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var v cursor
	if state.Decode(raw, &v) != nil || v.Schema != "kuku.room-maintenance-cursor.v1" || v.Repository != cfg.Repository || v.Workspaces != cfg.Workspaces || !state.Hex(v.SettingsSHA256, 64) || len(v.Last) > 80 {
		return "", errors.New("maintenance cursor binding differs")
	}
	if v.SettingsSHA256 != cfg.SettingsSHA256 {
		return "", nil
	}
	return v.Last, nil
}

func writeCursor(cfg Config, last string) error {
	root, info, err := state.OpenReadRoot(cfg.Registrar.LockRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	if _, err := readCursor(cfg); err != nil {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	temporary := ".room-maintenance-" + hex.EncodeToString(nonce[:])
	file, err := root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	created, err := file.Stat()
	if err != nil {
		return err
	}
	defer func() {
		if named, e := root.Lstat(temporary); e == nil && os.SameFile(created, named) {
			_ = root.Remove(temporary)
		}
	}()
	raw, err := state.Encode(cursor{"kuku.room-maintenance-cursor.v1", cfg.Repository, cfg.Workspaces, cfg.SettingsSHA256, last})
	if err != nil {
		return err
	}
	if n, err := file.Write(raw); err != nil || n != len(raw) {
		return errors.New("maintenance cursor write failed")
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	named, err := root.Lstat(temporary)
	if err != nil || !os.SameFile(created, named) || named.Mode() != 0600 || named.Size() != int64(len(raw)) {
		return errors.New("maintenance cursor temporary changed")
	}
	physical, current, err := state.OpenReadRoot(cfg.Registrar.LockRoot)
	if err != nil {
		return err
	}
	physical.Close()
	if !os.SameFile(info, current) {
		return errors.New("maintenance cursor root changed")
	}
	if _, err := readCursor(cfg); err != nil {
		return err
	}
	if err := root.Rename(temporary, cursorName); err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
