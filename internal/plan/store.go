package plan

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var (
	ErrStore     = errors.New("external landing plan store refused")
	ErrCollision = errors.New("landing plan content-address collision")
)

// Store is an existing private external directory, not a receipt-root store.
// Publication is durable and no-clobber, not same-account tamper resistance.
type Store struct {
	path     string
	root     *os.Root
	identity os.FileInfo
}

// OpenStore checks the plan root without opening, creating, listing or resolving
// the receipt root. Repository and receipt roots must be canonical absolute
// profile paths. The caller creates the external 0700 directory explicitly.
func OpenStore(path, repositoryRoot, receiptRoot string) (*Store, error) {
	if !absolute(path) || !absolute(repositoryRoot) || !absolute(receiptRoot) ||
		overlap(path, repositoryRoot) || overlap(path, receiptRoot) {
		return nil, ErrStore
	}
	identity, err := planDirectory(path)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, fmt.Errorf("%w: open: %v", ErrStore, err)
	}
	store := &Store{path: path, root: root, identity: identity}
	if err := store.check(); err != nil {
		_ = root.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) Close() error {
	if s == nil || s.root == nil {
		return ErrStore
	}
	return s.root.Close()
}

func overlap(left, right string) bool {
	return left == right || strings.HasPrefix(left, right+string(filepath.Separator)) || strings.HasPrefix(right, left+string(filepath.Separator)) || left == string(filepath.Separator) || right == string(filepath.Separator)
}

func planDirectory(path string) (os.FileInfo, error) {
	physical, err := filepath.EvalSymlinks(path)
	if err != nil || physical != path {
		return nil, ErrStore
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 || !owned(info) {
		return nil, ErrStore
	}
	return info, nil
}

func owned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

func (s *Store) check() error {
	if s == nil || s.root == nil {
		return ErrStore
	}
	current, err := planDirectory(s.path)
	opened, openErr := s.root.Stat(".")
	if err != nil || openErr != nil || !os.SameFile(current, s.identity) || !os.SameFile(opened, s.identity) {
		return ErrStore
	}
	return nil
}

func (s *Store) Load(sha256 string) (*Plan, error) {
	if !hexID(sha256, 64) {
		return nil, ErrDigest
	}
	if err := s.check(); err != nil {
		return nil, err
	}
	file, err := s.root.OpenFile(sha256+".json", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: read: %v", ErrStore, err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o444 || !owned(info) || info.Size() > MaxBytes {
		return nil, ErrStore
	}
	raw, err := io.ReadAll(io.LimitReader(file, MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read: %v", ErrStore, err)
	}
	if err := s.check(); err != nil {
		return nil, err
	}
	return Decode(raw, sha256)
}

// Publish installs <digest>.json by a hard link, which cannot replace any
// existing name. An existing exact plan is idempotent; other bytes refuse.
func (s *Store) Publish(p *Plan) (string, error) {
	if p == nil {
		return "", invalid("missing plan")
	}
	if _, err := Decode(p.CanonicalJSON(), p.Digest()); err != nil {
		return "", err
	}
	if err := s.check(); err != nil {
		return "", err
	}
	name := p.Digest() + ".json"
	if _, err := s.root.Lstat(name); err == nil {
		return s.existing(p)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%w: destination: %v", ErrStore, err)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", fmt.Errorf("%w: temporary name: %v", ErrStore, err)
	}
	temporary := ".plan-" + hex.EncodeToString(nonce[:]) + ".tmp"
	file, err := s.root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return "", fmt.Errorf("%w: temporary: %v", ErrStore, err)
	}
	defer s.root.Remove(temporary)
	raw := p.CanonicalJSON()
	written, err := file.Write(raw)
	if err == nil && written != len(raw) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = file.Chmod(0o444)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = s.check()
	}
	if err == nil {
		err = s.root.Link(temporary, name)
	}
	if errors.Is(err, os.ErrExist) {
		return s.existing(p)
	}
	if err == nil {
		err = s.root.Remove(temporary)
	}
	if err == nil {
		err = s.syncDirectory()
	}
	if err == nil {
		err = s.check()
	}
	if err != nil {
		return "", fmt.Errorf("%w: publish: %v", ErrStore, err)
	}
	return filepath.Join(s.path, name), nil
}

func (s *Store) existing(p *Plan) (string, error) {
	existing, err := s.Load(p.Digest())
	if err != nil || existing.canonical != p.canonical {
		return "", fmt.Errorf("%w: existing destination is not the exact plan", ErrCollision)
	}
	if err := s.syncDirectory(); err != nil {
		return "", fmt.Errorf("%w: existing directory sync: %v", ErrStore, err)
	}
	if err := s.check(); err != nil {
		return "", err
	}
	return filepath.Join(s.path, p.Digest()+".json"), nil
}

func (s *Store) syncDirectory() error {
	directory, err := s.root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}
