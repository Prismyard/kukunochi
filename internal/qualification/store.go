package qualification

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
	"time"
)

var ErrStore = errors.New("qualification artifact store refused")

// The caller supplies an existing physical, caller-owned 0700 qualifications
// directory. Publications never replace an existing name and are fsynced before
// success. This is crash-durable local evidence, not same-UID tamper resistance.
func PublishRecord(directory string, record *Record) (string, error) {
	if record == nil {
		return "", ErrRecord
	}
	checked, err := DecodeRecord(record.CanonicalJSON(), record.Digest())
	if err != nil {
		return "", err
	}
	name := checked.Digest() + ".json"
	if err := publishArtifact(directory, name, checked.CanonicalJSON()); err != nil {
		return "", err
	}
	record.storeMu.Lock()
	record.directory = directory
	record.storeMu.Unlock()
	return filepath.Join(directory, name), nil
}

func PublishOutput(directory string, raw []byte) (string, error) {
	if len(raw) > MaxBytes {
		return "", ErrLimit
	}
	raw = append([]byte(nil), raw...)
	root, identity, err := openArtifactDirectory(directory)
	if err != nil {
		return "", err
	}
	defer root.Close()
	if err := root.Mkdir("output", 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", ErrStore
	}
	if err := checkArtifactDirectory(directory, root, identity); err != nil {
		return "", err
	}
	if err := syncArtifactDirectory(root); err != nil {
		return "", err
	}
	sha := recordDigest(raw)
	if err := publishArtifact(filepath.Join(directory, "output"), sha, raw); err != nil {
		return "", err
	}
	return sha, nil
}

func ReadRecord(path string) (*Record, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrStore
	}
	name := filepath.Base(path)
	if !strings.HasSuffix(name, ".json") || !recordHex(strings.TrimSuffix(name, ".json"), 64) {
		return nil, ErrRecord
	}
	directory := filepath.Dir(path)
	raw, err := readArtifact(directory, name, MaxBytes, -1)
	if err != nil {
		return nil, err
	}
	record, err := DecodeRecord(raw, strings.TrimSuffix(name, ".json"))
	if err != nil {
		return nil, err
	}
	record.directory = directory
	return record, nil
}

// ReadOutput verifies raw, immutable output against an exact digest and length.
// The path is derived only from the verified sha, never a record-provided path.
func ReadOutput(directory, sha string, size int64) ([]byte, error) {
	if !recordHex(sha, 64) || size < 0 || size > MaxBytes {
		return nil, ErrStore
	}
	raw, err := readArtifact(filepath.Join(directory, "output"), sha, MaxBytes, size)
	if err != nil || recordDigest(raw) != sha {
		return nil, ErrStore
	}
	return raw, nil
}

func (r *Record) ReadOutput(sha string, size int64) ([]byte, error) {
	if r == nil {
		return nil, ErrStore
	}
	r.storeMu.RLock()
	directory := r.directory
	r.storeMu.RUnlock()
	if directory == "" {
		return nil, ErrStore
	}
	return ReadOutput(directory, sha, size)
}

func openArtifactDirectory(path string) (*os.Root, os.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, nil, ErrStore
	}
	physical, err := filepath.EvalSymlinks(path)
	if err != nil || physical != path {
		return nil, nil, ErrStore
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return nil, nil, ErrStore
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return nil, nil, ErrStore
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, nil, ErrStore
	}
	if err := checkArtifactDirectory(path, root, info); err != nil {
		root.Close()
		return nil, nil, err
	}
	return root, info, nil
}

func checkArtifactDirectory(path string, root *os.Root, identity os.FileInfo) error {
	physical, err := filepath.EvalSymlinks(path)
	if err != nil || physical != path {
		return ErrStore
	}
	named, err := os.Lstat(path)
	opened, openErr := root.Stat(".")
	if err != nil || openErr != nil || !named.IsDir() || named.Mode().Perm() != 0o700 || !os.SameFile(named, identity) || !os.SameFile(opened, identity) {
		return ErrStore
	}
	st, ok := named.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return ErrStore
	}
	return nil
}

func syncArtifactDirectory(root *os.Root) error {
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	err = f.Sync()
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func publishArtifact(directory, name string, raw []byte) error {
	if len(raw) > MaxBytes || strings.ContainsAny(name, "/\x00") || name == "" {
		return ErrStore
	}
	root, identity, err := openArtifactDirectory(directory)
	if err != nil {
		return err
	}
	defer root.Close()

	if _, err := root.Lstat(name); err == nil {
		waitForSingleLink(root, name, time.Second)
		return verifyPublishedArtifact(directory, root, identity, name, raw)
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrStore
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	temporary := "." + name + "." + hex.EncodeToString(nonce[:]) + ".tmp"
	f, err := root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return ErrStore
	}
	n, err := f.Write(raw)
	if err == nil && n != len(raw) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Chmod(0o444)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = checkArtifactDirectory(directory, root, identity)
	}
	if err == nil {
		err = root.Link(temporary, name)
		if errors.Is(err, os.ErrExist) {
			_ = root.Remove(temporary)
			waitForSingleLink(root, name, time.Second)
			return verifyPublishedArtifact(directory, root, identity, name, raw)
		}
	}
	if err == nil {
		err = root.Remove(temporary)
	}
	if err == nil {
		err = syncArtifactDirectory(root)
	}
	if err != nil {
		return fmt.Errorf("%w: publication: %v", ErrStore, err)
	}
	return nil
}

// waitForSingleLink waits briefly when a concurrent identical publisher is
// between Link and Remove of its own temporary file (nlink==2). Persistent
// extra hard links still fail closed inside readArtifact.
func waitForSingleLink(root *os.Root, name string, maxWait time.Duration) {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		info, statErr := root.Lstat(name)
		if statErr != nil {
			return
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Nlink != 2 {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

func verifyPublishedArtifact(directory string, root *os.Root, identity os.FileInfo, name string, raw []byte) error {
	old, err := readArtifact(directory, name, MaxBytes, int64(len(raw)))
	if err != nil || string(old) != string(raw) {
		return ErrStore
	}
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ErrStore
	}
	info, statErr := file.Stat()
	named, namedErr := root.Lstat(name)
	var retained []byte
	if statErr == nil && namedErr == nil && info.Mode().IsRegular() && info.Mode().Perm() == 0o444 && info.Size() == int64(len(raw)) && os.SameFile(info, named) {
		retained, err = io.ReadAll(io.LimitReader(file, MaxBytes+1))
	} else {
		err = ErrStore
	}
	if err == nil && string(retained) != string(raw) {
		err = ErrStore
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return ErrStore
	}
	if err := checkArtifactDirectory(directory, root, identity); err != nil {
		return err
	}
	return syncArtifactDirectory(root)
}

func readArtifact(directory, name string, max int64, wantSize int64) ([]byte, error) {
	root, identity, err := openArtifactDirectory(directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrStore
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o444 || info.Size() < 0 || info.Size() > max || wantSize >= 0 && info.Size() != wantSize {
		return nil, ErrStore
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return nil, ErrStore
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(raw)) != info.Size() {
		return nil, ErrStore
	}
	post, postErr := f.Stat()
	named, namedErr := root.Lstat(name)
	if postErr != nil || namedErr != nil || !os.SameFile(info, named) || post.Size() != info.Size() || post.Mode() != info.Mode() || !post.ModTime().Equal(info.ModTime()) {
		return nil, ErrStore
	}
	if err := checkArtifactDirectory(directory, root, identity); err != nil {
		return nil, err
	}
	return raw, nil
}
