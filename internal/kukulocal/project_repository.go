package kukulocal

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

const maxProjectRepositoryPath = 64 << 10

// ProjectRepository finds a physical colocated primary repository from its
// primary or secondary JJ workspace. It reads no configuration and runs no JJ
// command; workspace-relative project configuration remains at the caller.
func ProjectRepository(workspace string) (repository string, err error) {
	if !projectRepositoryPath(workspace) || !filepath.IsAbs(workspace) || workspace == "/" {
		return "", fmt.Errorf("%w: canonical absolute workspace required", settings.ErrRepositoryIdentity)
	}
	jjDir := filepath.Join(workspace, ".jj")
	root, identity, err := state.OpenReadRoot(jjDir)
	if err != nil {
		return "", fmt.Errorf("%w: physical workspace metadata unavailable: %v", settings.ErrRepositoryIdentity, err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	entry, err := root.Lstat("repo")
	if err != nil {
		return "", fmt.Errorf("%w: workspace repository entry unavailable: %v", settings.ErrRepositoryIdentity, err)
	}
	var pointer *os.File
	switch {
	case entry.IsDir():
		repository = workspace
	case entry.Mode().IsRegular() && entry.Size() > 0 && entry.Size() <= maxProjectRepositoryPath:
		pointer, err = root.OpenFile("repo", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return "", fmt.Errorf("%w: repository pointer unavailable: %v", settings.ErrRepositoryIdentity, err)
		}
		defer func() { err = errors.Join(err, pointer.Close()) }()
		opened, openErr := pointer.Stat()
		if openErr != nil || !stableProjectRepositoryPointer(entry, opened) {
			return "", fmt.Errorf("%w: repository pointer changed while opening", settings.ErrRepositoryIdentity)
		}
		raw, readErr := io.ReadAll(io.LimitReader(pointer, maxProjectRepositoryPath+1))
		if readErr != nil || int64(len(raw)) != entry.Size() {
			return "", fmt.Errorf("%w: repository pointer changed or exceeded its bound", settings.ErrRepositoryIdentity)
		}
		target := string(raw)
		if !projectRepositoryPath(target) {
			return "", fmt.Errorf("%w: repository pointer must contain one bounded canonical path", settings.ErrRepositoryIdentity)
		}

		if !filepath.IsAbs(target) {
			target = filepath.Join(jjDir, target)
		}
		if filepath.Base(target) != "repo" || filepath.Base(filepath.Dir(target)) != ".jj" {
			return "", fmt.Errorf("%w: repository pointer does not name a primary .jj/repo", settings.ErrRepositoryIdentity)
		}
		repository = filepath.Dir(filepath.Dir(target))
	default:
		return "", fmt.Errorf("%w: workspace repository entry must be a physical directory or bounded regular pointer", settings.ErrRepositoryIdentity)
	}
	if _, err := settings.CaptureRepositoryIdentity(repository); err != nil {
		return "", err
	}
	named, namedIdentity, openErr := state.OpenReadRoot(jjDir)
	if openErr != nil {
		return "", fmt.Errorf("%w: workspace metadata changed during discovery", settings.ErrRepositoryIdentity)
	}
	closeErr := named.Close()
	retained, retainedErr := root.Stat(".")
	after, entryErr := root.Lstat("repo")
	if closeErr != nil || retainedErr != nil || entryErr != nil || !os.SameFile(identity, namedIdentity) || !os.SameFile(identity, retained) || !os.SameFile(entry, after) || entry.Mode() != after.Mode() {
		return "", fmt.Errorf("%w: workspace repository relation changed during discovery", settings.ErrRepositoryIdentity)
	}
	if pointer != nil {
		opened, statErr := pointer.Stat()
		if statErr != nil || !stableProjectRepositoryPointer(entry, opened) || !stableProjectRepositoryPointer(entry, after) {
			return "", fmt.Errorf("%w: repository pointer changed during discovery", settings.ErrRepositoryIdentity)
		}
	}
	return repository, nil
}

func projectRepositoryPath(path string) bool {
	return path != "" && len(path) <= maxProjectRepositoryPath && utf8.ValidString(path) && filepath.Clean(path) == path && !strings.ContainsAny(path, "\x00\r\n")
}

func stableProjectRepositoryPointer(before, after os.FileInfo) bool {
	if before == nil || after == nil || !before.Mode().IsRegular() || before.Mode() != after.Mode() || !os.SameFile(before, after) || before.Size() != after.Size() {
		return false
	}
	x, xok := before.Sys().(*syscall.Stat_t)
	y, yok := after.Sys().(*syscall.Stat_t)
	return xok && yok && x.Uid == y.Uid && x.Gid == y.Gid && x.Nlink == y.Nlink && sysport.Mtim(x) == sysport.Mtim(y) && sysport.Ctim(x) == sysport.Ctim(y)
}
