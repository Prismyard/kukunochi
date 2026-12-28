package settings

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/prismyard/kukunochi/internal/state"
)

const RepositoryIdentitySchema = "kuku.repository-identity.v1"

type repositoryIdentityRefusal struct{}

func (repositoryIdentityRefusal) Error() string { return "repository identity refused" }
func (repositoryIdentityRefusal) StopsJJ() bool { return true }

// No later repository read is safe after a configured identity is refused.
var ErrRepositoryIdentity error = repositoryIdentityRefusal{}

type DirectoryIdentity struct {
	Path   string `json:"path"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

// RepositoryIdentity is a same-UID drift fence, not project authorization.
// Pins are explicit settings bytes; no path or inode grants caller authority.
type RepositoryIdentity struct {
	Schema       string            `json:"schema"`
	Repository   DirectoryIdentity `json:"repository"`
	JJRepository DirectoryIdentity `json:"jj_repository"`
	GitDirectory DirectoryIdentity `json:"git_directory"`
}

func (p RepositoryIdentity) validate(root string) error {
	if !absolute(root) || root == "/" || p.Schema != RepositoryIdentitySchema {
		return fmt.Errorf("%w: invalid repository identity schema or root", ErrRepositoryIdentity)
	}
	for _, row := range []struct {
		identity DirectoryIdentity
		path     string
	}{{p.Repository, root}, {p.JJRepository, filepath.Join(root, ".jj/repo")}, {p.GitDirectory, filepath.Join(root, ".git")}} {
		if row.identity.Path != row.path || row.identity.Device == 0 || row.identity.Inode == 0 {
			return fmt.Errorf("%w: directory pin must bind its exact repository path, device and inode", ErrRepositoryIdentity)
		}
	}
	return nil
}

// CaptureRepositoryIdentity reads only a physical colocated default checkout.
// OpenReadRoot supplies the existing no-follow ancestor walk. Retained handles
// and a second named read bracket the tuple against replacement while sampled.
func CaptureRepositoryIdentity(root string) (identity RepositoryIdentity, err error) {
	if !absolute(root) || root == "/" {
		return identity, fmt.Errorf("%w: canonical absolute repository root required", ErrRepositoryIdentity)
	}
	identity.Schema = RepositoryIdentitySchema
	paths := []string{root, filepath.Join(root, ".jj/repo"), filepath.Join(root, ".git")}
	pins := []*DirectoryIdentity{&identity.Repository, &identity.JJRepository, &identity.GitDirectory}
	roots := make([]*os.Root, 0, len(paths))
	infos := make([]os.FileInfo, 0, len(paths))
	defer func() {
		for _, held := range roots {
			err = errors.Join(err, held.Close())
		}
	}()
	for index, path := range paths {
		held, info, openErr := state.OpenReadRoot(path)
		if openErr != nil {
			return RepositoryIdentity{}, fmt.Errorf("%w: physical directory unavailable: %s: %v", ErrRepositoryIdentity, path, openErr)
		}
		roots, infos = append(roots, held), append(infos, info)
		facts, known := info.Sys().(*syscall.Stat_t)
		if !known || !info.IsDir() || facts.Dev == 0 || facts.Ino == 0 {
			return RepositoryIdentity{}, fmt.Errorf("%w: directory device/inode unavailable: %s", ErrRepositoryIdentity, path)
		}
		*pins[index] = DirectoryIdentity{Path: path, Device: uint64(facts.Dev), Inode: facts.Ino}
	}
	for index, path := range paths {
		named, info, openErr := state.OpenReadRoot(path)
		if openErr != nil {
			return RepositoryIdentity{}, fmt.Errorf("%w: directory changed during capture: %s", ErrRepositoryIdentity, path)
		}
		closeErr := named.Close()
		retained, retainedErr := roots[index].Stat(".")
		if closeErr != nil || retainedErr != nil || !os.SameFile(infos[index], info) || !os.SameFile(infos[index], retained) {
			return RepositoryIdentity{}, fmt.Errorf("%w: directory replaced during capture: %s", ErrRepositoryIdentity, path)
		}
	}
	return identity, identity.validate(root)
}

// VerifyRepositoryIdentity re-derives every physical pin. It intentionally
// checks no working-copy bytes and creates or repairs no repository metadata.
func VerifyRepositoryIdentity(root string, pin RepositoryIdentity) error {
	if err := pin.validate(root); err != nil {
		return err
	}
	current, err := CaptureRepositoryIdentity(root)
	if err != nil {
		return err
	}
	if current != pin {
		return fmt.Errorf("%w: repository root, JJ store or Git directory differs from the immutable profile", ErrRepositoryIdentity)
	}
	return nil
}
