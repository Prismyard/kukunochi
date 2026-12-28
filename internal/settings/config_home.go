package settings

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/state"
)

// ConfigHomeIdentity reuses the physical directory tuple and retains custody
// facts so even a change between two otherwise admissible modes refuses.
type ConfigHomeIdentity struct {
	Directory DirectoryIdentity `json:"directory"`
	Owner     uint32            `json:"owner"`
	Group     uint32            `json:"group"`
	Mode      uint32            `json:"mode"`
}

type configHomeRefusal struct{}

func (configHomeRefusal) Error() string { return "CONFIG_HOME_REFUSED" }
func (configHomeRefusal) StopsJJ() bool { return true }

var ErrConfigHome error = configHomeRefusal{}

const configHomeMigration = "migrate by rerunning kuku init with explicit --repo, --home, --jj and --check-tool, then use the new FILE@SHA256 profile"

func (p *ConfigHomeIdentity) validate(home string) error {
	if p == nil || !absolute(home) || !utf8.ValidString(home) || home == "/" || p.Directory.Path != home || p.Directory.Device == 0 || p.Directory.Inode == 0 || p.Mode&^0777 != 0 || p.Mode&0022 != 0 {
		return fmt.Errorf("%w: config_home requires a clean absolute UTF-8 path and an exact safe directory pin", ErrConfigHome)
	}
	return nil
}

func configHomeFacts(home string, info os.FileInfo) (ConfigHomeIdentity, error) {
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || s.Uid != uint32(os.Geteuid()) || s.Mode&0022 != 0 || s.Mode&07000 != 0 || s.Dev == 0 || s.Ino == 0 {
		return ConfigHomeIdentity{}, fmt.Errorf("%w: config_home must be caller-owned and not group/world writable, with no special mode bits", ErrConfigHome)
	}
	return ConfigHomeIdentity{Directory: DirectoryIdentity{Path: home, Device: uint64(s.Dev), Inode: s.Ino}, Owner: s.Uid, Group: s.Gid, Mode: uint32(s.Mode) & 07777}, nil
}

// CaptureConfigHomeIdentity never creates or repairs a home. The existing
// no-follow ancestor walk and retained descriptor bracket the named read.
func CaptureConfigHomeIdentity(home string) (pin ConfigHomeIdentity, err error) {
	if !absolute(home) || !utf8.ValidString(home) || home == "/" {
		return pin, fmt.Errorf("%w: config_home must be a clean absolute UTF-8 path other than /", ErrConfigHome)
	}
	held, before, err := state.OpenReadRoot(home)
	if err != nil {
		return pin, fmt.Errorf("%w: config_home is missing or has a non-directory or symlink component", ErrConfigHome)
	}
	defer func() { err = errors.Join(err, held.Close()) }()
	pin, err = configHomeFacts(home, before)
	if err != nil {
		return pin, err
	}
	named, after, err := state.OpenReadRoot(home)
	if err != nil {
		return ConfigHomeIdentity{}, fmt.Errorf("%w: config_home changed during capture", ErrConfigHome)
	}
	closeErr := named.Close()
	retained, retainedErr := held.Stat(".")
	if closeErr != nil || retainedErr != nil {
		return ConfigHomeIdentity{}, fmt.Errorf("%w: config_home could not be rechecked", ErrConfigHome)
	}
	for _, info := range []os.FileInfo{after, retained} {
		fresh, err := configHomeFacts(home, info)
		if err != nil || fresh != pin {
			return ConfigHomeIdentity{}, fmt.Errorf("%w: config_home identity, ownership or mode changed during capture", ErrConfigHome)
		}
	}
	return pin, nil
}

// VerifyConfigHome requires explicit migration for legacy profiles; neither
// HOME nor any other ambient variable can fill an omitted setting.
func VerifyConfigHome(d DTO) error {
	if d.ConfigHome == "" || d.ConfigHomeIdentity == nil {
		return fmt.Errorf("%w: CONFIG_HOME_REQUIRED: %s", ErrConfigHome, configHomeMigration)
	}
	if err := d.ConfigHomeIdentity.validate(d.ConfigHome); err != nil {
		return err
	}
	fresh, err := CaptureConfigHomeIdentity(d.ConfigHome)
	if err != nil {
		return err
	}
	if fresh != *d.ConfigHomeIdentity {
		return fmt.Errorf("%w: config_home directory identity, ownership or mode differs from the immutable profile", ErrConfigHome)
	}
	return nil
}
