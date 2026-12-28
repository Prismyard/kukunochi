package kukupolicy

import (
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/state"
)

const (
	IsolationOff     = "off"
	IsolationEnv     = "env"
	IsolationUnshare = "unshare"
	IsolationBwrap   = "bwrap"

	NetworkOff     = "off"
	NetworkStrict  = "strict"
	NetworkInherit = "inherit"

	LauncherVerifySystemOwned = "system-owned"
	LauncherVerifyPinned      = "pinned"

	MaxExtraROPaths = 32
)

// CheckIsolationPolicy selects the OS isolation boundary for check execution.
// Portable repository files (kuku.toml, .kuku/policy.json) may select mode,
// network, ro_tree, launcher_verification and extra_ro_paths, while
// machine-local launcher pins stay private to local frozen profiles.
type CheckIsolationPolicy struct {
	Mode                 string   `json:"mode"`
	Network              string   `json:"network,omitempty"`
	ROTree               bool     `json:"ro_tree,omitempty"`
	LauncherVerification string   `json:"launcher_verification,omitempty"`
	LauncherPath         string   `json:"launcher_path,omitempty"`
	LauncherSHA256       string   `json:"launcher_sha256,omitempty"`
	ExtraROPaths         []string `json:"extra_ro_paths,omitempty"`
}

func HouseCheckIsolation() *CheckIsolationPolicy {
	return &CheckIsolationPolicy{
		Mode:                 IsolationBwrap,
		Network:              NetworkStrict,
		ROTree:               true,
		LauncherVerification: LauncherVerifyPinned,
	}
}

// WildCheckIsolation returns the portable default isolation posture for
// standalone Linux installations: pure kernel user+net+ipc+uts unshare with
// no external launcher requirement.
func WildCheckIsolation() *CheckIsolationPolicy {
	return &CheckIsolationPolicy{
		Mode:    IsolationUnshare,
		Network: NetworkOff,
		ROTree:  false,
	}
}

func (p *CheckIsolationPolicy) Clone() *CheckIsolationPolicy {
	if p == nil {
		return nil
	}
	copy := *p
	if p.ExtraROPaths != nil {
		copy.ExtraROPaths = append([]string(nil), p.ExtraROPaths...)
	}
	return &copy
}

// Effective resolves omitted fields into explicit concrete policy values.
func (p *CheckIsolationPolicy) Effective() CheckIsolationPolicy {
	if p == nil || p.Mode == "" {
		return CheckIsolationPolicy{Mode: IsolationOff, Network: NetworkInherit}
	}
	eff := *p.Clone()
	if eff.Network == "" {
		switch eff.Mode {
		case IsolationUnshare, IsolationBwrap:
			eff.Network = NetworkOff
		default:
			eff.Network = NetworkInherit
		}
	}
	return eff
}

func (p *CheckIsolationPolicy) EffectiveLauncherVerification() string {
	if p == nil {
		return LauncherVerifySystemOwned
	}
	if p.LauncherSHA256 != "" || p.LauncherVerification == LauncherVerifyPinned {
		return LauncherVerifyPinned
	}
	return LauncherVerifySystemOwned
}

func (p *CheckIsolationPolicy) Validate(portable bool) error {
	if p == nil {
		return nil
	}
	switch p.Mode {
	case IsolationOff, IsolationEnv, IsolationUnshare, IsolationBwrap:
	default:
		return errors.New("isolation.mode must be off, env, unshare, or bwrap")
	}
	switch p.Network {
	case "", NetworkOff, NetworkStrict, NetworkInherit:
	default:
		return errors.New("isolation.network must be off, strict, or inherit")
	}
	switch p.LauncherVerification {
	case "", LauncherVerifySystemOwned, LauncherVerifyPinned:
	default:
		return errors.New("isolation.launcher_verification must be system-owned or pinned")
	}
	if p.LauncherVerification == LauncherVerifySystemOwned && p.LauncherSHA256 != "" {
		return errors.New("isolation.launcher_verification system-owned conflicts with explicit launcher_sha256 pin")
	}
	if (p.Mode == IsolationOff || p.Mode == IsolationEnv) && (p.Network == NetworkOff || p.Network == NetworkStrict) {
		return errors.New("isolation.network off/strict requires unshare or bwrap mode")
	}
	if portable && (p.LauncherPath != "" || p.LauncherSHA256 != "") {
		return errors.New("machine-local launcher_path and launcher_sha256 must not appear in portable config")
	}
	if (p.LauncherPath != "") != (p.LauncherSHA256 != "") {
		return errors.New("isolation launcher_path and launcher_sha256 must both be set together")
	}
	if p.LauncherPath != "" {
		if !validIsolationPath(p.LauncherPath) || !state.Hex(p.LauncherSHA256, 64) {
			return errors.New("isolation launcher requires a canonical absolute path and 64-hex SHA-256")
		}
	}
	if len(p.ExtraROPaths) > MaxExtraROPaths {
		return errors.New("isolation.extra_ro_paths exceeds limit")
	}
	seen := make(map[string]bool, len(p.ExtraROPaths))
	for _, ro := range p.ExtraROPaths {
		if !validIsolationPath(ro) || seen[ro] {
			return errors.New("isolation.extra_ro_paths requires unique canonical absolute paths")
		}
		seen[ro] = true
	}
	return nil
}

func validIsolationPath(p string) bool {
	return p != "" && p != "/" && len(p) <= 4096 && utf8.ValidString(p) && filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsAny(p, "\x00\r\n\t")
}

// Describe returns the exact honest human-readable boundary description for
// check reports.
func (p *CheckIsolationPolicy) Describe() string {
	eff := p.Effective()
	switch eff.Mode {
	case IsolationOff:
		return "none (same uid)"
	case IsolationEnv:
		if runtime.GOOS == "darwin" {

			if eff.ROTree {
				return "env (clean environment, private-copy or sealed-system exec, ro-tree, same uid)"
			}
			return "env (clean environment, private-copy or sealed-system exec, same uid)"
		}
		desc := "env (clean environment, sealed exec, same uid)"
		if eff.ROTree {
			desc = "env (clean environment, sealed exec, ro-tree, same uid)"
		}
		return desc
	case IsolationUnshare:
		netText := "user+net+ipc+uts namespaces"
		if eff.Network == NetworkInherit {
			netText = "user+ipc+uts namespaces, network=inherit"
		}
		if eff.ROTree {
			return "unshare (" + netText + ", sealed exec, ro-tree)"
		}
		return "unshare (" + netText + ", sealed exec)"
	case IsolationBwrap:
		netText := "user+pid+net+ipc+uts+mnt namespaces, seccomp"
		if eff.Network == NetworkInherit {
			netText = "user+pid+ipc+uts+mnt namespaces, network=inherit"
		}
		verifyText := "launcher=root-owned-nonwritable"
		if eff.EffectiveLauncherVerification() == LauncherVerifyPinned {
			verifyText = "launcher=pinned-sha256"
		}
		if eff.ROTree {
			return "bwrap (" + netText + ", sealed exec, ro-tree, " + verifyText + ")"
		}
		return "bwrap (" + netText + ", sealed exec, " + verifyText + ")"
	default:
		return "unknown"
	}
}
