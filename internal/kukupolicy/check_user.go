package kukupolicy

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const MaxSetuidChecks = 32

var checkUserNamePattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

var reservedCheckAccountNames = map[string]bool{
	"root":            true,
	"toor":            true,
	"wheel":           true,
	"sudo":            true,
	"admin":           true,
	"staff":           true,
	"operator":        true,
	"docker":          true,
	"libvirt":         true,
	"kvm":             true,
	"disk":            true,
	"adm":             true,
	"shadow":          true,
	"kmem":            true,
	"systemd-journal": true,
	"lxd":             true,
	"incus":           true,
	"incus-admin":     true,
	"nobody":          true,
	"nogroup":         true,
	"daemon":          true,
	"bin":             true,
	"sys":             true,
	"sync":            true,
	"games":           true,
	"man":             true,
	"lp":              true,
	"mail":            true,
	"news":            true,
	"uucp":            true,
	"proxy":           true,
	"www-data":        true,
	"backup":          true,
	"list":            true,
	"irc":             true,
	"gnats":           true,
	"input":           true,
	"video":           true,
	"render":          true,
	"audio":           true,
	"plugdev":         true,
	"netdev":          true,
	"tty":             true,
	"dialout":         true,
	"cdrom":           true,
	"floppy":          true,
	"tape":            true,
	"utmp":            true,
}

type CheckUserPolicy struct {
	User         string   `json:"user"`
	Group        string   `json:"group,omitempty"`
	Home         string   `json:"home,omitempty"`
	Socket       string   `json:"socket,omitempty"`
	SetuidSocket string   `json:"setuid_socket,omitempty"`
	SetuidChecks []string `json:"setuid_checks,omitempty"`
}

func (p *CheckUserPolicy) Clone() *CheckUserPolicy {
	if p == nil {
		return nil
	}
	cp := *p
	if p.SetuidChecks != nil {
		cp.SetuidChecks = append([]string(nil), p.SetuidChecks...)
	}
	return &cp
}

func (p *CheckUserPolicy) EffectiveGroup() string {
	if p == nil {
		return ""
	}
	if p.Group != "" {
		return p.Group
	}
	return p.User
}

func (p *CheckUserPolicy) AllowsSetuidCheck(checkID string) bool {
	if p == nil || checkID == "" {
		return false
	}
	for _, id := range p.SetuidChecks {
		if id == checkID {
			return true
		}
	}
	return false
}

func (p *CheckUserPolicy) SetuidCheckList() []string {
	if p == nil || len(p.SetuidChecks) == 0 {
		return nil
	}
	out := append([]string(nil), p.SetuidChecks...)
	sort.Strings(out)
	return out
}

func ValidCheckUserName(name string) bool {
	return checkUserNamePattern.MatchString(name) && !reservedCheckAccountNames[name]
}

func (p *CheckUserPolicy) Validate(portable bool) error {
	if p == nil {
		return nil
	}
	if !ValidCheckUserName(p.User) {
		return fmt.Errorf("check_user.user %q must be a dedicated lowercase system account name (not root, nobody, or a privileged/shared system name)", p.User)
	}
	if p.Group != "" && !ValidCheckUserName(p.Group) {
		return fmt.Errorf("check_user.group %q must be a dedicated lowercase group name (not root, wheel, docker, or another privileged/shared group)", p.Group)
	}
	if portable && (p.Home != "" || p.Socket != "" || p.SetuidSocket != "") {
		return errors.New("machine-local check_user home, socket, and setuid_socket must not appear in portable config")
	}
	if p.Home != "" && !validIsolationPath(p.Home) {
		return errors.New("check_user.home requires a canonical absolute path")
	}
	if p.Socket != "" && !validIsolationPath(p.Socket) {
		return errors.New("check_user.socket requires a canonical absolute path")
	}
	if p.SetuidSocket != "" && !validIsolationPath(p.SetuidSocket) {
		return errors.New("check_user.setuid_socket requires a canonical absolute path")
	}
	if p.Socket != "" && p.SetuidSocket != "" && p.Socket == p.SetuidSocket {
		return errors.New("check_user.setuid_socket must be distinct from check_user.socket")
	}
	if len(p.SetuidChecks) > MaxSetuidChecks {
		return errors.New("check_user.setuid_checks exceeds limit")
	}
	seen := make(map[string]bool, len(p.SetuidChecks))
	for _, id := range p.SetuidChecks {
		if !namePattern.MatchString(id) || seen[id] {
			return errors.New("check_user.setuid_checks requires unique valid check IDs")
		}
		seen[id] = true
	}
	return nil
}

func (p *CheckUserPolicy) Describe() string {
	if p == nil {
		return "none (same uid)"
	}
	base := fmt.Sprintf("dedicated user %s:%s (NoNewPrivileges=yes, empty bounding set)", p.User, p.EffectiveGroup())
	exceptions := p.SetuidCheckList()
	if len(exceptions) == 0 {
		return base
	}
	return fmt.Sprintf("%s; per-check setuid exceptions: %s", base, strings.Join(exceptions, ", "))
}

