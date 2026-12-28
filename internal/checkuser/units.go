package checkuser

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/kukupolicy"
)

const (
	RenderUnitsSchema = "kuku.check-user-units.v1"

	// RunnerKindQualifyRunner selects the `serve-check-user` worker command.
	RunnerKindQualifyRunner = "qualify-runner"
	// RunnerKindKuku selects the public `check-user serve` worker command.
	RunnerKindKuku = "kuku"
)

// DefaultSetuidCapabilities is the minimal Linux capability bounding set
// empirically required for setuid fusermount3 mounts under an unprivileged
// dedicated user with zero supplementary groups. Every other capability
// (including CAP_SETUID, CAP_SETGID, CAP_NET_ADMIN, CAP_SYS_PTRACE, etc.)
// remains stripped from the bounding set even in the scoped setuid unit.
var DefaultSetuidCapabilities = []string{"CAP_SYS_ADMIN", "CAP_DAC_OVERRIDE"}

var (
	systemdUnitSafePath = regexp.MustCompile(`^/[A-Za-z0-9._/@+-]+(/[A-Za-z0-9._/@+-]+)*$`)
	callerGroupPattern  = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	checkIDPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	capabilityPattern   = regexp.MustCompile(`^CAP_[A-Z0-9_]{1,40}$`)
	memoryLimitPattern  = regexp.MustCompile(`^[1-9][0-9]{0,5}[KMGTP]?$`)
	runtimeLimitPattern = regexp.MustCompile(`^[1-9][0-9]{0,5}[smh]$`)
)

// UnitSpec describes the data-only inputs used to render systemd socket and
// template service units for a dedicated check user. Rendering never touches
// /etc or starts services.
type UnitSpec struct {
	User               string   `json:"user"`
	Group              string   `json:"group,omitempty"`
	CallerGroup        string   `json:"caller_group"`
	Home               string   `json:"home"`
	RunnerPath         string   `json:"runner_path"`
	RunnerKind         string   `json:"runner_kind,omitempty"`
	ProfilePath        string   `json:"profile_path,omitempty"`
	SocketPath         string   `json:"socket_path,omitempty"`
	SetuidSocketPath   string   `json:"setuid_socket_path,omitempty"`
	SetuidChecks       []string `json:"setuid_checks,omitempty"`
	SetuidCapabilities []string `json:"setuid_capabilities,omitempty"`
	MemoryMax          string   `json:"memory_max,omitempty"`
	RuntimeMaxSec      string   `json:"runtime_max_sec,omitempty"`
}

// RenderedUnit is one deterministic systemd unit file payload.
type RenderedUnit struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Content string `json:"content"`
}

// RenderBundle holds all rendered systemd units plus reversible root install
// and undo commands.
type RenderBundle struct {
	Schema           string         `json:"schema"`
	User             string         `json:"user"`
	Group            string         `json:"group"`
	CallerGroup      string         `json:"caller_group"`
	Home             string         `json:"home"`
	SocketPath       string         `json:"socket_path"`
	SetuidSocketPath string         `json:"setuid_socket_path,omitempty"`
	SetuidChecks     []string       `json:"setuid_checks"`
	Units            []RenderedUnit `json:"units"`
	InstallNotes     []string       `json:"install_notes"`
	UndoNotes        []string       `json:"undo_notes"`
}

// RenderSystemdUnits deterministically renders the tight default socket and
// service units (NoNewPrivileges=yes, empty CapabilityBoundingSet). Only when
// spec.SetuidChecks is non-empty does it also render a separate scoped
// <user>-setuid.socket / <user>-setuid@.service pair pinning those exact check
// IDs in ExecStart= with the bounded capability set.
func RenderSystemdUnits(spec UnitSpec) (RenderBundle, error) {
	if !kukupolicy.ValidCheckUserName(spec.User) {
		return RenderBundle{}, fmt.Errorf("invalid check user %q", spec.User)
	}
	group := spec.Group
	if group == "" {
		group = spec.User
	}
	if !kukupolicy.ValidCheckUserName(group) {
		return RenderBundle{}, fmt.Errorf("invalid check group %q", group)
	}
	if !callerGroupPattern.MatchString(spec.CallerGroup) || spec.CallerGroup == "root" || spec.CallerGroup == "wheel" {
		return RenderBundle{}, fmt.Errorf("invalid caller_group %q: pass the unprivileged caller's primary group (not root or wheel)", spec.CallerGroup)
	}
	if spec.CallerGroup == group {
		return RenderBundle{}, errors.New("caller_group must be distinct from the check user's primary group")
	}
	if err := validateUnitPath("home", spec.Home); err != nil {
		return RenderBundle{}, err
	}
	if err := validateUnitPath("runner_path", spec.RunnerPath); err != nil {
		return RenderBundle{}, err
	}
	runnerKind := strings.TrimSpace(spec.RunnerKind)
	if runnerKind == "" {
		runnerKind = RunnerKindQualifyRunner
	}
	if runnerKind != RunnerKindQualifyRunner && runnerKind != RunnerKindKuku {
		return RenderBundle{}, fmt.Errorf("invalid runner_kind %q: expected %q or %q", runnerKind, RunnerKindQualifyRunner, RunnerKindKuku)
	}
	profilePath := strings.TrimSpace(spec.ProfilePath)
	if runnerKind == RunnerKindKuku {
		if profilePath == "" {
			profilePath = "/etc/kuku/" + spec.User + "-checks.json"
		}
		if err := validateUnitPath("profile_path", profilePath); err != nil {
			return RenderBundle{}, err
		}
	} else if profilePath != "" {
		if err := validateUnitPath("profile_path", profilePath); err != nil {
			return RenderBundle{}, err
		}
	}
	socketPath := spec.SocketPath
	if socketPath == "" {
		socketPath = "/run/" + spec.User + "/runner.sock"
	}
	if err := validateUnitPath("socket_path", socketPath); err != nil {
		return RenderBundle{}, err
	}

	memoryMax := spec.MemoryMax
	if memoryMax == "" {
		memoryMax = "16G"
	}
	if !memoryLimitPattern.MatchString(memoryMax) {
		return RenderBundle{}, fmt.Errorf("invalid memory_max %q", memoryMax)
	}
	runtimeMax := spec.RuntimeMaxSec
	if runtimeMax == "" {
		runtimeMax = "3h"
	}
	if !runtimeLimitPattern.MatchString(runtimeMax) {
		return RenderBundle{}, fmt.Errorf("invalid runtime_max_sec %q", runtimeMax)
	}

	if len(spec.SetuidChecks) > kukupolicy.MaxSetuidChecks {
		return RenderBundle{}, errors.New("setuid_checks exceeds limit")
	}
	seenChecks := make(map[string]bool, len(spec.SetuidChecks))
	setuidChecks := make([]string, 0, len(spec.SetuidChecks))
	for _, id := range spec.SetuidChecks {
		if !checkIDPattern.MatchString(id) || seenChecks[id] {
			return RenderBundle{}, fmt.Errorf("invalid or duplicate setuid check ID %q", id)
		}
		seenChecks[id] = true
		setuidChecks = append(setuidChecks, id)
	}
	sort.Strings(setuidChecks)

	var setuidSocketPath string
	var setuidCaps []string
	if len(setuidChecks) > 0 {
		setuidSocketPath = spec.SetuidSocketPath
		if setuidSocketPath == "" {
			setuidSocketPath = "/run/" + spec.User + "/runner-setuid.sock"
		}
		if err := validateUnitPath("setuid_socket_path", setuidSocketPath); err != nil {
			return RenderBundle{}, err
		}
		if setuidSocketPath == socketPath {
			return RenderBundle{}, errors.New("setuid_socket_path must differ from socket_path")
		}
		capsInput := spec.SetuidCapabilities
		if len(capsInput) == 0 {
			capsInput = DefaultSetuidCapabilities
		}
		seenCap := make(map[string]bool, len(capsInput))
		for _, capName := range capsInput {
			if !capabilityPattern.MatchString(capName) || seenCap[capName] {
				return RenderBundle{}, fmt.Errorf("invalid or duplicate capability %q", capName)
			}
			seenCap[capName] = true
			setuidCaps = append(setuidCaps, capName)
		}
	} else if spec.SetuidSocketPath != "" {
		return RenderBundle{}, errors.New("setuid_socket_path requires at least one named check in setuid_checks")
	}

	tightSocket := RenderedUnit{
		Name: spec.User + ".socket",
		Kind: "socket",
		Content: fmt.Sprintf(`[Unit]
Description=Kukunochi dedicated check runner socket (%s, NoNewPrivileges=yes)

[Socket]
Accept=yes
ListenStream=%s
RuntimeDirectory=%s
RuntimeDirectoryMode=0750
SocketUser=root
SocketGroup=%s
SocketMode=0660

[Install]
WantedBy=sockets.target
`, spec.User, socketPath, spec.User, spec.CallerGroup),
	}

	serveCmd := "serve-check-user"
	extraServeArgs := fmt.Sprintf(" --allow-caller-group %s", spec.CallerGroup)
	if runnerKind == RunnerKindKuku {
		serveCmd = "check-user serve"
		extraServeArgs = fmt.Sprintf(" --allow-caller-group %s --profile %s", spec.CallerGroup, profilePath)
	}

	tightService := RenderedUnit{
		Name: spec.User + "@.service",
		Kind: "service",
		Content: fmt.Sprintf(`[Unit]
Description=Kukunochi dedicated check runner instance (%s, NoNewPrivileges=yes)

[Service]
Type=simple
User=%s
Group=%s
SupplementaryGroups=
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
PrivateTmp=yes
UMask=0077
WorkingDirectory=%s
Environment=HOME=%s
Environment=PATH=/usr/bin:/bin
Environment=LC_ALL=C
Environment=TZ=UTC
MemoryMax=%s
RuntimeMaxSec=%s
KillMode=control-group
StandardInput=socket
StandardOutput=socket
StandardError=journal
ExecStart=%s %s --user %s --group %s%s
`, spec.User, spec.User, group, spec.Home, spec.Home, memoryMax, runtimeMax, spec.RunnerPath, serveCmd, spec.User, group, extraServeArgs),
	}

	units := []RenderedUnit{tightSocket, tightService}
	installNotes := []string{
		fmt.Sprintf("groupadd --system %s", group),
		fmt.Sprintf("useradd --system --gid %s --home-dir %s --no-create-home --shell /usr/sbin/nologin %s", group, spec.Home, spec.User),
		fmt.Sprintf("usermod -G '' %s", spec.User),
		fmt.Sprintf("install -d -m 0700 -o %s -g %s %s", spec.User, group, spec.Home),
		fmt.Sprintf("install -m 0644 %s %s /etc/systemd/system/", tightSocket.Name, tightService.Name),
	}
	undoNotes := []string{
		fmt.Sprintf("systemctl disable --now %s", tightSocket.Name),
		fmt.Sprintf("rm -f /etc/systemd/system/%s /etc/systemd/system/%s", tightSocket.Name, tightService.Name),
	}

	if len(setuidChecks) > 0 {
		setuidSocket := RenderedUnit{
			Name: spec.User + "-setuid.socket",
			Kind: "socket",
			Content: fmt.Sprintf(`[Unit]
Description=Kukunochi scoped setuid-helper check socket (%s; checks: %s)

[Socket]
Accept=yes
ListenStream=%s
RuntimeDirectory=%s
RuntimeDirectoryMode=0750
SocketUser=root
SocketGroup=%s
SocketMode=0660

[Install]
WantedBy=sockets.target
`, spec.User, strings.Join(setuidChecks, ", "), setuidSocketPath, spec.User, spec.CallerGroup),
		}

		allowFlags := make([]string, 0, len(setuidChecks))
		for _, id := range setuidChecks {
			allowFlags = append(allowFlags, "--allow-setuid-check "+id)
		}
		setuidService := RenderedUnit{
			Name: spec.User + "-setuid@.service",
			Kind: "service",
			Content: fmt.Sprintf(`[Unit]
Description=Kukunochi scoped setuid-helper check instance (%s; checks: %s)

[Service]
Type=simple
User=%s
Group=%s
SupplementaryGroups=
NoNewPrivileges=no
CapabilityBoundingSet=%s
AmbientCapabilities=
PrivateTmp=yes
UMask=0077
WorkingDirectory=%s
Environment=HOME=%s
Environment=PATH=/usr/bin:/bin
Environment=LC_ALL=C
Environment=TZ=UTC
MemoryMax=%s
RuntimeMaxSec=%s
KillMode=control-group
StandardInput=socket
StandardOutput=socket
StandardError=journal
ExecStart=%s %s --user %s --group %s%s --setuid-helper %s
`, spec.User, strings.Join(setuidChecks, ", "), spec.User, group, strings.Join(setuidCaps, " "), spec.Home, spec.Home, memoryMax, runtimeMax, spec.RunnerPath, serveCmd, spec.User, group, extraServeArgs, strings.Join(allowFlags, " ")),
		}
		units = append(units, setuidSocket, setuidService)
		installNotes = append(installNotes,
			fmt.Sprintf("install -m 0644 %s %s /etc/systemd/system/", setuidSocket.Name, setuidService.Name),
			"systemctl daemon-reload",
			fmt.Sprintf("systemctl enable --now %s %s", tightSocket.Name, setuidSocket.Name),
		)
		undoNotes = append([]string{
			fmt.Sprintf("systemctl disable --now %s", setuidSocket.Name),
			fmt.Sprintf("rm -f /etc/systemd/system/%s /etc/systemd/system/%s", setuidSocket.Name, setuidService.Name),
		}, undoNotes...)
	} else {
		installNotes = append(installNotes,
			"systemctl daemon-reload",
			fmt.Sprintf("systemctl enable --now %s", tightSocket.Name),
		)
	}
	undoNotes = append(undoNotes,
		"systemctl daemon-reload",
		fmt.Sprintf("userdel %s", spec.User),
		fmt.Sprintf("groupdel %s", group),
		fmt.Sprintf("rm -rf %s", spec.Home),
	)

	return RenderBundle{
		Schema:           RenderUnitsSchema,
		User:             spec.User,
		Group:            group,
		CallerGroup:      spec.CallerGroup,
		Home:             spec.Home,
		SocketPath:       socketPath,
		SetuidSocketPath: setuidSocketPath,
		SetuidChecks:     setuidChecks,
		Units:            units,
		InstallNotes:     installNotes,
		UndoNotes:        undoNotes,
	}, nil
}

func validateUnitPath(field, p string) error {
	if p == "" || p == "/" || len(p) > 256 || !utf8.ValidString(p) || !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return fmt.Errorf("%s must be a canonical non-root absolute path", field)
	}
	if !systemdUnitSafePath.MatchString(p) {
		return fmt.Errorf("%s %q contains characters unsafe for systemd unit rendering", field, p)
	}
	return nil
}
