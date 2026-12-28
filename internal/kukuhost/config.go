package kukuhost

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

type ClientMode string

const (
	ClientOff         ClientMode = "off"
	ClientSSH         ClientMode = "ssh"
	MaxConfigSize                = 64 << 10
	MaxAuthorizations            = 256
)

// ClientConfig is operator configuration, never a field accepted from a wire
// request. An omitted mode is off and cannot be enabled by the environment.
type ClientConfig struct {
	Version int        `json:"version"`
	Mode    ClientMode `json:"mode"`
	Actor   string     `json:"actor"`
	SSH     SSHConfig  `json:"ssh"`
}

// SSHConfig intentionally has no arbitrary flags, environment, proxy, shell,
// or remote argument vector. RemoteCommand is an absolute executable invoked
// only with the literal "stones receive". Production SSH keys should force
// exactly that command and bind their principal on the server side.
type SSHConfig struct {
	SSHPath        string `json:"ssh_path"`
	Host           string `json:"host"`
	Port           int    `json:"port"`
	User           string `json:"user"`
	KnownHostsFile string `json:"known_hosts_file"`
	IdentityFile   string `json:"identity_file"`
	RemoteCommand  string `json:"remote_command"`
}

func (c ClientConfig) Enabled() bool { return c.Mode == ClientSSH }

func (c ClientConfig) Validate() error {
	if c.Mode == "" || c.Mode == ClientOff {
		return nil
	}
	if c.Mode != ClientSSH {
		return errors.New("unknown Stones client mode")
	}
	if c.Version != WireVersion {
		return errors.New("unsupported Stones client config version")
	}
	if !portableToken(c.Actor, 128) {
		return errors.New("invalid Stones client actor")
	}
	return c.SSH.Validate()
}

func (s SSHConfig) Validate() error {
	for _, item := range []struct{ name, value string }{{"ssh path", s.SSHPath}, {"known-hosts path", s.KnownHostsFile}, {"identity path", s.IdentityFile}, {"remote command", s.RemoteCommand}} {
		if !safeAbsolutePath(item.value) || item.value == "/dev/null" {
			return fmt.Errorf("invalid %s", item.name)
		}
	}
	if s.SSHPath == s.KnownHostsFile || s.SSHPath == s.IdentityFile || s.KnownHostsFile == s.IdentityFile {
		return errors.New("SSH executable, known-hosts and identity paths must be distinct")
	}
	if !safeHost(s.Host) {
		return errors.New("invalid pinned SSH host")
	}
	if !portableToken(s.User, 64) || strings.Contains(s.User, ".") {
		return errors.New("invalid pinned SSH user")
	}
	if s.Port < 1 || s.Port > 65535 {
		return errors.New("invalid pinned SSH port")
	}
	return nil
}

// The process runner reopens these names for exec and SSH. Each ancestor
// must protect its entry from replacement by other users. A root-owned
// sticky directory can safely contain an account-owned private directory.
func (s SSHConfig) checkLocalFiles() error {
	for _, pin := range []struct {
		name, path string
		executable bool
		privateKey bool
	}{
		{name: "SSH executable", path: s.SSHPath, executable: true},
		{name: "known hosts", path: s.KnownHostsFile},
		{name: "SSH identity", path: s.IdentityFile, privateKey: true},
	} {
		for parent := filepath.Dir(pin.path); ; parent = filepath.Dir(parent) {
			info, err := os.Lstat(parent)
			if err != nil {
				return err
			}
			if !info.IsDir() || !ownedInfo(info, true) || !safeParentMode(info) {
				return fmt.Errorf("unsafe %s directory: %s", pin.name, parent)
			}
			if parent == string(filepath.Separator) {
				break
			}
		}
		info, err := os.Lstat(pin.path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() == 0 || !ownedInfo(info, !pin.privateKey) ||
			info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
			return fmt.Errorf("unsafe %s file: %s", pin.name, pin.path)
		}
		if pin.executable {
			if info.Mode().Perm()&0111 == 0 {
				return errors.New("SSH executable lacks execute permission")
			}
		} else {
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok || st.Nlink != 1 || info.Mode().Perm()&0444 == 0 || pin.privateKey && info.Mode().Perm()&0077 != 0 {
				return fmt.Errorf("unsafe %s permissions or links", pin.name)
			}
		}
	}
	return nil
}

func safeAbsolutePath(value string) bool {
	if len(value) < 2 || len(value) > 4096 || value[0] != '/' || path.Clean(value) != value {
		return false
	}
	for _, part := range strings.Split(value[1:], "/") {

		component := part
		if strings.HasPrefix(component, ".") && len(component) > 1 {
			component = component[1:]
		}
		if !portableToken(component, 255) {
			return false
		}
	}
	return true
}

func safeHost(value string) bool {
	if len(value) == 0 || len(value) > 253 || value != strings.ToLower(value) {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range label {
			b := label[i]
			if (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '-' {
				return false
			}
		}
	}
	return true
}

func DecodeClientConfig(raw []byte) (ClientConfig, error) {
	if len(raw) == 0 || len(raw) > MaxConfigSize {
		return ClientConfig{}, errors.New("Stones client config exceeds size bound")
	}
	var c ClientConfig
	if err := decodeCanonical(raw, &c); err != nil {
		return ClientConfig{}, err
	}
	if err := c.Validate(); err != nil {
		return ClientConfig{}, err
	}
	return c, nil
}

func EncodeClientConfig(c ClientConfig) ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(c)
	if len(raw) > MaxConfigSize {
		return nil, errors.New("Stones client config exceeds size bound")
	}
	return raw, err
}

// Authorization binds an authenticated transport principal to an exact author
// and destination. Request.Actor alone is a claim and never authentication.
type Authorization struct {
	Principal  string `json:"principal"`
	Actor      string `json:"actor"`
	Repository string `json:"repository"`
	Line       string `json:"line"`
}

type AuthorizationConfig struct {
	Version        int             `json:"version"`
	Authorizations []Authorization `json:"authorizations"`
}

func DecodeAuthorizationConfig(raw []byte) (AuthorizationConfig, error) {
	if len(raw) == 0 || len(raw) > MaxConfigSize {
		return AuthorizationConfig{}, errors.New("Stones authorization config exceeds size bound")
	}
	var c AuthorizationConfig
	if err := decodeCanonical(raw, &c); err != nil {
		return AuthorizationConfig{}, err
	}
	if c.Version != WireVersion {
		return AuthorizationConfig{}, errors.New("unsupported Stones authorization config version")
	}
	if err := ValidateAuthorizations(c.Authorizations); err != nil {
		return AuthorizationConfig{}, err
	}
	return c, nil
}

func EncodeAuthorizationConfig(c AuthorizationConfig) ([]byte, error) {
	if c.Version != WireVersion {
		return nil, errors.New("unsupported Stones authorization config version")
	}
	if err := ValidateAuthorizations(c.Authorizations); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(c)
	if len(raw) > MaxConfigSize {
		return nil, errors.New("Stones authorization config exceeds size bound")
	}
	return raw, err
}

func ValidateAuthorizations(rows []Authorization) error {
	if len(rows) == 0 || len(rows) > MaxAuthorizations {
		return errors.New("Stones authorization count outside bounds")
	}
	seen := make(map[Authorization]bool, len(rows))
	for _, row := range rows {
		if !portableToken(row.Principal, 128) {
			return errors.New("invalid authenticated principal")
		}
		if err := validateBinding("authorization", row.Actor, row.Repository, row.Line); err != nil {
			return err
		}
		if seen[row] {
			return errors.New("duplicate Stones authorization")
		}
		seen[row] = true
	}
	return nil
}

func Authorize(rows []Authorization, principal string, request Request) error {
	if err := ValidateAuthorizations(rows); err != nil {
		return err
	}
	if !portableToken(principal, 128) {
		return errors.New("invalid authenticated principal")
	}
	if err := request.Validate(); err != nil {
		return err
	}
	want := Authorization{Principal: principal, Actor: request.Actor, Repository: request.Repository, Line: request.Line}
	for _, row := range rows {
		if row == want {
			return nil
		}
	}
	return errors.New("Stones principal is not authorized for this author and destination")
}

// SSHArgs uses fixed options before an explicit destination separator. OpenSSH
// passes the one metacharacter-free absolute command to its remote command
// channel; neither local code nor request data constructs a shell program.
func (s SSHConfig) SSHArgs() ([]string, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	args := []string{"-F", "/dev/null", "-T", "-p", strconv.Itoa(s.Port), "-l", s.User}
	for _, option := range []string{
		"BatchMode=yes", "StrictHostKeyChecking=yes", "UserKnownHostsFile=" + s.KnownHostsFile, "GlobalKnownHostsFile=/dev/null", "IdentityFile=" + s.IdentityFile,
		"IdentitiesOnly=yes", "IdentityAgent=none", "PasswordAuthentication=no", "KbdInteractiveAuthentication=no", "PreferredAuthentications=publickey", "PubkeyAuthentication=yes",
		"ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes", "PermitLocalCommand=no", "ProxyCommand=none", "ProxyJump=none", "CanonicalizeHostname=no",
		"ControlMaster=no", "ControlPath=none", "ControlPersist=no", "UpdateHostKeys=no", "ConnectionAttempts=1", "ConnectTimeout=10", "ServerAliveInterval=15", "ServerAliveCountMax=2", "LogLevel=ERROR", "EscapeChar=none",
	} {
		args = append(args, "-o", option)
	}
	return append(args, "--", s.Host, s.RemoteCommand, "stones", "receive"), nil
}
