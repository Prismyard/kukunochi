package qualification

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/state"
)

const NodeAdapterSchema = "bifrost.guard-node-adapter.v1"

type NodeAdapterRole struct {
	Relative   string        `json:"relative"`
	Identity   TransportRoot `json:"identity"`
	Type       string        `json:"type"`
	Mode       uint32        `json:"mode"`
	MountID    uint64        `json:"mount_id"`
	ReadOnly   bool          `json:"read_only"`
	Filesystem string        `json:"filesystem"`
	SHA256     string        `json:"sha256,omitempty"`
}
type NodeAdapterTool struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	UID    int    `json:"uid"`
	GID    int    `json:"gid"`
	Mode   uint32 `json:"mode"`
}
type NodeAdapterTools struct {
	Python3    NodeAdapterTool `json:"python3"`
	Systemctl  NodeAdapterTool `json:"systemctl"`
	SystemdRun NodeAdapterTool `json:"systemd_run"`
	SSH        NodeAdapterTool `json:"ssh"`
	SCP        NodeAdapterTool `json:"scp"`
	Mkdir      NodeAdapterTool `json:"mkdir"`
	Rm         NodeAdapterTool `json:"rm"`
	Test       NodeAdapterTool `json:"test"`
	SHA256Sum  NodeAdapterTool `json:"sha256sum"`
	Go         NodeAdapterTool `json:"go"`
	JJ         NodeAdapterTool `json:"jj"`
}
type NodeAdapter struct {
	Schema                  string           `json:"schema"`
	ExecutionProfileSHA256  string           `json:"execution_profile_sha256"`
	RuntimeInventorySHA256  string           `json:"runtime_inventory_sha256"`
	NativeSettingsSHA256    string           `json:"native_settings_sha256"`
	ContextCapabilitySHA256 string           `json:"context_capability_sha256"`
	Node                    NodeBinding      `json:"node"`
	Hostname                string           `json:"hostname"`
	LauncherKind            string           `json:"launcher_kind"`
	NodeIdentityKind        string           `json:"node_identity_kind"`
	MachineIDPath           string           `json:"machine_id_path"`
	Root                    TransportRoot    `json:"root"`
	RootMode                uint32           `json:"root_mode"`
	RootMountID             uint64           `json:"root_mount_id"`
	RootFilesystem          string           `json:"root_filesystem"`
	Received                NodeAdapterRole  `json:"received"`
	GoCache                 NodeAdapterRole  `json:"go_cache"`
	CargoCache              NodeAdapterRole  `json:"cargo_cache"`
	Lock                    NodeAdapterRole  `json:"lock"`
	Runner                  NodeAdapterRole  `json:"runner"`
	Tools                   NodeAdapterTools `json:"tools"`
	Attestation             TransportFile    `json:"attestation"`
}

func (a NodeAdapter) CanonicalJSON() ([]byte, error) { return runnerCanonical(a) }
func DecodeNodeAdapter(raw []byte) (NodeAdapter, error) {
	var a NodeAdapter
	if len(raw) > MaxBytes {
		return a, ErrTransport
	}
	if err := decodeLease(raw, &a); err != nil {
		return a, err
	}
	return a, a.Validate()
}
func (a NodeAdapter) Validate() error {
	if !nonzeroTransportSHA(a.ContextCapabilitySHA256) {
		return ErrTransport
	}
	if a.Schema != NodeAdapterSchema || a.LauncherKind != "systemd-user-service-v1" || a.NodeIdentityKind != "machine-id-v1" || !transportPath(a.MachineIDPath) || !a.Root.Valid() || a.Root.Path == "/" || a.RootMode != 0700 || a.RootMountID == 0 || a.RootFilesystem == "" || !recordName(a.Node.Name) || !recordName(a.Hostname) || !runnerHex(a.Node.IDSHA256, 64) || !transportPath(a.Attestation.Path) || !runnerHex(a.Attestation.SHA256, 64) {
		return ErrTransport
	}
	for _, sha := range []string{a.ExecutionProfileSHA256, a.RuntimeInventorySHA256, a.NativeSettingsSHA256, a.ContextCapabilitySHA256} {
		if !runnerHex(sha, 64) {
			return ErrTransport
		}
	}
	roles := []NodeAdapterRole{a.Received, a.GoCache, a.CargoCache, a.Lock, a.Runner}
	for i, role := range roles {
		if role.Relative == "." || filepath.IsAbs(role.Relative) || filepath.Clean(role.Relative) != role.Relative || role.Relative == ".." || strings.HasPrefix(role.Relative, "../") || !transportPath(filepath.Join(a.Root.Path, role.Relative)) || !role.Identity.Valid() || role.Identity.Path != filepath.Join(a.Root.Path, role.Relative) || role.Identity.UID != a.Root.UID || role.Identity.GID != a.Root.GID || role.MountID == 0 || role.Filesystem == "" || role.ReadOnly {
			return ErrTransport
		}
		if i < 3 {
			if role.Type != "directory" || role.Mode != 0700 || role.SHA256 != "" {
				return ErrTransport
			}
		} else if role.Type != "regular" || !runnerHex(role.SHA256, 64) || i == 3 && (role.Mode != 0600 || role.SHA256 != runnerDigest(nil)) || i == 4 && role.Mode != 0555 {
			return ErrTransport
		}
		for _, other := range roles[:i] {
			if role.Identity.Path == other.Identity.Path || within(role.Identity.Path, other.Identity.Path) || within(other.Identity.Path, role.Identity.Path) {
				return ErrTransport
			}
		}
	}
	for _, tool := range a.allTools() {
		if !transportPath(tool.Path) || !runnerHex(tool.SHA256, 64) || tool.UID < 0 || tool.GID < 0 || tool.Mode > 0777 || tool.Mode&0022 != 0 || tool.Mode&0111 == 0 {
			return ErrTransport
		}
	}
	return nil
}
func (a NodeAdapter) allTools() []NodeAdapterTool {
	return []NodeAdapterTool{a.Tools.Python3, a.Tools.Systemctl, a.Tools.SystemdRun, a.Tools.SSH, a.Tools.SCP, a.Tools.Mkdir, a.Tools.Rm, a.Tools.Test, a.Tools.SHA256Sum, a.Tools.Go, a.Tools.JJ}
}
func (a NodeAdapter) ValidateContext(c SupervisorContext, capabilitySHA string) error {
	if err := a.Validate(); err != nil {
		return err
	}
	if a.ExecutionProfileSHA256 != c.ExecutionProfileSHA256 || a.RuntimeInventorySHA256 != c.HostInventorySHA256 || a.NativeSettingsSHA256 != c.Settings.SHA256 || a.ContextCapabilitySHA256 != capabilitySHA || a.Node != c.Node || a.Received.Identity.Path != c.ReceivedRoot || a.Runner.SHA256 != c.Runner.SHA256 {
		return ErrTransport
	}
	return nil
}
func (a NodeAdapter) ValidateHost(m HostTransport) error {
	if err := a.Validate(); err != nil {
		return err
	}
	if m.Schema != HostTransportSchemaV2 || m.NativeSettings == nil || a.ExecutionProfileSHA256 != m.ExecutionProfileSHA256 || a.RuntimeInventorySHA256 != m.HostInventorySHA256 || a.NativeSettingsSHA256 != m.NativeSettings.SHA256 || a.ContextCapabilitySHA256 != m.ContextCapabilitySHA256 || a.Node != m.Node || a.Received.Identity.Path != m.ReceivedRoot || a.Runner.SHA256 != m.Runner.SHA256 {
		return ErrTransport
	}
	return nil
}

// ReadNodeAdapter opens immutable sidecar custody without following any alias.
func ReadNodeAdapter(ref TransportFile) (NodeAdapter, []byte, error) {
	if !transportPath(ref.Path) || !runnerHex(ref.SHA256, 64) || filepath.Base(ref.Path) != ref.SHA256+".node-adapter.json" {
		return NodeAdapter{}, nil, ErrTransport
	}
	raw, err := readNodeAdapterPin(ref, os.Geteuid(), os.Getegid(), 0400, MaxBytes)
	if err != nil {
		return NodeAdapter{}, nil, err
	}
	a, err := DecodeNodeAdapter(raw)
	return a, raw, err
}
func readNodeAdapterPin(ref TransportFile, uid, gid int, mode uint32, max int64) ([]byte, error) {
	parent, _, err := state.OpenReadRoot(filepath.Dir(ref.Path))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	name := filepath.Base(ref.Path)
	before, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || before.Mode().Perm() != os.FileMode(mode) || st.Uid != uint32(uid) || st.Gid != uint32(gid) || st.Nlink != 1 || before.Size() < 0 || before.Size() > max {
		return nil, ErrTransport
	}
	f, err := parent.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !sameTransportMountIdentity(before, opened) {
		return nil, ErrTransport
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(raw)) > max || runnerDigest(raw) != ref.SHA256 {
		return nil, ErrTransport
	}
	after, err := parent.Lstat(name)
	if err != nil || !sameTransportMountIdentity(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return nil, ErrTransport
	}
	return raw, nil
}
func CheckNodeAdapterTool(tool NodeAdapterTool) error {
	_, err := readNodeAdapterPin(TransportFile{tool.Path, tool.SHA256}, tool.UID, tool.GID, tool.Mode, 1<<30)
	return err
}
func (a NodeAdapter) CheckNodeRoles() error {
	if err := a.Validate(); err != nil {
		return err
	}
	if err := CheckTransportRoot(a.Root, true); err != nil {
		return err
	}
	id, ro, fs, err := ObserveTransportMount(a.Root.Path)
	if err != nil || id != a.RootMountID || ro || fs != a.RootFilesystem {
		return errors.New("node adapter root mount differs")
	}
	for _, role := range []NodeAdapterRole{a.Received, a.GoCache, a.CargoCache, a.Lock, a.Runner} {
		if err := a.checkRole(role); err != nil {
			return err
		}
	}
	return CheckTransportRoot(a.Root, true)
}
func (a NodeAdapter) checkRole(role NodeAdapterRole) error {
	parent, _, err := state.OpenReadRoot(filepath.Dir(role.Identity.Path))
	if err != nil {
		return err
	}
	defer parent.Close()
	info, err := parent.Lstat(filepath.Base(role.Identity.Path))
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(st.Dev) != role.Identity.Device || st.Ino != role.Identity.Inode || st.Uid != uint32(a.Root.UID) || st.Gid != uint32(a.Root.GID) || uint32(info.Mode().Perm()) != role.Mode || role.Type == "directory" && !info.IsDir() || role.Type == "regular" && (!info.Mode().IsRegular() || st.Nlink != 1) {
		return ErrTransport
	}
	id, ro, fs, err := ObserveTransportMount(role.Identity.Path)
	if err != nil || id != role.MountID || ro != role.ReadOnly || fs != role.Filesystem {
		return errors.New("node adapter role mount differs")
	}
	if role.Type == "regular" {
		_, err := readNodeAdapterPin(TransportFile{role.Identity.Path, role.SHA256}, a.Root.UID, a.Root.GID, role.Mode, 1<<30)
		return err
	}
	return nil
}
func (a NodeAdapter) CheckNodeTools() error {
	for _, tool := range []NodeAdapterTool{a.Tools.Python3, a.Tools.Systemctl, a.Tools.SystemdRun, a.Tools.Mkdir, a.Tools.Rm, a.Tools.Test, a.Tools.SHA256Sum, a.Tools.Go, a.Tools.JJ} {
		if err := CheckNodeAdapterTool(tool); err != nil {
			return err
		}
	}
	return nil
}
