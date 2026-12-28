package qualification

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

const HostTransportSchema = "bifrost.guard-host-transport.v1"

// HostTransport is supervisor-only custody evidence. It is never a product
// request and never authorizes an executable, shell command, or arbitrary flags.
// Bundle relocation is explicit: Request stays byte-identical to the product's
// request, while Archive and Manifest name separately hash-bound private copies.
type TransportFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type HostTransport struct {
	Schema                  string         `json:"schema"`
	RunID                   string         `json:"run_id"`
	WorldSHA256             string         `json:"world_sha256"`
	HostInventorySHA256     string         `json:"host_inventory_sha256"`
	OuterInventorySHA256    string         `json:"outer_inventory_sha256"`
	RequestSHA256           string         `json:"request_sha256"`
	PlanSHA256              string         `json:"plan_sha256"`
	ProfileSHA256           string         `json:"profile_sha256"`
	BundleSHA256            string         `json:"bundle_sha256"`
	UID                     int            `json:"uid"`
	GID                     int            `json:"gid"`
	CustodyRoot             string         `json:"custody_root"`
	LeaseDirectory          string         `json:"lease_directory"`
	Runner                  TransportFile  `json:"runner"`
	Archive                 TransportFile  `json:"archive"`
	Manifest                TransportFile  `json:"manifest"`
	Config                  TransportFile  `json:"config"`
	Identity                TransportFile  `json:"identity"`
	KnownHosts              TransportFile  `json:"known_hosts"`
	ServerFingerprint       string         `json:"server_fingerprint"`
	ClientFingerprint       string         `json:"client_fingerprint"`
	Address                 string         `json:"address"`
	Port                    int            `json:"port"`
	User                    string         `json:"user"`
	Node                    NodeBinding    `json:"node"`
	ReceivedRoot            string         `json:"received_root"`
	AuthorizationMode       string         `json:"authorization_mode,omitempty"`
	ContextCapabilitySHA256 string         `json:"context_capability_sha256,omitempty"`
	PublicRoot              *TransportRoot `json:"public_root,omitempty"`
	ExecutionProfileSHA256  string         `json:"execution_profile_sha256,omitempty"`
	HostCustodySHA256       string         `json:"host_custody_sha256,omitempty"`
	ConfigPolicySHA256      string         `json:"config_policy_sha256,omitempty"`
	NativeSettings          *TransportFile `json:"native_settings,omitempty"`
	SettingsSource          *TransportFile `json:"settings_source,omitempty"`
	RunnerSource            *TransportFile `json:"runner_source,omitempty"`
	NativeNodeAdapter       *TransportFile `json:"native_node_adapter,omitempty"`
	CustodyCreation         *TransportFile `json:"custody_creation,omitempty"`
	CustodyPopulation       *TransportFile `json:"custody_population,omitempty"`
}

func (m HostTransport) CanonicalJSON() ([]byte, error) { return runnerCanonical(m) }
func DecodeHostTransport(raw []byte) (HostTransport, error) {
	var m HostTransport
	if len(raw) > MaxBytes {
		return m, ErrTransport
	}
	if err := decodeLease(raw, &m); err != nil {
		return m, fmt.Errorf("%w: transport manifest: %v", ErrTransport, err)
	}
	return m, nil
}
func transportPath(path string) bool {
	for _, c := range []byte(path) {
		if c <= 32 || c >= 127 {
			return false
		}
	}
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/" && !strings.ContainsAny(path, "\x00\r\n\t \"\\$%#' *?[]{}")
}
func transportUser(user string) bool {
	if len(user) < 1 || len(user) > 128 || user[0] == '-' {
		return false
	}
	for _, c := range []byte(user) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}
func TransportFingerprint(s string) bool {
	if !strings.HasPrefix(s, "SHA256:") {
		return false
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(s, "SHA256:"))
	return err == nil && len(raw) == 32 && "SHA256:"+base64.RawStdEncoding.EncodeToString(raw) == s
}
func (m HostTransport) Validate(r RunnerRequest, raw []byte) error {
	if m.Schema == HostTransportSchema && (m.CustodyCreation != nil || m.CustodyPopulation != nil) {
		return ErrTransport
	}
	if m.Schema == HostTransportSchemaV2 && (m.CustodyCreation == nil || m.CustodyPopulation == nil ||
		m.CustodyCreation.Path != filepath.Join(m.CustodyRoot, "custody-creation.json") ||
		m.CustodyPopulation.Path != filepath.Join(m.CustodyRoot, "custody-population.json") ||
		!nonzeroTransportSHA(m.CustodyCreation.SHA256) || !nonzeroTransportSHA(m.CustodyPopulation.SHA256)) {
		return ErrTransport
	}
	if m.Schema == HostTransportSchemaV2 {

		return ErrTransport
	}
	if m.Schema == HostTransportSchema && (m.AuthorizationMode != "" || m.ContextCapabilitySHA256 != "" || m.ExecutionProfileSHA256 != "" || m.HostCustodySHA256 != "" || m.ConfigPolicySHA256 != "" || m.NativeSettings != nil || m.SettingsSource != nil || m.RunnerSource != nil || m.NativeNodeAdapter != nil) || m.Schema == HostTransportSchemaV2 && ((m.AuthorizationMode != ContextBoundDynamicRequest && m.AuthorizationMode != ContextBoundDynamicPlanRequest) || !nonzeroTransportSHA(m.ContextCapabilitySHA256) || !runnerHex(m.ExecutionProfileSHA256, 64) || !runnerHex(m.HostCustodySHA256, 64) || m.ConfigPolicySHA256 != SSHConfigPolicySHA256()) {
		return ErrTransport
	}
	if (m.Schema != HostTransportSchema && m.Schema != HostTransportSchemaV2) || !recordName(m.RunID) || m.UID < 0 || m.GID < 0 || m.Address != "127.0.0.1" || m.Port < 1024 || m.Port > 65535 || !transportUser(m.User) || !recordName(m.Node.Name) || !runnerHex(m.Node.IDSHA256, 64) || !transportPath(m.CustodyRoot) || !transportPath(m.LeaseDirectory) || !transportPath(m.ReceivedRoot) || !TransportFingerprint(m.ServerFingerprint) || !TransportFingerprint(m.ClientFingerprint) {
		return fmt.Errorf("%w: host transport identity", ErrTransport)
	}
	for _, sha := range []string{m.WorldSHA256, m.HostInventorySHA256, m.OuterInventorySHA256, m.RequestSHA256, m.PlanSHA256, m.ProfileSHA256, m.BundleSHA256} {
		if !runnerHex(sha, 64) {
			return ErrTransport
		}
	}
	if m.RequestSHA256 != runnerDigest(raw) || m.PlanSHA256 != r.PlanSHA256 || m.ProfileSHA256 != r.ProfileSHA256 || m.BundleSHA256 != r.Bundle.ManifestSHA256 || m.Manifest.SHA256 != r.Bundle.ManifestSHA256 {
		return fmt.Errorf("%w: host transport request binding", ErrTransport)
	}
	if m.Schema == HostTransportSchemaV2 {
		if m.NativeNodeAdapter == nil || !transportPath(m.NativeNodeAdapter.Path) || !runnerHex(m.NativeNodeAdapter.SHA256, 64) || filepath.Base(m.NativeNodeAdapter.Path) != m.NativeNodeAdapter.SHA256+".node-adapter.json" || !within(m.NativeNodeAdapter.Path, m.CustodyRoot) || m.NativeSettings == nil || m.SettingsSource == nil || m.RunnerSource == nil || m.NativeSettings.SHA256 != m.SettingsSource.SHA256 || !runnerHex(m.NativeSettings.SHA256, 64) || !transportPath(m.NativeSettings.Path) || !transportPath(m.SettingsSource.Path) || !transportPath(m.RunnerSource.Path) || m.RunnerSource.SHA256 != m.Runner.SHA256 || filepath.Base(m.NativeSettings.Path) != m.NativeSettings.SHA256+".settings.json" || !strings.HasPrefix(m.NativeSettings.Path, m.CustodyRoot+"/") {
			return ErrTransport
		}
		if m.PublicRoot == nil || !m.PublicRoot.Valid() || m.LeaseDirectory != filepath.Join(m.PublicRoot.Path, "leases") || m.CustodyRoot == m.PublicRoot.Path || strings.HasPrefix(m.CustodyRoot, m.PublicRoot.Path+"/") || strings.HasPrefix(m.PublicRoot.Path, m.CustodyRoot+"/") {
			return ErrTransport
		}
	} else if m.PublicRoot != nil || !strings.HasPrefix(m.LeaseDirectory, m.CustodyRoot+"/") {
		return ErrTransport
	}
	seen := map[string]bool{}
	for _, f := range []TransportFile{m.Runner, m.Archive, m.Manifest, m.Config, m.Identity, m.KnownHosts} {
		if !transportPath(f.Path) || !runnerHex(f.SHA256, 64) || seen[f.Path] {
			return ErrTransport
		}
		seen[f.Path] = true

		if f != m.Runner && !strings.HasPrefix(f.Path, m.CustodyRoot+"/") {
			return ErrTransport
		}
	}
	if filepath.Base(m.Archive.Path) != m.BundleSHA256+".tar" || filepath.Base(m.Manifest.Path) != m.BundleSHA256+".manifest.json" {
		return fmt.Errorf("%w: custody bundle names", ErrTransport)
	}
	return nil
}

// SSHConfig is the complete supported adapter policy, not a set of caller flags.
// -F selects exactly these bytes for both ssh and scp. Strict known-host bytes
// are independently pinned and fingerprint-checked by the host runner.
func (m HostTransport) SSHConfig() []byte {
	return []byte("Host *\n  HostName 127.0.0.1\n  Port " + strconv.Itoa(m.Port) + "\n  User " + m.User + "\n  IdentityFile " + m.Identity.Path + "\n  IdentityAgent none\n  IdentitiesOnly yes\n  UserKnownHostsFile " + m.KnownHosts.Path + "\n  GlobalKnownHostsFile /dev/null\n  StrictHostKeyChecking yes\n  CheckHostIP yes\n  BatchMode yes\n  ConnectTimeout 15\n  ProxyCommand none\n  ProxyJump none\n  ControlMaster no\n  ControlPath none\n  ControlPersist no\n  ForwardAgent no\n  ForwardX11 no\n  ClearAllForwardings yes\n  PermitLocalCommand no\n  RequestTTY no\n  CanonicalizeHostname no\n  UpdateHostKeys no\n")
}

const SupervisorRequestSchema = "bifrost.guard-qualification-proxy-request.v1"
const SupervisorResponseSchema = "bifrost.guard-qualification-proxy-response.v1"

// Peer is measured independently with SO_PEERCRED and /proc by the supervisor;
// claimed JSON identity alone is never authorization. The channel is one-shot,
// SOCK_SEQPACKET, carries no SCM_RIGHTS, and must not be the manager channel.
type TransportPeer struct {
	PID          int    `json:"pid"`
	UID          int    `json:"uid"`
	GID          int    `json:"gid"`
	StartTime    uint64 `json:"start_time"`
	CgroupSHA256 string `json:"cgroup_sha256"`
}
type SupervisorRequest struct {
	Schema                  string        `json:"schema"`
	Operation               string        `json:"operation"`
	RunID                   string        `json:"run_id"`
	WorldSHA256             string        `json:"world_sha256"`
	ProfileSHA256           string        `json:"profile_sha256"`
	HostInventorySHA256     string        `json:"host_inventory_sha256"`
	OuterInventorySHA256    string        `json:"outer_inventory_sha256"`
	TransportManifestSHA256 string        `json:"transport_manifest_sha256,omitempty"`
	RequestSHA256           string        `json:"request_sha256,omitempty"`
	Nonce                   string        `json:"nonce"`
	Challenge               string        `json:"challenge"`
	Sequence                int           `json:"sequence"`
	Peer                    TransportPeer `json:"peer"`
	Request                 []byte        `json:"request,omitempty"`
	AuthorizationMode       string        `json:"authorization_mode,omitempty"`
	ContextCapabilitySHA256 string        `json:"context_capability_sha256,omitempty"`
}

func (r SupervisorRequest) CanonicalJSON() ([]byte, error) { return runnerCanonical(r) }
func DecodeSupervisorRequest(raw []byte) (SupervisorRequest, error) {
	var r SupervisorRequest
	if len(raw) > MaxSupervisorPacket {
		return r, ErrTransport
	}
	if err := decodeLease(raw, &r); err != nil {
		return r, err
	}
	return r, nil
}
func (r SupervisorRequest) Validate(m HostTransport, manifestSHA string, peer TransportPeer, nonce, challenge string) error {
	if r.AuthorizationMode != "" || r.ContextCapabilitySHA256 != "" || m.Schema != HostTransportSchema {
		return ErrTransport
	}
	request, err := DecodeRunnerRequest(r.Request)
	if err != nil {
		return err
	}
	if err = m.Validate(request, r.Request); err != nil {
		return err
	}
	if r.Schema != SupervisorRequestSchema || r.Operation != "qualify-run" || r.RunID != m.RunID || r.WorldSHA256 != m.WorldSHA256 || r.ProfileSHA256 != m.ProfileSHA256 || r.HostInventorySHA256 != m.HostInventorySHA256 || r.OuterInventorySHA256 != m.OuterInventorySHA256 || r.TransportManifestSHA256 != manifestSHA || !runnerHex(manifestSHA, 64) || r.RequestSHA256 != m.RequestSHA256 || r.Nonce != nonce || r.Challenge != challenge || !runnerHex(nonce, 64) || !runnerHex(challenge, 64) || r.Sequence != 1 || r.Peer != peer || peer.PID < 1 || peer.UID < 0 || peer.GID < 0 || peer.StartTime == 0 || !runnerHex(peer.CgroupSHA256, 64) {
		return errors.New("qualification proxy binding refused")
	}
	return nil
}

// Response retains the exact result bytes and immutable artifact digests. Its
// lease directory must already expose the original durable lease bytes; no path
// in either the request or result is rewritten by this protocol.
type SupervisorResponse struct {
	Schema                    string         `json:"schema"`
	RequestSHA256             string         `json:"request_sha256"`
	TransportManifestSHA256   string         `json:"transport_manifest_sha256"`
	Nonce                     string         `json:"nonce"`
	Challenge                 string         `json:"challenge"`
	Sequence                  int            `json:"sequence"`
	Result                    []byte         `json:"result,omitempty"`
	ResultSHA256              string         `json:"result_sha256"`
	TerminalSHA256            string         `json:"terminal_sha256"`
	CleanupSHA256             string         `json:"cleanup_sha256"`
	AuthorizationMode         string         `json:"authorization_mode,omitempty"`
	ContextCapabilitySHA256   string         `json:"context_capability_sha256,omitempty"`
	PlanSHA256                string         `json:"plan_sha256,omitempty"`
	State                     string         `json:"state,omitempty"`
	NodeAdapterSHA256         string         `json:"node_adapter_sha256,omitempty"`
	ResultFile                *TransportFile `json:"result_file,omitempty"`
	LeaseRequest              *TransportFile `json:"lease_request,omitempty"`
	LeaseIntent               *TransportFile `json:"lease_intent,omitempty"`
	LeaseTerminal             *TransportFile `json:"lease_terminal,omitempty"`
	LeaseCleanup              *TransportFile `json:"lease_cleanup,omitempty"`
	SettingsAdmissionIntent   *TransportFile `json:"settings_admission_intent,omitempty"`
	SettingsAdmissionTerminal *TransportFile `json:"settings_admission_terminal,omitempty"`
}

func (r SupervisorResponse) CanonicalJSON() ([]byte, error) { return runnerCanonical(r) }
func DecodeSupervisorResponse(raw []byte) (SupervisorResponse, error) {
	var r SupervisorResponse
	if len(raw) > MaxSupervisorPacket {
		return r, ErrTransport
	}
	if err := decodeLease(raw, &r); err != nil {
		return r, err
	}
	return r, nil
}
func (r SupervisorResponse) Validate(q SupervisorRequest) (RunnerResult, error) {
	return r.validateResult(q, false)
}
func (r SupervisorResponse) validateResult(q SupervisorRequest, compact bool) (RunnerResult, error) {
	result, err := DecodeRunnerResult(r.Result)
	if err != nil {
		return result, err
	}
	dynamic := q.Schema == SupervisorRequestSchemaV2 && (q.AuthorizationMode == ContextBoundDynamicRequest || q.AuthorizationMode == ContextBoundDynamicPlanRequest)
	if dynamic {
		if !compact {
			return RunnerResult{}, ErrTransport
		}
		if r.Schema != SupervisorResponseSchemaV2 || r.AuthorizationMode != q.AuthorizationMode || r.ContextCapabilitySHA256 != q.ContextCapabilitySHA256 || !runnerHex(r.ContextCapabilitySHA256, 64) || !runnerHex(r.PlanSHA256, 64) || !runnerHex(r.TransportManifestSHA256, 64) || !runnerHex(q.RequestSHA256, 64) {
			return RunnerResult{}, ErrTransport
		}
	} else if r.Schema != SupervisorResponseSchema || q.Schema != SupervisorRequestSchema || r.AuthorizationMode != "" || r.ContextCapabilitySHA256 != "" || r.PlanSHA256 != "" || r.hasCompactFields() {
		return RunnerResult{}, ErrTransport
	}
	if (!dynamic && r.TransportManifestSHA256 != q.TransportManifestSHA256) || r.RequestSHA256 != q.RequestSHA256 || r.Nonce != q.Nonce || r.Challenge != q.Challenge || r.Sequence != 2 || r.ResultSHA256 != runnerDigest(r.Result) || !runnerHex(r.CleanupSHA256, 64) || result.Schema != RunnerResultSchemaV2 || result.Lease == nil || r.TerminalSHA256 != result.Lease.TerminalSHA256 || result.RequestSHA256 != q.RequestSHA256 {
		return RunnerResult{}, ErrTransport
	}
	request, err := DecodeRunnerRequest(q.Request)
	if dynamic && r.PlanSHA256 != request.PlanSHA256 {
		return RunnerResult{}, ErrTransport
	}
	if err != nil {
		return RunnerResult{}, err
	}
	if err = VerifyRunnerResultLease(result, request); err != nil {
		return RunnerResult{}, err
	}
	lease, err := ReadRunnerLease(result.Lease.Directory, result.RequestSHA256)
	if err != nil || lease.Terminal == nil || lease.Terminal.Evidence.SHA256 != r.CleanupSHA256 {
		return RunnerResult{}, ErrTransport
	}
	return result, nil
}

const SupervisorCapabilitySchema = "bifrost.guard-qualification-capability.v1"
const MaxSupervisorPacket = 64 << 10

// SupervisorCapability is a digest-pinned, per-run public descriptor. The
// socket implements only qualify-run; it is neither the manager channel nor a
// host command launcher. Registration must revoke it after one terminal packet.
// Only this descriptor template may contain PID=0/start_time=0. The client
// replaces those placeholders with measured echo values; they grant no authority.
// Before accepting any request, the host must independently pin the actual
// nonzero SO_PEERCRED PID/UID/GID, /proc start time/cgroup, and runner executable
// digest. SupervisorRequest.Validate rejects zeros and joins that measured peer.
// No admitted request, transport manifest or receipt inherits a placeholder.
type SupervisorCapability struct {
	Schema                    string                       `json:"schema"`
	SocketPath                string                       `json:"socket_path"`
	SocketDevice              uint64                       `json:"socket_device"`
	SocketInode               uint64                       `json:"socket_inode"`
	SupervisorPeer            TransportPeer                `json:"supervisor_peer"`
	Request                   SupervisorRequest            `json:"request"`
	AuthorizationMode         string                       `json:"authorization_mode,omitempty"`
	Context                   *SupervisorContext           `json:"context,omitempty"`
	PublicInvocationSHA256    string                       `json:"public_invocation_sha256,omitempty"`
	PublicTransferSHA256      string                       `json:"public_transfer_sha256,omitempty"`
	PublicMountAckSHA256      string                       `json:"public_mount_ack_sha256,omitempty"`
	PublicCommitSHA256        string                       `json:"public_commit_sha256,omitempty"`
	ContextFinalizationSHA256 string                       `json:"context_finalization_sha256,omitempty"`
	ContextTranscript         *SupervisorContextTranscript `json:"context_transcript,omitempty"`
}

func (c SupervisorCapability) CanonicalJSON() ([]byte, error) { return runnerCanonical(c) }
func DecodeSupervisorCapability(raw []byte) (SupervisorCapability, error) {
	var c SupervisorCapability
	if len(raw) > MaxSupervisorPacket {
		return c, ErrTransport
	}
	if err := decodeLease(raw, &c); err != nil {
		return c, err
	}
	return c, nil
}
func validTransportPeer(p TransportPeer) bool {
	return p.PID > 0 && p.UID >= 0 && p.GID >= 0 && p.StartTime > 0 && runnerHex(p.CgroupSHA256, 64)
}
func (c SupervisorCapability) Validate(request []byte, peer TransportPeer) error {
	if c.dynamic() {
		return c.validateDynamic(request, peer)
	}
	if c.Context != nil || c.AuthorizationMode != "" || c.PublicInvocationSHA256 != "" || c.PublicTransferSHA256 != "" || c.PublicMountAckSHA256 != "" || c.PublicCommitSHA256 != "" || c.ContextFinalizationSHA256 != "" || c.ContextTranscript != nil || c.Request.AuthorizationMode != "" || c.Request.ContextCapabilitySHA256 != "" {
		return ErrTransport
	}
	q := c.Request
	r, err := DecodeRunnerRequest(request)
	if err != nil {
		return err
	}
	if c.Schema != SupervisorCapabilitySchema || !transportPath(c.SocketPath) || c.SocketDevice == 0 || c.SocketInode == 0 || !validTransportPeer(c.SupervisorPeer) || !validTransportPeer(peer) || (q.Peer != peer && (q.Peer.PID != 0 || q.Peer.StartTime != 0 || q.Peer.UID != peer.UID || q.Peer.GID != peer.GID || q.Peer.CgroupSHA256 != peer.CgroupSHA256)) || q.Schema != SupervisorRequestSchema || q.Operation != "qualify-run" || q.Sequence != 1 || !recordName(q.RunID) || q.RequestSHA256 != runnerDigest(request) || !bytes.Equal(q.Request, request) || q.ProfileSHA256 != r.ProfileSHA256 {
		return ErrTransport
	}
	for _, sha := range []string{q.WorldSHA256, q.ProfileSHA256, q.HostInventorySHA256, q.OuterInventorySHA256, q.TransportManifestSHA256, q.RequestSHA256, q.Nonce, q.Challenge} {
		if !runnerHex(sha, 64) {
			return ErrTransport
		}
	}
	raw, err := q.CanonicalJSON()
	if err != nil || len(raw) > MaxSupervisorPacket {
		return ErrTransport
	}
	return nil
}
