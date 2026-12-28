package qualification

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/prismyard/kukunochi/internal/plan"
)

const (
	HostTransportSchemaV2          = "bifrost.guard-host-transport.v2"
	SupervisorCapabilitySchemaV2   = "bifrost.guard-qualification-capability.v2"
	SupervisorRequestSchemaV2      = "bifrost.guard-qualification-proxy-request.v2"
	SupervisorResponseSchemaV2     = "bifrost.guard-qualification-proxy-response.v2"
	ExactRequest                   = "EXACT_REQUEST"
	ContextBoundDynamicRequest     = "CONTEXT_BOUND_DYNAMIC_REQUEST"
	ContextBoundDynamicPlanRequest = "CONTEXT_BOUND_DYNAMIC_PLAN_REQUEST"
	SupervisorPlanReceiptSchema    = "bifrost.guard-supervisor-plan-verification.v1"
)

// TransportRoot identifies an already held, independently opened directory.
// A pathname alone does not prove the logical-to-physical world mapping.
type TransportRoot struct {
	Path   string `json:"path"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	UID    int    `json:"uid"`
	GID    int    `json:"gid"`
}

func (r TransportRoot) Valid() bool {
	return (r.Path == "/" || transportPath(r.Path)) && r.Device != 0 && r.Inode != 0 && r.UID >= 0 && r.GID >= 0
}

// TrainContext binds original invocation facts, not the random generated train
// caller. The native verifier must prove the latter's immutable creation card,
// registered pool membership, target/parents and composition-derived source.
type SupervisorTrainContext struct {
	CallerRoot        string        `json:"caller_root"`
	CallerTarget      string        `json:"caller_target"`
	ExpectedTrunk     string        `json:"expected_trunk"`
	ExpectedBase      string        `json:"expected_base"`
	Operation         string        `json:"operation"`
	Heads             []string      `json:"heads"`
	Scopes            []string      `json:"scopes"`
	WorkspacePool     TransportRoot `json:"workspace_pool"`
	AllocatorRoot     TransportRoot `json:"allocator_root"`
	CheckPolicySHA256 string        `json:"check_policy_sha256"`
}

// SupervisorContext intentionally contains no request or bundle hash. In the
// dynamic-plan mode it also contains no plan hash. These are derived once from
// held world custody, sealed before launch, and may never remain absent in a
// host manifest or terminal receipt. Host-only keys/config paths are excluded.
type SupervisorRootBinding struct {
	Role             string         `json:"role"`
	Kind             string         `json:"kind"`
	Logical          TransportRoot  `json:"logical"`
	Physical         *TransportRoot `json:"physical"`
	Type             string         `json:"type"`
	Mode             uint32         `json:"mode"`
	Stage            string         `json:"stage"`
	SourceMountID    uint64         `json:"source_mount_id"`
	PeerMountID      *uint64        `json:"peer_mount_id,omitempty"`
	PeerReadOnly     *bool          `json:"peer_read_only,omitempty"`
	VerifierReadOnly bool           `json:"verifier_read_only"`
}

type SupervisorContext struct {
	RunID                      string                  `json:"run_id"`
	SourceCommit               string                  `json:"source_commit"`
	BatteryInputSHA256         string                  `json:"battery_input_sha256"`
	WorldSHA256                string                  `json:"world_sha256"`
	WorldRoot                  TransportRoot           `json:"world_root"`
	HomeRoot                   TransportRoot           `json:"home_root"`
	ScratchRoot                TransportRoot           `json:"scratch_root"`
	TemporaryRoot              TransportRoot           `json:"temporary_root"`
	TemporarySourceMountID     uint64                  `json:"temporary_source_mount_id"`
	RepositoryRoot             TransportRoot           `json:"repository_root"`
	Settings                   TransportFile           `json:"settings"`
	ShellDirectory             string                  `json:"shell_directory"`
	ExecutionProfileSHA256     string                  `json:"execution_profile_sha256"`
	QualificationProfileSHA256 string                  `json:"qualification_profile_sha256"`
	HostInventorySHA256        string                  `json:"host_inventory_sha256"`
	OuterInventorySHA256       string                  `json:"outer_inventory_sha256"`
	PlanSHA256                 string                  `json:"plan_sha256,omitempty"`
	PlanStoreRoot              TransportRoot           `json:"plan_store_root"`
	Runner                     TransportFile           `json:"runner"`
	BundleLogicalRoot          string                  `json:"bundle_logical_root"`
	BundlePhysicalRoot         TransportRoot           `json:"bundle_physical_root"`
	LeaseDirectory             string                  `json:"lease_directory"`
	ReadbackRoot               TransportRoot           `json:"readback_root"`
	HostCustodySHA256          string                  `json:"host_custody_sha256"`
	ConfigPolicySHA256         string                  `json:"config_policy_sha256"`
	ReceivedRoot               string                  `json:"received_root"`
	Node                       NodeBinding             `json:"node"`
	UID                        int                     `json:"uid"`
	GID                        int                     `json:"gid"`
	WorldCgroupSHA256          string                  `json:"world_cgroup_sha256"`
	Train                      *SupervisorTrainContext `json:"train,omitempty"`
	RootBindings               []SupervisorRootBinding `json:"root_bindings"`
}

func within(path, root string) bool {
	return transportPath(path) && (root == "/" || strings.HasPrefix(path, root+"/"))
}
func (c SupervisorContext) Validate(mode string) error {
	if mode != ContextBoundDynamicRequest && mode != ContextBoundDynamicPlanRequest {
		return ErrTransport
	}
	if !recordName(c.RunID) || !runnerHex(c.SourceCommit, 40) || !c.WorldRoot.Valid() || !c.HomeRoot.Valid() || !c.ScratchRoot.Valid() || !c.TemporaryRoot.Valid() || c.TemporarySourceMountID == 0 || !c.ReadbackRoot.Valid() || c.LeaseDirectory != filepath.Join(c.ReadbackRoot.Path, "leases") || c.ScratchRoot.Path != "/tmp" || !c.RepositoryRoot.Valid() || !c.PlanStoreRoot.Valid() || !c.BundlePhysicalRoot.Valid() || !transportPath(c.BundleLogicalRoot) || !transportPath(c.LeaseDirectory) || !transportPath(c.ReceivedRoot) || !transportPath(c.ShellDirectory) || !transportPath(c.Settings.Path) || !transportPath(c.Runner.Path) || c.UID < 0 || c.GID < 0 || !recordName(c.Node.Name) || !runnerHex(c.Node.IDSHA256, 64) {
		return ErrTransport
	}
	for _, sha := range []string{c.BatteryInputSHA256, c.WorldSHA256, c.Settings.SHA256, c.ExecutionProfileSHA256, c.QualificationProfileSHA256, c.HostInventorySHA256, c.OuterInventorySHA256, c.Runner.SHA256, c.HostCustodySHA256, c.ConfigPolicySHA256, c.WorldCgroupSHA256} {
		if !runnerHex(sha, 64) {
			return ErrTransport
		}
	}
	if c.ConfigPolicySHA256 != SSHConfigPolicySHA256() {
		return ErrTransport
	}
	for _, path := range []string{c.ReadbackRoot.Path, c.RepositoryRoot.Path, c.PlanStoreRoot.Path,
		c.HomeRoot.Path, c.BundleLogicalRoot, c.BundlePhysicalRoot.Path, c.ReceivedRoot} {
		if path == c.TemporaryRoot.Path || within(path, c.TemporaryRoot.Path) || within(c.TemporaryRoot.Path, path) {
			return ErrTransport
		}
	}
	if c.WorldRoot.Path == "/" {
		return ErrTransport
	}
	if err := c.validateRootBindings(); err != nil {
		return err
	}
	if mode == ContextBoundDynamicRequest {
		if !runnerHex(c.PlanSHA256, 64) || c.Train != nil {
			return ErrTransport
		}
		return nil
	}
	if c.PlanSHA256 != "" || c.Train == nil {
		return ErrTransport
	}
	t := c.Train
	if !transportPath(t.CallerRoot) || !runnerHex(t.CallerTarget, 40) || !runnerHex(t.ExpectedTrunk, 40) || !runnerHex(t.ExpectedBase, 40) || !runnerHex(t.Operation, 128) || len(t.Heads) < 1 || len(t.Heads) > 63 || len(t.Scopes) < 1 || len(t.Scopes) > 128 || !t.WorkspacePool.Valid() || !t.AllocatorRoot.Valid() || filepath.Dir(t.AllocatorRoot.Path) != t.WorkspacePool.Path || !runnerHex(t.CheckPolicySHA256, 64) {
		return ErrTransport
	}
	seen := map[string]bool{t.ExpectedBase: true}
	for _, h := range t.Heads {
		if !runnerHex(h, 40) || seen[h] {
			return ErrTransport
		}
		seen[h] = true
	}
	seen = map[string]bool{}
	for _, scope := range t.Scopes {
		if scope == "" || filepath.IsAbs(scope) || filepath.Clean(scope) != scope || scope == ".." || strings.HasPrefix(scope, "../") || strings.ContainsAny(scope, "\x00\r\n") || seen[scope] {
			return ErrTransport
		}
		seen[scope] = true
	}
	return nil
}
func (c SupervisorContext) ValidateOfferedRequest(mode string, raw []byte) (RunnerRequest, error) {
	var r RunnerRequest
	if err := c.Validate(mode); err != nil {
		return r, err
	}
	r, err := DecodeRunnerRequest(raw)
	if err != nil {
		return r, err
	}
	if !runnerHex(r.PlanSHA256, 64) || !runnerHex(r.Bundle.ManifestSHA256, 64) || r.ProfileSHA256 != c.QualificationProfileSHA256 || mode == ContextBoundDynamicRequest && r.PlanSHA256 != c.PlanSHA256 || r.Bundle.ArchivePath != filepath.Join(c.BundleLogicalRoot, r.Bundle.ManifestSHA256+".tar") || r.Bundle.ManifestPath != filepath.Join(c.BundleLogicalRoot, r.Bundle.ManifestSHA256+".manifest.json") {
		return RunnerRequest{}, ErrTransport
	}
	return r, nil
}
func peerTemplateMatches(template, actual TransportPeer) bool {
	return validTransportPeer(actual) && (template == actual || template.PID == 0 && template.StartTime == 0 && template.UID == actual.UID && template.GID == actual.GID && template.CgroupSHA256 == actual.CgroupSHA256)
}
func (c SupervisorCapability) dynamic() bool {
	return c.Schema == SupervisorCapabilitySchemaV2 && (c.AuthorizationMode == ContextBoundDynamicRequest || c.AuthorizationMode == ContextBoundDynamicPlanRequest)
}

// ValidatePublicHandoff checks the post-commit capability's transcript pins.
// The supervisor independently verifies the transcript records and their links.
func nonzeroTransportSHA(sha string) bool {
	return runnerHex(sha, 64) && sha != strings.Repeat("0", 64)
}

func (c SupervisorCapability) ValidatePublicHandoff() error {
	if !c.dynamic() || c.Context == nil {
		return ErrTransport
	}
	for _, sha := range []string{c.PublicInvocationSHA256, c.PublicTransferSHA256, c.PublicMountAckSHA256, c.PublicCommitSHA256} {
		if !nonzeroTransportSHA(sha) {
			return ErrTransport
		}
	}

	return ErrTransport
}
func (c SupervisorCapability) validateDigest(expected string) error {
	raw, err := c.CanonicalJSON()
	if err != nil || !nonzeroTransportSHA(expected) || runnerDigest(raw) != expected {
		return ErrTransport
	}
	return nil
}
func (c SupervisorCapability) validateDynamic(raw []byte, peer TransportPeer) error {
	if c.ValidatePublicHandoff() != nil || c.SocketPath != filepath.Join(c.Context.ReadbackRoot.Path, "control", "qual.sock") || !transportPath(c.SocketPath) || c.SocketDevice == 0 || c.SocketInode == 0 || !validTransportPeer(c.SupervisorPeer) {
		return ErrTransport
	}
	if _, err := c.Context.ValidateOfferedRequest(c.AuthorizationMode, raw); err != nil {
		return err
	}
	q := c.Request
	x := c.Context
	if q.Schema != SupervisorRequestSchemaV2 || q.AuthorizationMode != c.AuthorizationMode || q.Operation != "qualify-run" || q.Sequence != 1 || q.RunID != x.RunID || q.WorldSHA256 != x.WorldSHA256 || q.ProfileSHA256 != x.QualificationProfileSHA256 || q.HostInventorySHA256 != x.HostInventorySHA256 || q.OuterInventorySHA256 != x.OuterInventorySHA256 || q.Peer.UID != x.UID || q.Peer.GID != x.GID || q.Peer.CgroupSHA256 != x.WorldCgroupSHA256 || !peerTemplateMatches(q.Peer, peer) || q.RequestSHA256 != "" || len(q.Request) != 0 || q.TransportManifestSHA256 != "" || q.ContextCapabilitySHA256 != "" || !runnerHex(q.Nonce, 64) || !runnerHex(q.Challenge, 64) {
		return ErrTransport
	}
	return nil
}

// PrepareRequest fills only measured echo values and the actual offered bytes.
// Neither operation grants admission. The host must consume this capability
// once, independently validate held plan/bundle custody with the native proof,
// and seal the actual plan/request/manifest hashes before any launch.
func (c SupervisorCapability) PrepareRequest(raw []byte, peer TransportPeer, capabilitySHA string) (SupervisorRequest, error) {
	if !runnerHex(capabilitySHA, 64) {
		return SupervisorRequest{}, ErrTransport
	}
	if c.dynamic() && c.validateDigest(capabilitySHA) != nil {
		return SupervisorRequest{}, ErrTransport
	}
	if err := c.Validate(raw, peer); err != nil {
		return SupervisorRequest{}, err
	}
	q := c.Request
	q.Peer = peer
	if c.dynamic() {
		q.Request = append([]byte(nil), raw...)
		q.RequestSHA256 = runnerDigest(raw)
		q.ContextCapabilitySHA256 = capabilitySHA
	}
	packet, err := q.CanonicalJSON()
	if err != nil || len(packet) > MaxSupervisorPacket {
		return SupervisorRequest{}, ErrTransport
	}
	return q, nil
}

// ValidateContextOffer proves the packet/context joins only. Its success is
// not permission to launch: host custody and the native plan receipt must also
// join exactly, then AdmitContextManifest seals the post-authorization values.
func (q SupervisorRequest) ValidateContextOffer(c SupervisorCapability, capabilitySHA string, peer TransportPeer) error {
	if !c.dynamic() || c.Context == nil || !validTransportPeer(peer) || !runnerHex(capabilitySHA, 64) {
		return ErrTransport
	}
	expected, err := c.PrepareRequest(q.Request, peer, capabilitySHA)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(q, expected) || q.RequestSHA256 != runnerDigest(q.Request) || !runnerHex(q.RequestSHA256, 64) {
		return ErrTransport
	}
	return nil
}

// SupervisorPlanReceipt is a native semantic proof, not an execution result.
// It binds the exact reconstructed ordinary RunnerRequest and complete bundle;
// the host compares its SHA to the one offered packet before copying custody.
type SupervisorPlanReceipt struct {
	Schema                  string        `json:"schema"`
	ContextCapabilitySHA256 string        `json:"context_capability_sha256"`
	AuthorizationMode       string        `json:"authorization_mode"`
	PlanSHA256              string        `json:"plan_sha256"`
	RequestSHA256           string        `json:"request_sha256"`
	ProfileSHA256           string        `json:"profile_sha256"`
	Candidate               string        `json:"candidate"`
	Tree                    string        `json:"tree"`
	Operation               string        `json:"operation"`
	CallerRoot              string        `json:"caller_root"`
	CallerTarget            string        `json:"caller_target"`
	CheckSetSHA256          string        `json:"check_set_sha256"`
	BundleSHA256            string        `json:"bundle_sha256"`
	BundleArchiveSHA256     string        `json:"bundle_archive_sha256"`
	LeaseDirectory          string        `json:"lease_directory"`
	Request                 []byte        `json:"request"`
	ScratchRoot             TransportRoot `json:"scratch_root"`
	ScratchEmptyBefore      bool          `json:"scratch_empty_before"`
	ScratchEmptyAfter       bool          `json:"scratch_empty_after"`
	FilesystemEffect        string        `json:"filesystem_effect"`
	Ready                   []byte        `json:"ready,omitempty"`
	ReadySHA256             string        `json:"ready_sha256,omitempty"`
}

func (r SupervisorPlanReceipt) CanonicalJSON() ([]byte, error) { return runnerCanonical(r) }
func DecodeSupervisorPlanReceipt(raw []byte) (SupervisorPlanReceipt, error) {
	var r SupervisorPlanReceipt
	if len(raw) > MaxBytes {
		return r, ErrTransport
	}
	if err := decodeLease(raw, &r); err != nil {
		return r, err
	}
	return r, nil
}
func (c SupervisorCapability) AdmitContextManifest(q SupervisorRequest, capabilitySHA string, peer TransportPeer, proof SupervisorPlanReceipt, m HostTransport) error {
	if c.ContextTranscript == nil || m.CustodyCreation == nil || m.CustodyPopulation == nil ||
		m.CustodyCreation.SHA256 != c.ContextTranscript.Creation.SHA256 {
		return ErrTransport
	}
	if err := q.ValidateContextOffer(c, capabilitySHA, peer); err != nil {
		return err
	}
	x := c.Context
	if err := proof.ValidateReady(c, capabilitySHA); err != nil {
		return err
	}
	request, err := x.ValidateOfferedRequest(c.AuthorizationMode, q.Request)
	if err != nil {
		return err
	}
	if proof.Schema != SupervisorPlanReceiptSchema || !proof.ScratchEmptyBefore || !proof.ScratchEmptyAfter || proof.ScratchRoot != x.ScratchRoot || proof.FilesystemEffect != "PRIVATE_BINDING_SCRATCH_ONLY" || proof.ContextCapabilitySHA256 != capabilitySHA || proof.AuthorizationMode != c.AuthorizationMode || proof.PlanSHA256 != request.PlanSHA256 || proof.RequestSHA256 != q.RequestSHA256 || !bytes.Equal(proof.Request, q.Request) || proof.ProfileSHA256 != request.ProfileSHA256 || proof.Candidate != request.Commit || proof.Tree != request.Tree || proof.CheckSetSHA256 != request.CheckSetSHA256 || proof.BundleSHA256 != request.Bundle.ManifestSHA256 || proof.LeaseDirectory != x.LeaseDirectory || !runnerHex(proof.BundleArchiveSHA256, 64) {
		return ErrTransport
	}
	if m.Schema != HostTransportSchemaV2 || m.ExecutionProfileSHA256 != x.ExecutionProfileSHA256 || m.HostCustodySHA256 != x.HostCustodySHA256 || m.ConfigPolicySHA256 != x.ConfigPolicySHA256 || m.PublicRoot == nil || *m.PublicRoot != x.ReadbackRoot || m.AuthorizationMode != c.AuthorizationMode || m.ContextCapabilitySHA256 != capabilitySHA || m.RunID != x.RunID || m.WorldSHA256 != x.WorldSHA256 || m.HostInventorySHA256 != x.HostInventorySHA256 || m.OuterInventorySHA256 != x.OuterInventorySHA256 || m.PlanSHA256 != proof.PlanSHA256 || m.RequestSHA256 != proof.RequestSHA256 || m.ProfileSHA256 != x.QualificationProfileSHA256 || m.RunnerSource == nil || *m.RunnerSource != x.Runner || m.Runner.SHA256 != x.Runner.SHA256 || m.SettingsSource == nil || *m.SettingsSource != x.Settings || m.NativeSettings == nil || m.NativeSettings.SHA256 != x.Settings.SHA256 || m.Node != x.Node || m.ReceivedRoot != x.ReceivedRoot || m.UID != x.UID || m.GID != x.GID || m.LeaseDirectory != x.LeaseDirectory || m.Archive.SHA256 != proof.BundleArchiveSHA256 {
		return ErrTransport
	}
	return m.Validate(request, q.Request)
}
func (r SupervisorResponse) ValidateForCapability(q SupervisorRequest, c SupervisorCapability) (RunnerResult, error) {
	if !c.dynamic() {
		return r.Validate(q)
	}
	if c.Context == nil {
		return RunnerResult{}, ErrTransport
	}
	if c.ValidatePublicHandoff() != nil || c.validateDigest(q.ContextCapabilitySHA256) != nil {
		return RunnerResult{}, ErrTransport
	}
	if err := q.ValidateContextOffer(c, q.ContextCapabilitySHA256, q.Peer); err != nil {
		return RunnerResult{}, err
	}
	raw, err := r.readContextResult(q, *c.Context)
	if err != nil {
		return RunnerResult{}, err
	}
	r.Result = raw
	result, err := r.validateResult(q, true)
	if err != nil {
		return RunnerResult{}, err
	}
	if err = r.validateSettingsAdmission(q, *c.Context, result); err != nil {
		return RunnerResult{}, err
	}
	if result.Lease == nil || result.Lease.Directory != c.Context.LeaseDirectory {
		return RunnerResult{}, errors.New("qualification context lease differs")
	}
	return result, nil
}

// SupervisorCheckPolicyDigest binds the complete check policy, not a caller's
// asserted check subset. It uses canonical declaration order and a final LF.
func SupervisorCheckPolicyDigest(p plan.Profile) (string, error) {
	raw, err := runnerCanonical(p.CheckSets)
	if err != nil {
		return "", err
	}
	return runnerDigest(raw), nil
}

const SupervisorVerifierReadySchema = "bifrost.guard-supervisor-plan-ready.v1"
const SupervisorVerifierStartSchema = "bifrost.guard-supervisor-plan-start.v1"

type SupervisorVerifierReady struct {
	Schema                  string                   `json:"schema"`
	Peer                    TransportPeer            `json:"peer"`
	RunnerSHA256            string                   `json:"runner_sha256"`
	ContextCapabilitySHA256 string                   `json:"context_capability_sha256"`
	PlanSHA256              string                   `json:"plan_sha256"`
	ScratchRoot             TransportRoot            `json:"scratch_root"`
	UserNamespace           string                   `json:"user_namespace"`
	MountNamespace          string                   `json:"mount_namespace"`
	NamespaceRoots          []SupervisorObservedRoot `json:"namespace_roots"`
	Nonce                   string                   `json:"nonce"`
	Challenge               string                   `json:"challenge"`
}

func (r SupervisorVerifierReady) CanonicalJSON() ([]byte, error) { return runnerCanonical(r) }
func DecodeSupervisorVerifierReady(raw []byte) (SupervisorVerifierReady, error) {
	var r SupervisorVerifierReady
	if len(raw) > MaxSupervisorPacket {
		return r, ErrTransport
	}
	if err := decodeLease(raw, &r); err != nil {
		return r, err
	}
	return r, nil
}

type SupervisorVerifierStart struct {
	Schema                  string `json:"schema"`
	ContextCapabilitySHA256 string `json:"context_capability_sha256"`
	PlanSHA256              string `json:"plan_sha256"`
	Nonce                   string `json:"nonce"`
	Challenge               string `json:"challenge"`
	ReadySHA256             string `json:"ready_sha256"`
}

func (r SupervisorVerifierStart) CanonicalJSON() ([]byte, error) { return runnerCanonical(r) }
func DecodeSupervisorVerifierStart(raw []byte) (SupervisorVerifierStart, error) {
	var r SupervisorVerifierStart
	if len(raw) > MaxSupervisorPacket {
		return r, ErrTransport
	}
	if err := decodeLease(raw, &r); err != nil {
		return r, err
	}
	return r, nil
}
func (r SupervisorVerifierStart) Validate(ready SupervisorVerifierReady) error {
	encoded, err := ready.CanonicalJSON()
	if err != nil || r.ReadySHA256 != runnerDigest(encoded) {
		return ErrTransport
	}
	if r.Schema != SupervisorVerifierStartSchema || r.ContextCapabilitySHA256 != ready.ContextCapabilitySHA256 || r.PlanSHA256 != ready.PlanSHA256 || r.Nonce != ready.Nonce || r.Challenge != ready.Challenge || !runnerHex(r.ContextCapabilitySHA256, 64) || !runnerHex(r.PlanSHA256, 64) || !runnerHex(r.Nonce, 64) || !runnerHex(r.Challenge, 64) {
		return ErrTransport
	}
	return nil
}

func (r TransportRoot) CanonicalJSON() ([]byte, error) { return runnerCanonical(r) }
func HostCustodyDigest(r TransportRoot) (string, error) {
	if !r.Valid() {
		return "", ErrTransport
	}
	raw, err := r.CanonicalJSON()
	if err != nil {
		return "", err
	}
	return runnerDigest(raw), nil
}

// SSHConfigPolicySHA256 fingerprints the fixed adapter template, with inert
// placeholders for separately bound per-run coordinates. It is never executed.
func SSHConfigPolicySHA256() string {
	return runnerDigest((HostTransport{User: "BOUND_USER", Identity: TransportFile{Path: "BOUND_IDENTITY"}, KnownHosts: TransportFile{Path: "BOUND_KNOWN_HOSTS"}}).SSHConfig())
}

// RootBindings are exact host-authenticated mount relations. The host must
// open physical sources through its already-held world descriptors, prove the
// world/mask/mount mapping and keep those holds through verification. Native
// code opens only Logical.Path and compares the bound inode identity; it never
// follows a host physical path or substitutes paths in a product request.
func sameRootIdentity(a, b TransportRoot) bool {
	return a.Device == b.Device && a.Inode == b.Inode && a.UID == b.UID && a.GID == b.GID
}
func (c SupervisorContext) validateRootBindings() error {
	bundle := c.BundlePhysicalRoot
	bundle.Path = c.BundleLogicalRoot
	expected := map[string]TransportRoot{"repository": c.RepositoryRoot, "plans": c.PlanStoreRoot, "home": c.HomeRoot, "bundles": bundle, "scratch": c.ScratchRoot, "readback": c.ReadbackRoot}
	if c.Train != nil {
		expected["workspaces"] = c.Train.WorkspacePool
		expected["allocator"] = c.Train.AllocatorRoot
		expected["caller"] = TransportRoot{Path: c.Train.CallerRoot}
	}
	if len(c.RootBindings) != len(expected) {
		return ErrTransport
	}
	seen := map[string]bool{}
	for _, binding := range c.RootBindings {
		want, ok := expected[binding.Role]
		if !ok || seen[binding.Role] || !binding.Logical.Valid() || binding.Type != "directory" || binding.Mode > 0777 || binding.SourceMountID == 0 || binding.Logical.Path != want.Path {
			return ErrTransport
		}
		if binding.Role == "scratch" {
			if binding.Stage != "VERIFIER_DERIVED" || binding.PeerMountID != nil || binding.PeerReadOnly != nil {
				return ErrTransport
			}
		} else if binding.Stage != "PEER_PRESENT" || binding.PeerMountID == nil || *binding.PeerMountID == 0 || binding.PeerReadOnly == nil {
			return ErrTransport
		}
		if binding.Role == "readback" && !*binding.PeerReadOnly {
			return ErrTransport
		}
		if binding.Role == "home" && binding.Kind != "NAMESPACE_TMPFS" {
			return ErrTransport
		}
		if binding.Kind == "SOURCE" {
			if binding.Physical == nil || !binding.Physical.Valid() || !sameRootIdentity(binding.Logical, *binding.Physical) {
				return ErrTransport
			}
		} else if binding.Kind == "NAMESPACE_TMPFS" {
			if binding.Role != "home" || binding.Physical != nil {
				return ErrTransport
			}
		} else {
			return ErrTransport
		}
		if binding.Role == "scratch" {
			if binding.VerifierReadOnly || binding.Mode != 0700 {
				return ErrTransport
			}
		} else if !binding.VerifierReadOnly {
			return ErrTransport
		}
		if binding.Role != "caller" && binding.Logical != want {
			return ErrTransport
		}
		if binding.Role == "bundles" && (binding.Physical == nil || *binding.Physical != c.BundlePhysicalRoot) {
			return ErrTransport
		}
		seen[binding.Role] = true
	}
	return nil
}
func (c SupervisorContext) CheckNamespaceRoots() error {
	if err := c.validateRootBindings(); err != nil {
		return err
	}
	for _, binding := range c.RootBindings {
		if err := CheckTransportRoot(binding.Logical, false); err != nil {
			return err
		}
		info, err := os.Lstat(binding.Logical.Path)
		if err != nil || uint32(info.Mode().Perm()) != binding.Mode {
			return ErrTransport
		}
	}
	return nil
}

type SupervisorObservedRoot struct {
	Role       string        `json:"role"`
	Root       TransportRoot `json:"root"`
	Type       string        `json:"type"`
	Mode       uint32        `json:"mode"`
	MountID    uint64        `json:"mount_id"`
	ReadOnly   bool          `json:"read_only"`
	Filesystem string        `json:"filesystem"`
}

// ValidateReady joins the host-observed, fixed-gate process/namespace proof to
// the semantic receipt. The host must independently verify those observations;
// JSON echoes alone do not authorize a process, namespace or launch.
func (p SupervisorPlanReceipt) ValidateReady(c SupervisorCapability, capabilitySHA string) error {
	if c.Context == nil || runnerDigest(p.Ready) != p.ReadySHA256 {
		return ErrTransport
	}
	ready, err := DecodeSupervisorVerifierReady(p.Ready)
	if err != nil {
		return err
	}
	x := c.Context
	if ready.Schema != SupervisorVerifierReadySchema || !validTransportPeer(ready.Peer) || ready.Peer.UID != x.UID || ready.Peer.GID != x.GID || ready.Peer.CgroupSHA256 != x.WorldCgroupSHA256 || ready.RunnerSHA256 != x.Runner.SHA256 || ready.ContextCapabilitySHA256 != capabilitySHA || ready.PlanSHA256 != p.PlanSHA256 || ready.ScratchRoot != x.ScratchRoot || ready.Nonce != c.Request.Nonce || ready.Challenge != c.Request.Challenge || !strings.HasPrefix(ready.UserNamespace, "user:[") || !strings.HasPrefix(ready.MountNamespace, "mnt:[") || len(ready.NamespaceRoots) != len(x.RootBindings) {
		return ErrTransport
	}
	for i, observed := range ready.NamespaceRoots {
		binding := x.RootBindings[i]
		if observed.Role != binding.Role || observed.Root != binding.Logical || observed.Type != binding.Type || observed.Mode != binding.Mode || observed.ReadOnly != binding.VerifierReadOnly || observed.MountID == 0 || observed.Filesystem == "" {
			return ErrTransport
		}
	}
	return nil
}
