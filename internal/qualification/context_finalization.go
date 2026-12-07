package qualification

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"unicode/utf16"
	"unicode/utf8"
)

type SupervisorTranscriptRecord struct {
	SHA256 string `json:"sha256"`
	Raw    []byte `json:"raw"`
}
type SupervisorContextTranscript struct {
	Creation     SupervisorTranscriptRecord `json:"creation"`
	Intent       SupervisorTranscriptRecord `json:"intent"`
	Invocation   SupervisorTranscriptRecord `json:"invocation"`
	Transfer     SupervisorTranscriptRecord `json:"transfer"`
	GateProof    SupervisorTranscriptRecord `json:"gate_proof"`
	EntryReady   SupervisorTranscriptRecord `json:"entry_ready"`
	Ack          SupervisorTranscriptRecord `json:"ack"`
	Commit       SupervisorTranscriptRecord `json:"commit"`
	Finalization SupervisorTranscriptRecord `json:"finalization"`
}

type SupervisorContextIntent struct {
	Schema                string                 `json:"schema"`
	Authority             bool                   `json:"authority"`
	AuthorizationMode     string                 `json:"authorization_mode"`
	CustodyCreationSHA256 string                 `json:"custody_creation_sha256"`
	ImmutableContext      json.RawMessage        `json:"immutable_context"`
	PendingRoles          SupervisorPendingRoles `json:"pending_roles"`
	PublicSource          TransportRoot          `json:"public_source"`
}
type SupervisorPendingRoles struct {
	Home       string `json:"home"`
	Readback   string `json:"readback"`
	PeerMounts string `json:"peer_mounts"`
	Temporary  string `json:"temporary"`
}
type SupervisorWorldGate struct {
	PID            int       `json:"pid"`
	StartTicks     uint64    `json:"start_ticks"`
	CgroupSHA256   string    `json:"cgroup_sha256"`
	UserNamespace  [2]uint64 `json:"user_namespace"`
	MountNamespace [2]uint64 `json:"mount_namespace"`
}
type SupervisorContextFinalization struct {
	Schema                string                   `json:"schema"`
	Authority             bool                     `json:"authority"`
	CustodyCreationSHA256 string                   `json:"custody_creation_sha256"`
	IntentSHA256          string                   `json:"intent_sha256"`
	InvocationSHA256      string                   `json:"invocation_sha256"`
	TransferSHA256        string                   `json:"transfer_sha256"`
	GateProofSHA256       string                   `json:"gate_proof_sha256"`
	EntryReadySHA256      string                   `json:"entry_ready_sha256"`
	AckSHA256             string                   `json:"ack_sha256"`
	CommitSHA256          string                   `json:"commit_sha256"`
	ContextSHA256         string                   `json:"context_sha256"`
	WorldGate             SupervisorWorldGate      `json:"world_gate"`
	Roots                 []SupervisorObservedRoot `json:"roots"`
	MountinfoSHA256       string                   `json:"mountinfo_sha256"`
}

type supervisorGateCredentials struct {
	PID int `json:"pid"`
	UID int `json:"uid"`
	GID int `json:"gid"`
}
type supervisorGateMember struct {
	PID        int    `json:"pid"`
	StartTicks uint64 `json:"start_ticks"`
}
type supervisorGatePhase struct {
	Phase         string                 `json:"phase"`
	Roles         []string               `json:"roles"`
	ScopeIdentity [3]uint64              `json:"scope_identity"`
	Members       []supervisorGateMember `json:"members"`
	MembersSHA256 string                 `json:"members_sha256"`
}
type supervisorGateChallenge struct {
	Schema           string `json:"schema"`
	Kind             string `json:"kind"`
	Sequence         uint64 `json:"sequence"`
	Nonce            string `json:"nonce"`
	Challenge        string `json:"challenge"`
	CreationSHA256   string `json:"creation_sha256"`
	IntentSHA256     string `json:"intent_sha256"`
	InvocationSHA256 string `json:"invocation_sha256"`
	TransferSHA256   string `json:"transfer_sha256"`
}
type supervisorGatePeerProof struct {
	Schema           string `json:"schema"`
	Kind             string `json:"kind"`
	Sequence         uint64 `json:"sequence"`
	Nonce            string `json:"nonce"`
	Challenge        string `json:"challenge"`
	CreationSHA256   string `json:"creation_sha256"`
	IntentSHA256     string `json:"intent_sha256"`
	InvocationSHA256 string `json:"invocation_sha256"`
	TransferSHA256   string `json:"transfer_sha256"`
	PID              int    `json:"pid"`
	StartTicks       uint64 `json:"start_ticks"`
}
type supervisorGateProof struct {
	Schema           string                    `json:"schema"`
	Authority        bool                      `json:"authority"`
	CreationSHA256   string                    `json:"creation_sha256"`
	IntentSHA256     string                    `json:"intent_sha256"`
	InvocationSHA256 string                    `json:"invocation_sha256"`
	TransferSHA256   string                    `json:"transfer_sha256"`
	HandoffSHA256    string                    `json:"handoff_sha256"`
	ParentIdentity   supervisorSocketIdentity  `json:"parent_identity"`
	ChildIdentity    supervisorSocketIdentity  `json:"child_identity"`
	WorldGate        SupervisorWorldGate       `json:"world_gate"`
	Credentials      supervisorGateCredentials `json:"credentials"`
	ScopePhase       supervisorGatePhase       `json:"scope_phase"`
	ChallengeRequest supervisorGateChallenge   `json:"challenge_request"`
	PeerProof        supervisorGatePeerProof   `json:"peer_proof"`
	Ancillary        string                    `json:"ancillary"`
}
type supervisorReadyBinding struct {
	InvocationSHA256     string `json:"invocation_sha256"`
	TransferSHA256       string `json:"transfer_sha256"`
	WorldSHA256          string `json:"world_sha256"`
	ProfileSHA256        string `json:"profile_sha256"`
	OuterInventorySHA256 string `json:"outer_inventory_sha256"`
}
type supervisorReadyMount struct {
	Path     string                   `json:"path"`
	Identity supervisorSocketIdentity `json:"identity"`
	MountID  uint64                   `json:"mount_id"`
	ReadOnly bool                     `json:"read_only"`
}
type supervisorDescriptorClosure struct {
	NamespaceDescriptorsClosed   bool `json:"namespace_descriptors_closed"`
	SourceDescriptorAbsent       bool `json:"source_descriptor_absent"`
	OnlyInterpreterAndGateRemain bool `json:"only_interpreter_and_gate_remain"`
}
type supervisorEntryReady struct {
	Schema            string                      `json:"schema"`
	Nonce             string                      `json:"nonce"`
	Binding           supervisorReadyBinding      `json:"binding"`
	PID               int                         `json:"pid"`
	StartTicks        uint64                      `json:"start_ticks"`
	UserNamespace     [2]uint64                   `json:"user_namespace"`
	MountNamespace    [2]uint64                   `json:"mount_namespace"`
	CgroupSHA256      string                      `json:"cgroup_sha256"`
	Public            supervisorReadyMount        `json:"public"`
	Temporary         supervisorReadyMount        `json:"temporary"`
	DescriptorClosure supervisorDescriptorClosure `json:"descriptor_closure"`
	GateProofSHA256   string                      `json:"gate_proof_sha256"`
}

type SupervisorCustodyIdentity struct {
	Path    string `json:"path"`
	Dev     uint64 `json:"dev"`
	Ino     uint64 `json:"ino"`
	UID     int    `json:"uid"`
	GID     int    `json:"gid"`
	Mode    uint32 `json:"mode"`
	MountID uint64 `json:"mount_id"`
}
type SupervisorCustodyCreation struct {
	Schema         string                    `json:"schema"`
	Authority      bool                      `json:"authority"`
	Nonce          string                    `json:"nonce"`
	Parent         SupervisorCustodyIdentity `json:"parent"`
	Child          SupervisorCustodyIdentity `json:"child"`
	InitiallyEmpty bool                      `json:"initially_empty"`
}

func contextIntentProjection(c SupervisorContext) (map[string]any, error) {
	encoded, err := json.Marshal(c)
	if err != nil {
		return nil, ErrTransport
	}
	var value map[string]any
	dec := json.NewDecoder(bytes.NewReader(encoded))
	dec.UseNumber()
	if err = dec.Decode(&value); err != nil {
		return nil, ErrTransport
	}
	home, ok := value["home_root"].(map[string]any)
	if !ok {
		return nil, ErrTransport
	}
	delete(home, "device")
	delete(home, "inode")
	bindings, ok := value["root_bindings"].([]any)
	if !ok {
		return nil, ErrTransport
	}
	for _, item := range bindings {
		binding, ok := item.(map[string]any)
		if !ok {
			return nil, ErrTransport
		}
		delete(binding, "peer_mount_id")
		if binding["role"] == "home" {
			logical, ok := binding["logical"].(map[string]any)
			if !ok {
				return nil, ErrTransport
			}
			delete(logical, "device")
			delete(logical, "inode")
			delete(binding, "source_mount_id")
		}
	}
	return value, nil
}

func (i SupervisorContextIntent) validate(c SupervisorContext, mode string) error {
	if i.Schema != "bifrost.guard-context-intent.v1" || i.Authority || i.AuthorizationMode != mode ||
		i.PendingRoles != (SupervisorPendingRoles{Home: "NAMESPACE_IDENTITY", Readback: "MOUNT_INSTALL", PeerMounts: "OBSERVE", Temporary: "MOUNT_OVERLAY"}) || !i.PublicSource.Valid() || c.Validate(mode) != nil {
		return ErrTransport
	}
	projection, err := contextIntentProjection(c)
	if err != nil {
		return err
	}
	var claimed map[string]any
	d := json.NewDecoder(bytes.NewReader(i.ImmutableContext))
	d.UseNumber()
	if d.Decode(&claimed) != nil || !reflect.DeepEqual(claimed, projection) {
		return ErrTransport
	}
	found := false
	for _, root := range c.RootBindings {
		if root.Role == "readback" && root.Physical != nil && *root.Physical == i.PublicSource {
			found = true
		}
	}
	if !found {
		return ErrTransport
	}
	return nil
}

const supervisorTranscriptRecordLimit = 16 << 10
const supervisorTranscriptTotalLimit = 40 << 10

type supervisorPublicBinding struct {
	InvocationSHA256       string `json:"invocation_sha256"`
	IntentSHA256           string `json:"intent_sha256"`
	WorldSHA256            string `json:"world_sha256"`
	ProfileSHA256          string `json:"profile_sha256"`
	HostInventorySHA256    string `json:"host_inventory_sha256"`
	OuterInventorySHA256   string `json:"outer_inventory_sha256"`
	PublicIdentitySHA256   string `json:"public_identity_sha256"`
	ListenerIdentitySHA256 string `json:"listener_identity_sha256"`
	LogicalTarget          string `json:"logical_target"`
}
type supervisorFDIdentity struct {
	Dev     uint64 `json:"dev"`
	Ino     uint64 `json:"ino"`
	UID     int    `json:"uid"`
	GID     int    `json:"gid"`
	Mode    uint32 `json:"mode"`
	MountID uint64 `json:"mount_id"`
}
type supervisorSocketIdentity struct {
	Dev  uint64 `json:"dev"`
	Ino  uint64 `json:"ino"`
	UID  int    `json:"uid"`
	GID  int    `json:"gid"`
	Mode uint32 `json:"mode"`
}
type supervisorInvocation struct {
	Schema                 string `json:"schema"`
	Authority              bool   `json:"authority"`
	IntentSHA256           string `json:"intent_sha256"`
	WorldSHA256            string `json:"world_sha256"`
	ProfileSHA256          string `json:"profile_sha256"`
	HostInventorySHA256    string `json:"host_inventory_sha256"`
	OuterInventorySHA256   string `json:"outer_inventory_sha256"`
	PublicIdentitySHA256   string `json:"public_identity_sha256"`
	ListenerIdentitySHA256 string `json:"listener_identity_sha256"`
	LogicalTarget          string `json:"logical_target"`
}
type supervisorTransfer struct {
	Schema                  string                   `json:"schema"`
	Kind                    string                   `json:"kind"`
	Sequence                uint64                   `json:"sequence"`
	Nonce                   string                   `json:"nonce"`
	Binding                 supervisorPublicBinding  `json:"binding"`
	Identity                supervisorFDIdentity     `json:"identity"`
	SourceIdentity          supervisorFDIdentity     `json:"source_identity"`
	ListenerIdentity        supervisorSocketIdentity `json:"listener_identity"`
	CoveredMountChainSHA256 string                   `json:"covered_mount_chain_sha256"`
}
type supervisorAck struct {
	Schema           string `json:"schema"`
	Kind             string `json:"kind"`
	Sequence         uint64 `json:"sequence"`
	InvocationSHA256 string `json:"invocation_sha256"`
	Nonce            string `json:"nonce"`
	TransferSHA256   string `json:"transfer_sha256"`
	GateProofSHA256  string `json:"gate_proof_sha256"`
	EntryReadySHA256 string `json:"entry_ready_sha256"`
	WorldPID         int    `json:"world_pid"`
	WorldStartTicks  uint64 `json:"world_start_ticks"`
	ObservedMountID  uint64 `json:"observed_mount_id"`
	DescriptorClosed bool   `json:"descriptor_closed"`
}
type supervisorCommit struct {
	Schema           string `json:"schema"`
	Kind             string `json:"kind"`
	Sequence         uint64 `json:"sequence"`
	InvocationSHA256 string `json:"invocation_sha256"`
	TransferSHA256   string `json:"transfer_sha256"`
	AckSHA256        string `json:"ack_sha256"`
	GateProofSHA256  string `json:"gate_proof_sha256"`
	EntryReadySHA256 string `json:"entry_ready_sha256"`
}

func pythonJSONString(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", ErrTransport
	}
	var out strings.Builder
	out.WriteByte('"')
	for _, ch := range s {
		switch ch {
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		case '\b':
			out.WriteString(`\b`)
		case '\f':
			out.WriteString(`\f`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		default:
			if ch < 0x20 || ch >= 0x7f {
				if ch <= 0xffff {
					fmt.Fprintf(&out, `\u%04x`, ch)
				} else {
					a, b := utf16.EncodeRune(ch)
					fmt.Fprintf(&out, `\u%04x\u%04x`, a, b)
				}
			} else {
				out.WriteRune(ch)
			}
		}
	}
	out.WriteByte('"')
	return out.String(), nil
}
func pythonCanonicalValue(v any) (string, error) {
	switch x := v.(type) {
	case nil:
		return "null", nil
	case bool:
		if x {
			return "true", nil
		}
		return "false", nil
	case string:
		return pythonJSONString(x)
	case json.Number:
		s := string(x)
		if !regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`).MatchString(s) {
			return "", ErrTransport
		}
		return s, nil
	case []any:
		a := make([]string, 0, len(x))
		for _, e := range x {
			z, err := pythonCanonicalValue(e)
			if err != nil {
				return "", err
			}
			a = append(a, z)
		}
		return "[" + strings.Join(a, ",") + "]", nil
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		a := make([]string, 0, len(keys))
		for _, k := range keys {
			key, err := pythonJSONString(k)
			if err != nil {
				return "", err
			}
			val, err := pythonCanonicalValue(x[k])
			if err != nil {
				return "", err
			}
			a = append(a, key+":"+val)
		}
		return "{" + strings.Join(a, ",") + "}", nil
	default:
		return "", ErrTransport
	}
}

func closedJSONShape(value any, typ reflect.Type) bool {
	if typ == reflect.TypeOf(json.RawMessage{}) {
		return true
	}
	if typ.Kind() == reflect.Pointer {
		return value != nil && closedJSONShape(value, typ.Elem())
	}
	switch typ.Kind() {
	case reflect.Struct:
		object, ok := value.(map[string]any)
		if !ok {
			return false
		}
		allowed := make(map[string]bool, typ.NumField())
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			tag := strings.Split(field.Tag.Get("json"), ",")
			name := tag[0]
			if name == "-" {
				continue
			}
			if name == "" {
				name = field.Name
			}
			optional := false
			for _, option := range tag[1:] {
				if option == "omitempty" {
					optional = true
				}
			}
			item, present := object[name]
			if !present {
				if optional {
					continue
				}
				return false
			}
			if !closedJSONShape(item, field.Type) {
				return false
			}
			allowed[name] = true
		}
		return len(allowed) == len(object)
	case reflect.Array, reflect.Slice:
		items, ok := value.([]any)
		if !ok || typ.Kind() == reflect.Array && len(items) != typ.Len() {
			return false
		}
		for _, item := range items {
			if !closedJSONShape(item, typ.Elem()) {
				return false
			}
		}
		return true
	case reflect.String:
		_, ok := value.(string)
		return ok
	case reflect.Bool:
		_, ok := value.(bool)
		return ok
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		_, ok := value.(json.Number)
		return ok
	default:
		return false
	}
}
func decodeTranscriptRecord(record SupervisorTranscriptRecord, target any) error {
	if len(record.Raw) == 0 || len(record.Raw) > supervisorTranscriptRecordLimit || !nonzeroTransportSHA(record.SHA256) || runnerDigest(record.Raw) != record.SHA256 {
		return ErrTransport
	}
	return decodeSortedRecord(record.Raw, target)
}

func decodeSortedRecord(raw []byte, target any) error {
	var value any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&value) != nil {
		return ErrTransport
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return ErrTransport
	}
	typ := reflect.TypeOf(target)
	if typ.Kind() != reflect.Pointer || typ.Elem().Kind() != reflect.Struct || !closedJSONShape(value, typ.Elem()) {
		return ErrTransport
	}
	encoded, err := pythonCanonicalValue(value)
	if err != nil || !bytes.Equal([]byte(encoded+"\n"), raw) {
		return ErrTransport
	}
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	if strict.Decode(target) != nil || strict.Decode(&extra) != io.EOF {
		return ErrTransport
	}
	return nil
}

func pythonRecordDigest(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", ErrTransport
	}
	var x any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if d.Decode(&x) != nil {
		return "", ErrTransport
	}
	value, err := pythonCanonicalValue(x)
	if err != nil {
		return "", err
	}
	return runnerDigest([]byte(value + "\n")), nil
}

func (c SupervisorCapability) validateContextTranscript() (*SupervisorContextFinalization, error) {
	if !c.dynamic() || c.Context == nil || c.ContextTranscript == nil {
		return nil, ErrTransport
	}
	t := c.ContextTranscript
	records := []SupervisorTranscriptRecord{t.Creation, t.Intent, t.Invocation, t.Transfer, t.GateProof, t.EntryReady, t.Ack, t.Commit, t.Finalization}
	total := 0
	for _, r := range records {
		total += len(r.Raw)
	}
	if total > supervisorTranscriptTotalLimit {
		return nil, ErrTransport
	}
	var creation SupervisorCustodyCreation
	var intent SupervisorContextIntent
	var invocation supervisorInvocation
	var transfer supervisorTransfer
	var gate supervisorGateProof
	var ready supervisorEntryReady
	var ack supervisorAck
	var commit supervisorCommit
	var final SupervisorContextFinalization
	targets := []any{&creation, &intent, &invocation, &transfer, &gate, &ready, &ack, &commit, &final}
	for n := range records {
		if decodeTranscriptRecord(records[n], targets[n]) != nil {
			return nil, ErrTransport
		}
	}
	if intent.validate(*c.Context, c.AuthorizationMode) != nil || intent.CustodyCreationSHA256 != t.Creation.SHA256 || final.CustodyCreationSHA256 != t.Creation.SHA256 || t.Invocation.SHA256 != c.PublicInvocationSHA256 || t.Transfer.SHA256 != c.PublicTransferSHA256 || t.Ack.SHA256 != c.PublicMountAckSHA256 || t.Commit.SHA256 != c.PublicCommitSHA256 || t.Finalization.SHA256 != c.ContextFinalizationSHA256 {
		return nil, ErrTransport
	}
	p, child := creation.Parent, creation.Child
	if creation.Schema != "bifrost.guard-fresh-custody-creation.v1" || creation.Authority || !creation.InitiallyEmpty || !nonzeroTransportSHA(creation.Nonce) || !transportPath(p.Path) || child.Path != filepath.Join(p.Path, "context-"+creation.Nonce) || p.Dev == 0 || p.Ino == 0 || p.MountID == 0 || p.Mode != 0700 || p.UID != c.Context.UID || p.GID != c.Context.GID || child.Dev != p.Dev || child.Ino == 0 || child.Ino == p.Ino || child.UID != p.UID || child.GID != p.GID || child.Mode != 0700 || child.MountID != p.MountID {
		return nil, ErrTransport
	}
	custodyDigest, e := HostCustodyDigest(TransportRoot{Path: child.Path, Device: child.Dev, Inode: child.Ino, UID: child.UID, GID: child.GID})
	if e != nil || custodyDigest != c.Context.HostCustodySHA256 {
		return nil, ErrTransport
	}
	b := transfer.Binding
	ctx := c.Context
	if invocation.Schema != "bifrost.guard-public-invocation.v1" || invocation.Authority || invocation.IntentSHA256 != t.Intent.SHA256 || invocation.WorldSHA256 != ctx.WorldSHA256 || invocation.ProfileSHA256 != ctx.ExecutionProfileSHA256 || invocation.HostInventorySHA256 != ctx.HostInventorySHA256 || invocation.OuterInventorySHA256 != ctx.OuterInventorySHA256 || invocation.LogicalTarget != ctx.ReadbackRoot.Path ||
		b.InvocationSHA256 != t.Invocation.SHA256 || b.IntentSHA256 != t.Intent.SHA256 || b.WorldSHA256 != invocation.WorldSHA256 || b.ProfileSHA256 != invocation.ProfileSHA256 || b.HostInventorySHA256 != invocation.HostInventorySHA256 || b.OuterInventorySHA256 != invocation.OuterInventorySHA256 || b.PublicIdentitySHA256 != invocation.PublicIdentitySHA256 || b.ListenerIdentitySHA256 != invocation.ListenerIdentitySHA256 || b.LogicalTarget != invocation.LogicalTarget ||
		transfer.Schema != "bifrost.guard-public-directory-transfer.v1" || transfer.Kind != "QUALIFICATION_PUBLIC_DIRFD" || transfer.Sequence == 0 || !nonzeroTransportSHA(transfer.Nonce) || transfer.Nonce == creation.Nonce || !nonzeroTransportSHA(transfer.CoveredMountChainSHA256) {
		return nil, ErrTransport
	}
	identityHash, e := pythonRecordDigest(transfer.Identity)
	if e != nil || identityHash != b.PublicIdentitySHA256 {
		return nil, ErrTransport
	}
	listenerHash, e := pythonRecordDigest(transfer.ListenerIdentity)
	if e != nil || listenerHash != b.ListenerIdentitySHA256 {
		return nil, ErrTransport
	}
	a, z := transfer.Identity, transfer.SourceIdentity
	source := intent.PublicSource
	if a.Dev == 0 || a.Ino == 0 || a.MountID == 0 || z.MountID == 0 || a.Mode != 0700 || a.Dev != z.Dev || a.Ino != z.Ino || a.UID != z.UID || a.GID != z.GID || a.Mode != z.Mode || source.Device != z.Dev || source.Inode != z.Ino || source.UID != z.UID || source.GID != z.GID || transfer.ListenerIdentity.Dev != c.SocketDevice || transfer.ListenerIdentity.Ino != c.SocketInode || transfer.ListenerIdentity.Mode != 0600 || transfer.ListenerIdentity.UID != ctx.UID || transfer.ListenerIdentity.GID != ctx.GID {
		return nil, ErrTransport
	}
	challenge, peerProof := gate.ChallengeRequest, gate.PeerProof
	if gate.Schema != "bifrost.guard-authenticated-entry-gate.v1" || gate.Authority || gate.Ancillary != "SCM_CREDENTIALS_ONLY" ||
		gate.CreationSHA256 != t.Creation.SHA256 || gate.IntentSHA256 != t.Intent.SHA256 || gate.InvocationSHA256 != t.Invocation.SHA256 || gate.TransferSHA256 != t.Transfer.SHA256 || !nonzeroTransportSHA(gate.HandoffSHA256) ||
		gate.ParentIdentity.Dev == 0 || gate.ParentIdentity.Ino == 0 || gate.ChildIdentity.Dev == 0 || gate.ChildIdentity.Ino == 0 || gate.ParentIdentity == gate.ChildIdentity ||
		gate.ParentIdentity.Mode&syscall.S_IFMT != syscall.S_IFSOCK || gate.ChildIdentity.Mode&syscall.S_IFMT != syscall.S_IFSOCK ||
		gate.ParentIdentity.UID != ctx.UID || gate.ParentIdentity.GID != ctx.GID || gate.ChildIdentity.UID != ctx.UID || gate.ChildIdentity.GID != ctx.GID ||
		gate.WorldGate.PID <= 0 || gate.WorldGate.StartTicks == 0 || gate.WorldGate.CgroupSHA256 != ctx.WorldCgroupSHA256 || gate.Credentials != (supervisorGateCredentials{PID: gate.WorldGate.PID, UID: ctx.UID, GID: ctx.GID}) ||
		gate.ScopePhase.Phase == "" || gate.ScopePhase.ScopeIdentity[0] == 0 || gate.ScopePhase.ScopeIdentity[1] == 0 || !nonzeroTransportSHA(gate.ScopePhase.MembersSHA256) || len(gate.ScopePhase.Members) == 0 || len(gate.ScopePhase.Members) > 8192 ||
		challenge.Schema != "bifrost.guard-entry-gate-challenge.v1" || challenge.Kind != "ENTRY_GATE_CHALLENGE" || challenge.Sequence != transfer.Sequence || !nonzeroTransportSHA(challenge.Nonce) || !nonzeroTransportSHA(challenge.Challenge) ||
		challenge.Nonce == transfer.Nonce || challenge.Nonce == creation.Nonce || challenge.Challenge == challenge.Nonce || challenge.Challenge == transfer.Nonce || challenge.Challenge == creation.Nonce ||
		challenge.CreationSHA256 != t.Creation.SHA256 || challenge.IntentSHA256 != t.Intent.SHA256 || challenge.InvocationSHA256 != t.Invocation.SHA256 || challenge.TransferSHA256 != t.Transfer.SHA256 ||
		peerProof.Schema != "bifrost.guard-entry-gate-proof.v1" || peerProof.Kind != "ENTRY_GATE_PROOF" || peerProof.Sequence != challenge.Sequence || peerProof.Nonce != challenge.Nonce || peerProof.Challenge != challenge.Challenge ||
		peerProof.CreationSHA256 != challenge.CreationSHA256 || peerProof.IntentSHA256 != challenge.IntentSHA256 || peerProof.InvocationSHA256 != challenge.InvocationSHA256 || peerProof.TransferSHA256 != challenge.TransferSHA256 || peerProof.PID != gate.WorldGate.PID || peerProof.StartTicks != gate.WorldGate.StartTicks {
		return nil, ErrTransport
	}
	handoffDigest, err := pythonRecordDigest(map[string]any{
		"schema": "bifrost.guard-entry-gate-parent-fd.v1", "kind": "ENTRY_GATE_PARENT_FD",
		"sequence": challenge.Sequence, "nonce": challenge.Nonce, "creation_sha256": gate.CreationSHA256,
		"intent_sha256": gate.IntentSHA256, "invocation_sha256": gate.InvocationSHA256,
		"transfer_sha256": gate.TransferSHA256, "parent_identity": gate.ParentIdentity, "child_identity": gate.ChildIdentity,
	})
	if err != nil || handoffDigest != gate.HandoffSHA256 {
		return nil, ErrTransport
	}
	gateRole, gateMember := 0, 0
	roleSeen := map[string]bool{}
	memberSeen := map[int]bool{}
	previousPID := 0
	for _, role := range gate.ScopePhase.Roles {
		if role == "" || roleSeen[role] {
			return nil, ErrTransport
		}
		roleSeen[role] = true
		if role == "public-entry-gate" {
			gateRole++
		}
	}
	for _, member := range gate.ScopePhase.Members {
		if member.PID <= previousPID || member.StartTicks == 0 || memberSeen[member.PID] {
			return nil, ErrTransport
		}
		memberSeen[member.PID] = true
		previousPID = member.PID
		if member.PID == gate.WorldGate.PID && member.StartTicks == gate.WorldGate.StartTicks {
			gateMember++
		}
	}
	if gateRole != 1 || gateMember != 1 {
		return nil, ErrTransport
	}
	if ready.Schema != "bifrost.guard-public-entry-ready.v1" || ready.GateProofSHA256 != t.GateProof.SHA256 || ready.Nonce != challenge.Nonce || ready.PID != gate.WorldGate.PID || ready.StartTicks != gate.WorldGate.StartTicks || ready.UserNamespace != gate.WorldGate.UserNamespace || ready.MountNamespace != gate.WorldGate.MountNamespace || ready.CgroupSHA256 != gate.WorldGate.CgroupSHA256 ||
		ready.Binding.InvocationSHA256 != t.Invocation.SHA256 || ready.Binding.TransferSHA256 != t.Transfer.SHA256 || ready.Binding.WorldSHA256 != ctx.WorldSHA256 || ready.Binding.ProfileSHA256 != ctx.ExecutionProfileSHA256 || ready.Binding.OuterInventorySHA256 != ctx.OuterInventorySHA256 ||
		ready.Public.Path != ctx.ReadbackRoot.Path || !ready.Public.ReadOnly || ready.Public.MountID == 0 || ready.Public.Identity.Dev != a.Dev || ready.Public.Identity.Ino != a.Ino || ready.Public.Identity.UID != a.UID || ready.Public.Identity.GID != a.GID || ready.Public.Identity.Mode&syscall.S_IFMT != syscall.S_IFDIR || ready.Public.Identity.Mode&0777 != a.Mode ||
		ready.Temporary.Path != ctx.TemporaryRoot.Path || ready.Temporary.MountID == 0 || ready.Temporary.Identity.Dev == 0 || ready.Temporary.Identity.Ino == 0 || (ready.Temporary.Identity.Dev == ctx.TemporaryRoot.Device && ready.Temporary.Identity.Ino == ctx.TemporaryRoot.Inode) || ready.Temporary.Identity.UID != ctx.UID || ready.Temporary.Identity.GID != ctx.GID || ready.Temporary.Identity.Mode&syscall.S_IFMT != syscall.S_IFDIR || ready.Temporary.Identity.Mode&0777 != 0700 ||
		!ready.DescriptorClosure.NamespaceDescriptorsClosed || !ready.DescriptorClosure.SourceDescriptorAbsent || !ready.DescriptorClosure.OnlyInterpreterAndGateRemain {
		return nil, ErrTransport
	}
	if ack.Schema != "bifrost.guard-public-directory-ack.v1" || ack.Kind != "PUBLIC_DIRFD_CLOSED" || !ack.DescriptorClosed || ack.Sequence != transfer.Sequence || ack.Nonce != transfer.Nonce || ack.InvocationSHA256 != t.Invocation.SHA256 || ack.TransferSHA256 != t.Transfer.SHA256 || ack.WorldPID <= 0 || ack.WorldStartTicks == 0 || ack.ObservedMountID == 0 ||
		ack.GateProofSHA256 != t.GateProof.SHA256 || ack.EntryReadySHA256 != t.EntryReady.SHA256 || ack.WorldPID != ready.PID || ack.WorldStartTicks != ready.StartTicks || ack.ObservedMountID != ready.Public.MountID ||
		commit.Schema != "bifrost.guard-public-directory-commit.v1" || commit.Kind != "PUBLIC_DIRFD_COMMITTED" || commit.Sequence != transfer.Sequence || commit.InvocationSHA256 != t.Invocation.SHA256 || commit.TransferSHA256 != t.Transfer.SHA256 || commit.AckSHA256 != t.Ack.SHA256 || commit.GateProofSHA256 != t.GateProof.SHA256 || commit.EntryReadySHA256 != t.EntryReady.SHA256 {
		return nil, ErrTransport
	}
	raw, e := runnerCanonical(ctx)
	if e != nil {
		return nil, ErrTransport
	}
	if final.Schema != "bifrost.guard-context-finalization.v1" || final.Authority || final.IntentSHA256 != t.Intent.SHA256 || final.InvocationSHA256 != t.Invocation.SHA256 || final.TransferSHA256 != t.Transfer.SHA256 || final.GateProofSHA256 != t.GateProof.SHA256 || final.EntryReadySHA256 != t.EntryReady.SHA256 || final.AckSHA256 != t.Ack.SHA256 || final.CommitSHA256 != t.Commit.SHA256 || final.ContextSHA256 != runnerDigest(raw) || !nonzeroTransportSHA(final.MountinfoSHA256) || final.WorldGate != gate.WorldGate || final.WorldGate.PID != ack.WorldPID || final.WorldGate.StartTicks != ack.WorldStartTicks || final.WorldGate.CgroupSHA256 != ctx.WorldCgroupSHA256 || final.WorldGate.UserNamespace[0] == 0 || final.WorldGate.UserNamespace[1] == 0 || final.WorldGate.MountNamespace[0] == 0 || final.WorldGate.MountNamespace[1] == 0 {
		return nil, ErrTransport
	}
	peers := map[string]SupervisorRootBinding{}
	for _, binding := range ctx.RootBindings {
		if binding.Stage == "PEER_PRESENT" {
			peers[binding.Role] = binding
		}
	}
	if peers["readback"].SourceMountID != transfer.SourceIdentity.MountID {
		return nil, ErrTransport
	}
	if len(peers) != len(final.Roots) {
		return nil, ErrTransport
	}
	previous := ""
	for _, row := range final.Roots {
		binding, ok := peers[row.Role]
		if !ok || row.Role <= previous || row.Root != binding.Logical || row.Type != binding.Type || row.Mode != binding.Mode || binding.PeerReadOnly == nil || row.ReadOnly != *binding.PeerReadOnly || binding.PeerMountID == nil || row.MountID != *binding.PeerMountID {
			return nil, ErrTransport
		}
		if row.Role == "readback" && (row.MountID != ack.ObservedMountID || row.MountID != ready.Public.MountID ||
			row.Root.Path != ready.Public.Path || row.Root.Device != ready.Public.Identity.Dev || row.Root.Inode != ready.Public.Identity.Ino ||
			row.Root.UID != ready.Public.Identity.UID || row.Root.GID != ready.Public.Identity.GID ||
			row.Mode != ready.Public.Identity.Mode&0777 || row.ReadOnly != ready.Public.ReadOnly) {
			return nil, ErrTransport
		}
		previous = row.Role
	}
	return &final, nil
}

func (c SupervisorCapability) ValidateContextTranscript() error {
	_, err := c.validateContextTranscript()
	return err
}

func (c SupervisorCapability) VerifyLiveContext(peer TransportPeer) error {
	final, err := c.validateContextTranscript()
	if err != nil || !validTransportPeer(peer) || peer.PID != os.Getpid() || peer.UID != os.Geteuid() || peer.GID != os.Getegid() || peer.CgroupSHA256 != final.WorldGate.CgroupSHA256 {
		return ErrTransport
	}
	mountFile, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return ErrTransport
	}
	mountinfo, err := io.ReadAll(io.LimitReader(mountFile, 1<<20))
	closeErr := mountFile.Close()
	if err != nil || closeErr != nil || len(mountinfo) == 0 || len(mountinfo) >= 1<<20 || runnerDigest(mountinfo) != final.MountinfoSHA256 {
		return ErrTransport
	}
	for _, item := range []struct {
		path     string
		expected [2]uint64
	}{{"/proc/self/ns/user", final.WorldGate.UserNamespace}, {"/proc/self/ns/mnt", final.WorldGate.MountNamespace}} {
		info, e := os.Stat(item.path)
		if e != nil {
			return ErrTransport
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || uint64(st.Dev) != item.expected[0] || st.Ino != item.expected[1] {
			return ErrTransport
		}
	}
	for _, binding := range c.Context.RootBindings {
		if binding.Stage == "VERIFIER_DERIVED" {
			continue
		}
		if CheckTransportRoot(binding.Logical, false) != nil {
			return ErrTransport
		}
		st, e := os.Lstat(binding.Logical.Path)
		if e != nil || uint32(st.Mode().Perm()) != binding.Mode {
			return ErrTransport
		}
		id, ro, _, e := ObserveTransportMount(binding.Logical.Path)
		if e != nil || binding.PeerMountID == nil || binding.PeerReadOnly == nil || id != *binding.PeerMountID || ro != *binding.PeerReadOnly {
			return ErrTransport
		}
	}
	var ready supervisorEntryReady
	if decodeTranscriptRecord(c.ContextTranscript.EntryReady, &ready) != nil {
		return ErrTransport
	}
	temporary := TransportRoot{Path: ready.Temporary.Path, Device: ready.Temporary.Identity.Dev, Inode: ready.Temporary.Identity.Ino,
		UID: ready.Temporary.Identity.UID, GID: ready.Temporary.Identity.GID}
	if CheckTransportRoot(temporary, false) != nil {
		return ErrTransport
	}
	info, err := os.Lstat(temporary.Path)
	if err != nil || uint32(info.Mode().Perm()) != ready.Temporary.Identity.Mode&0777 {
		return ErrTransport
	}
	mountID, readOnly, _, err := ObserveTransportMount(temporary.Path)
	if err != nil || mountID != ready.Temporary.MountID || readOnly != ready.Temporary.ReadOnly {
		return ErrTransport
	}
	return nil
}

