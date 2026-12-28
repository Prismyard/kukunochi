package switchgate

import (
	"bytes"
	"encoding/json"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/state"
)

const LockSchema = "kukunochi.stones-switch.v1"
const MaxLockBytes = 64 << 10
const ZeroSHA256 = "0000000000000000000000000000000000000000000000000000000000000000"

type Lock struct {
	Schema            string          `json:"schema"`
	Generation        uint64          `json:"generation"`
	PreviousSHA256    string          `json:"previous_sha256"`
	Change            Change          `json:"change"`
	Enabled           string          `json:"enabled" enum:"off|on"`
	ChangeRule        string          `json:"change_rule" enum:"root|root_and_approvals|approvals_then_root_apply"`
	ApprovalsRequired uint8           `json:"approvals_required"`
	Admins            Admins          `json:"admins"`
	JoinBinding       string          `json:"join_binding" enum:"receipt|root"`
	Provider          string          `json:"provider" enum:"nats"`
	HelperTool        Tool            `json:"helper_tool"`
	ProviderTool      *Tool           `json:"provider_tool" nullable:"true"`
	BrokerTool        *Tool           `json:"broker_tool" nullable:"true"`
	Lines             LineRows        `json:"lines"`
	Serve             string          `json:"serve" enum:"off|leaf|base"`
	Announce          string          `json:"announce" enum:"off|on"`
	Discover          DiscoverRows    `json:"discover"`
	Seeds             []string        `json:"seeds"`
	Tailnet           Tailnet         `json:"tailnet"`
	Invites           string          `json:"invites" enum:"closed|open"`
	Join              string          `json:"join" enum:"refuse|ask|auto"`
	Extension         json.RawMessage `json:"extension" nullable:"true"`
	Projects          []Project       `json:"projects"`
}
type Change struct {
	Class       string     `json:"class" enum:"install|widen|narrow|repin|bind|stop|strand|abandon|migrate"`
	DraftSHA256 string     `json:"draft_sha256"`
	Rule        string     `json:"rule" enum:"root|root_and_approvals|approvals_then_root_apply"`
	SudoUID     uint32     `json:"sudo_uid"`
	SudoUser    string     `json:"sudo_user"`
	Reason      string     `json:"reason"`
	TTYYes      string     `json:"tty_yes" enum:"tty|none"`
	Approval    Approval   `json:"approval"`
	Stranded    []Stranded `json:"stranded"`
}
type Approval struct {
	Record    string   `json:"record"`
	Approvers []string `json:"approvers"`
	Machines  []string `json:"machines"`
	Verified  bool     `json:"verified"`
}
type Stranded struct {
	RepositoryRoot string `json:"repository_root"`
	LineID         string `json:"line_id"`
	ClaimID        string `json:"claim_id"`
}
type Admins struct {
	NarrowGroup string `json:"narrow_group"`
	WidenGroup  string `json:"widen_group"`
}
type Tool struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type LineRows struct {
	Trunk  string `json:"trunk" enum:"off|on"`
	Boughs string `json:"boughs" enum:"off|on"`
}
type DiscoverRows struct {
	Seeds   string `json:"seeds" enum:"off|on"`
	Tailnet string `json:"tailnet" enum:"off|on"`
	MDNS    string `json:"mdns" enum:"off|on"`
}
type Tailnet struct {
	Tool *Tool  `json:"tool" nullable:"true"`
	Tag  string `json:"tag"`
}
type Project struct {
	State                    string    `json:"state" enum:"admitted|abandoned"`
	RepositoryRoot           string    `json:"repository_root"`
	Identity                 Identity  `json:"identity"`
	RepositoryIdentitySHA256 string    `json:"repository_identity_sha256"`
	OwnerUID                 uint32    `json:"owner_uid"`
	Label                    string    `json:"label"`
	Fingerprint              string    `json:"fingerprint"`
	Role                     string    `json:"role" enum:"genesis|join"`
	JoinScope                JoinScope `json:"join_scope"`
	RepositoryID             string    `json:"repository_id"`
	FabricID                 string    `json:"fabric_id"`
	EpochOneSHA256           string    `json:"epoch_one_sha256"`
	Provider                 string    `json:"provider" enum:"nats"`
	Lines                    LineRows  `json:"lines"`
	StateDir                 string    `json:"state_dir"`
	AdmittedGeneration       uint64    `json:"admitted_generation"`
	AbandonedGeneration      uint64    `json:"abandoned_generation"`
}
type Identity struct {
	Repository   DevIno `json:"repository"`
	JJRepository DevIno `json:"jj_repository"`
	GitDirectory DevIno `json:"git_directory"`
}
type DevIno struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}
type JoinScope struct {
	Kind         string `json:"kind" enum:"none|tailnet|invite|seeds"`
	Tag          string `json:"tag"`
	InviteSHA256 string `json:"invite_sha256"`
}

func cleanAbsolute(p string) bool {
	return len(p) > 1 && filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsAny(p, "\x00\r\n")
}

func decodeShape(raw []byte, value any) error {
	if err := state.Decode(raw, value); err != nil {
		reason := "DECODE"
		switch {
		case strings.Contains(err.Error(), "missing exact required key:"):
			reason = "ROW_MISSING"
		case strings.Contains(err.Error(), "unknown exact key:"):
			reason = "ROW_UNKNOWN"
		case strings.Contains(err.Error(), "unknown enum:"):
			reason = "VALUE"
		}
		return invalid(reason)
	}
	return nil
}

// decodeLock is private: ReadLock is the sole public lock decoder.
func decodeLock(raw []byte) (Lock, string, error) {
	var lock Lock
	if len(raw) == 0 || len(raw) > MaxLockBytes {
		return lock, "", invalid("SIZE")
	}
	if err := decodeShape(raw, &lock); err != nil {
		return Lock{}, "", err
	}
	if err := validateLock(lock); err != nil {
		return Lock{}, "", err
	}
	canonical, err := state.Encode(lock)
	if err != nil || !bytes.Equal(raw, canonical) {
		return Lock{}, "", invalid("CANONICAL")
	}
	return lock, state.Digest(raw), nil
}

// ValidateLock checks the closed schema and cross-row rules without I/O. Actual
// tool custody is checked by ReadLock; provider availability remains a fact.
func ValidateLock(lock Lock) error {
	raw, err := state.Encode(lock)
	if err != nil || len(raw) > MaxLockBytes {
		return invalid("SIZE")
	}
	var closed Lock
	if err := decodeShape(raw, &closed); err != nil {
		return err
	}
	return validateLock(closed)
}

func validateLock(l Lock) error {
	bad := func() error { return invalid("VALUE") }
	if l.Schema != LockSchema {
		if v, err := strconv.ParseUint(strings.TrimPrefix(l.Schema, "kukunochi.stones-switch.v"), 10, 64); err == nil && v > 1 {
			return invalid("SCHEMA_NEWER")
		}
		return invalid("SCHEMA")
	}
	if l.Generation == 0 || !state.Hex(l.PreviousSHA256, 64) ||
		(l.Generation == 1) != (l.PreviousSHA256 == ZeroSHA256) ||
		(l.Generation == 1) != (l.Change.Class == "install") ||
		!state.Hex(l.Change.DraftSHA256, 64) || !textReason(l.Change.Reason) ||
		l.ApprovalsRequired > 16 || (l.ChangeRule == "root") != (l.ApprovalsRequired == 0) {
		return bad()
	}
	if l.Admins.WidenGroup != "" || l.Discover.MDNS == "on" || l.Invites == "open" {
		return invalid("VALUE_NOT_SHIPPED")
	}
	if l.Join == "auto" {
		return invalid("JOIN_AUTO_NOT_OPEN")
	}
	if len(l.Extension) != 0 && !bytes.Equal(l.Extension, []byte("null")) {
		return invalid("EXTENSION_NOT_SHIPPED")
	}
	if l.Change.Approval.Verified {
		return invalid("APPROVAL_UNVERIFIABLE")
	}
	approval := l.Change.Approval
	if approval.Record != "" {
		if _, err := state.ParseReference(approval.Record); err != nil {
			return bad()
		}
	}
	if len(approval.Approvers) != 0 && len(approval.Approvers) != int(l.ApprovalsRequired) {
		return bad()
	}
	names := map[string]bool{}
	for _, name := range approval.Approvers {
		if name == "" || name == l.Change.SudoUser || names[name] {
			return bad()
		}
		names[name] = true
	}
	if l.Change.Class != "strand" && len(l.Change.Stranded) != 0 {
		return bad()
	}
	for _, row := range l.Change.Stranded {
		if !cleanAbsolute(row.RepositoryRoot) || !validLineID(row.LineID) || row.ClaimID == "" {
			return bad()
		}
	}
	if l.Enabled == "on" && l.ProviderTool == nil ||
		l.Discover.Seeds == "on" && len(l.Seeds) == 0 ||
		l.Discover.Tailnet == "on" && (l.Tailnet.Tool == nil || !validTag(l.Tailnet.Tag)) ||
		l.Serve != "off" && (l.BrokerTool == nil || l.Enabled != "on") {
		return bad()
	}
	for _, tool := range []*Tool{&l.HelperTool, l.ProviderTool, l.BrokerTool, l.Tailnet.Tool} {
		if tool != nil && (!cleanAbsolute(tool.Path) || !state.Hex(tool.SHA256, 64)) {
			return invalid("PIN_CUSTODY")
		}
	}
	if l.Tailnet.Tag != "" && !validTag(l.Tailnet.Tag) {
		return bad()
	}
	if len(l.Seeds) > 16 || len(l.Projects) > 64 {
		return bad()
	}
	seeds := map[string]bool{}
	for _, seed := range l.Seeds {
		u, err := url.Parse(seed)
		if err != nil || u.Scheme != "tls" || u.Hostname() == "" || u.Port() == "" ||
			u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || seeds[seed] {
			return bad()
		}
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || port == 0 {
			return bad()
		}
		seeds[seed] = true
	}
	roots, identities, ids := map[string]bool{}, map[Identity]bool{}, map[string]bool{}
	for _, p := range l.Projects {
		if !cleanAbsolute(p.RepositoryRoot) || !cleanAbsolute(p.StateDir) || !validIdentity(p.Identity) ||
			!state.Hex(p.RepositoryIdentitySHA256, 64) || roots[p.RepositoryRoot] || identities[p.Identity] ||
			p.Provider != l.Provider || p.AdmittedGeneration < 1 || p.AdmittedGeneration > l.Generation ||
			p.Lines.Trunk == "on" && l.Lines.Trunk != "on" || p.Lines.Boughs == "on" && l.Lines.Boughs != "on" {
			return bad()
		}
		roots[p.RepositoryRoot], identities[p.Identity] = true, true
		empty := p.RepositoryID == "" && p.FabricID == "" && p.EpochOneSHA256 == ""
		if !empty && (p.RepositoryID == "" || p.FabricID == "" || !state.Hex(p.EpochOneSHA256, 64) || ids[p.RepositoryID]) {
			return bad()
		}
		if p.RepositoryID != "" {
			ids[p.RepositoryID] = true
		}
		if (p.Role == "genesis") != (p.JoinScope.Kind == "none") {
			return bad()
		}
		switch p.JoinScope.Kind {
		case "none", "seeds":
			if p.JoinScope.Tag != "" || p.JoinScope.InviteSHA256 != "" || p.JoinScope.Kind == "seeds" && l.Discover.Seeds != "on" {
				return bad()
			}
		case "tailnet":
			if l.Discover.Tailnet != "on" || p.JoinScope.Tag != l.Tailnet.Tag || p.JoinScope.InviteSHA256 != "" {
				return bad()
			}
		case "invite":
			if !state.Hex(p.JoinScope.InviteSHA256, 64) || p.JoinScope.Tag != "" {
				return bad()
			}
		default:
			return bad()
		}
		if p.State == "abandoned" {
			if p.AbandonedGeneration < p.AdmittedGeneration || p.AbandonedGeneration > l.Generation {
				return bad()
			}
		} else if p.AbandonedGeneration != 0 {
			return bad()
		}
	}
	return nil
}

func validTag(tag string) bool {
	if !strings.HasPrefix(tag, "tag:") {
		return false
	}
	s := strings.TrimPrefix(tag, "tag:")
	if len(s) < 1 || len(s) > 63 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}
func textReason(s string) bool {
	if len(s) > 512 || !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if unicode.IsControl(c) {
			return false
		}
	}
	return true
}
func validIdentity(i Identity) bool {
	return i.Repository.Device != 0 && i.Repository.Inode != 0 && i.JJRepository.Device != 0 &&
		i.JJRepository.Inode != 0 && i.GitDirectory.Device != 0 && i.GitDirectory.Inode != 0
}
func validLineID(id string) bool {
	return id == "trunk" || strings.HasPrefix(id, "bough.") && validBoughID(strings.TrimPrefix(id, "bough."))
}
