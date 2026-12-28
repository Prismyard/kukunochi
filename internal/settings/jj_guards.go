package settings

import (
	"errors"
	"strings"

	"github.com/prismyard/kukunochi/internal/state"
)

// JJGuards are cooperative guide rails, not authorization or a replacement for
// the invariant reference checks in land/fold. Nil means every switch is off.
type JJGuards struct {
	OplogRewrite            bool     `json:"oplog_rewrite"`
	ProtectedBookmarks      bool     `json:"protected_bookmarks"`
	Push                    bool     `json:"push"`
	DefaultRoomSnapshot     bool     `json:"default_room_snapshot"`
	AliasAndAmbientConfig   bool     `json:"alias_and_ambient_config"`
	ForeignWorkspaceCWD     bool     `json:"foreign_workspace_cwd"`
	OwnOpRevert             bool     `json:"own_op_revert"`
	RewriteWithDescendants  bool     `json:"rewrite_with_descendants"`
	AbandonUnlandedEvidence bool     `json:"abandon_unlanded_evidence"`
	GitDirectRefs           bool     `json:"git_direct_refs"`
	GitHistoryRewrite       bool     `json:"git_history_rewrite"`
	PushRemoteAllowlist     bool     `json:"push_remote_allowlist"`
	CommitMessageNeutral    bool     `json:"commit_message_neutral"`
	AllowedRemotes          []string `json:"allowed_remotes,omitempty"`
	DirectMode              string   `json:"direct_mode,omitempty"`
	// Git is optional. Routing Git requires an explicitly configured byte pin.
	Git *Tool `json:"git,omitempty"`
}

func AllJJGuards() *JJGuards {
	return &JJGuards{OplogRewrite: true, ProtectedBookmarks: true, Push: true,
		DefaultRoomSnapshot: true, AliasAndAmbientConfig: true, ForeignWorkspaceCWD: true,
		OwnOpRevert: true, RewriteWithDescendants: true, AbandonUnlandedEvidence: true,
		GitDirectRefs: true, GitHistoryRewrite: true, PushRemoteAllowlist: true,
		CommitMessageNeutral: true}
}

func HouseJJGuards() *JJGuards {
	g := AllJJGuards()
	g.DirectMode = "shim"
	return g
}

func (g *JJGuards) Clone() *JJGuards {
	if g == nil {
		return nil
	}
	copy := *g
	if g.AllowedRemotes != nil {
		copy.AllowedRemotes = append([]string(nil), g.AllowedRemotes...)
	}
	if g.Git != nil {
		tool := *g.Git
		copy.Git = &tool
	}
	return &copy
}

// Switches is an ordered status inventory. False is reported as not inspected.
func (g *JJGuards) Switches() []struct {
	Name string
	On   bool
} {
	if g == nil {
		g = &JJGuards{}
	}
	return []struct {
		Name string
		On   bool
	}{
		{"oplog_rewrite", g.OplogRewrite}, {"protected_bookmarks", g.ProtectedBookmarks},
		{"push", g.Push}, {"default_room_snapshot", g.DefaultRoomSnapshot},
		{"alias_and_ambient_config", g.AliasAndAmbientConfig}, {"foreign_workspace_cwd", g.ForeignWorkspaceCWD},
		{"own_op_revert", g.OwnOpRevert}, {"rewrite_with_descendants", g.RewriteWithDescendants},
		{"abandon_unlanded_evidence", g.AbandonUnlandedEvidence}, {"git_direct_refs", g.GitDirectRefs},
		{"git_history_rewrite", g.GitHistoryRewrite}, {"push_remote_allowlist", g.PushRemoteAllowlist},
		{"commit_message_neutral", g.CommitMessageNeutral},
	}
}

func (g *JJGuards) Enabled() bool {
	for _, s := range g.Switches() {
		if s.On {
			return true
		}
	}
	return false
}

func (g *JJGuards) Validate() error {
	if g == nil {
		return nil
	}
	if g.Git != nil && (!absolute(g.Git.Path) || !state.Hex(g.Git.SHA256, 64)) {
		return errors.New("jj_guards.git requires an absolute path and SHA-256")
	}
	if g.DirectMode != "" && g.DirectMode != "routed" && g.DirectMode != "shim" {
		return errors.New("jj_guards.direct_mode must be empty, routed, or shim")
	}
	seen := map[string]bool{}
	for _, remote := range g.AllowedRemotes {
		if remote == "" || len(remote) > 128 || strings.HasPrefix(remote, "-") || strings.ContainsAny(remote, " /\\\x00\r\n\t:*?[") || seen[remote] {
			return errors.New("jj_guards.allowed_remotes requires unique literal remote names")
		}
		seen[remote] = true
	}
	return nil
}
