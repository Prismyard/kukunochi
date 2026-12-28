package room

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/state"
)

const ReleaseSchema = "bifrost.workspace-materialization-release.v1"

const (
	CardSchema             = "bifrost.jj-workspace-card.v1"
	PublicCardSchema       = "kuku.leaf-card.v1"
	CreationOpSchema       = "bifrost.jj-workspace-creation-op.v1"
	PublicCreationOpSchema = "kuku.leaf-creation.v1"
	HoldSchema             = "bifrost.jj-workspace-hold.v1"
	PublicHoldSchema       = "kuku.leaf-hold.v1"
	ProjectValue           = "project"
)

// HouseValue is the neutral value new cards and release entries carry where a
// being's name once stood: no lane, room or bough belongs to a being.
const HouseValue = "house"

// IsCardSchema reports whether schema is a supported leaf workspace card schema.
func IsCardSchema(schema string) bool {
	return schema == CardSchema || schema == PublicCardSchema
}

// IsCreationOpSchema reports whether schema is a supported leaf creation-op schema.
func IsCreationOpSchema(schema string) bool {
	return schema == CreationOpSchema || schema == PublicCreationOpSchema
}

// IsHoldSchema reports whether schema is a supported leaf hold schema.
func IsHoldSchema(schema string) bool {
	return schema == HoldSchema || schema == PublicHoldSchema
}

// CreationOpSchemaFor returns the creation-op schema paired with cardSchema, or "".
func CreationOpSchemaFor(cardSchema string) string {
	switch cardSchema {
	case CardSchema:
		return CreationOpSchema
	case PublicCardSchema:
		return PublicCreationOpSchema
	default:
		return ""
	}
}

// HoldSchemaFor returns the hold schema paired with cardSchema, or "".
func HoldSchemaFor(cardSchema string) string {
	switch cardSchema {
	case CardSchema:
		return HoldSchema
	case PublicCardSchema:
		return PublicHoldSchema
	default:
		return ""
	}
}

// LeafSchemaTriple reports whether cardSchema, creationOpSchema, and holdSchema
// form an exact matched leaf schema family.
func LeafSchemaTriple(cardSchema, creationOpSchema, holdSchema string) bool {
	return (cardSchema == CardSchema && creationOpSchema == CreationOpSchema && holdSchema == HoldSchema) ||
		(cardSchema == PublicCardSchema && creationOpSchema == PublicCreationOpSchema && holdSchema == PublicHoldSchema)
}

// ResolveLeafSchemas resolves optional caller-supplied leaf schema overrides,
// defaulting all three to the existing legacy schemas when all are unset and
// refusing mixed or half-specified overrides.
func ResolveLeafSchemas(cardSchema, creationOpSchema, holdSchema string) (string, string, string, error) {
	if cardSchema == "" && creationOpSchema == "" && holdSchema == "" {
		return CardSchema, CreationOpSchema, HoldSchema, nil
	}
	if !LeafSchemaTriple(cardSchema, creationOpSchema, holdSchema) {
		return "", "", "", errors.New("leaf card, creation-op, and hold schemas must form an exact matched family")
	}
	return cardSchema, creationOpSchema, holdSchema, nil
}

// ReleaseBasisHouse is the release basis of the no-owners rule: any hand may
// release any room. The legacy bases stay readable so old release records still
// parse; none of them compares the releasing hand with a name on the card.
const ReleaseBasisHouse = "house"

// ReleaseBasis reports whether basis is one the release record family knows.
func ReleaseBasis(basis string) bool {
	switch basis {
	case ReleaseBasisHouse, "lane_owner", "named_release_authority":
		return true
	}
	return false
}

type Card struct {
	Schema           string          `json:"schema"`
	Kind             string          `json:"record_kind"`
	Attribution      string          `json:"attribution_status"`
	Authority        *bool           `json:"authority"`
	Workspace        string          `json:"workspace_name"`
	Root             string          `json:"workspace_root"`
	CreatedAt        string          `json:"created_at_utc"`
	Node             string          `json:"node"`
	Creator          string          `json:"created_by"`
	Owner            string          `json:"lane_owner"`
	Lifecycle        string          `json:"lifecycle_intent"`
	LifecycleBasis   string          `json:"lifecycle_intent_basis"`
	Purpose          string          `json:"purpose"`
	SourceExpression string          `json:"source_revision_expression"`
	Source           string          `json:"source_commit"`
	ReleaseAuthority string          `json:"release_authority"`
	Blockers         json.RawMessage `json:"close_ready_blocked_by,omitempty"`
}

func normalized(s string) string {
	return strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(s))
}
func unsupported(v any, top bool) bool {
	switch value := v.(type) {
	case map[string]any:
		for k, child := range value {
			n := normalized(k)
			if strings.Contains(n, "handoff") || strings.Contains(n, "reclassif") || n == "effectivelaneowner" || n == "effectivereleaseauthority" || n == "effectivelifecycleintent" {
				return true
			}
			if top {
				switch k {
				case "schema", "record_kind", "attribution_status", "authority", "workspace_name", "workspace_root", "created_at_utc", "node", "created_by", "lane_owner", "release_authority", "purpose", "lifecycle_intent", "lifecycle_intent_basis", "source_revision_expression", "source_commit", "close_ready_blocked_by":
					continue
				}
			}
			if text, ok := child.(string); ok && (n == "type" || n == "kind" || n == "recordkind" || n == "schema" || n == "eventtype") {
				claim := normalized(text)
				if strings.Contains(claim, "handoff") || strings.Contains(claim, "reclassif") {
					return true
				}
			}
			if unsupported(child, false) {
				return true
			}
		}
	case []any:
		for _, child := range value {
			if unsupported(child, false) {
				return true
			}
		}
	}
	return false
}
func AdmitCard(raw []byte, name, root string) (Card, string) {
	var object map[string]any
	if e := state.Decode(raw, &object); e != nil {
		return Card{}, "CARD"
	}
	if unsupported(object, true) {
		return Card{}, "UNSUPPORTED_HANDOFF"
	}
	// Unknown structured metadata never widens the creation schema.
	var c Card
	if e := state.Decode(raw, &c); e != nil {
		return c, "CARD"
	}
	if !IsCardSchema(c.Schema) || c.Kind != "creation" || c.Attribution != "self_declared" || c.Authority == nil || *c.Authority {
		return c, "CARD"
	}
	if c.Workspace != name || c.Root != root {
		return c, "BINDING"
	}
	for _, s := range []string{c.CreatedAt, c.Node, c.Creator, c.Owner, c.Purpose, c.SourceExpression, c.ReleaseAuthority} {
		if strings.TrimSpace(s) == "" {
			return c, "CARD"
		}
	}
	if !state.Hex(c.Source, 40) {
		return c, "CARD"
	}
	if c.Lifecycle != "EPHEMERAL_CARRIER" {
		return c, "LIFECYCLE"
	}
	if len(c.LifecycleBasis) > 512 || strings.TrimSpace(c.LifecycleBasis) == "" || strings.ContainsAny(c.LifecycleBasis, "\r\n\t") {
		return c, "CARD"
	}
	if len(c.Blockers) > 0 {
		var value any
		if json.Unmarshal(c.Blockers, &value) != nil {
			return c, "BLOCKERS"
		}
		switch v := value.(type) {
		case nil:
		case string:
			if v != "" {
				return c, "BLOCKERS"
			}
		case []any:
			if len(v) != 0 {
				return c, "BLOCKERS"
			}
		case map[string]any:
			if len(v) != 0 {
				return c, "BLOCKERS"
			}
		default:
			return c, "BLOCKERS"
		}
	}
	return c, ""
}

type Release struct {
	Schema     string         `json:"schema"`
	IssuedAt   string         `json:"issued_at_utc"`
	ExpiresAt  string         `json:"expires_at_utc"`
	Workspaces []ReleaseEntry `json:"workspaces"`
}
type ReleaseEntry struct {
	Workspace  string `json:"workspace_name"`
	Target     string `json:"target_commit"`
	CardSHA256 string `json:"card_sha256"`
	Basis      string `json:"release_basis"`
	ReleasedBy string `json:"released_by"`
}

func utc(s string) (time.Time, error) {
	t, e := time.Parse("2006-01-02T15:04:05Z", s)
	if e != nil || t.Format("2006-01-02T15:04:05Z") != s {
		return time.Time{}, errors.New("invalid UTC timestamp")
	}
	return t, nil
}
func ParseRelease(raw []byte, now time.Time) (Release, error) {
	var r Release
	if e := state.Decode(raw, &r); e != nil {
		return r, e
	}
	if r.Schema != ReleaseSchema {
		return r, errors.New("unsupported release schema")
	}
	issued, e := utc(r.IssuedAt)
	if e != nil {
		return r, e
	}
	expires, e := utc(r.ExpiresAt)
	if e != nil {
		return r, e
	}
	if issued.After(now) || !expires.After(now) || !expires.After(issued) || expires.Sub(issued) > 6*time.Hour {
		return r, errors.New("release not current or exceeds six hours")
	}
	if len(r.Workspaces) < 1 || len(r.Workspaces) > 50 {
		return r, errors.New("release entry bound")
	}
	seen := map[string]bool{}
	for _, entry := range r.Workspaces {
		if !ValidName(entry.Workspace) || seen[entry.Workspace] || !state.Hex(entry.Target, 40) || !state.Hex(entry.CardSHA256, 64) || !ReleaseBasis(entry.Basis) || strings.TrimSpace(entry.ReleasedBy) == "" {
			return r, errors.New("invalid or duplicate release entry")
		}
		seen[entry.Workspace] = true
	}
	return r, nil
}
func ValidName(s string) bool {
	return len(s) > 0 && len(s) <= 128 && s != "." && s != ".." && !strings.ContainsAny(s, "/\\\x00\r\n")
}

func (r Release) Admit(name, target, cardSHA string, c Card) (ReleaseEntry, error) {
	for _, entry := range r.Workspaces {
		if entry.Workspace != name {
			continue
		}
		if !ReleaseBasis(entry.Basis) {
			return entry, errors.New("unsupported release basis")
		}
		if strings.TrimSpace(entry.ReleasedBy) == "" || entry.Target != target || entry.CardSHA256 != cardSHA {
			return entry, errors.New("release does not bind exact card/target")
		}
		return entry, nil
	}
	return ReleaseEntry{}, errors.New("missing release")
}
