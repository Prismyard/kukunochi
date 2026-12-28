// Package switchgate implements local Stones route admission. Resolve and
// ResolveFinish evaluate explicit facts. Admit also checks physical custody
// and requires an independent, operation-specific verifier for project facts.
package switchgate

import (
	"context"

	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

type Effect uint8

const (
	EffectRead Effect = iota + 1
	EffectRoom
	EffectEvidence
	EffectProtectedMove
	EffectStonesNetwork
	EffectBookmark
	EffectOtherNetwork
)

type Phase uint8

const (
	PhaseAdmission Phase = iota + 1
	PhaseBeforeTurn
	PhaseBeforePrepare
	PhaseBeforeHold
	PhaseBeforeMove
)

// Profile retains the exact immutable configuration supplied by the caller.
// Only LoadProfile also binds the reference needed for an E3 reread.
type Profile struct {
	configuration settings.Configuration
	reference     state.Reference
}

func LoadProfile(ref string) (Profile, error) {
	r, err := state.ParseReference(ref)
	if err != nil {
		return Profile{}, err
	}
	c, err := settings.Load(r)
	if err != nil {
		return Profile{}, err
	}
	return Profile{configuration: c, reference: r}, nil
}

func ProfileFromConfiguration(c settings.Configuration) Profile { return Profile{configuration: c} }

// Settings returns the immutable profile projection for a local verifier.
func (p Profile) Settings() SettingsFacts { return p.facts() }

func (p Profile) facts() SettingsFacts {
	d := p.configuration.View()
	lines := d.Lines()
	f := SettingsFacts{SHA256: p.configuration.Digest(), RepositoryRoot: d.Roots.Repository,
		Primary: lines.Primary, BoughPrefix: lines.BoughPrefix, LandingMode: string(d.Mode())}
	if d.Registrar != nil {
		f.RegistrarProject = d.Registrar.Project
	}
	return f
}

type Request struct {
	Profile Profile
	Route   string
	Effect  Effect
	Line    string
	Hold    string
	// Claim is zero for fresh work. Otherwise it is the exact verified
	// projection of the open decision at the requested phase.
	Claim DecisionFacts
	// Operation is empty for admission, "finish" or "withdraw" for AdmitFinish.
	Operation string
	// Replica is present only for an actual follower move. An observation
	// cannot be reused to apply a transition, even on the same line.
	Replica ReplicaIntent
}

// ReplicaIntent names one durable Follow edge and its authenticated head.
// A catch-up may traverse several edges. Each requires its own exact proof.
type ReplicaIntent struct {
	Line, Old, Next          string
	TargetSHA256, HeadSHA256 string
	NodeID                   string
}

// The two projected routes take the same local admission fences. They have
// distinct identities even when they name the same repository and line.
const (
	RouteContent = "kuku.land"
	RouteReplica = "guard.replica"
)

// RouteReader is trusted source composition, never a CLI or JSON input.
// Reopen and verify the request chain, signed enrollment, local census and
// decision inventory each time against the supplied root-pinned project.
// For finish or withdrawal only the independently verified decision is
// required. An obsolete request head must not strand a committed decision.
// Read only bounded local inputs. The repository flock is already held.
type RouteReader func(context.Context, Request, Project) (RouteFacts, error)

// RouteFacts deliberately cannot supply a lock, profile, identity or pin.
// Wakes are persisted status only. CurrentWake must verify this operation's
// authenticated handshake against the exact request and binding without
// contacting the provider. Neither callback may wait for a peer or take a lock.
type RouteFacts struct {
	Chain         ChainFacts
	PointerSHA256 string
	Enrollment    *EnrollmentFacts
	Census        *LocalCensusFacts
	Decisions     []DecisionFacts
	Wakes         []WakeFacts
	Build         BuildFacts
	CurrentWake   func(context.Context, Request, Binding) (WakeFacts, error)
	// VerifyTransition independently authenticates a specific transition
	// against the signed record and returns the exact public evidence bytes.
	// For HOLD return the exact committed record matching HoldRecordSHA256.
	// A nil successor requires accepted RELEASE or pre-HOLD WITHDRAW.
	VerifyTransition func(context.Context, Request, *DecisionFacts) ([]byte, error)
	// VerifyReplica reopens the exact retained Follow intent and checks the
	// authenticated local node, content edge and head from this operation.
	// With no open claim it must prove this edge belongs to released history.
	// A callback may not fetch, dial or wait for a peer under the lease.
	VerifyReplica func(context.Context, Request, ReplicaIntent) error
}

type FinishRequest struct {
	Profile Profile
	Route   string
	LineID  string
	ClaimID string
	NodeID  string
	Op      string
	Binding Binding
}

type Inputs struct {
	RequestMode   string            `json:"request_mode"`
	Settings      SettingsFacts     `json:"settings"`
	LockStat      StatResult        `json:"lock_stat"`
	Lock          *Lock             `json:"lock" nullable:"true"`
	LockFault     string            `json:"lock_fault"`
	LockSHA256    string            `json:"lock_sha256"`
	Identity      *IdentityFacts    `json:"identity" nullable:"true"`
	Marker        MarkerResult      `json:"marker"`
	Row           *Project          `json:"row" nullable:"true"`
	RowFault      string            `json:"row_fault"`
	Chain         ChainFacts        `json:"chain"`
	PointerSHA256 string            `json:"pointer_sha256"`
	Enrollment    *EnrollmentFacts  `json:"enrollment" nullable:"true"`
	Census        *LocalCensusFacts `json:"census" nullable:"true"`
	Decisions     []DecisionFacts   `json:"decisions"`
	Wakes         []WakeFacts       `json:"wakes"`
	BasePeer      *BasePeerFacts    `json:"base_peer" nullable:"true"`
	ProviderPin   PinResult         `json:"provider_pin"`
	Build         BuildFacts        `json:"build"`
}

type SettingsFacts struct {
	SHA256           string `json:"sha256"`
	RepositoryRoot   string `json:"repository_root"`
	Primary          string `json:"primary"`
	BoughPrefix      string `json:"bough_prefix"`
	LandingMode      string `json:"landing_mode"`
	RegistrarProject string `json:"registrar_project"`
}

type StatResult struct {
	State string `json:"state" enum:"ENOENT|OK|ERROR"`
}
type MarkerResult struct {
	State string `json:"state" enum:"ENOENT|OK|ERROR"`
}
type PinResult struct {
	State string `json:"state" enum:"ENOENT|OK|CUSTODY|DIGEST"`
}

type IdentityFacts struct {
	Identity Identity `json:"identity"`
	SHA256   string   `json:"sha256"`
	Fault    string   `json:"fault"`
}

type ChainFacts struct {
	HeadEpoch            uint64 `json:"head_epoch"`
	HeadSHA256           string `json:"head_sha256"`
	ReceiptEpoch         uint64 `json:"receipt_epoch"`
	ReceiptSHA256        string `json:"receipt_sha256"`
	ReceiptProfileSHA256 string `json:"receipt_profile_sha256"`
	ReceiptMode          string `json:"receipt_mode"`
	Fault                string `json:"fault"`
}

type EnrollmentFacts struct {
	SHA256           string           `json:"sha256"`
	Verified         bool             `json:"verified"`
	Fault            string           `json:"fault"`
	RepositoryID     string           `json:"repository_id"`
	FabricID         string           `json:"fabric_id"`
	EpochOneSHA256   string           `json:"epoch_one_sha256"`
	Fingerprint      string           `json:"fingerprint"`
	FoundInScope     JoinScope        `json:"found_in_scope"`
	Provider         string           `json:"provider"`
	Classes          LineRows         `json:"classes"`
	Lines            []EnrollmentLine `json:"lines"`
	State            string           `json:"state" enum:"enrolled|leaving|left"`
	LeaveVerified    bool             `json:"leave_verified"`
	LineLeaves       []string         `json:"line_leaves"`
	NonParticipation []string         `json:"non_participation"`
}

type EnrollmentLine struct {
	LineID                string `json:"line_id"`
	Bookmark              string `json:"bookmark"`
	FormationRecordSHA256 string `json:"formation_record_sha256"`
}

// LocalCensusFacts is supplied only by B's independent local formation reader.
// Completeness never comes from an enrollment receipt. The reader's projection
// reaches this shape through kukusetup.SwitchCensus.
type LocalCensusFacts struct {
	Complete bool              `json:"complete"`
	Fault    string            `json:"fault" enum:"|NOT_CAPTURED|UNREADABLE|INCOMPLETE|UNVERIFIED|BOUND_EXCEEDED"`
	Boughs   []LocalBoughFacts `json:"boughs"`
}

type LocalBoughFacts struct {
	Bookmark        string `json:"bookmark"`
	BoughID         string `json:"bough_id"`
	FormationSHA256 string `json:"formation_sha256"`
	// Verified means LOCAL_FORMATION_VALID record integrity. It supplies no
	// author identity, entitlement, historical authenticity or line adoption.
	Verified bool `json:"verified"`
}

type DecisionFacts struct {
	LineID              string  `json:"line_id"`
	ClaimID             string  `json:"claim_id"`
	Fence               uint64  `json:"fence"`
	Phase               string  `json:"phase" enum:"CLAIMED|PREPARED|HOLD|APPLIED|RELEASING"`
	Role                string  `json:"role" enum:"holder|confirmer"`
	NodeID              string  `json:"node_id"`
	HoldRecordSHA256    string  `json:"hold_record_sha256"`
	PlanSHA256          string  `json:"plan_sha256"`
	QualificationSHA256 string  `json:"qualification_sha256"`
	ResumableByOther    bool    `json:"resumable_by_other"`
	Binding             Binding `json:"binding"`
	Fault               string  `json:"fault"`
}

type WakeFacts struct {
	LineID           string `json:"line_id"`
	State            string `json:"state" enum:"UNKNOWN|CURRENT|OUT_OF_SYNC|DIVERGED"`
	SwitchGeneration uint64 `json:"switch_generation"`
}
type BasePeerFacts struct {
	StreamPeer          bool `json:"stream_peer"`
	ReplacementRecorded bool `json:"replacement_recorded"`
}
type BuildFacts struct {
	House               bool     `json:"house"`
	Providers           []string `json:"providers"`
	ExtensionRegistered bool     `json:"extension_registered"`
}

type Binding struct {
	SwitchSHA256     string `json:"switch_sha256"`
	SwitchGeneration uint64 `json:"switch_generation"`
	RequestSHA256    string `json:"request_sha256"`
	RequestEpoch     uint64 `json:"request_epoch"`
	EnrollmentSHA256 string `json:"enrollment_sha256"`
	SettingsSHA256   string `json:"settings_sha256"`
}

type Decision struct {
	State    string        `json:"state"`
	R4State  string        `json:"r4_state"`
	Allowed  bool          `json:"allowed"`
	Path     string        `json:"path"`
	Code     string        `json:"code"`
	Reason   string        `json:"reason"`
	Fix      string        `json:"fix"`
	Provider string        `json:"provider"`
	IDs      string        `json:"ids"`
	Lines    []LineVerdict `json:"lines"`
	Bind     Binding       `json:"binding"`
	Machine  *Lock         `json:"machine" nullable:"true"`
}

type LineVerdict struct {
	LineID      string `json:"line_id"`
	Bookmark    string `json:"bookmark"`
	Sync        string `json:"sync"`
	Wake        string `json:"wake"`
	Code        string `json:"code"`
	Reason      string `json:"reason"`
	Disposition string `json:"disposition" enum:"LOCAL_TARGET|STATUS_ONLY|UNKNOWN"`
}

type Held interface {
	Recheck(context.Context, Decision, Request) error
	Release() error
}
