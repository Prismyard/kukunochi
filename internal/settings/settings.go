package settings

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/plan"
	"github.com/prismyard/kukunochi/internal/profile"
	"github.com/prismyard/kukunochi/internal/state"
)

const Schema = "bifrost.guard-settings.v1"
const PortableSchema = "kukunochi.guard-settings.v1"
const MaxBytes = 4 << 20

type StonesMode string

const (
	StonesOff StonesMode = "off"
)

type LandingMode string

const (
	LandingProjected LandingMode = "projected"
	LandingLocal     LandingMode = "local"
)

type Roots struct {
	Repository string `json:"repository"`
	Receipts   string `json:"receipts"`
	State      string `json:"state"`
	Plans      string `json:"plans"`
	Workspaces string `json:"workspaces"`
	Install    string `json:"install"`
	Boughs     string `json:"boughs"`
}

type Tool struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type RetainedJJ struct {
	Binary, BinarySHA256, PackageSHA256, SignatureSHA256, PackageName, Version string
	Members                                                                    []profile.RetainedJJMember
	Provenance                                                                 string           `json:"provenance,omitempty"`
	LocalReceipt                                                               *state.Reference `json:"local_receipt,omitempty"`
}

type RoomClose struct {
	Git                 Tool                `json:"git"`
	ProcessObserver     Tool                `json:"process_observer"`
	ObserverDirectory   string              `json:"observer_directory"`
	ObserverEnvironment []string            `json:"observer_environment"`
	MaintenanceIngress  *MaintenanceIngress `json:"maintenance_ingress,omitempty"`
}

type MaintenanceIngress struct {
	SourceCommit string          `json:"source_commit"`
	TicketID     string          `json:"ticket_id"`
	Generation   string          `json:"generation"`
	OpenToken    state.Reference `json:"open_token"`
}

type BoughPolicy struct {
	Catalogue          state.Reference   `json:"catalogue"`
	FormationCanon     state.Reference   `json:"formation_canon"`
	CrossingCanon      state.Reference   `json:"crossing_canon"`
	PreviousCatalogues []state.Reference `json:"previous_catalogues,omitempty"`
}

type ProtectedLines = profile.ProtectedLines

func ValidateProtectedReference(name string) error {
	_, err := profile.ProtectedReference(name)
	return err
}

type Registrar struct {
	Project          string `json:"project"`
	Repository       string `json:"repository"`
	Rooms            string `json:"rooms"`
	ProtectedRef     string `json:"protected_ref"`
	RoomCap          int    `json:"room_cap"`
	DefaultLifecycle string `json:"default_lifecycle"`

	OwnershipMode string    `json:"ownership_mode,omitempty"`
	Pool          *RoomPool `json:"pool,omitempty"`

	Capacity *RoomCapacity `json:"capacity,omitempty"`
}

type RoomCapacity struct {
	ReservePercent uint8  `json:"reserve_percent"`
	CheckoutBytes  uint64 `json:"checkout_bytes,omitempty"`
}

type RoomPool struct {
	Enabled      bool  `json:"enabled"`
	FreeTarget   int   `json:"free_target"`
	MaxBytes     int64 `json:"free_bytes_cap"`
	MaxSyncPaths int   `json:"max_sync_paths"`
}

func (p RoomPool) Validate() error {
	return p.ValidateForCapacity(false)
}

func (p RoomPool) ValidateForCapacity(automatic bool) error {
	if p.FreeTarget < 0 || p.FreeTarget > 256 || p.MaxBytes < 0 || p.MaxSyncPaths < 0 || p.MaxSyncPaths > 250000 ||
		(p.Enabled && ((p.MaxBytes == 0 && !automatic) || p.MaxSyncPaths == 0)) {
		return errors.New("invalid room pool capacity or sync bounds")
	}
	return nil
}

type InstallRoots struct {
	Repository string `json:"repository_root"`
	Guard      string `json:"guard_root"`
	State      string `json:"guard_state_root"`
	Install    string `json:"install_root"`
}

type InstallationProfile struct {
	Schema    string       `json:"schema"`
	Authority bool         `json:"authority"`
	Scope     string       `json:"scope"`
	Roots     InstallRoots `json:"roots"`
	Runtime   *DTO         `json:"runtime,omitempty"`
}

type DTO struct {
	Schema         string       `json:"schema"`
	Policy         string       `json:"policy"`
	Roots          Roots        `json:"roots"`
	HistoricalMain string       `json:"historical_main"`
	ArchiveRoots   [2]string    `json:"archive_roots"`
	ArchiveOwner   string       `json:"archive_owner"`
	JJ             RetainedJJ   `json:"jj"`
	Go             Tool         `json:"go"`
	Qualification  plan.Profile `json:"qualification"`

	CheckInterpreters map[string]Tool `json:"check_interpreters,omitempty"`

	RequireLocalHistory bool                `json:"require_local_history,omitempty"`
	RoomClose           *RoomClose          `json:"room_close"`
	RoomMaintenance     *RoomMaintenance    `json:"room_maintenance,omitempty"`
	BoughPolicy         *BoughPolicy        `json:"bough_policy"`
	Registrar           *Registrar          `json:"registrar,omitempty"`
	Stones              StonesMode          "json:\"stones,omitempty\" enum:\"off\""
	ProtectedLines      *ProtectedLines     `json:"protected_lines,omitempty"`
	LandingMode         LandingMode         `json:"landing_mode,omitempty" enum:"projected|local"`
	RepositoryIdentity  *RepositoryIdentity `json:"repository_identity,omitempty"`

	PrivateFailureDetails bool `json:"private_failure_details,omitempty"`

	LeafObserver string `json:"leaf_observer,omitempty"`

	JJGuards *JJGuards `json:"jj_guards,omitempty"`

	ConfigHome         string              `json:"config_home,omitempty"`
	ConfigHomeIdentity *ConfigHomeIdentity `json:"config_home_identity,omitempty"`

	Review *ReviewPolicy `json:"review,omitempty"`
}

type ReviewPolicy struct {
	RequiredFor []string `json:"required_for,omitempty"`
}

const MaxReviewRules = 32

func (p *ReviewPolicy) Clone() *ReviewPolicy {
	if p == nil {
		return nil
	}
	out := &ReviewPolicy{}
	if len(p.RequiredFor) > 0 {
		out.RequiredFor = append([]string(nil), p.RequiredFor...)
	}
	return out
}

func (p *ReviewPolicy) Validate() error {
	if p == nil {
		return nil
	}
	if len(p.RequiredFor) > MaxReviewRules {
		return errors.New("review.required_for exceeds rule limit")
	}
	seen := make(map[string]bool, len(p.RequiredFor))
	for _, rule := range p.RequiredFor {
		if len(rule) == 0 || len(rule) > 128 || !utf8.ValidString(rule) || strings.ContainsAny(rule, " \t\r\n\x00") || seen[rule] {
			return errors.New("review.required_for entries must be unique non-empty tokens without whitespace or control characters")
		}
		seen[rule] = true
	}
	return nil
}

func (p *ReviewPolicy) Match(actor string, classes []string) (string, bool) {
	if p == nil || len(p.RequiredFor) == 0 {
		return "", false
	}
	for _, rule := range p.RequiredFor {
		if rule == "*" {
			return rule, true
		}
		if actor != "" && rule == actor {
			return rule, true
		}
		for _, class := range classes {
			if class != "" && rule == class {
				return rule, true
			}
		}
	}
	return "", false
}

const SameUIDProcObserver = "same-uid-proc-cwd-fd-v1"

func (d DTO) Mode() LandingMode {
	if d.LandingMode == "" {
		return LandingProjected
	}
	return d.LandingMode
}

func (d DTO) AllocatorRoot() string {
	name := "house-allocator"
	if d.Schema == PortableSchema {
		name = "kuku-allocator"
	}
	return filepath.Join(d.Roots.Workspaces, name)
}

func (d DTO) Lines() ProtectedLines {
	if d.ProtectedLines == nil {
		return profile.DefaultProtectedLines()
	}
	return *d.ProtectedLines
}

func (d DTO) ObservesHistoricalMain() bool { return d.ProtectedLines == nil || d.HistoricalMain != "" }

func (d DTO) StonesMode() StonesMode {
	if d.Stones == "" {
		return StonesOff
	}
	return d.Stones
}

type Configuration struct {
	raw    string
	sha256 string
}

var validateHouseConfiguration func(DTO) error

func absolute(p string) bool {
	return len(p) > 1 && filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsAny(p, "\x00\r\n")
}

func protectedRef(s string) bool {
	if len(s) == 0 || len(s) > 128 || strings.Contains(s, "..") || strings.Contains(s, "//") || strings.HasSuffix(s, "/") {
		return false
	}
	for i, c := range s {
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || c != '.' && c != '_' && c != '-' && c != '/') {
			return false
		}
	}
	return true
}

func New(d DTO) (Configuration, error) {
	return newConfiguration(d, false)
}

func newConfiguration(d DTO, allowLegacyPath bool) (Configuration, error) {
	if d.ConfigHome != "" || d.ConfigHomeIdentity != nil {
		if err := d.ConfigHomeIdentity.validate(d.ConfigHome); err != nil {
			return Configuration{}, err
		}
		copy := *d.ConfigHomeIdentity
		d.ConfigHomeIdentity = &copy
	}
	if err := d.JJGuards.Validate(); err != nil {
		return Configuration{}, err
	}
	if err := d.Review.Validate(); err != nil {
		return Configuration{}, err
	}
	if d.Review != nil {
		d.Review = d.Review.Clone()
	}
	if d.Schema != Schema && d.Schema != PortableSchema || d.Policy != "house" && d.Policy != "wild" {
		return Configuration{}, errors.New("guard settings schema or policy")
	}
	if d.Schema == PortableSchema && (d.Policy != "wild" || d.Mode() != LandingLocal || d.JJ.Provenance != LocalBytePin) {
		return Configuration{}, errors.New("portable settings schema requires wild local mode and honest local byte-pin provenance")
	}
	if d.LeafObserver != "" && d.LeafObserver != SameUIDProcObserver {
		return Configuration{}, errors.New("leaf_observer must be same-uid-proc-cwd-fd-v1 or omitted")
	}
	switch d.Stones {
	case "", StonesOff:
	default:
		return Configuration{}, errors.New("stones must be omitted or off; multi-machine Stones providers are not shipped")
	}

	switch d.Mode() {
	case LandingProjected:
	case LandingLocal:
		if d.Policy != "wild" {
			return Configuration{}, errors.New("local non-projecting landing requires a wild profile")
		}
	default:
		return Configuration{}, errors.New("landing_mode must be projected or local")
	}
	if d.RequireLocalHistory && d.Mode() != LandingLocal {
		return Configuration{}, errors.New("required local history applies only to local landing")
	}
	r := d.Roots
	if d.Mode() == LandingLocal && d.RepositoryIdentity == nil {
		return Configuration{}, fmt.Errorf("%w: local settings require an explicit repository identity", ErrRepositoryIdentity)
	}
	if d.RepositoryIdentity != nil {
		if d.Policy != "wild" {
			return Configuration{}, fmt.Errorf("%w: repository identity is a wild profile setting", ErrRepositoryIdentity)
		}
		if err := d.RepositoryIdentity.validate(r.Repository); err != nil {
			return Configuration{}, err
		}
		copy := *d.RepositoryIdentity
		d.RepositoryIdentity = &copy
	}
	lines := d.Lines()
	if err := lines.ValidateHistoricalMain(d.ObservesHistoricalMain()); err != nil {
		return Configuration{}, err
	}
	if d.ProtectedLines != nil {
		copy := *d.ProtectedLines
		d.ProtectedLines = &copy
	}
	if reg := d.Registrar; reg != nil {
		if reg.OwnershipMode != "" && reg.OwnershipMode != "off" {
			return Configuration{}, errors.New("registrar ownership mode is not implemented; use off")
		}
		if reg.Project == "" || len(reg.Project) > 128 || strings.ContainsAny(reg.Project, "\x00\r\n\t/\\") || strings.TrimSpace(reg.Project) != reg.Project ||
			reg.Repository != r.Repository || reg.Rooms != r.Workspaces || !protectedRef(reg.ProtectedRef) || reg.ProtectedRef != lines.Primary || reg.RoomCap < 0 || reg.RoomCap > 100000 || (reg.RoomCap == 0 && reg.Capacity == nil) ||
			reg.DefaultLifecycle != "EPHEMERAL_CARRIER" && reg.DefaultLifecycle != "STANDING_LANE" {
			return Configuration{}, errors.New("invalid room registrar project, roots, cap or lifecycle")
		}
		copy := *reg
		if reg.Capacity != nil {
			capacity := *reg.Capacity
			if capacity.ReservePercent > 100 {
				return Configuration{}, errors.New("invalid room capacity reserve")
			}
			copy.Capacity = &capacity
		}
		if reg.Pool != nil {
			pool := *reg.Pool
			if err := pool.ValidateForCapacity(reg.Capacity != nil); err != nil {
				return Configuration{}, err
			}
			copy.Pool = &pool
		}
		d.Registrar = &copy
	}
	if d.Policy == "wild" && profile.IsReservedRepository(r.Repository) {
		return Configuration{}, errors.New(`this repository path is reserved; policy "wild" cannot manage it`)
	}
	for _, p := range []string{r.Repository, r.Receipts, r.State, r.Plans, r.Workspaces, r.Install, r.Boughs} {
		if !absolute(p) {
			return Configuration{}, errors.New("guard settings require canonical absolute roots")
		}
	}

	owners := []string{r.Repository, r.Receipts, r.State, r.Workspaces, r.Install, r.Boughs}
	for i, p := range owners {
		for _, q := range owners[:i] {
			if overlaps(p, q) {
				return Configuration{}, errors.New("guard settings custody roots overlap")
			}
		}
	}
	for _, p := range []string{r.Repository, r.Receipts, r.Workspaces, r.Install, r.Boughs} {
		if overlaps(p, r.Plans) {
			return Configuration{}, errors.New("guard plans overlap another custody owner")
		}
	}
	if d.HistoricalMain != "" && !state.Hex(d.HistoricalMain, 40) {
		return Configuration{}, errors.New("invalid historical main pin")
	}
	if d.Policy == "house" {
		if validateHouseConfiguration == nil {
			return Configuration{}, errors.New(`settings policy "house" is not available in this build; use policy "wild"`)
		}
		if err := validateHouseConfiguration(d); err != nil {
			return Configuration{}, err
		}
	}
	if err := validateLocalJJSettings(d); err != nil {
		return Configuration{}, err
	}
	if d.JJ.Provenance != LocalBytePin {
		if !absolute(d.JJ.Binary) || !state.Hex(d.JJ.BinarySHA256, 64) || !state.Hex(d.JJ.PackageSHA256, 64) || !state.Hex(d.JJ.SignatureSHA256, 64) || !strings.HasPrefix(d.JJ.Version, "jj ") {
			return Configuration{}, errors.New("guard settings require retained JJ provenance")
		}
		if len(d.JJ.Members) < 1 || len(d.JJ.Members) > 64 {
			return Configuration{}, errors.New("retained JJ requires 1-64 explicit node members")
		}
		seenMembers := map[string]bool{}
		for _, member := range d.JJ.Members {
			if member.Node == "" || len(member.Node) > 255 || strings.ContainsAny(member.Node, "\x00\r\n\t /") || seenMembers[member.Node] || !state.Hex(member.ReceiptSHA256, 64) || !state.Hex(member.CustodySHA256, 64) {
				return Configuration{}, errors.New("invalid retained JJ member provenance")
			}
			seenMembers[member.Node] = true
			if len(member.RowMode) != 5 || !strings.HasPrefix(member.RowMode, "0o") {
				return Configuration{}, errors.New("retained JJ member row mode")
			}
			for _, digit := range member.RowMode[2:] {
				if digit < '0' || digit > '7' {
					return Configuration{}, errors.New("retained JJ member row mode")
				}
			}
			if !(member.Addendum == "-" && member.AddendumSHA256 == "-") && !(absolute(member.Addendum) && state.Hex(member.AddendumSHA256, 64)) {
				return Configuration{}, errors.New("retained JJ addendum binding")
			}
		}
	}
	d.JJ.Members = append([]profile.RetainedJJMember{}, d.JJ.Members...)
	if d.JJ.LocalReceipt != nil {
		copy := *d.JJ.LocalReceipt
		d.JJ.LocalReceipt = &copy
	}
	if d.ArchiveOwner == "" {
		return Configuration{}, errors.New("archive owner is required")
	}
	for _, p := range d.ArchiveRoots {
		if !absolute(p) {
			return Configuration{}, errors.New("archive roots must be explicit")
		}
	}
	if d.Qualification.ExecutionPath == nil && !allowLegacyPath {
		return Configuration{}, errors.New("new guard settings require an explicit execution PATH")
	}
	q, err := plan.CanonicalProfile(d.Qualification)
	if err != nil || q.Qualification == nil || q.MaxStackDepth < 1 || q.QualificationConcurrency < 1 || q.TrainAllocatorRoot != d.AllocatorRoot() {
		return Configuration{}, errors.New("guard settings require complete qualification and allocator bindings")
	}
	d.Qualification = q
	if len(d.CheckInterpreters) > 0 {
		if d.Mode() != LandingLocal || len(d.CheckInterpreters) > 64 {
			return Configuration{}, errors.New("check interpreter pins require local mode and at most 64 checks")
		}
		checks := make(map[string]bool)
		for _, set := range q.CheckSets {
			for _, check := range set.Checks {
				checks[check.ID] = true
			}
		}
		pins := make(map[string]Tool, len(d.CheckInterpreters))
		for id, tool := range d.CheckInterpreters {
			if !checks[id] || !absolute(tool.Path) || !utf8.ValidString(tool.Path) || !state.Hex(tool.SHA256, 64) {
				return Configuration{}, errors.New("check interpreter pins require a configured check ID and an exact absolute tool pin")
			}
			pins[id] = tool
		}
		d.CheckInterpreters = pins
	}
	if (d.JJ.Provenance == LocalBytePin) != q.Qualification.Local {
		return Configuration{}, errors.New("local byte-pinned tools require an explicit local qualification policy")
	}
	goBound := false
	for _, tool := range q.Qualification.Toolchains {
		goBound = goBound || tool.SHA256 == d.Go.SHA256
	}
	if d.JJ.Provenance != LocalBytePin && (!absolute(d.Go.Path) || !state.Hex(d.Go.SHA256, 64) || !goBound) {
		return Configuration{}, errors.New("guard settings require a qualified Go tool pin")
	}
	if b := d.BoughPolicy; b != nil {
		for _, ref := range []state.Reference{b.Catalogue, b.FormationCanon, b.CrossingCanon} {
			if !absolute(ref.Path) || !state.Hex(ref.SHA256, 64) {
				return Configuration{}, errors.New("bough policy requires exact catalogue and canon references")
			}
		}
		if len(b.PreviousCatalogues) > 32 {
			return Configuration{}, errors.New("too many previous bough catalogues")
		}
		seen := map[string]bool{b.Catalogue.SHA256: true}
		for _, ref := range b.PreviousCatalogues {
			if !absolute(ref.Path) || !state.Hex(ref.SHA256, 64) || seen[ref.SHA256] {
				return Configuration{}, errors.New("previous bough catalogue reference is invalid or repeated")
			}
			seen[ref.SHA256] = true
		}
		copy := *b
		copy.PreviousCatalogues = append([]state.Reference(nil), b.PreviousCatalogues...)
		d.BoughPolicy = &copy
	}
	if c := d.RoomClose; c != nil {
		for _, tool := range []Tool{c.Git, c.ProcessObserver} {
			if !absolute(tool.Path) || !state.Hex(tool.SHA256, 64) {
				return Configuration{}, errors.New("room closure requires exact tool pins")
			}
		}
		if !absolute(c.ObserverDirectory) || overlaps(c.ObserverDirectory, r.Workspaces) {
			return Configuration{}, errors.New("room observer needs stable external cwd")
		}

		if len(c.ObserverEnvironment) != 0 {
			return Configuration{}, errors.New("room observer environment must be empty")
		}
		copy := *c
		copy.ObserverEnvironment = append([]string{}, c.ObserverEnvironment...)
		if ingress := c.MaintenanceIngress; ingress != nil {
			want := filepath.Join(r.State, "maintenance-ingress", ingress.Generation+".open")
			if !state.Hex(ingress.SourceCommit, 40) || !state.Hex(ingress.TicketID, 64) ||
				!state.Hex(ingress.Generation, 64) || ingress.OpenToken.Path != want ||
				!state.Hex(ingress.OpenToken.SHA256, 64) {
				return Configuration{}, errors.New("maintenance ingress requires exact source, ticket, generation and open-token binding")
			}
			ingressCopy := *ingress
			copy.MaintenanceIngress = &ingressCopy
		}
		d.RoomClose = &copy
	}
	if err := normalizeRoomMaintenance(&d); err != nil {
		return Configuration{}, err
	}
	raw, err := state.Encode(d)
	if err != nil || len(raw) > MaxBytes {
		return Configuration{}, errors.New("guard settings encoding or bound")
	}
	var roundtrip DTO
	if err := state.Decode(raw, &roundtrip); err != nil {
		return Configuration{}, fmt.Errorf("guard settings round trip: %w", err)
	}
	return Configuration{string(raw), state.Digest(raw)}, nil
}

func overlaps(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func (c Configuration) Digest() string { return c.sha256 }
func (c Configuration) Bytes() []byte  { return []byte(c.raw) }

func (c Configuration) NetworkRequest() string { return string(c.View().StonesMode()) }
func (c Configuration) ExecutionPath() (string, error) {
	return plan.ExecutionPath(c.View().Qualification)
}
func (c Configuration) View() DTO {
	var d DTO
	_ = state.Decode([]byte(c.raw), &d)
	return d
}

func Decode(raw []byte, expected string) (Configuration, error) {
	if len(raw) == 0 || len(raw) > MaxBytes || !state.Hex(expected, 64) || state.Digest(raw) != expected {
		return Configuration{}, errors.New("guard settings digest or size")
	}
	var d DTO
	if err := state.Decode(raw, &d); err != nil {
		return Configuration{}, err
	}
	c, err := newConfiguration(d, true)
	if err != nil || !bytes.Equal(raw, c.Bytes()) {
		return Configuration{}, errors.New("guard settings are not canonical")
	}
	return c, nil
}

func sameSettingsSnapshot(before, after os.FileInfo) bool {
	return os.SameFile(before, after) && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}

func Load(ref state.Reference) (Configuration, error) {
	if !absolute(ref.Path) || !state.Hex(ref.SHA256, 64) {
		return Configuration{}, errors.New("invalid released profile reference")
	}
	before, err := os.Lstat(ref.Path)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm() != 0444 {
		return Configuration{}, errors.New("released settings require a locked regular file")
	}
	s, ok := before.Sys().(*syscall.Stat_t)
	if !ok || s.Uid != uint32(os.Geteuid()) || s.Nlink != 1 {
		return Configuration{}, errors.New("released settings custody")
	}
	raw, err := ref.Read(MaxBytes)
	if err != nil {
		return Configuration{}, err
	}
	after, err := os.Lstat(ref.Path)
	if err != nil || !sameSettingsSnapshot(before, after) {
		return Configuration{}, errors.New("released settings changed while loading")
	}
	c, decodeErr := Decode(raw, ref.SHA256)
	if decodeErr == nil {
		return c, nil
	}
	fallbackError := func(err error) (Configuration, error) {
		return Configuration{}, fmt.Errorf("decode: %w; installation envelope: %w", decodeErr, err)
	}
	var envelope InstallationProfile
	if err := state.Decode(raw, &envelope); err != nil {
		return fallbackError(err)
	}
	if envelope.Authority || envelope.Runtime == nil || envelope.Schema != "bifrost.guard-install-profile.v1" || envelope.Scope != "PRODUCTION" {
		return fallbackError(errors.New("released installation lacks runtime settings"))
	}
	canonical, err := state.Encode(envelope)
	if err != nil || !bytes.Equal(raw, canonical) {
		return fallbackError(errors.New("released installation profile is not canonical"))
	}
	c, err = newConfiguration(*envelope.Runtime, true)
	if err != nil {
		return fallbackError(err)
	}
	d := c.View()
	if envelope.Roots.Repository != d.Roots.Repository || envelope.Roots.Guard != d.Roots.Receipts || envelope.Roots.State != d.Roots.State || envelope.Roots.Install != d.Roots.Install {
		return fallbackError(errors.New("installation/runtime root mismatch"))
	}
	return c, nil
}

func WildDefaults(repository, home string) (DTO, error) {
	if !absolute(repository) || !absolute(home) {
		return DTO{}, fmt.Errorf("wild defaults require absolute repository and home")
	}
	base := filepath.Join(home, ".local/state/prismyard/guard")
	d := DTO{Schema: Schema, Policy: "wild", LandingMode: LandingLocal}
	d.Roots = Roots{repository, filepath.Join(base, "generations"), filepath.Join(base, "state"), filepath.Join(base, "state/plans"), filepath.Join(home, ".prismyard/workspaces"), filepath.Join(home, ".local/lib/prismyard/guard"), filepath.Join(base, "boughs")}

	d.Registrar = nil
	d.ProtectedLines = &ProtectedLines{Primary: "main", BoughPrefix: "bough/"}
	d.HistoricalMain = ""
	d.ArchiveRoots = [2]string{filepath.Join(home, ".prismyard/archive"), filepath.Join(repository, "bridge")}
	d.ArchiveOwner = "local-owner"
	d.Qualification = plan.DefaultProfile()
	d.Qualification.TrainAllocatorRoot = d.AllocatorRoot()
	return d, nil
}
