package switchgate

import (
	"errors"
	"strings"

	"github.com/prismyard/kukunochi/internal/state"
)

// enrollmentUnavailable is the one remedy for every refusal whose cure is an
// enrollment or request command. This build ships none of them, so the text
// names none. The cut that ships them replaces it with the real commands.
const enrollmentUnavailable = "enrollment is not available in this build"

// Resolve is deterministic and performs no I/O, clock or environment access.
// Allowed describes the repository-wide path; per-line restrictions remain in
// Lines. It is not an authority to dial, move a ref, or grant a provider TURN.
func Resolve(in Inputs) Decision {
	d := Decision{Path: "none", Lines: []LineVerdict{}, Bind: Binding{SettingsSHA256: in.Settings.SHA256}}
	off := in.RequestMode == "" || in.RequestMode == "off"
	if !off && in.RequestMode != "nats" {
		return verdict(d, "REFUSED", "STONES_PROVIDER_NOT_SHIPPED", "request mode is not shipped by this gate", "use off; nats is the only other request mode this gate knows, and its enrollment is not available in this build")
	}
	if in.LockStat.State == "ENOENT" {
		if off {
			return verdict(d, "OFF", "", "", "")
		}
		return verdict(d, "SWITCH_OFF", "STONES_SWITCH_OFF", "SWITCH_ABSENT", switchSetupUnavailable)
	}
	lock, fault := checkedLock(in)
	if lock == nil {
		markerCheckable := in.Identity != nil && in.Identity.Fault == "" &&
			validIdentity(in.Identity.Identity) && state.Hex(in.Identity.SHA256, 64)
		if off && in.Marker.State == "ENOENT" && markerCheckable {
			return verdict(d, "OFF", "", "LOCK_INVALID", "verify the machine switch")
		}
		if in.Marker.State != "ENOENT" || !markerCheckable {
			fault = "MARKER_PRESENT"
		}
		return verdict(d, "SWITCH_INVALID", "STONES_SWITCH_INVALID", fault, "verify the machine switch")
	}
	d.Machine = lock
	d.Bind.SwitchSHA256, d.Bind.SwitchGeneration = in.LockSHA256, lock.Generation
	row, rowFault := matchingRow(in, lock)
	if rowFault != "" {
		return verdict(d, "SWITCH_INVALID", "STONES_SWITCH_INVALID", rowFault, switchSetupUnavailable)
	}
	if row == nil {
		if off {
			return verdict(d, "OFF", "", "", "")
		}
		reason := "PROJECT_NOT_ADMITTED"
		if lock.Enabled == "off" {
			reason = "SWITCH_OFF"
		}
		return verdict(d, "SWITCH_OFF", "STONES_SWITCH_OFF", reason, switchSetupUnavailable)
	}
	if row.State == "abandoned" {
		if off {
			return verdict(d, "OFF", "", "ABANDONED", "")
		}
		return verdict(d, "SWITCH_OFF", "STONES_SWITCH_OFF", "PROJECT_ABANDONED", "start a new explicitly admitted enrollment")
	}
	if duplicateDecisionLine(in.Decisions) {
		return verdict(d, "REFUSED", "STONES_DECISION_UNKNOWN", "multiple physical decisions name one line", "recover the visible decision before new work")
	}
	for _, decision := range in.Decisions {
		if !validDecisionFacts(decision) {
			return verdict(d, "REFUSED", "STONES_DECISION_UNKNOWN", "an open decision is unreadable or invalid", "recover the visible decision before new work")
		}
	}
	d.Lines = lineVerdicts(in, lock, row)
	open := hasValidDecision(in.Decisions)
	if in.Chain.Fault != "" {
		return invalidChain(d, in.Chain.Fault, open)
	}
	if !off {
		if in.Chain.ReceiptEpoch == 0 || !state.Hex(in.Settings.SHA256, 64) || !state.Hex(in.Chain.ReceiptProfileSHA256, 64) || in.Chain.ReceiptProfileSHA256 != in.Settings.SHA256 {
			return verdict(d, "REFUSED", "STONES_REQUEST_UNRECORDED", "no request receipt names this profile", enrollmentUnavailable)
		}
		if in.Chain.HeadEpoch < in.Chain.ReceiptEpoch || !state.Hex(in.Chain.HeadSHA256, 64) ||
			!state.Hex(in.Chain.ReceiptSHA256, 64) || in.Chain.ReceiptMode != in.RequestMode ||
			in.Chain.ReceiptEpoch == in.Chain.HeadEpoch && in.Chain.ReceiptSHA256 != in.Chain.HeadSHA256 {
			return invalidChain(d, "request receipt facts do not form a bound head", open)
		}
		if in.Chain.ReceiptEpoch != in.Chain.HeadEpoch {
			if in.PointerSHA256 == in.Settings.SHA256 {
				return verdict(d, "REFUSED", "STONES_REQUEST_PENDING", "a newer receipt is waiting for the profile pointer", enrollmentUnavailable)
			}
			return verdict(d, "REFUSED", "STONES_PROFILE_STALE", "profile is behind the request head", "use the current profile")
		}
		d.Bind.RequestSHA256, d.Bind.RequestEpoch = in.Chain.ReceiptSHA256, in.Chain.ReceiptEpoch
	}
	if in.Enrollment != nil {
		if code, reason := enrollmentFault(in.Enrollment, row, in.Settings); code != "" {
			return verdict(d, "REFUSED", code, reason, "verify the enrollment against its epoch-one authority chain")
		}
		d.Bind.EnrollmentSHA256 = in.Enrollment.SHA256
		if row.RepositoryID == "" {
			d.IDs = "receipt"
		} else {
			d.IDs = "row"
		}
		if in.Enrollment.State == "left" {
			return verdict(d, "OFF", "", "LEFT", "remove the project row with a signed leave and narrowing")
		}
	}
	if off || lock.Enabled == "off" {
		if open {
			return verdict(d, "DRAINING", "STONES_DRAINING", "an open decision must finish", "finish or withdraw the visible decision")
		}
		reason := "REQUEST_OFF"
		if lock.Enabled == "off" {
			reason = "MACHINE_OFF"
		}
		return verdict(d, "PAUSED", "STONES_PAUSED", reason, "complete signed leave and narrowing before independent local lands")
	}
	if in.Enrollment == nil {
		return verdict(d, "ENROLLING", "STONES_ENROLLMENT_INCOMPLETE", "enrollment receipt is absent", "complete explicit enrollment")
	}
	if row.RepositoryID == "" && lock.JoinBinding == "root" {
		return verdict(d, "ENROLLING", "STONES_BIND_REQUIRED", "fabric ids require a root binding", enrollmentUnavailable)
	}
	if in.RequestMode != lock.Provider || row.Provider != lock.Provider || in.Enrollment.Provider != lock.Provider {
		return verdict(d, "REFUSED", "STONES_PROVIDER_MISMATCH", "request, machine, project and enrollment providers differ", "use the pinned enrollment provider")
	}
	if !contains(in.Build.Providers, lock.Provider) {
		return verdict(d, "REFUSED", "STONES_PROVIDER_NOT_SHIPPED", "enrollment provider is absent from this build", "use a build shipping the pinned provider")
	}
	if in.ProviderPin.State == "ENOENT" {
		return verdict(d, "PAUSED", "STONES_PAUSED", "PROVIDER_ABSENT", "restore the pinned provider copy; unresolved decisions remain visible")
	}
	if in.ProviderPin.State != "OK" {
		return verdict(d, "REFUSED", "STONES_PROVIDER_PIN_INVALID", "provider custody or digest differs", switchSetupUnavailable)
	}
	for _, decision := range in.Decisions {
		if decision.Binding.SwitchGeneration > lock.Generation {
			return verdict(d, "SWITCH_INVALID", "STONES_SWITCH_INVALID", "ROLLBACK", "restore the committed switch generation")
		}
	}
	for _, wake := range in.Wakes {
		if wake.SwitchGeneration > lock.Generation {
			return verdict(d, "SWITCH_INVALID", "STONES_SWITCH_INVALID", "ROLLBACK", "restore the committed switch generation")
		}
	}
	return verdict(d, "ON", "", "", "")
}

func invalidChain(d Decision, reason string, open bool) Decision {
	if open {
		return verdict(d, "DRAINING", "STONES_REQUEST_CHAIN_INVALID", reason, enrollmentUnavailable)
	}
	return verdict(d, "PAUSED", "STONES_REQUEST_CHAIN_INVALID", reason, enrollmentUnavailable)
}

func duplicateDecisionLine(decisions []DecisionFacts) bool {
	seen := map[string]bool{}
	for _, decision := range decisions {
		if seen[decision.LineID] {
			return true
		}
		seen[decision.LineID] = true
	}
	return false
}

func hasValidDecision(decisions []DecisionFacts) bool {
	for _, decision := range decisions {
		if validDecisionFacts(decision) {
			return true
		}
	}
	return false
}

func verdict(d Decision, value, code, reason, fix string) Decision {
	d.State, d.Code, d.Reason, d.Fix = value, code, reason, fix
	d.Allowed, d.Path = false, "none"
	d.Provider = ""
	switch value {
	case "OFF":
		d.R4State, d.Allowed, d.Path = "OFF", true, "legacy"
	case "ON":
		d.R4State, d.Allowed, d.Path = "ON", true, "stones"
	case "ENROLLING", "PAUSED":
		d.R4State = "PAUSED"
	case "DRAINING":
		d.R4State = "DRAINING"
	default:
		d.R4State = "INVALID"
	}
	if (value == "ON" || value == "DRAINING") && d.Machine != nil {
		d.Provider = d.Machine.Provider
	}
	return d
}

func checkedLock(in Inputs) (*Lock, string) {
	if in.LockStat.State != "OK" {
		return nil, "CUSTODY_DIR"
	}
	if in.LockFault != "" {
		return nil, in.LockFault
	}
	if in.Lock == nil {
		return nil, "DECODE"
	}
	raw, err := state.Encode(*in.Lock)
	if err != nil {
		return nil, "DECODE"
	}
	copy, digest, err := decodeLock(raw)
	if err != nil {
		var r *Refusal
		if errors.As(err, &r) {
			return nil, r.Reason
		}
		return nil, "DECODE"
	}
	if digest != in.LockSHA256 {
		return nil, "CANONICAL"
	}
	return &copy, ""
}

func enrollmentFault(e *EnrollmentFacts, p *Project, settings SettingsFacts) (string, string) {
	bad := "STONES_ENROLLMENT_INVALID"
	if !e.Verified || e.Fault != "" || !state.Hex(e.SHA256, 64) || e.RepositoryID == "" || e.FabricID == "" ||
		!state.Hex(e.EpochOneSHA256, 64) || e.Fingerprint != p.Fingerprint || e.FoundInScope != p.JoinScope ||
		e.State != "enrolled" && e.State != "leaving" && e.State != "left" ||
		e.State == "left" && !e.LeaveVerified ||
		!validRows(e.Classes) {
		return bad, "enrollment facts are absent, unverified or outside the admitted scope"
	}
	if p.RepositoryID != "" && (p.RepositoryID != e.RepositoryID || p.FabricID != e.FabricID || p.EpochOneSHA256 != e.EpochOneSHA256) {
		return "STONES_ENROLLMENT_MISMATCH", "enrollment ids differ from the root-bound ids"
	}
	seenIDs, seenBookmarks := map[string]bool{}, map[string]bool{}
	for _, line := range e.Lines {
		validMap := false
		if line.LineID == "trunk" {
			id, err := LineID(settings.Primary, settings.BoughPrefix, line.Bookmark, "")
			validMap = err == nil && id == "trunk"
		} else {

			validMap = validLineID(line.LineID) && settingsValidBookmark(settings, line.Bookmark) &&
				strings.HasPrefix(line.Bookmark, settings.BoughPrefix) && state.Hex(line.FormationRecordSHA256, 64)
		}
		if !validMap || seenIDs[line.LineID] || seenBookmarks[line.Bookmark] {
			return bad, "enrollment line map is invalid"
		}
		seenIDs[line.LineID], seenBookmarks[line.Bookmark] = true, true
	}
	for _, id := range e.LineLeaves {
		if !seenIDs[id] {
			return bad, "line leave names an unknown line"
		}
	}
	for _, class := range e.NonParticipation {
		if class != "trunk" && class != "boughs" {
			return bad, "unknown non-participation class"
		}
	}
	return "", ""
}
func validRows(rows LineRows) bool {
	return (rows.Trunk == "off" || rows.Trunk == "on") && (rows.Boughs == "off" || rows.Boughs == "on")
}
func contains(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

func validBinding(b Binding) bool {
	return state.Hex(b.SwitchSHA256, 64) && b.SwitchGeneration > 0 && state.Hex(b.RequestSHA256, 64) &&
		b.RequestEpoch > 0 && state.Hex(b.EnrollmentSHA256, 64) && state.Hex(b.SettingsSHA256, 64)
}

// A repository-wide ON does not identify a movable line. Only an enrolled
// local target can use either projected route. Pre-HOLD continuation must
// present the exact open decision and still satisfy the fresh route gates.
func resolveRoute(in Inputs, req Request) (Decision, error) {
	d := Resolve(in)
	if d.Code != "" {
		return Decision{}, refused(d.Code, d.Reason, d.Fix)
	}
	if !d.Allowed || d.State != "ON" || d.Path != "stones" || d.Provider != "nats" || !validBinding(d.Bind) {
		return Decision{}, refused("STONES_OFF", "no active Stones admission", "verify the exact project and request")
	}
	if req.Profile.configuration.NetworkRequest() == "auto" && (!in.Build.House || !in.Build.ExtensionRegistered) {
		return Decision{}, refused("STONES_PROVIDER_NOT_SHIPPED", "automatic selection requires the registered provider selector", "use the selected provider's build")
	}
	if in.PointerSHA256 != d.Bind.SettingsSHA256 {
		return Decision{}, changed("current profile pointer differs from the admitted request")
	}
	if in.Decisions == nil {
		return Decision{}, refused("STONES_DECISION_UNKNOWN", "missing local decision inventory", "capture the local decision inventory")
	}
	if err := checkVerifiedClaim(in.Decisions, req); err != nil {
		return Decision{}, err
	}
	if req.Claim != (DecisionFacts{}) && req.Claim.Binding != d.Bind {
		return Decision{}, claimMismatch()
	}
	var target LineVerdict
	for _, line := range d.Lines {
		if line.LineID == req.Line {
			target = line
			break
		}
	}
	if err := RequireLocalTarget(target); err != nil {
		return Decision{}, err
	}
	if target.Code != "" {
		return Decision{}, refused(target.Code, target.Reason, "verify the admitted line")
	}
	ref, err := RefForEnrollmentLine(in.Enrollment.Lines, req.Line)
	if target.Sync != "SYNCED" || err != nil || ref != "refs/heads/"+target.Bookmark {
		return Decision{}, refused("STONES_LINE_UNMAPPED", "line is not a synced enrolled target", "verify the local and enrolled line mapping")
	}

	seen := false
	for _, wake := range in.Wakes {
		if wake.LineID != req.Line {
			continue
		}
		if seen || wake.SwitchGeneration == 0 {
			return Decision{}, wakeRefusal("UNKNOWN")
		}
		seen = true
		if wake.State == "OUT_OF_SYNC" && (req.catchUp() || req.replicaRead()) {
			continue
		}
		if wake.State != "UNKNOWN" && wake.State != "CURRENT" {
			return Decision{}, wakeRefusal(wake.State)
		}
	}
	return d, nil
}

func wakeRefusal(state string) error {
	switch state {
	case "OUT_OF_SYNC":
		return refused("STONES_OUT_OF_SYNC", "line requires authenticated catch-up", "complete catch-up before a new turn")
	case "DIVERGED":
		return refused("STONES_LINE_DIVERGED", "line diverged from the authenticated head", "reconcile the local line")
	default:
		return refused("STONES_WAKE_UNKNOWN", "no current authenticated wake for this operation", "verify the exact line and binding")
	}
}

func validDecisionFacts(d DecisionFacts) bool {
	return d.Fault == "" && validLineID(d.LineID) && d.ClaimID != "" && d.NodeID != "" && d.Fence > 0 &&
		contains([]string{"CLAIMED", "PREPARED", "HOLD", "APPLIED", "RELEASING"}, d.Phase) &&
		(d.Role == "holder" || d.Role == "confirmer") && validBinding(d.Binding) &&
		state.Hex(d.PlanSHA256, 64) && state.Hex(d.QualificationSHA256, 64) &&
		((d.Phase == "CLAIMED" || d.Phase == "PREPARED") && d.HoldRecordSHA256 == "" ||
			(d.Phase == "HOLD" || d.Phase == "APPLIED" || d.Phase == "RELEASING") && state.Hex(d.HoldRecordSHA256, 64))
}
