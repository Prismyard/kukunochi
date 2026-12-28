package switchgate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

// ResolveFinish is the pure F1-F7 boundary over explicit decision facts.
func ResolveFinish(in Inputs, request FinishRequest) Decision {
	d := Decision{Path: "none", Lines: []LineVerdict{}, Bind: request.Binding}
	lock, fault := checkedLock(in)
	if lock == nil {
		return verdict(d, "SWITCH_INVALID", "STONES_SWITCH_INVALID", fault, "verify the machine switch; the decision remains unresolved")
	}
	d.Machine = lock
	row, rowFault := matchingRow(in, lock)
	if rowFault != "" || row == nil || row.State != "admitted" {
		if rowFault == "" {
			rowFault = "ROW_MISSING"
		}
		return verdict(d, "SWITCH_INVALID", "STONES_SWITCH_INVALID", rowFault, "restore the admitted repository row")
	}
	var found *DecisionFacts
	if duplicateDecisionLine(in.Decisions) {
		return verdict(d, "REFUSED", "STONES_DECISION_UNKNOWN", "multiple physical decisions name one line", "recover the visible decision")
	}
	for i := range in.Decisions {
		current := &in.Decisions[i]
		if current.LineID == request.LineID && current.ClaimID == request.ClaimID && current.NodeID == request.NodeID {
			if found != nil {
				return verdict(d, "REFUSED", "STONES_DECISION_UNKNOWN", "duplicate decision facts", "recover the visible decision")
			}
			found = current
		}
	}
	if found == nil || !validDecisionFacts(*found) {
		return verdict(d, "REFUSED", "STONES_DECISION_UNKNOWN", "no valid decision names this line, claim and node", "recover the visible decision")
	}
	if found.Binding != request.Binding {
		return verdict(d, "REFUSED", "STONES_DECISION_BINDING_MISMATCH", "finish binding differs from the recorded decision", "use the exact decision binding")
	}
	beforeHold := found.Phase == "CLAIMED" || found.Phase == "PREPARED"
	if request.Op != "finish" && request.Op != "withdraw" || request.Op == "finish" && beforeHold || request.Op == "withdraw" && !beforeHold {
		return verdict(d, "REFUSED", "STONES_FINISH_PHASE", "operation does not match the recorded phase", "withdraw before HOLD; finish after HOLD")
	}
	if in.ProviderPin.State == "ENOENT" {
		return verdict(d, "PAUSED", "STONES_PAUSED", "PROVIDER_ABSENT", "restore the pinned provider; the decision remains unresolved")
	}
	if in.ProviderPin.State != "OK" {
		return verdict(d, "REFUSED", "STONES_PROVIDER_PIN_INVALID", "provider custody or digest differs", switchSetupUnavailable)
	}

	if Resolve(in).State == "ON" {
		d = verdict(d, "ON", "", "", "")
	} else {
		d = verdict(d, "DRAINING", "", "", "")
	}
	d.Allowed, d.Path = true, "stones"
	return d
}

// AdmitFinish admits only the exact, verified open decision. The caller
// presents the original immutable profile, not the current profile pointer.
// A finish-only decision must never be used to start a fresh transaction.
func AdmitFinish(ctx context.Context, req Request, read RouteReader) (Decision, Held, error) {
	if req.Operation != "finish" && req.Operation != "withdraw" {
		return Decision{}, nil, refused("STONES_FINISH_PHASE", "missing finish operation", "withdraw before HOLD or finish after HOLD")
	}
	return machineFiles().admit(ctx, req, read)
}

func claimMismatch() error {
	return refused("STONES_DECISION_BINDING_MISMATCH", "open decision differs from the requested claim", "use the exact recorded decision")
}

func unknownClaim() error {
	return refused("STONES_DECISION_UNKNOWN", "open decision is absent or unreadable", "verify the recorded decision before resuming")
}

func checkClaimRequest(req Request) error {
	c := req.Claim
	if !matchingClaim(req, c) {
		return claimMismatch()
	}
	before := c.Phase == "CLAIMED" || c.Phase == "PREPARED"
	if before && req.Operation != "" && req.Operation != "withdraw" || !before && req.Operation != "finish" {
		return refused("STONES_FINISH_PHASE", "operation differs from the recorded phase", "withdraw before HOLD or finish after HOLD")
	}
	return nil
}

func matchingClaim(req Request, c DecisionFacts) bool {
	for _, id := range []string{c.ClaimID, c.NodeID} {
		if len(id) > 256 || !utf8.ValidString(id) || strings.ContainsAny(id, "\x00\r\n\t") {
			return false
		}
	}
	return validDecisionFacts(c) && c.LineID == req.Line && c.Binding.SettingsSHA256 == req.Profile.configuration.Digest() &&
		(req.Route == RouteContent && c.Role == "holder" || req.Route == RouteReplica && c.Role == "confirmer")
}

func (r Request) replicaRead() bool {
	return r.Route == RouteReplica && r.Effect == EffectRead && r.Replica == (ReplicaIntent{})
}

func (r Request) catchUp() bool {
	return r.Route == RouteReplica && r.Effect == EffectProtectedMove && r.Replica != (ReplicaIntent{}) && r.Claim == (DecisionFacts{})
}

func checkReplicaIntent(req Request) error {
	i := req.Replica
	if i == (ReplicaIntent{}) {
		return nil
	}
	if req.Route != RouteReplica || req.Effect != EffectProtectedMove || i.Line != req.Line ||
		!state.Hex(i.Old, 40) || !state.Hex(i.Next, 40) || i.Old == i.Next || i.Old == ZeroSHA256[:40] || i.Next == ZeroSHA256[:40] ||
		!state.Hex(i.TargetSHA256, 64) || i.TargetSHA256 == ZeroSHA256 || !state.Hex(i.HeadSHA256, 64) || i.HeadSHA256 == ZeroSHA256 ||
		i.NodeID == "" || len(i.NodeID) > 256 || !utf8.ValidString(i.NodeID) || strings.ContainsAny(i.NodeID, "\x00\r\n\t") {
		return claimMismatch()
	}
	if req.catchUp() {
		return nil
	}
	c := req.Claim
	if req.Operation != "finish" || c.Phase != "HOLD" || c.Role != "confirmer" || c.NodeID != i.NodeID ||
		c.LineID != i.Line || c.HoldRecordSHA256 != i.TargetSHA256 || i.TargetSHA256 != i.HeadSHA256 {
		return claimMismatch()
	}
	return nil
}

// Both the independent verifier and the root-pinned file must agree on the
// entire claim (including fence, phase, node, role and all three evidence
// digests). ResolveFinish alone deliberately checks a smaller pure projection.
func checkVerifiedClaim(decisions []DecisionFacts, req Request) error {
	if duplicateDecisionLine(decisions) {
		return unknownClaim()
	}
	for _, d := range decisions {
		if d.LineID == req.Line {
			if req.Claim == (DecisionFacts{}) {
				return refused("STONES_DRAINING", "line already has an open decision", "finish or withdraw the visible decision")
			}
			if d != req.Claim {
				return claimMismatch()
			}
			return nil
		}
	}
	if req.Claim != (DecisionFacts{}) {
		return unknownClaim()
	}
	return nil
}

func resolveRecorded(in Inputs, req Request) (Decision, error) {
	if err := checkVerifiedClaim(in.Decisions, req); err != nil {
		return Decision{}, err
	}
	c := req.Claim
	d := ResolveFinish(in, FinishRequest{Profile: req.Profile, Route: req.Route, LineID: req.Line, ClaimID: c.ClaimID,
		NodeID: c.NodeID, Op: req.Operation, Binding: c.Binding})
	if d.Code != "" {
		return Decision{}, refused(d.Code, d.Reason, d.Fix)
	}
	if !d.Allowed || d.Path != "stones" || d.Provider != "nats" || d.Bind != c.Binding {
		return Decision{}, claimMismatch()
	}
	return d, nil
}

// Fault is local diagnostic metadata. It is never part of the durable file.
type openDecisionRecord struct {
	Schema              string  `json:"schema"`
	LineID              string  `json:"line_id"`
	ClaimID             string  `json:"claim_id"`
	Fence               uint64  `json:"fence"`
	Phase               string  `json:"phase"`
	Role                string  `json:"role"`
	NodeID              string  `json:"node_id"`
	HoldRecordSHA256    string  `json:"hold_record_sha256"`
	PlanSHA256          string  `json:"plan_sha256"`
	QualificationSHA256 string  `json:"qualification_sha256"`
	ResumableByOther    bool    `json:"resumable_by_other"`
	Binding             Binding `json:"binding"`
}

func decisionRecord(d DecisionFacts) ([]byte, error) {
	return state.Encode(openDecisionRecord{"kukunochi.stones-open-decision.v1", d.LineID, d.ClaimID, d.Fence, d.Phase, d.Role, d.NodeID,
		d.HoldRecordSHA256, d.PlanSHA256, d.QualificationSHA256, d.ResumableByOther, d.Binding})
}

// ReadDecision reads the current line projection under the admitted row's
// private directory. A nil result with nil error means absence. This proves
// local custody only. The RouteReader must independently authenticate it.
func ReadDecision(row Project, line string) (result *DecisionFacts, err error) {
	if !validLineID(line) || row.State != "admitted" || row.OwnerUID != uint32(os.Geteuid()) {
		return nil, unknownClaim()
	}
	dir, e := openPhysicalDirectory(row.StateDir)
	if e != nil {
		return nil, unknownClaim()
	}
	defer func() {
		err = errors.Join(err, dir.Close())
		if err != nil {
			result = nil
		}
	}()
	base, e := dir.Stat()
	if e != nil || !privateStateDir(base, row.OwnerUID) {
		return nil, unknownClaim()
	}
	fd, e := sysport.Openat(int(dir.Fd()), "decisions", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if errors.Is(e, os.ErrNotExist) {
		if named, err := os.Lstat(row.StateDir); err != nil || !sameSnapshot(base, named) {
			return nil, unknownClaim()
		}
		return nil, nil
	}
	if e != nil {
		return nil, unknownClaim()
	}
	decisions := os.NewFile(uintptr(fd), "decisions")
	defer func() { err = errors.Join(err, decisions.Close()) }()
	info, e := decisions.Stat()
	if e != nil || !privateStateDir(info, row.OwnerUID) {
		return nil, unknownClaim()
	}
	raw, readErr := ReadOwned(decisions, line+".json", MaxLockBytes, row.OwnerUID)
	parent, parentErr := os.Lstat(row.StateDir)
	named, nameErr := namedStat(dir, "decisions")
	if parentErr != nil || nameErr != nil || !sameSnapshot(base, parent) || !sameSnapshot(info, named) {
		return nil, unknownClaim()
	}
	if errors.Is(readErr, os.ErrNotExist) {
		return nil, nil
	}
	var record openDecisionRecord
	if readErr != nil || state.Decode(raw, &record) != nil || record.LineID != line {
		return nil, unknownClaim()
	}
	d := DecisionFacts{LineID: line, ClaimID: record.ClaimID, Fence: record.Fence, Phase: record.Phase, Role: record.Role, NodeID: record.NodeID,
		HoldRecordSHA256: record.HoldRecordSHA256, PlanSHA256: record.PlanSHA256, QualificationSHA256: record.QualificationSHA256,
		ResumableByOther: record.ResumableByOther, Binding: record.Binding}
	expected, e := decisionRecord(d)
	if !validDecisionFacts(d) || e != nil || !bytes.Equal(expected, raw) {
		return nil, unknownClaim()
	}
	return &d, nil
}

func checkPhysicalClaim(row Project, req Request) error {
	current, err := ReadDecision(row, req.Line)
	if err != nil {
		return err
	}
	if current == nil {
		if req.Claim != (DecisionFacts{}) {
			return unknownClaim()
		}
		return nil
	}
	if req.Claim == (DecisionFacts{}) {
		return refused("STONES_DRAINING", "line already has an open decision", "finish or withdraw the visible decision")
	}
	if *current != req.Claim {
		return claimMismatch()
	}
	return nil
}

func privateStateDir(info os.FileInfo, uid uint32) bool {
	s, ok := info.Sys().(*syscall.Stat_t)
	return info.IsDir() && ok && s.Uid == uid && s.Mode&07777 == 0700
}

// Transition publishes a verified local open-decision projection. Nil next
// retires the projection only after the authenticated terminal evidence is
// durable. No provider call, authority signature or peer wait belongs here.
func Transition(ctx context.Context, req Request, read RouteReader, next *DecisionFacts) error {
	return machineFiles().transition(ctx, req, read, next)
}

func checkTransition(req Request, next *DecisionFacts) error {
	if req.Effect != EffectProtectedMove || req.Replica != (ReplicaIntent{}) {
		return claimMismatch()
	}
	before := req.Claim
	if next == nil {
		if req.Operation == "withdraw" && (before.Phase == "CLAIMED" || before.Phase == "PREPARED") ||
			req.Operation == "finish" && before.Phase == "RELEASING" {
			return nil
		}
		return claimMismatch()
	}
	if req.Operation == "withdraw" || !matchingClaim(req, *next) {
		return claimMismatch()
	}
	if before == *next || before == (DecisionFacts{}) && next.Phase == "CLAIMED" {
		return nil
	}
	switch before.Phase {
	case "CLAIMED":
		before.Phase = "PREPARED"
	case "PREPARED":
		before.Phase, before.HoldRecordSHA256 = "HOLD", next.HoldRecordSHA256
	case "HOLD":
		before.Phase = "APPLIED"
	case "APPLIED":
		before.Phase = "RELEASING"
	default:
		return claimMismatch()
	}
	if before != *next {
		return claimMismatch()
	}
	return nil
}

type transitionEvidence struct {
	Schema             string         `json:"schema"`
	RepositoryIdentity string         `json:"repository_identity_sha256"`
	Route              string         `json:"route"`
	Previous           DecisionFacts  `json:"previous"`
	Next               *DecisionFacts `json:"next"`
	Evidence           []byte         `json:"evidence"`
}

// Key the immutable record by the phase being left. In particular PREPARED
// cannot be both withdrawn and advanced to HOLD, even across a crash between
// publishing the evidence and replacing the open projection.
func historyName(d DecisionFacts, phase string) string {
	return state.Digest([]byte(d.LineID+"\x00"+d.ClaimID)) + "-" + phase + ".json"
}

func verifiedEdge(ctx context.Context, req Request, next *DecisionFacts, facts RouteFacts) ([]byte, error) {
	if facts.VerifyTransition == nil || facts.Decisions == nil {
		return nil, unknownClaim()
	}
	var proposed *DecisionFacts
	if next != nil {
		copy := *next
		proposed = &copy
	}
	evidence, err := facts.VerifyTransition(ctx, req, proposed)
	if err != nil || len(evidence) == 0 || len(evidence) > MaxLockBytes || proposed != nil && *proposed != *next ||
		next != nil && next.Phase == "HOLD" && state.Digest(evidence) != next.HoldRecordSHA256 {
		return nil, errors.Join(claimMismatch(), err)
	}
	return bytes.Clone(evidence), nil
}

func (r routeFiles) transition(ctx context.Context, req Request, read RouteReader, next *DecisionFacts) (err error) {
	return r.transitionBound(ctx, req, read, next, "", false)
}

// ConfirmRelease binds terminal custody to the digest of the exact RELEASE
// returned to the land caller. When the open decision was already retired,
// only replay of the immutable transition may satisfy this operation.
func ConfirmRelease(ctx context.Context, req Request, read RouteReader, digest string, replayOnly bool) error {
	if !state.Hex(digest, 64) || req.Operation != "finish" || req.Claim.Phase != "RELEASING" {
		return claimMismatch()
	}
	return machineFiles().transitionBound(ctx, req, read, nil, digest, replayOnly)
}

func (r routeFiles) transitionBound(ctx context.Context, req Request, read RouteReader, next *DecisionFacts, releaseSHA string, replayOnly bool) (err error) {
	if next != nil {
		copy := *next
		next = &copy
	}
	if err := checkTransition(req, next); err != nil {
		return err
	}
	l, err := r.openRoute(ctx, req, read)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, l.Release()) }()

	recordHold := next != nil && next.Phase == "HOLD" && req.Claim.Phase == "PREPARED"
	input, err := l.route.physical(ctx, l, req.Operation == "" && !recordHold)
	if err != nil {
		return err
	}
	row := *input.Row
	if next != nil && req.Claim == *next {
		_, err = l.route.evaluate(ctx, l)
		return err
	}
	after := req
	after.Claim = DecisionFacts{}
	if next != nil {
		after.Claim = *next
	}
	replay := checkPhysicalClaim(row, after) == nil
	if replayOnly && !replay {
		return claimMismatch()
	}
	if !replay {
		if err := checkPhysicalClaim(row, req); err != nil {
			return err
		}
	}
	facts, err := read(ctx, req, row)
	if err != nil {
		return err
	}
	if replay {
		if err := checkVerifiedClaim(facts.Decisions, after); err != nil {
			return err
		}
	} else if err := checkVerifiedClaim(facts.Decisions, req); err != nil {
		return err
	}
	evidence, err := verifiedEdge(ctx, req, next, facts)
	if err != nil {
		return err
	}
	if releaseSHA != "" && state.Digest(evidence) != releaseSHA {
		return claimMismatch()
	}
	claim, phase := req.Claim, req.Claim.Phase
	if claim == (DecisionFacts{}) {
		claim, phase = *next, "OPEN"
	}
	name := historyName(claim, phase)
	raw, err := state.Encode(transitionEvidence{"kukunochi.stones-decision-transition.v1", row.RepositoryIdentitySHA256, req.Route, req.Claim, next, evidence})
	if err != nil {
		return err
	}
	historyPath := filepath.Join(row.StateDir, "decision-history")
	if replay {

		history, err := state.OpenExistingWriter(historyPath, []string{row.RepositoryRoot})
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, history.Close()) }()
		if err := history.ConfirmDurable(name, raw); err != nil {
			return err
		}
		dir, err := openPhysicalDirectory(filepath.Join(row.StateDir, "decisions"))
		if err != nil {
			return err
		}
		return errors.Join(dir.Sync(), dir.Close(), checkPhysicalClaim(row, after), ctx.Err())
	}
	l.route.read = func(ctx context.Context, q Request, current Project) (RouteFacts, error) {
		if current != row || q != req {
			return RouteFacts{}, claimMismatch()
		}
		fresh, err := read(ctx, q, current)
		if err != nil {
			return RouteFacts{}, err
		}
		confirmed, err := verifiedEdge(ctx, q, next, fresh)
		if err != nil || !bytes.Equal(confirmed, evidence) {
			return RouteFacts{}, errors.Join(claimMismatch(), err)
		}
		return fresh, nil
	}
	recheck := func() error {
		if recordHold {
			fresh, err := l.route.read(ctx, req, row)
			if err != nil {
				return err
			}
			if err := checkVerifiedClaim(fresh.Decisions, req); err != nil {
				return err
			}
			current, err := l.route.physical(ctx, l, false)
			if err != nil {
				return err
			}
			if current.LockSHA256 != input.LockSHA256 || *current.Row != row || current.Lock.ProviderTool == nil ||
				r.providerPin(ctx, *current.Lock.ProviderTool).State != "OK" || ctx.Err() != nil {
				return claimMismatch()
			}
			return checkPhysicalClaim(row, req)
		}
		d, err := l.route.evaluate(ctx, l)
		if err != nil {
			return err
		}
		if d.Bind != claim.Binding || d.Machine == nil || d.Machine.Generation != input.Lock.Generation {
			return claimMismatch()
		}
		for _, project := range d.Machine.Projects {
			if project == row {
				return nil
			}
		}
		return claimMismatch()
	}
	if err := recheck(); err != nil {
		return err
	}
	forbidden := []string{row.RepositoryRoot}
	history, err := state.OpenWriter(historyPath, forbidden)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, history.Close()) }()
	if next != nil {

		if _, e := history.Read(historyName(*next, next.Phase), 1); !errors.Is(e, os.ErrNotExist) {
			return claimMismatch()
		}
	}
	if err := history.PublishContent(name, raw); err != nil {
		return err
	}
	return publishDecision(row, req, after, func() error {
		if err := recheck(); err != nil {
			return err
		}
		return errors.Join(history.ConfirmDurable(name, raw), ctx.Err())
	})
}

func publishDecision(row Project, before, after Request, recheck func() error) (err error) {
	path := filepath.Join(row.StateDir, "decisions")
	open, err := state.OpenWriter(path, []string{row.RepositoryRoot})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, open.Close()) }()
	name := before.Line + ".json"
	var raw []byte
	if after.Claim != (DecisionFacts{}) {
		raw, err = decisionRecord(after.Claim)
		if err != nil || len(raw) > MaxLockBytes {
			return claimMismatch()
		}
	}
	if before.Claim == (DecisionFacts{}) {
		if err := recheck(); err != nil {
			return err
		}
		if err := open.Publish(name, raw); err != nil {
			return err
		}
		return checkPhysicalClaim(row, after)
	}

	dir, err := openPhysicalDirectory(path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	tmp := "projection-" + state.Digest(raw)
	if raw != nil {
		if err := open.PublishContent(tmp, raw); err != nil {
			return err
		}
	}
	if err := recheck(); err != nil {
		return err
	}
	if err := open.Recheck(); err != nil {
		return err
	}
	held, e := dir.Stat()
	named, ne := os.Lstat(path)
	if e != nil || ne != nil || !os.SameFile(held, named) || !privateStateDir(held, row.OwnerUID) {
		return unknownClaim()
	}
	if raw != nil {
		staged, e := ReadOwned(dir, tmp, MaxLockBytes, row.OwnerUID)
		if e != nil || !bytes.Equal(staged, raw) {
			return claimMismatch()
		}
		err = sysport.Renameat(int(dir.Fd()), tmp, int(dir.Fd()), name)
	} else {
		err = sysport.Unlinkat(int(dir.Fd()), name)
	}
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), open.Recheck(), checkPhysicalClaim(row, after))
}
