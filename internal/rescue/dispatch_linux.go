package rescue

import (
	"bytes"
	"context"
	"os"
	"time"

	"github.com/prismyard/kukunochi/internal/rawtree"
	"github.com/prismyard/kukunochi/internal/rescue/capture"
	"github.com/prismyard/kukunochi/internal/rescue/decision"
	"github.com/prismyard/kukunochi/internal/state"
)

const recheckCode = "RESCUE_RECHECK_REQUIRED"

type recoverySession struct {
	held    Lease
	c       Context
	r       recoveryRequest
	store   *state.Store
	dir     string
	info    os.FileInfo
	want    capture.Binding
	pending bool
}

func dispatchRecovery(ctx context.Context, acquire Acquire, r recoveryRequest, observe func(VisibilityPolicy, context.Context, string) (VisibilityProof, error)) (code string, rc int) {
	if ctx == nil || ctx.Err() != nil || acquire == nil || observe == nil {
		return "RESCUE_CONTEXT_UNAVAILABLE", 1
	}
	h, e := acquire(ctx)
	if e != nil || h == nil {
		return "RESCUE_CONTEXT_UNAVAILABLE", 1
	}
	defer func() {
		if h.Close() != nil {
			code, rc = recheckCode, 1
		}
	}()
	c, e := h.Read(ctx)
	if e != nil || !eligible(c) || ctx.Err() != nil {
		return "RESCUE_CONTEXT_UNAVAILABLE", 1
	}
	dir, info, e := c.store(false)
	if e != nil {
		return "RESCUE_STORE_REFUSED", 1
	}
	s, e := state.OpenExistingWriter(dir, nil)
	if e != nil {
		return "RESCUE_STORE_REFUSED", 1
	}
	session := recoverySession{held: h, c: c, r: r, store: s, dir: dir, info: info}
	defer func() {
		if s.Close() != nil || session.pending {
			code, rc = recheckCode, 1
		}
	}()
	seen, verified := "", ""
	for _, verb := range []string{"open-leaf", "repair"} {
		item, err := session.audit(verb).load()
		if err != nil || item != nil && item.Outcome == nil {
			return recheckCode, 1
		}
		if item != nil {
			if verb == r.verb || verb == "repair" && r.verb == "request" {
				return "RESCUE_ALREADY_RECORDED", 1
			}
			if verb == "repair" {
				verified = "REPAIRED"
			} else {
				seen = "LEAF_OPENED"
			}
		}
	}
	if r.verb == "history" {
		again, e := h.Read(ctx)
		if e != nil || again != c || ctx.Err() != nil || s.Recheck() != nil {
			return recheckCode, 1
		}
		switch {
		case seen != "" && verified != "":
			return "RESCUE_HISTORY_BOTH", 0
		case seen != "":
			return "RESCUE_HISTORY_LEAF", 0
		case verified != "":
			return "RESCUE_HISTORY_REPAIR", 0
		default:
			return "RESCUE_HISTORY_EMPTY", 0
		}
	}
	session.want, e = capture.SavedBinding(dir, r.pin)
	if e != nil || !session.admitted(ctx, c) {
		return "RESCUE_HELD", 1
	}
	if r.verb == "open-leaf" {
		if session.openLeaf(ctx) != nil {
			return "RESCUE_LEAF_REFUSED", 1
		}
		return "RESCUE_LEAF_OPENED", 0
	}
	if r.verb == "request" {
		return session.request(ctx)
	}
	if r.verb != "repair" || session.repair(ctx, observe) != nil {
		return "RESCUE_REPAIR_REFUSED", 1
	}
	return "RESCUE_REPAIRED", 0
}
func (s *recoverySession) audit(verb string) audit {
	return audit{s.store, verb, s.r.pin, generationID(s.c)}
}
func (s *recoverySession) admitted(ctx context.Context, expected Context) bool {
	if ctx.Err() != nil || s.store.Recheck() != nil {
		return false
	}
	c, e := s.held.Read(ctx)
	if e != nil || c != expected {
		return false
	}
	binding, e := decision.Resolve(ctx, c.View, s.want.Path)
	if s.r.verb == "open-leaf" {
		binding.Operation = s.want.Operation
	}
	if e != nil || binding != s.want || rawtree.RescueIncluded(ctx, c.View.GitDir, binding.Base, binding.ExpectedTree, binding.Path) != nil {
		return false
	}
	a, e := s.held.Admission(ctx, s.want)
	if e != nil || !a.CanCapture() {
		return false
	}
	dir, info, e := c.store(false)
	if e != nil || dir != s.dir || !os.SameFile(s.info, info) {
		return false
	}
	_, _, e = capture.Verify(dir, s.r.pin, s.want)
	return e == nil && ctx.Err() == nil && s.store.Recheck() == nil
}
func (s *recoverySession) options() rawtree.Options {
	v := s.c.View
	return rawtree.Options{GitDir: v.GitDir, Commit: v.Base, Workspace: v.Checkout, ExcludeRoots: []string{".jj", ".git"}, AllowTrackedIgnoreExtras: true, Workers: 1}
}
func (s *recoverySession) begin(ctx context.Context, i RecoveryIntent) error {
	a := s.audit(s.r.verb)
	h, e := a.load()
	if h != nil || e != nil || !i.valid(a.verb, a.pin, a.generation) || ctx.Err() != nil {
		return errRecovery
	}
	s.pending = true
	if a.publish(false, i) != nil || !a.check(i) {
		return errRecovery
	}
	return nil
}

func (s *recoverySession) repair(ctx context.Context, observe observation) error {
	h, ok := s.held.(RepairLease)
	if !ok {
		return errRecovery
	}
	plan, e := capture.PlanOnePath(ctx, s.dir, s.r.pin, s.want, s.options(), "")
	if e != nil {
		return errRecovery
	}
	edge, err := observeAuthority(ctx, h, s.c, s.r.pin, s.r.grant, observe)
	if err != nil || !s.admitted(ctx, s.c) || plan.Recheck(ctx) != nil {
		return errRecovery
	}
	wire, _ := state.Encode(struct {
		Projection  RepairProjection
		IndexSHA256 string
	}{edge.projection, edge.index})
	i := RecoveryIntent{Schema: "kuku.rescue-repair-intent.v1", Pin: s.r.pin, Generation: generationID(s.c),
		At: time.Now().Unix(), Action: "restore-committed-file", Grant: &edge.grant, GrantSHA256: edge.reference.SHA256, ProjectionSHA256: state.Digest(wire), Proof: &edge.visibility}
	if s.want.ExpectedAbsent {
		i.Action = "remove-untracked-file"
	}
	if s.begin(ctx, i) != nil {
		return errRecovery
	}
	a := s.audit("repair")
	guard := func() error {
		if !s.admitted(ctx, s.c) || !a.check(i) {
			return errRecovery
		}
		fresh, e := observeAuthority(ctx, h, s.c, s.r.pin, s.r.grant, observe)
		if e != nil || fresh != edge || ctx.Err() != nil || !a.check(i) || !s.admitted(ctx, s.c) || edge.lock.Recheck() != nil || time.Now().Unix() >= i.Grant.Until {
			return errRecovery
		}
		return nil
	}
	if plan.Apply(ctx, guard) != nil || plan.Confirm(ctx) != nil || guard() != nil || plan.Confirm(ctx) != nil || edge.lock.Recheck() != nil || a.finish(i, RegisteredLeaf{}) != nil {
		return errRecovery
	}
	s.pending = false
	return nil
}

func (s *recoverySession) openLeaf(ctx context.Context) error {
	h, ok := s.held.(LeafLease)
	if !ok {
		return errRecovery
	}
	rec, data, e := capture.Verify(s.dir, s.r.pin, s.want)
	if e != nil || validateLeafPayload(ctx, rec, data) != nil {
		return errRecovery
	}
	verify := func() bool { return capture.VerifyExport(s.dir, s.r.pin, s.want, s.r.export) == nil }
	v := s.c.View
	target, e := rawtree.RescueExpected(ctx, v.GitDir, v.Base, v.ExpectedTree, s.want.Path)
	if e != nil || target.Absent != s.want.ExpectedAbsent || !target.Absent && target.Executable == (rec.Mode&0100 != 0) && bytes.Equal(data, target.Data) {
		return errRecovery
	}
	if !verify() {
		return errRecovery
	}
	i := RecoveryIntent{Schema: "kuku.rescue-release-intent.v1", Pin: s.r.pin, Generation: generationID(s.c),
		Action: "open-leaf", Leaf: s.r.leaf, Export: s.r.export}
	leaf, e := registerLeaf(ctx, h, s.c, s.r.leaf, rec, data, func() error {
		if !s.admitted(ctx, s.c) || !verify() {
			return errRecovery
		}
		i.At = time.Now().Unix()
		return s.begin(ctx, i)
	})
	if e != nil || !s.pending {
		return errRecovery
	}
	plan, e := capture.PlanOnePath(ctx, s.dir, s.r.pin, s.want, s.options(), leaf.Root)
	if e != nil || !plan.BoundTo(leaf.RootInfo()) {
		return errRecovery
	}
	after := s.c
	after.View.Operation = leaf.Operation
	a := s.audit("open-leaf")
	guard := func() error {
		if !s.admitted(ctx, after) || !a.check(i) || !verify() || leaf.Recheck(ctx) != nil || ctx.Err() != nil {
			return errRecovery
		}
		return nil
	}
	if plan.Apply(ctx, guard) != nil || plan.Confirm(ctx) != nil || guard() != nil || plan.Confirm(ctx) != nil || leaf.proof.lease.Recheck() != nil || a.finish(i, leaf) != nil {
		return errRecovery
	}
	s.pending = false
	return nil
}
