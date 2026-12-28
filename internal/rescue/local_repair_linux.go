package rescue

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/rawtree"
	"github.com/prismyard/kukunochi/internal/rescue/capture"
	"github.com/prismyard/kukunochi/internal/room"
	"github.com/prismyard/kukunochi/internal/state"
)

// Only a pre-existing signer agreed by the committed primary AND the local
// operator may delegate a repair. No option, current directory, environment
// variable, grant field or working file can choose the owner key.
type repairOwner struct {
	Schema    string `json:"schema"`
	Owner     string `json:"owner"`
	PublicKey string `json:"public_key"`
}

type repairPermission struct {
	Schema         string    `json:"schema"`
	OwnerSHA256    string    `json:"owner_sha256"`
	GrantSHA256    string    `json:"grant_sha256"`
	Allow          []TaskPin `json:"allow" nullable:"true"`
	ObserverSHA256 string    `json:"observer_sha256"`
}

type signedPermission struct {
	Permission repairPermission `json:"permission"`
	Signature  string           `json:"signature"`
}

// An issuer signs the exact canonical permission with LF. Its digest of
// grant.json commits to one capture, operator, owner, lifetime and projection.
// The signed policy also pins the exact observer or complete exception list.
func (a signedPermission) verify(ownerRaw, grantRaw []byte, uid int, custody string, now int64) (RepairGrant, VisibilityPolicy, error) {
	var owner repairOwner
	var g RepairGrant
	p := a.Permission
	fail := func() (RepairGrant, VisibilityPolicy, error) { return RepairGrant{}, VisibilityPolicy{}, errRecovery }
	if !canonical(ownerRaw, &owner) || owner.Schema != "kuku.rescue-owner.v1" || !label.MatchString(owner.Owner) ||
		!state.Hex(owner.PublicKey, ed25519.PublicKeySize*2) || !canonical(grantRaw, &g) || !g.valid() ||
		g.Owner != owner.Owner || uid < 0 || g.UID != uid || g.Principal != "uid-"+strconv.Itoa(uid) ||
		now < g.From || now >= g.Until || g.CustodySHA256 != custody || p.Schema != "kuku.rescue-permission.v1" ||
		p.OwnerSHA256 != state.Digest(ownerRaw) || p.GrantSHA256 != state.Digest(grantRaw) ||
		!state.Hex(a.Signature, ed25519.SignatureSize*2) {
		return fail()
	}
	raw, e := state.Encode(p)
	key, ke := hex.DecodeString(owner.PublicKey)
	sig, se := hex.DecodeString(a.Signature)
	if e != nil || ke != nil || se != nil || !ed25519.Verify(ed25519.PublicKey(key), raw, sig) {
		return fail()
	}
	var policy VisibilityPolicy
	switch g.Route {
	case "same-uid":
		if p.Allow != nil || p.ObserverSHA256 != "" {
			return fail()
		}
	case "same-uid-allowlist":
		if len(p.Allow) == 0 || len(p.Allow) > maxIsolatedTasks || p.ObserverSHA256 != "" {
			return fail()
		}
		policy.Allow = p.Allow
	case "all-users":
		if p.Allow != nil || !validPin(p.ObserverSHA256) {
			return fail()
		}
		policy.AllUsers = &room.ProcessProfile{Executable: rescueObserverPrefix + p.ObserverSHA256, SHA256: p.ObserverSHA256, StableDir: "/etc/kukunochi/room-process", Environment: []string{}}
	default:
		return fail()
	}
	return g, policy, nil
}

func repairHome() (string, error) {
	if os.Geteuid() != os.Getuid() || os.Getegid() != os.Getgid() {
		return "", errRecovery
	}
	id := strconv.Itoa(os.Geteuid())
	account, e := user.LookupId(id)
	if e != nil || account == nil || account.Uid != id || !visibilityPath(account.HomeDir) {
		return "", errRecovery
	}
	return account.HomeDir, nil
}

func repairTrust(ctx context.Context, c Context, home string) (*state.Store, []byte, error) {
	if !eligible(c) || !visibilityPath(home) || ctx == nil || ctx.Err() != nil {
		return nil, nil, errRecovery
	}
	v := c.View
	owner, e := rawtree.RescueExpected(ctx, v.GitDir, v.Base, v.ExpectedTree, ".kuku/rescue-owner.json")
	if e != nil || owner.Absent || owner.Executable || len(owner.Data) > 4096 {
		return nil, nil, errRecovery
	}
	dir := filepath.Join(home, ".local", "state", "kukunochi", "repair")
	s, e := state.OpenExistingWriter(dir, []string{v.Checkout, v.GitDir, c.Receipts, c.Boughs, c.Workspaces, c.Install, c.Plans, c.State})
	if e != nil {
		return nil, nil, errRecovery
	}
	var o repairOwner
	pinned, e := s.Read("owner-"+state.Digest(owner.Data)+".json", 4096)
	if e != nil || !bytes.Equal(owner.Data, pinned) || !canonical(pinned, &o) || o.Schema != "kuku.rescue-owner.v1" ||
		!label.MatchString(o.Owner) || !state.Hex(o.PublicKey, ed25519.PublicKeySize*2) || ctx.Err() != nil {
		s.Close()
		return nil, nil, errRecovery
	}
	return s, pinned, nil
}

// Account policy is scoped by the live projection. Both stores must already
// exist. All callers re-open them, including after the census and at placement.
// Removing the trust row or permission withdraws consent on the next read.
func localPermission(ctx context.Context, c Context, home, custody string) (auth RepairAuthority, err error) {
	if !validPin(custody) {
		return RepairAuthority{}, errRecovery
	}
	root, owner, e := repairTrust(ctx, c, home)
	if e != nil {
		return RepairAuthority{}, errRecovery
	}
	defer func() {
		if root.Close() != nil {
			auth, err = RepairAuthority{}, errRecovery
		}
	}()
	dir := filepath.Join(root.Path(), custody)
	s, e := state.OpenExistingWriter(dir, nil)
	if e != nil {
		return RepairAuthority{}, errRecovery
	}
	defer func() {
		if s.Close() != nil {
			auth, err = RepairAuthority{}, errRecovery
		}
	}()
	grant, ge := s.Read("grant.json", 8192)
	signed, se := s.Read("permission.json", 128<<10)
	var a signedPermission
	if ge != nil || se != nil || !canonical(signed, &a) {
		return RepairAuthority{}, errRecovery
	}
	g, policy, e := a.verify(owner, grant, os.Geteuid(), custody, time.Now().Unix())
	if e != nil {
		return RepairAuthority{}, errRecovery
	}
	again, ge := s.Read("grant.json", 8192)
	sig, se := s.Read("permission.json", 128<<10)
	key, ke := root.Read("owner-"+state.Digest(owner)+".json", 4096)
	if ge != nil || se != nil || ke != nil || !bytes.Equal(grant, again) || !bytes.Equal(signed, sig) || !bytes.Equal(owner, key) ||
		s.Recheck() != nil || root.Recheck() != nil || ctx.Err() != nil {
		return RepairAuthority{}, errRecovery
	}
	return RepairAuthority{Grant: state.Reference{Path: filepath.Join(dir, "grant.json"), SHA256: a.Permission.GrantSHA256},
		Principal: g.Principal, Owner: g.Owner, Visibility: policy}, nil
}

func outsideRepairWorkspace(cwd, checkout string) bool {
	physical, err := filepath.EvalSymlinks(cwd)
	if err != nil || !filepath.IsAbs(physical) || physical == checkout || strings.HasPrefix(physical, checkout+"/") {
		return false
	}
	_, workspace, err := kukulocal.CallerDirectory(physical, checkout)
	return err == nil && workspace == ""
}

func (l *localLease) repairProjection(ctx context.Context) (Context, RepairProjection, error) {
	var zero RepairProjection
	if ctx == nil || ctx.Err() != nil || l == nil || l.b == nil || l.s == nil || !l.held.BoundTo(l.s) || l.held.Recheck() != nil {
		return Context{}, zero, errRecovery
	}
	c, e := l.Read(ctx)
	cwd, ce := os.Getwd()
	if e != nil || ce != nil || !outsideRepairWorkspace(cwd, c.View.Checkout) {
		return Context{}, zero, errRecovery
	}
	p, e := ProjectLocalJJ(ctx, c, l.b, l.held)
	if e != nil || p.Protected || p.Backend != "jj" || !validPin(p.CustodySHA256) {
		return Context{}, zero, errRecovery
	}
	return c, p, nil
}

func (l *localLease) RepairBinding(ctx context.Context) (RepairAuthority, error) {
	c, p, e := l.repairProjection(ctx)
	if e != nil {
		return RepairAuthority{}, errRecovery
	}
	home, e := repairHome()
	if e != nil {
		return RepairAuthority{}, errRecovery
	}
	a, e := localPermission(ctx, c, home, p.CustodySHA256)
	if e != nil {
		return RepairAuthority{}, errRecovery
	}
	again, e := l.Read(ctx)
	if e != nil || again != c || l.held.Recheck() != nil || ctx.Err() != nil {
		return RepairAuthority{}, errRecovery
	}
	a.Generation, a.Projection = l.held, p
	return a, nil
}

// A request exposes the custody digest to the operator alone. It creates no
// intent, grant or record and carries no authority, even if repeated.
func (s *recoverySession) request(ctx context.Context) (string, int) {
	const no = "RESCUE_REQUEST_REFUSED"
	l, ok := s.held.(*localLease)
	if !ok {
		return no, 1
	}
	plan, e := capture.PlanOnePath(ctx, s.dir, s.r.pin, s.want, s.options(), "")
	if e != nil {
		return no, 1
	}
	c, p, e := l.repairProjection(ctx)
	if e != nil || c != s.c {
		return no, 1
	}
	home, e := repairHome()
	if e != nil {
		return no, 1
	}
	root, _, e := repairTrust(ctx, c, home)
	if e != nil || root.Close() != nil || !s.admitted(ctx, c) || plan.Recheck(ctx) != nil || l.held.Recheck() != nil || ctx.Err() != nil {
		return no, 1
	}
	return "RESCUE_REPAIR_REQUEST " + p.CustodySHA256, 0
}
