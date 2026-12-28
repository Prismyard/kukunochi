package rescue

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"time"

	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
)

// RepairLease is an optional authority on the original nonblocking acquisition.
// RepairBinding must reauthenticate the operator, independent human delegation,
// live projection, profile and (when required) intact write seal on EVERY call.
// A user-provided grant path, self-asserted principal, or boolean acknowledgement
// cannot implement this interface. The supplied reference is the trusted pin;
// the command line can only confirm it.
type RepairLease interface {
	Lease
	RepairBinding(context.Context) (RepairAuthority, error)
}

type RepairAuthority struct {
	Generation       *receipt.GenerationLease
	Grant            state.Reference
	Principal, Owner string
	Projection       RepairProjection
	Visibility       VisibilityPolicy
}

// The adapter must establish the unique current default, absence of conflicts,
// settled local and physical aliases, no unfinished operation, full scope and
// unchanged workspace metadata without snapshotting. CustodySHA256 binds those
// observations and the selected profile. Protected profiles additionally bind
// their verified seal and require the all-users route. For Git-only clients
// compare the checkout, its original bare authority and the physical head.
type RepairProjection struct {
	Backend, Operation, Primary, Physical, Default, Tree, CustodySHA256 string
	Protected                                                           bool
	SealSHA256                                                          string
}

// RepairGrant is externally provisioned, not issued by rescue. Its independent
// opaque capture pin binds the entire saved selection, including raw path,
// generation, operation and expected absence. The human owner may act directly
// or nominate one authenticated principal. No secret or payload goes here.
type RepairGrant struct {
	Schema        string `json:"schema"`
	Capture       string `json:"capture"`
	Principal     string `json:"principal"`
	Owner         string `json:"owner"`
	UID           int    `json:"uid"`
	Reason        string `json:"reason"`
	Route         string `json:"route"`
	CustodySHA256 string `json:"custody_sha256"`
	From          int64  `json:"from"`
	Until         int64  `json:"until"`
}

var label = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@+=-]{0,95}$`)
var errRecovery = errors.New("recovery evidence unavailable")

func canonical(raw []byte, v any) bool {
	if state.Decode(raw, v) != nil {
		return false
	}
	b, e := state.Encode(v)
	return e == nil && bytes.Equal(raw, b)
}

func routeOK(r string) bool {
	return r == "same-uid" || r == "same-uid-allowlist" || r == "all-users"
}
func (g RepairGrant) valid() bool {
	return g.Schema == "kuku.rescue-repair-grant.v1" && validPin(g.Capture) && label.MatchString(g.Principal) &&
		label.MatchString(g.Owner) && g.UID >= 0 && label.MatchString(g.Reason) && routeOK(g.Route) && validPin(g.CustodySHA256) &&
		g.From > 0 && g.Until > g.From
}

type observation func(VisibilityPolicy, context.Context, string) (VisibilityProof, error)
type authorityEdge struct {
	lock       receipt.GenerationLease
	grant      RepairGrant
	reference  state.Reference
	projection RepairProjection
	index      string
	visibility VisibilityProof
}

func observeAuthority(ctx context.Context, h RepairLease, c Context, pin, confirm string, observe observation) (authorityEdge, error) {
	var zero authorityEdge
	a, e := h.RepairBinding(ctx)
	if e != nil || ctx.Err() != nil || !a.Generation.BoundToRoot(c.Receipts) || a.Generation.Recheck() != nil ||
		!validPin(confirm) || a.Grant.SHA256 != confirm || !filepath.IsAbs(a.Grant.Path) || filepath.Clean(a.Grant.Path) != a.Grant.Path ||
		overlaps(c.View.Checkout, a.Grant.Path) || overlaps(c.View.GitDir, a.Grant.Path) || overlaps(c.Workspaces, a.Grant.Path) || overlaps(c.Receipts, a.Grant.Path) ||
		overlaps(c.Boughs, a.Grant.Path) || overlaps(c.Plans, a.Grant.Path) || overlaps(filepath.Join(c.State, "rescue"), a.Grant.Path) || os.Getuid() != os.Geteuid() {
		return zero, errRecovery
	}
	var g RepairGrant
	raw, e := a.Grant.Read(8192)
	p := a.Projection
	v := c.View
	if e != nil || !canonical(raw, &g) || !g.valid() || g.Capture != pin || g.UID != os.Geteuid() || g.Principal != a.Principal ||
		g.Owner != a.Owner || p.CustodySHA256 != g.CustodySHA256 || p.Operation != v.Operation || p.Primary != v.Base || p.Physical != v.Base || p.Tree != v.ExpectedTree ||
		p.Protected && (!validPin(p.SealSHA256) || g.Route != "all-users") || !p.Protected && p.SealSHA256 != "" {
		return zero, errRecovery
	}
	var index string
	switch p.Backend {
	case "jj":
		if !state.Hex(p.Default, 40) || p.Default == v.Base || !state.Hex(v.Operation, 128) {
			return zero, errRecovery
		}
		db, e := gitobject.Open(v.GitDir)
		if e != nil {
			return zero, errRecovery
		}
		child, e := db.Commit(ctx, p.Default)
		if db.Close() != nil || e != nil || child.Tree != v.ExpectedTree || len(child.Parents) != 1 || child.Parents[0] != v.Base {
			return zero, errRecovery
		}
	case "git":
		if p.Default != v.Base {
			return zero, errRecovery
		}
		index, e = cleanIndex(ctx, c)
		if e != nil {
			return zero, errRecovery
		}
	default:
		return zero, errRecovery
	}

	vpol := a.Visibility
	vpol.Allow = slices.Clone(vpol.Allow)
	if vpol.AllUsers != nil {
		p := *vpol.AllUsers
		p.Environment = slices.Clone(p.Environment)
		vpol.AllUsers = &p
	}
	proof, e := observe(vpol, ctx, v.Checkout)
	if e != nil || ctx.Err() != nil {
		return zero, errRecovery
	}
	after, e := h.RepairBinding(ctx)
	if e != nil || after.Generation == nil || *after.Generation != *a.Generation || after.Projection != p ||
		after.Grant != a.Grant || after.Principal != g.Principal || after.Owner != g.Owner || !reflect.DeepEqual(after.Visibility, vpol) {
		return zero, errRecovery
	}
	nowRaw, e := a.Grant.Read(8192)
	if e != nil || !bytes.Equal(raw, nowRaw) {
		return zero, errRecovery
	}
	if p.Backend == "git" {
		again, err := cleanIndex(ctx, c)
		if err != nil || again != index {
			return zero, errRecovery
		}
	}
	now := time.Now().Unix()
	if !validPin(proof.Digest) || proof.Route != g.Route || now < g.From || now >= g.Until || ctx.Err() != nil || a.Generation.Recheck() != nil {
		return zero, errRecovery
	}
	return authorityEdge{*a.Generation, g, a.Grant, p, index, proof}, nil
}
