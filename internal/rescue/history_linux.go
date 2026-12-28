package rescue

import (
	"bytes"
	"errors"
	"os"
	"time"

	"github.com/prismyard/kukunochi/internal/state"
)

// These records are private audit evidence only. They are not receipts and
// have no meaning to settlement or normal landing. One pair per pin and verb.
// An intent is never permission to replay, even after a crash before mutation.
type RecoveryIntent struct {
	Schema           string           `json:"schema"`
	Pin              string           `json:"pin"`
	Generation       string           `json:"generation_sha256"`
	At               int64            `json:"at"`
	Action           string           `json:"action"`
	Grant            *RepairGrant     `json:"grant,omitempty"`
	GrantSHA256      string           `json:"grant_sha256,omitempty"`
	ProjectionSHA256 string           `json:"projection_sha256,omitempty"`
	Proof            *VisibilityProof `json:"proof,omitempty"`
	Leaf             string           `json:"leaf,omitempty"`
	Export           string           `json:"export,omitempty"`
}

type RecoveryOutcome struct {
	Schema         string           `json:"schema"`
	Pin            string           `json:"pin"`
	IntentSHA256   string           `json:"intent_sha256"`
	At             int64            `json:"at"`
	Action         string           `json:"action"`
	CardSHA256     string           `json:"card_sha256,omitempty"`
	CreationSHA256 string           `json:"creation_sha256,omitempty"`
	Proof          *VisibilityProof `json:"proof,omitempty"`
}
type History struct {
	Intent  RecoveryIntent
	Outcome *RecoveryOutcome
}

func generationID(c Context) string {
	wire, _ := state.Encode([]string{c.View.RepoID, c.View.Generation})
	return state.Digest(wire)
}
func (i RecoveryIntent) valid(verb, pin, generation string) bool {
	if i.Pin != pin || !validPin(pin) || i.Generation != generation || !validPin(generation) || i.At <= 0 {
		return false
	}
	if verb == "open-leaf" {
		return i.Schema == "kuku.rescue-release-intent.v1" && i.Action == "open-leaf" && i.Grant == nil && i.Proof == nil &&
			i.ProjectionSHA256 == "" && i.GrantSHA256 == "" && leafNameOK(i.Leaf) && exportNameOK(i.Export)
	}
	if verb != "repair" || i.Schema != "kuku.rescue-repair-intent.v1" || i.Leaf != "" || i.Export != "" ||
		(i.Action != "restore-committed-file" && i.Action != "remove-untracked-file") || i.Grant == nil || !i.Grant.valid() || i.Proof == nil {
		return false
	}
	raw, e := state.Encode(i.Grant)
	return e == nil && state.Digest(raw) == i.GrantSHA256 && i.Grant.Capture == pin && i.Grant.From <= i.At && i.Grant.Until > i.At &&
		i.Proof.Route == i.Grant.Route && validPin(i.Proof.Digest) && validPin(i.ProjectionSHA256)
}
func (o RecoveryOutcome) valid(i RecoveryIntent, digest string) bool {
	if o.Pin != i.Pin || o.IntentSHA256 != digest || o.At < i.At || o.Action != i.Action {
		return false
	}
	if i.Action == "open-leaf" {
		return o.Schema == "kuku.rescue-release.v1" && validPin(o.CardSHA256) && validPin(o.CreationSHA256) && o.Proof == nil
	}
	return o.Schema == "kuku.rescue-repair-outcome.v1" && o.At < i.Grant.Until && o.CardSHA256 == "" && o.CreationSHA256 == "" &&
		o.Proof != nil && *o.Proof == *i.Proof
}

type audit struct {
	store                 *state.Store
	verb, pin, generation string
}

func (a audit) name(outcome bool) string {
	if outcome {
		return a.verb + "-" + a.pin + ".outcome.json"
	}
	return a.verb + "-" + a.pin + ".intent.json"
}

// load differentiates no evidence, an intent without a proven outcome, and a
// linked closed pair. A dangling outcome or any decode error always refuses.
func (a audit) load() (*History, error) {
	in, ie := a.store.Read(a.name(false), 32768)
	out, oe := a.store.Read(a.name(true), 32768)
	if errors.Is(ie, os.ErrNotExist) && errors.Is(oe, os.ErrNotExist) {
		return nil, nil
	}
	var h History
	if ie != nil || !canonical(in, &h.Intent) || !h.Intent.valid(a.verb, a.pin, a.generation) {
		return nil, errRecovery
	}
	if errors.Is(oe, os.ErrNotExist) {
		return &h, nil
	}
	var o RecoveryOutcome
	if oe != nil || !canonical(out, &o) || !o.valid(h.Intent, state.Digest(in)) {
		return nil, errRecovery
	}
	h.Outcome = &o
	return &h, nil
}

// ReadHistory is for a private caller with an already admitted profile.
// It cannot grant repair. No record is interpreted as evidence of completion
// without a matching canonical outcome, even if the checkout looks pristine.
func ReadHistory(c Context, pin, verb string) (*History, error) {
	if !validPin(pin) || (verb != "open-leaf" && verb != "repair") {
		return nil, errRecovery
	}
	dir, info, e := c.store(false)
	if e != nil {
		return nil, errRecovery
	}
	s, e := state.OpenExistingWriter(dir, nil)
	if e != nil {
		return nil, errRecovery
	}
	h, e := (audit{s, verb, pin, generationID(c)}).load()
	_, after, re := c.store(false)
	if s.Close() != nil || e != nil || re != nil || !os.SameFile(info, after) {
		return nil, errRecovery
	}
	return h, nil
}
func (a audit) publish(outcome bool, record any) error {
	raw, e := state.Encode(record)
	name := a.name(outcome)
	if e != nil || len(raw) > 32768 || a.store.Publish(name, raw) != nil || a.store.ConfirmDurable(name, raw) != nil {
		return errRecovery
	}
	b, e := a.store.Read(name, 32768)
	if e != nil || !bytes.Equal(raw, b) {
		return errRecovery
	}
	return nil
}
func (a audit) check(i RecoveryIntent) bool {
	h, e := a.load()
	if e != nil || h == nil || h.Outcome != nil {
		return false
	}
	left, _ := state.Encode(i)
	right, _ := state.Encode(h.Intent)
	return bytes.Equal(left, right)
}
func (a audit) finish(i RecoveryIntent, leaf RegisteredLeaf) error {
	if !a.check(i) {
		return errRecovery
	}
	raw, _ := state.Encode(i)
	digest := state.Digest(raw)
	o := RecoveryOutcome{Schema: "kuku.rescue-repair-outcome.v1", Pin: i.Pin, At: time.Now().Unix(), Action: i.Action, IntentSHA256: digest, Proof: i.Proof}
	if i.Action == "open-leaf" {
		o.Schema = "kuku.rescue-release.v1"
		o.CardSHA256 = leaf.CardSHA256
		o.CreationSHA256 = leaf.CreationSHA256
	}
	if !o.valid(i, digest) || a.publish(true, o) != nil {
		return errRecovery
	}
	h, e := a.load()
	if e != nil || h == nil || h.Outcome == nil || h.Outcome.IntentSHA256 != digest {
		return errRecovery
	}
	return nil
}
