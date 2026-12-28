package boughpublic

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
)

// Per-call admission limits for the pure gates. Wall encoding and tree-delta
// completeness are independent of these limits.
const (
	scopeInputCountLimit  = 16 << 10
	scopeSinglePathLimit  = 4 << 10
	primaryPathBytesLimit = 4 << 20
	scopeWorkLimit        = 32 << 20
)

type scopeBudget struct{ pathBytes, work int }

func (b *scopeBudget) takePath(p string) error {
	if len(p) > scopeSinglePathLimit || len(p) > b.pathBytes {
		return &Fault{"BOUND_EXCEEDED", "scope gate path bytes"}
	}
	b.pathBytes -= len(p)
	return nil
}

// The pure gates use only a complete capture. I also checks in-flight deltas and
// switch decisions while holding repository mutation serialization.
func CheckCreate(s Snapshot, name string, scope []string) error {
	if !s.valid {
		return errors.New("incomplete Bough snapshot")
	}
	if len(s.live) >= MaxLive {
		return &Fault{"BOUND_EXCEEDED", "no free nonterminal formation slot"}
	}
	if len(scope) > scopeInputCountLimit {
		return &Fault{"BOUND_EXCEEDED", "create scope prefix count"}
	}
	budget := scopeBudget{pathBytes: WallLimit, work: scopeWorkLimit}
	for _, p := range scope {
		if err := budget.takePath(p); err != nil {
			return err
		}
	}
	if len(name) > 64 || !nameRE.MatchString(name) || name == s.genesis.Primary || !validScope(scope) {
		return errors.New("invalid name or scope")
	}
	for i := range s.live {
		if s.live[i].Formation.Name == name {
			return errors.New("nonterminal name is already reserved")
		}
	}
	for _, p := range scope {
		if err := budget.checkPath(s.live, p, true); err != nil {
			return err
		}
	}
	return nil
}

func CheckPrimary(s Snapshot, delta []Change) error {
	if !s.valid || delta == nil {
		return errors.New("missing complete scope or delta observation")
	}
	if len(delta) > scopeInputCountLimit || len(s.live) > MaxLive {
		return &Fault{"BOUND_EXCEEDED", "primary scope check input count"}
	}
	budget := scopeBudget{pathBytes: primaryPathBytesLimit, work: scopeWorkLimit}
	for _, c := range delta {
		if err := budget.takePath(c.Path); err != nil {
			return err
		}
	}
	for _, c := range delta {
		if !knownType(c.BeforeType) || !knownType(c.AfterType) || strings.ContainsRune(c.Path, 0) {
			return errors.New("invalid tree change")
		}
		preservesDirectory := c.AfterType == "tree" && (c.BeforeType == "absent" || c.BeforeType == "tree")
		if err := budget.checkPath(s.live, c.Path, !preservesDirectory); err != nil {
			return err
		}
	}
	return nil
}

func (b *scopeBudget) checkPath(live []Live, path string, checkDescendants bool) error {
	end := 0
	for part := range strings.SplitSeq(path, "/") {
		if part == "" || part == "." || part == ".." {
			return errors.New("invalid repository path")
		}
		end += len(part)

		if err := b.search(live, path, path[:end], false); err != nil {
			return err
		}
		end++
	}
	if checkDescendants && len(live) > 0 {
		return b.search(live, path, path+"/", true)
	}
	return nil
}

// Each formation already has a byte-sorted scope. For descendants, comparing
// at most len(key) bytes makes every match for the slash-terminated prefix
// equal. Both exact and prefix searches therefore use the same binary search.
func (b *scopeBudget) search(live []Live, path, key string, descendants bool) error {
	for i := range live {
		scope := live[i].Formation.Scope
		b.work -= 32
		if b.work < 0 {
			return &Fault{"BOUND_EXCEEDED", "scope comparison budget"}
		}
		lo, hi := 0, len(scope)
		for lo < hi {
			mid := lo + (hi-lo)/2
			p := scope[mid]
			length := min(len(key), len(p))
			b.work -= 32 + length
			if b.work < 0 {
				return &Fault{"BOUND_EXCEEDED", "scope comparison budget"}
			}
			if descendants {
				p = p[:length]
			}
			switch strings.Compare(p, key) {
			case -1:
				lo = mid + 1
			case 1:
				hi = mid
			default:
				return fmt.Errorf("path %q interferes with Bough %q", path, live[i].Formation.Name)
			}
		}
	}
	return nil
}

func knownType(t string) bool {
	switch t {
	case "absent", "tree", "file", "executable", "symlink", "gitlink":
		return true
	}
	return false
}
func validProofKind(k string) bool {
	switch k {
	case "native", "qualification", "custody", "adoption", "retirement", "apply", "release", "drain":
		return true
	}
	return false
}
func networkProof(k string) bool {
	switch k {
	case "adoption", "retirement", "apply", "release", "drain":
		return true
	}
	return false
}
func validSpan(s Span, max uint64) bool {
	return s.Length > 0 && s.Length <= max && s.Offset >= 8 && s.Offset <= math.MaxInt64-s.Length && isHex(s.SHA256, 64)
}
func validateEvent(e Event) error {
	if e.Schema != schema("event") || !validateKey(e.Bough) || !isHex(e.Base, 40) || e.Head != "" && !isHex(e.Head, 40) || !isHex(e.IntentSHA256, 64) || e.PreviousEvent != "" && !isHex(e.PreviousEvent, 64) || e.Proofs == nil {
		return errors.New("invalid event binding")
	}
	switch e.Phase {
	case "reserved", "initiated", "applied", "complete", "primary_initiated", "primary_proven", "epoch_closed", "successor_initiated", "successor_proven", "custody_proven", "retired", "create_cancelled", "hold", "leave_pending", "line_draining":
	default:
		return errors.New("unknown lifecycle phase")
	}
	prev := ""
	for _, p := range e.Proofs {
		if !validProofKind(p.Kind) || p.Kind <= prev || !validSpan(p.Span, RecordLimit) {
			return errors.New("invalid event proof handle")
		}
		prev = p.Kind
	}
	return nil
}
func findLive(s Snapshot, key Generation) (int, error) {
	if !s.valid || len(s.index.Live) != len(s.live) || !validateKey(key) {
		return 0, errors.New("invalid generation selection")
	}
	n, ok := slices.BinarySearchFunc(s.live, key.BoughID, func(v Live, id string) int { return strings.Compare(v.Key.BoughID, id) })
	if !ok || s.live[n].Key != key {
		return 0, errors.New("formation is absent or identity collides")
	}
	return n, nil
}
func makeReservation(i Intent, g Genesis, prior *Live, previousSHA string) (Event, error) {
	if err := validateIntent(i); err != nil {
		return Event{}, err
	}
	if i.ProjectID != g.ProjectID {
		return Event{}, errors.New("request belongs to another project")
	}
	e := Event{Bough: i.Bough, Epoch: i.Epoch, Phase: "reserved", PreviousEvent: i.PreviousEvent, Proofs: []Proof{}, Schema: schema("event")}
	if prior == nil {
		if i.Kind != "create" {
			return Event{}, errors.New("absent formation")
		}
		e.Base = i.ExpectedMain
	} else {
		if i.Kind == "create" || prior.Event.Phase != "complete" || prior.Key != i.Bough || i.Epoch != prior.Event.Epoch || i.PreviousEvent != previousSHA || i.ExpectedBough != prior.Event.Head {
			return Event{}, errors.New("stale generation, epoch, head or incomplete operation")
		}
		e.Base, e.Head = prior.Event.Base, prior.Event.Head
	}
	return e, nil
}
func requiresProof(proofs []Attachment, kind string) bool {
	for _, p := range proofs {
		if p.Kind == kind {
			return true
		}
	}
	return false
}

func validateEventForIntent(i Intent, e Event) error {
	if err := validateIntent(i); err != nil {
		return err
	}
	if err := validateEvent(e); err != nil {
		return err
	}
	raw, err := encode(i)
	if err != nil || digest(raw) != e.IntentSHA256 || e.Bough != i.Bough {
		return errors.New("event belongs to another intent")
	}
	if e.Phase == "reserved" && e.PreviousEvent != i.PreviousEvent || e.Phase != "reserved" && e.PreviousEvent == "" {
		return errors.New("invalid event predecessor")
	}
	if err := validatePhaseProofs(i, e); err != nil {
		return err
	}
	if e.Epoch != i.Epoch {
		if i.Kind != "fold" || i.Epoch == math.MaxUint64 || e.Epoch != i.Epoch+1 || !(e.Phase == "successor_proven" || e.Phase == "complete" || e.Phase == "hold") || e.Base != i.Candidate || e.Head != i.Candidate {
			return errors.New("invalid successor epoch")
		}
	}
	switch i.Kind {
	case "create", "land":
		if e.Epoch != i.Epoch || i.Kind == "create" && e.Base != i.ExpectedMain {
			return errors.New("invalid creation base or epoch")
		}
		switch e.Phase {
		case "create_cancelled":
			if i.Kind == "create" && e.Head == "" && e.Epoch == 0 && len(e.Proofs) == 1 && e.Proofs[0].Kind == "native" {
				return nil
			}
		case "reserved", "initiated":
			if e.Head == i.ExpectedBough {
				return nil
			}
		case "applied", "complete":
			if e.Head == i.Candidate {
				return nil
			}
		case "hold":
			if e.Head == i.ExpectedBough || e.Head == i.Candidate {
				return nil
			}
		}
	case "fold":
		switch e.Phase {
		case "reserved", "primary_initiated", "primary_proven", "epoch_closed", "successor_initiated":
			if e.Head == i.ExpectedBough && e.Epoch == i.Epoch {
				return nil
			}
		case "successor_proven", "complete":
			if e.Base == i.Candidate && e.Head == i.Candidate && (e.Epoch != i.Epoch || e.Phase == "complete" && i.ExpectedBough == i.ExpectedMain && i.ExpectedMain == i.Candidate) {
				return nil
			}
		case "hold":
			if e.Epoch == i.Epoch && e.Head == i.ExpectedBough || e.Epoch != i.Epoch && e.Head == i.Candidate {
				return nil
			}
		}
	case "retire":
		switch e.Phase {
		case "reserved", "custody_proven", "initiated":
			if e.Head == i.ExpectedBough {
				return nil
			}
		case "applied", "leave_pending", "line_draining", "retired":
			if e.Head == "" {
				return nil
			}
		case "hold":
			if e.Head == "" || e.Head == i.ExpectedBough {
				return nil
			}
		}
	}
	return errors.New("event phase or endpoints disagree with its intent")
}

func hasProof(e Event, kind string) bool {
	return slices.ContainsFunc(e.Proofs, func(p Proof) bool { return p.Kind == kind })
}

func validatePhaseProofs(i Intent, e Event) error {
	var kinds []string
	switch e.Phase {
	case "reserved":
		if len(e.Proofs) != 0 {
			return errors.New("reservation carries unexpected phase proof")
		}
	case "primary_initiated":
		kinds = []string{"qualification"}
	case "initiated":
		if i.Kind == "land" {
			kinds = []string{"qualification"}
		}
	case "applied", "primary_proven", "successor_proven":
		kinds = []string{"native"}
	case "custody_proven":
		kinds = []string{"custody", "native"}
	case "leave_pending", "line_draining":
		kinds = []string{"retirement"}
	}
	for _, kind := range kinds {
		if !hasProof(e, kind) {
			return fmt.Errorf("missing %s evidence for %s", kind, e.Phase)
		}
	}
	return nil
}

// validateUpdate checks immutable endpoints and the phase predecessor. For a
// diagnostic hold, origin is the last substantive phase of the same intent.
func validateUpdate(v Live, origin string, u PhaseUpdate) error {
	if len(u.Proofs) > 8 {
		return errors.New("too many proof kinds")
	}
	last := ""
	for _, p := range u.Proofs {
		if !validProofKind(p.Kind) || p.Kind <= last || len(p.Bytes) == 0 || len(p.Bytes) > RecordLimit {
			return errors.New("invalid, unsorted or duplicate phase proof")
		}
		last = p.Kind
	}
	epoch, base, head := v.Event.Epoch, v.Event.Base, v.Event.Head
	i := v.Intent
	allowed := false
	var required []string
	switch u.Phase {
	case "create_cancelled":
		allowed = i.Kind == "create" && i.Epoch == 0 && origin == "reserved" && head == "" && len(u.Proofs) == 1
		required = []string{"native"}
	case "hold":
		allowed = v.Event.Phase != "hold" && v.Event.Phase != "complete"
	case "initiated":
		allowed = i.Kind == "retire" && origin == "custody_proven" || (i.Kind == "create" || i.Kind == "land") && origin == "reserved"
		if i.Kind == "land" {
			required = []string{"qualification"}
		}
	case "applied":
		allowed = origin == "initiated" && i.Kind != "fold"
		required = []string{"native"}
		if i.Kind == "retire" {
			head = ""
		} else {
			head = i.Candidate
		}
	case "complete":
		allowed = (i.Kind == "create" || i.Kind == "land") && origin == "applied" || i.Kind == "fold" && origin == "successor_proven"
		if i.Kind == "fold" && origin == "reserved" && i.ExpectedMain == head && base == head && i.Candidate == head {
			allowed = true
			required = []string{"native", "qualification"}
		}
	case "primary_initiated":
		allowed = i.Kind == "fold" && origin == "reserved"
		required = []string{"qualification"}
	case "primary_proven":
		allowed = i.Kind == "fold" && (origin == "primary_initiated" || origin == "reserved" && i.Candidate == i.ExpectedMain)
		required = []string{"native"}
		if origin == "reserved" {
			required = append(required, "qualification")
		}
	case "epoch_closed":
		allowed = i.Kind == "fold" && origin == "primary_proven"
	case "successor_initiated":
		allowed = i.Kind == "fold" && origin == "epoch_closed"
	case "successor_proven":
		allowed = i.Kind == "fold" && origin == "successor_initiated" && epoch < math.MaxUint64
		epoch++
		base, head = i.Candidate, i.Candidate
		required = []string{"native"}
	case "custody_proven":
		allowed = i.Kind == "retire" && origin == "reserved"
		required = []string{"custody", "native"}
	case "leave_pending":
		allowed = i.Kind == "retire" && origin == "applied"
		required = []string{"retirement"}
	case "line_draining":
		allowed = i.Kind == "retire" && origin == "leave_pending"
		required = []string{"retirement"}

		if i.Kind == "retire" && v.Event.Phase == "line_draining" && origin == "line_draining" {
			allowed = len(u.Proofs) > 0
			required = nil
			for _, p := range u.Proofs {
				if (p.Kind != "apply" && p.Kind != "release" && p.Kind != "drain") || hasProof(v.Event, p.Kind) {
					return errors.New("drain update must add a previously missing closure proof")
				}
			}
		}
	case "retired":
		allowed = i.Kind == "retire" && (origin == "applied" || origin == "line_draining")
	}
	if !allowed || epoch != u.Epoch || base != u.Base || head != u.Head {
		return fmt.Errorf("invalid %s transition from %s to %s or changed endpoints", i.Kind, origin, u.Phase)
	}
	for _, kind := range required {
		if !requiresProof(u.Proofs, kind) {
			return fmt.Errorf("missing %s evidence for %s", kind, u.Phase)
		}
	}
	return nil
}
