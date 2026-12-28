// Package journal retains the local serial train's queue and checks that
// no incomplete ticket blocks an ordinary operation under the same lease.
package journal

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/generationlock"
	"github.com/prismyard/kukunochi/internal/profile"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
)

const (
	ticketSchema      = "kuku.train-ticket.v1"
	queueSchema       = "kuku.train-queue.v1"
	composeSchema     = "kuku.train-compose.v1"
	planSchema        = "kuku.train-plan.v1"
	dispositionSchema = "kuku.train-disposition.v1"
	resolutionSchema  = "kuku.train-resolution.v1"
	exportSchema      = "kuku.train-export.v1"

	// Admission, composition, two plans, two dispositions and one resolution.
	// Reserve the whole suffix at admission. No automatic pruning or cycling.
	maxTickets       = 128
	maxTicketEntries = 7
	maxEntries       = maxTickets * maxTicketEntries
	maxEntryBytes    = 16 << 10
)

var (
	ErrTrainBusy     = errors.New("train pending or held; inspect the current ticket without replay")
	ErrTrainFull     = errors.New("train evidence store at capacity")
	ErrTrainConflict = errors.New("train request key already bound to different inputs")
	ErrTrainStale    = errors.New("train revision is stale or not owned by this invocation")
	ErrTrainEvidence = errors.New("invalid train evidence")
)

// Identity mirrors the admitted backend identity without importing a mover.
type Identity struct {
	Mode, Generation, Repository, Line, ReceiptRoot string
}

// Journal is evidence for one source-bound jj controller. Neither a queue
// position nor any exported bytes admit a move. The caller keeps the same
// generation lease through a Recheck, the separately admitted transaction
// and Finish, and serializes use of that lease.
type Journal struct {
	Root     string
	Identity Identity
}

// JournalRoot fixes one spelling per receipt lock. Creating a child under
// the receipt root itself would invalidate its Linux directory link count.
func JournalRoot(receiptRoot string) string {
	return filepath.Join(filepath.Dir(receiptRoot), "train-"+state.Digest([]byte(receiptRoot)))
}

type Ticket struct {
	Key         string   `json:"key"`
	Actor       string   `json:"actor"`
	Expected    string   `json:"expected"`
	Inputs      []string `json:"inputs"`
	CopyConsent string   `json:"copy_consent"`
}

// Consent binds the original base and the ordered original siblings. It is
// a request commitment, not a signature. Obtain it from explicit consent.
func Consent(expected, first, second string) string {
	return state.Digest([]byte("kuku.train-copy.v1\x00" + expected + "\x00" + first + "\x00" + second))
}

type Step struct {
	Original       string `json:"original"`
	Expected       string `json:"expected"`
	Candidate      string `json:"candidate"`
	Tree           string `json:"tree"`
	PhysicalSHA256 string `json:"physical_sha256,omitempty"`
	Predecessor    string `json:"predecessor_terminal_sha256"`
	Terminal       string `json:"terminal_sha256"`
	Outcome        string `json:"outcome"`
}

type Status struct {
	ID         string `json:"ticket_id"`
	Head       string `json:"head_sha256"`
	PlanHead   string `json:"plan_head_sha256"`
	State      string `json:"state"`
	Ticket     Ticket `json:"ticket"`
	Second     string `json:"second"`
	SecondTree string `json:"second_tree"`
	Steps      []Step `json:"steps"`
	// Only a newly published revision carries continuation. In particular
	// repeated Enqueue, Status and VerifyExport never resume a lost owner.
	ownedHead string
}

type journalBinding struct {
	Backend    string `json:"backend"`
	Generation string `json:"generation"`
	Repository string `json:"repository_sha256"`
	Line       string `json:"line"`
	Receipts   string `json:"receipt_root_sha256"`
}

type ticketRecord struct {
	Schema  string         `json:"schema"`
	Binding journalBinding `json:"binding"`
	Request Ticket         `json:"request"`
}

type composition struct {
	Schema    string `json:"schema"`
	Original  string `json:"original"`
	Expected  string `json:"expected"`
	Candidate string `json:"candidate"`
	Tree      string `json:"tree"`
	Consent   string `json:"copy_consent"`
}

type plannedStep struct {
	Schema         string      `json:"schema"`
	Position       int         `json:"position"`
	Predecessor    string      `json:"predecessor_terminal_sha256"`
	Compose        composition `json:"compose"`
	PhysicalSHA256 string      `json:"physical_sha256,omitempty"`
}

type disposition struct {
	Schema      string `json:"schema"`
	Position    int    `json:"position"`
	Predecessor string `json:"predecessor_terminal_sha256"`
	Outcome     string `json:"outcome"`
	Terminal    string `json:"terminal_sha256"`
}

// The immediately prior head is queue.previous_sha256. Keep the plan head
// separately because an intervening HOLD may have changed the queue head.
type resolution struct {
	Schema      string `json:"schema"`
	PriorState  string `json:"prior_state"`
	Position    int    `json:"position"`
	PlanHead    string `json:"plan_head_sha256"`
	Predecessor string `json:"predecessor_terminal_sha256"`
	Outcome     string `json:"outcome"`
	Terminal    string `json:"terminal_sha256"`
	StopSuffix  bool   `json:"stop_suffix"`
	Settlement  string `json:"settlement_sha256,omitempty"`
}

// Each queue append publishes the transition and all its inputs together.
// The first contains the ticket, a plan contains the composition. A final
// disposition can follow admission directly for a refusal before planning.
type queueEntry struct {
	Schema      string        `json:"schema"`
	Sequence    int           `json:"sequence"`
	Previous    string        `json:"previous_sha256"`
	ID          string        `json:"ticket_id"`
	Ticket      *ticketRecord `json:"ticket,omitempty"`
	Composition *composition  `json:"composition,omitempty"`
	Plan        *plannedStep  `json:"plan,omitempty"`
	Disposition *disposition  `json:"disposition,omitempty"`
	Resolution  *resolution   `json:"resolution,omitempty"`
}

type retainedEntry struct {
	Queue  queueEntry `json:"queue"`
	SHA256 string     `json:"sha256"`
}

type ticketExport struct {
	Schema  string          `json:"schema"`
	Entries []retainedEntry `json:"entries"`
}

func trainDigest(v any) string {
	raw, err := state.Encode(v)
	if err != nil {
		return ""
	}
	return state.Digest(raw)
}

func (j Journal) binding() journalBinding {
	id := j.Identity
	return journalBinding{id.Mode, id.Generation, state.Digest([]byte(id.Repository)), id.Line, state.Digest([]byte(id.ReceiptRoot))}
}

func validTicket(r ticketRecord) bool {
	b, t := r.Binding, r.Request
	_, lineErr := profile.ProtectedReference(b.Line)
	if r.Schema != ticketSchema || b.Backend != "jj" || lineErr != nil ||
		!state.Hex(b.Generation, 64) || !state.Hex(b.Repository, 64) || !state.Hex(b.Receipts, 64) ||
		len(t.Key) == 0 || len(t.Key) > 128 || len(t.Actor) == 0 || len(t.Actor) > 4096 ||
		!utf8.ValidString(t.Actor) || strings.IndexFunc(t.Actor, unicode.IsControl) >= 0 || strings.TrimSpace(t.Actor) != t.Actor ||
		!state.Hex(t.Expected, 40) || len(t.Inputs) < 1 || len(t.Inputs) > 2 {
		return false
	}
	for i, c := range t.Key {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || i > 0 && (c == '-' || c == '_' || c == '.')) {
			return false
		}
	}
	for i, id := range t.Inputs {
		if !state.Hex(id, 40) || id == t.Expected || i > 0 && id == t.Inputs[0] {
			return false
		}
	}
	return t.CopyConsent == "" || len(t.Inputs) == 2 && t.CopyConsent == Consent(t.Expected, t.Inputs[0], t.Inputs[1])
}

func (j Journal) validRoot() bool {
	id := j.Identity
	for _, p := range []string{id.Repository, id.ReceiptRoot} {
		if p == "/" || !filepath.IsAbs(p) || filepath.Clean(p) != p || !utf8.ValidString(p) || strings.ContainsAny(p, "\x00\r\n") {
			return false
		}
	}
	return id.Repository != id.ReceiptRoot && !profile.IsReservedRepository(id.Repository) && j.Root == JournalRoot(id.ReceiptRoot)
}

// TicketID is pure and available for reporting before the first append.
func (j Journal) TicketID(t Ticket) (string, error) {
	r := ticketRecord{ticketSchema, j.binding(), t}
	if !j.validRoot() || !validTicket(r) {
		return "", ErrTrainEvidence
	}
	return trainDigest(r), nil
}

func canonicalTrain(raw []byte, dst any) error {
	if err := state.Decode(raw, dst); err != nil {
		return errors.Join(ErrTrainEvidence, err)
	}
	wanted, err := state.Encode(dst)
	if err != nil || !bytes.Equal(raw, wanted) {
		return ErrTrainEvidence
	}
	return nil
}

// NextStep returns the one-based step currently queued, planned or held.
// A completed ticket has no further step, indicated by a zero position.
func (s Status) NextStep() (Step, int) {
	n := len(s.Steps)
	if s.State == "PLANNED" || s.State == "HOLD" {
		if n == 0 || n > len(s.Ticket.Inputs) {
			return Step{}, 0
		}
		return s.Steps[n-1], n
	}
	if s.State != "QUEUED" || n >= len(s.Ticket.Inputs) {
		return Step{}, 0
	}
	step := Step{Original: s.Ticket.Inputs[n], Expected: s.Ticket.Expected}
	if n > 0 {
		step.Expected, step.Predecessor = s.Steps[n-1].Candidate, s.Steps[n-1].Terminal
	}
	return step, n + 1
}

func (s Status) composePair(candidate, tree string) (*composition, error) {
	t := s.Ticket
	if s.State != "QUEUED" || len(t.Inputs) != 2 || len(s.Steps) != 0 || s.Second != "" ||
		!state.Hex(candidate, 40) || !state.Hex(tree, 40) || candidate == t.Expected || candidate == t.Inputs[0] ||
		(candidate != t.Inputs[1]) != (t.CopyConsent != "") {
		return nil, ErrTrainEvidence
	}
	return &composition{composeSchema, t.Inputs[1], t.Inputs[0], candidate, tree, t.CopyConsent}, nil
}

func (s Status) planning(candidate, tree, physical string) (*plannedStep, error) {
	if s.State != "QUEUED" || !state.Hex(candidate, 40) || !state.Hex(tree, 40) || physical != "" && !state.Hex(physical, 64) {
		return nil, ErrTrainEvidence
	}
	step, position := s.NextStep()
	if position == 0 {
		return nil, ErrTrainStale
	}
	var consent string
	if position == 2 {
		consent = s.Ticket.CopyConsent
		if candidate != s.Second || tree != s.SecondTree {
			return nil, ErrTrainEvidence
		}
	} else if candidate != step.Original || len(s.Ticket.Inputs) == 2 && s.Second == "" {
		return nil, ErrTrainEvidence
	}
	compose := composition{composeSchema, step.Original, step.Expected, candidate, tree, consent}
	return &plannedStep{planSchema, position, step.Predecessor, compose, physical}, nil
}

func (s Status) deciding(outcome, terminal string) (*disposition, error) {
	if s.State != "PLANNED" && s.State != "QUEUED" {
		return nil, ErrTrainStale
	}
	step, position := s.NextStep()
	if position == 0 {
		return nil, ErrTrainStale
	}
	if terminal != "" && (s.State != "PLANNED" || !state.Hex(terminal, 64) || terminal == step.Predecessor) {
		return nil, ErrTrainEvidence
	}
	switch outcome {
	case "LANDED":
		if terminal == "" {
			return nil, ErrTrainEvidence
		}
	case "RED", "REFUSED", "HOLD":
	default:
		return nil, ErrTrainEvidence
	}
	return &disposition{dispositionSchema, position, step.Predecessor, outcome, terminal}, nil
}

func (s Status) resolving(terminal, settlement string) (*resolution, error) {
	step, position := s.NextStep()
	if position == 0 {
		return nil, ErrTrainStale
	}
	if step.Terminal != "" && step.Terminal != terminal {
		return nil, ErrTrainEvidence
	}
	r := &resolution{
		Schema: resolutionSchema, PriorState: s.State, Position: position, PlanHead: s.PlanHead,
		Predecessor: step.Predecessor, Terminal: terminal, Outcome: "REFUSED",
		StopSuffix: position < len(s.Ticket.Inputs),
	}
	if terminal != "" {
		if !state.Hex(s.PlanHead, 64) || !state.Hex(step.Candidate, 40) || !state.Hex(step.Tree, 40) ||
			!state.Hex(terminal, 64) || terminal == step.Predecessor {
			return nil, ErrTrainEvidence
		}
		r.Outcome = "LANDED"
	}
	if settlement != "" {
		if !state.Hex(settlement, 64) || settlement == terminal || terminal == "" {
			return nil, ErrTrainEvidence
		}
		r.Settlement, r.Outcome = settlement, receipt.LocalReobserved
	}
	return r, nil
}

// A resolution closes the interrupted invocation. A proven first publication
// stands, but the second input will need a new request and fresh admission.
func (s Status) resolved(r resolution, head string) (Status, error) {
	expected, err := s.resolving(r.Terminal, r.Settlement)
	if err != nil || *expected != r {
		return Status{}, ErrTrainEvidence
	}
	step, position := s.NextStep()
	step.Outcome, step.Terminal = r.Outcome, r.Terminal
	s.Steps = append(s.Steps[:position-1], step)
	s.Head, s.PlanHead, s.State, s.ownedHead = head, "", r.Outcome, ""
	if r.StopSuffix && r.Terminal != "" {
		s.Steps = append(s.Steps, Step{
			Original: s.Ticket.Inputs[position], Expected: step.Candidate, Predecessor: r.Terminal, Outcome: "REFUSED",
		})
		s.State = "REFUSED"
	}
	return s, nil
}

// replay is the sole transition table for append, status and offline export.
func replay(s Status, e retainedEntry) (Status, error) {
	q := e.Queue
	if q.Schema != queueSchema || q.Sequence < 1 || q.Sequence > maxEntries ||
		(q.Sequence == 1 && q.Previous != "" || q.Sequence > 1 && !state.Hex(q.Previous, 64)) ||
		!state.Hex(q.ID, 64) || !state.Hex(e.SHA256, 64) || e.SHA256 != trainDigest(q) {
		return Status{}, ErrTrainEvidence
	}
	if s.ID == "" {
		if q.Ticket == nil || q.Composition != nil || q.Plan != nil || q.Disposition != nil || q.Resolution != nil || !validTicket(*q.Ticket) || q.ID != trainDigest(*q.Ticket) {
			return Status{}, ErrTrainEvidence
		}
		return Status{ID: q.ID, Head: e.SHA256, State: "QUEUED", Ticket: q.Ticket.Request, Steps: []Step{}}, nil
	}
	if q.ID != s.ID || q.Previous != s.Head || q.Ticket != nil {
		return Status{}, ErrTrainEvidence
	}
	if r := q.Resolution; r != nil {
		if q.Composition != nil || q.Plan != nil || q.Disposition != nil {
			return Status{}, ErrTrainEvidence
		}
		return s.resolved(*r, e.SHA256)
	}
	if s.State != "QUEUED" && s.State != "PLANNED" {
		return Status{}, ErrTrainEvidence
	}
	if c := q.Composition; c != nil {
		expected, err := s.composePair(c.Candidate, c.Tree)
		if q.Plan != nil || q.Disposition != nil || err != nil || *c != *expected {
			return Status{}, ErrTrainEvidence
		}
		s.Second, s.SecondTree, s.Head = c.Candidate, c.Tree, e.SHA256
		return s, nil
	}
	if (q.Plan == nil) == (q.Disposition == nil) {
		return Status{}, ErrTrainEvidence
	}
	step, position := s.NextStep()
	if p := q.Plan; p != nil {
		expected, err := s.planning(p.Compose.Candidate, p.Compose.Tree, p.PhysicalSHA256)
		if err != nil || *p != *expected {
			return Status{}, ErrTrainEvidence
		}
		step.Candidate, step.Tree = p.Compose.Candidate, p.Compose.Tree
		step.PhysicalSHA256 = p.PhysicalSHA256
		s.State, s.PlanHead = "PLANNED", e.SHA256
	} else {
		d := q.Disposition
		expected, err := s.deciding(d.Outcome, d.Terminal)
		if err != nil || *d != *expected {
			return Status{}, ErrTrainEvidence
		}
		step.Terminal, step.Outcome = d.Terminal, d.Outcome
		s.State = d.Outcome
		if d.Outcome != "HOLD" {
			s.PlanHead = ""
		}
		if d.Outcome == "LANDED" && position < len(s.Ticket.Inputs) {
			s.State = "QUEUED"
		}
	}
	s.Steps = append(s.Steps[:position-1], step)
	s.Head = e.SHA256
	return s, nil
}

type journalIndex struct {
	last    Status
	count   int
	tickets map[string]Status
	keys    map[string]string
	entries map[string][]retainedEntry
}

func (idx *journalIndex) accept(e retainedEntry, binding journalBinding) error {
	q, previous := e.Queue, idx.last
	if q.Sequence != idx.count+1 || q.Previous != previous.Head {
		return ErrTrainEvidence
	}
	if t := q.Ticket; t != nil {
		if t.Binding != binding || len(idx.keys) >= maxTickets || idx.keys[t.Request.Key] != "" {
			return ErrTrainEvidence
		}
		switch previous.State {
		case "", "LANDED", "RED", "REFUSED", receipt.LocalReobserved:
			previous = Status{}
		default:
			return ErrTrainBusy
		}
	}
	s, err := replay(previous, e)
	if err != nil {
		return err
	}
	idx.last, idx.count = s, q.Sequence
	idx.tickets[q.ID], idx.keys[s.Ticket.Key] = s, q.ID
	idx.entries[q.ID] = append(idx.entries[q.ID], e)
	return nil
}

func entryName(seq int) string { return fmt.Sprintf("queue-%06d.json", seq) }

// Read a bounded inventory through a physical root. Unknown files, gaps
// and interrupted publishers all hold. Readers never repair or create it.
func inventory(store *state.Store) (names []string, err error) {
	root, _, err := state.OpenReadRoot(store.Path())
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	names, err = dir.Readdirnames(maxEntries + 1)
	if err == io.EOF {
		err = nil
	}
	if err = errors.Join(err, dir.Close(), store.Recheck()); err != nil {
		return nil, err
	}
	if len(names) > maxEntries {
		return nil, ErrTrainEvidence
	}
	slices.Sort(names)
	for i, name := range names {
		if name != entryName(i+1) {
			return nil, ErrTrainEvidence
		}
	}
	return names, nil
}

func (j Journal) load(store *state.Store, durable bool) (*journalIndex, error) {
	binding := j.binding()
	return loadIndex(store, durable, j.Identity.ReceiptRoot, &binding)
}

// A receipt-only caller knows the exact receipt root via its lease, but
// does not select a project generation. Anchor to the first ticket's full
// binding and reject changes anywhere in the chain, even after completion.
func loadIndex(store *state.Store, durable bool, receiptRoot string, binding *journalBinding) (*journalIndex, error) {
	names, err := inventory(store)
	if err != nil {
		return nil, err
	}
	idx := &journalIndex{tickets: map[string]Status{}, keys: map[string]string{}, entries: map[string][]retainedEntry{}}
	records := make(map[string][]byte, len(names))
	for _, name := range names {
		raw, err := store.Read(name, maxEntryBytes)
		if err != nil {
			return nil, err
		}
		var e retainedEntry
		if err = canonicalTrain(raw, &e); err != nil {
			return nil, err
		}
		if binding == nil {
			if e.Queue.Ticket == nil || e.Queue.Ticket.Binding.Receipts != state.Digest([]byte(receiptRoot)) {
				return nil, ErrTrainEvidence
			}
			binding = &e.Queue.Ticket.Binding
		}
		if err = idx.accept(e, *binding); err != nil {
			return nil, err
		}
		records[name] = raw
	}
	if durable && len(records) > 0 {
		if err = store.ConfirmDurableRecords(records); err != nil {
			return nil, err
		}
	}
	after, err := inventory(store)
	if err != nil || !slices.Equal(after, names) {
		return nil, errors.Join(ErrTrainEvidence, err)
	}
	return idx, nil
}

func (j Journal) open(create bool) (*state.Store, error) {
	if !j.validRoot() {
		return nil, ErrTrainEvidence
	}
	parent, err := state.OpenExistingWriter(filepath.Dir(j.Root), nil)
	if err != nil {
		return nil, err
	}
	if err = parent.Close(); err != nil {
		return nil, err
	}
	protected := []string{j.Identity.Repository, j.Identity.ReceiptRoot}
	if create {
		return state.OpenWriter(j.Root, protected)
	}
	return state.OpenExistingWriter(j.Root, protected)
}

func (j Journal) checkLease(held *receipt.GenerationLease) error {
	return checkLease(held, j.Identity.ReceiptRoot)
}

func checkLease(held *receipt.GenerationLease, receiptRoot string) error {
	if !held.BoundToRoot(receiptRoot) {
		return receipt.ErrLockMissing
	}
	return held.Recheck()
}

// CheckClear fences ordinary writers and rescue against a train that has
// yet to close its final step. Hold the generation lease through the effect.
// Only initial absence of the exact sibling is clear. Once inventoried,
// nothing may disappear, change identity or escape strict chain validation.
func CheckClear(held *receipt.GenerationLease, receiptRoot string) (err error) {
	if err = checkLease(held, receiptRoot); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, checkLease(held, receiptRoot)) }()
	return checkInventory(receiptRoot)
}

// CheckPublication applies the same rule before reserving a public fold.
// Borrow its exclusive repository lock. Never acquire a second lock.
func CheckPublication(held *generationlock.Lease, receiptRoot string) error {
	if _, err := held.ExclusiveFile(receiptRoot); err != nil {
		return err
	}
	return errors.Join(checkInventory(receiptRoot), held.Recheck())
}

func checkInventory(receiptRoot string) (err error) {
	path := JournalRoot(receiptRoot)
	parent, _, err := state.OpenReadRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, parent.Close()) }()
	name := filepath.Base(path)
	before, err := parent.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {

		if _, again := parent.Lstat(name); !errors.Is(again, os.ErrNotExist) {
			return errors.Join(ErrTrainEvidence, again)
		}
		return nil
	}
	if err != nil || !before.IsDir() {
		return errors.Join(ErrTrainEvidence, err)
	}
	base, err := state.OpenExistingWriter(filepath.Dir(path), nil)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, base.Recheck(), base.Close()) }()
	store, err := state.OpenExistingWriter(path, []string{receiptRoot})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Recheck(), store.Close()) }()
	idx, err := loadIndex(store, true, receiptRoot, nil)
	if err != nil {
		return err
	}
	after, err := parent.Lstat(name)
	if err != nil || !os.SameFile(before, after) || idx.count == 0 {
		return errors.Join(ErrTrainEvidence, err)
	}
	switch idx.last.State {
	case "LANDED", "RED", "REFUSED", receipt.LocalReobserved:
		return nil
	case "QUEUED", "PLANNED", "HOLD":
		return ErrTrainBusy
	default:
		return ErrTrainEvidence
	}
}

// change serializes append by the existing generation lease and by the
// no-replace sequence filename. It never republishes even an equal row.
func (j Journal) change(held *receipt.GenerationLease, prior Status, q queueEntry) (result Status, fresh bool, err error) {
	if err = j.checkLease(held); err != nil {
		return Status{}, false, err
	}
	create := q.Ticket != nil
	store, err := j.open(create)
	if err != nil {
		return Status{}, false, err
	}
	defer func() {
		err = errors.Join(err, store.Close())
		if err != nil {
			result, fresh = Status{}, false
		}
	}()
	idx, err := j.load(store, true)
	if err != nil {
		return Status{}, false, err
	}
	if err = j.checkLease(held); err != nil {
		return Status{}, false, err
	}
	if create {
		if old := idx.keys[q.Ticket.Request.Key]; old != "" {
			if old != q.ID {
				return Status{}, false, ErrTrainConflict
			}
			return idx.tickets[old], false, nil
		}
		if len(idx.keys) >= maxTickets {
			return Status{}, false, ErrTrainFull
		}
	} else if q.Resolution != nil {
		if q.ID != idx.last.ID || prior.Head != idx.last.Head {
			return Status{}, false, ErrTrainStale
		}
		q.Resolution, err = idx.last.resolving(q.Resolution.Terminal, q.Resolution.Settlement)
		if err != nil {
			return Status{}, false, err
		}
	} else {
		if prior.ownedHead == "" || prior.ownedHead != idx.last.Head {
			return Status{}, false, ErrTrainStale
		}
		prior.ownedHead = ""
		if !reflect.DeepEqual(prior, idx.last) {
			return Status{}, false, ErrTrainStale
		}
		if q.Composition == nil && q.Plan == nil && q.Disposition == nil {
			return idx.last, false, nil
		}
	}
	q.Schema, q.Sequence, q.Previous = queueSchema, idx.count+1, idx.last.Head
	entry := retainedEntry{Queue: q, SHA256: trainDigest(q)}
	if err = idx.accept(entry, j.binding()); err != nil {
		return Status{}, false, err
	}
	raw, err := state.Encode(entry)
	if err != nil || len(raw) > maxEntryBytes {
		return Status{}, false, ErrTrainEvidence
	}
	name := entryName(q.Sequence)
	if err = j.checkLease(held); err != nil {
		return Status{}, false, err
	}
	if err = store.Publish(name, raw); err != nil {
		return Status{}, false, err
	}
	if err = store.ConfirmDurable(name, raw); err != nil {
		return Status{}, false, err
	}
	if err = j.checkLease(held); err != nil {
		return Status{}, false, err
	}
	result = idx.last
	if result.State == "QUEUED" || result.State == "PLANNED" {
		result.ownedHead = result.Head
	}
	return result, true, nil
}

func (j Journal) Enqueue(held *receipt.GenerationLease, t Ticket) (Status, bool, error) {
	t.Inputs = slices.Clone(t.Inputs)
	id, err := j.TicketID(t)
	if err != nil {
		return Status{}, false, err
	}
	return j.change(held, Status{}, queueEntry{ID: id, Ticket: &ticketRecord{ticketSchema, j.binding(), t}})
}

// Compose freezes the exact second candidate and tree before either step
// may run. The controller proves the actual parent and tree delta separately.
func (j Journal) Compose(held *receipt.GenerationLease, prior Status, second, tree string) (Status, error) {
	if prior.ownedHead == "" {
		return Status{}, ErrTrainStale
	}
	c, err := prior.composePair(second, tree)
	if err != nil {
		return Status{}, err
	}
	s, _, err := j.change(held, prior, queueEntry{ID: prior.ID, Composition: c})
	return s, err
}

// Plan retains a physical history digest when supplied. The old form
// without a digest stays readable. Callers requiring history must check
// that the planned step has a digest and verify it before any effect.
func (j Journal) Plan(held *receipt.GenerationLease, prior Status, candidate, tree string, physical ...string) (Status, error) {
	if prior.ownedHead == "" || prior.State != "QUEUED" || len(prior.Steps) >= len(prior.Ticket.Inputs) {
		return Status{}, ErrTrainStale
	}
	var pin string
	if len(physical) != 0 {
		if len(physical) != 1 || !state.Hex(physical[0], 64) {
			return Status{}, ErrTrainEvidence
		}
		pin = physical[0]
	}
	p, err := prior.planning(candidate, tree, pin)
	if err != nil {
		return Status{}, err
	}
	s, _, err := j.change(held, prior, queueEntry{ID: prior.ID, Plan: p})
	return s, err
}

func (j Journal) Recheck(held *receipt.GenerationLease, prior Status) error {
	_, _, err := j.change(held, prior, queueEntry{})
	return err
}

// Resolve appends one decision against the exact interrupted head. The
// controller must already have proved the transaction outcome under this
// lease. Empty terminal explicitly attests no effect; a nonempty digest
// names the independently verified LANDED receipt for this exact plan.
// Unknown effect, including a possible unrecorded copy, must remain held.
// This does not move a ref, repair a composition, or issue continuation.
func (j Journal) Resolve(held *receipt.GenerationLease, id, head, terminal string) (Status, error) {
	if !state.Hex(id, 64) || !state.Hex(head, 64) {
		return Status{}, ErrTrainStale
	}
	s, _, err := j.change(held, Status{Head: head}, queueEntry{ID: id, Resolution: &resolution{Terminal: terminal}})
	return s, err
}

// ResolveObserved preserves an UNKNOWN terminal and its independently
// validated settlement. It can neither grant a new check nor resume the train.
func (j Journal) ResolveObserved(held *receipt.GenerationLease, id, head, terminal, settlement string) (Status, error) {
	if !state.Hex(id, 64) || !state.Hex(head, 64) || !state.Hex(settlement, 64) {
		return Status{}, ErrTrainEvidence
	}
	s, _, err := j.change(held, Status{Head: head}, queueEntry{ID: id, Resolution: &resolution{Terminal: terminal, Settlement: settlement}})
	return s, err
}

// Finish records the controller's outcome, never interprets a tip as
// success and never reads a digest as proof of an ordinary land receipt.
// The controller verifies the actual receipt under the generation lease.
func (j Journal) Finish(held *receipt.GenerationLease, prior Status, outcome, terminal string) (Status, error) {
	if prior.ownedHead == "" || prior.State == "QUEUED" && len(prior.Steps) >= len(prior.Ticket.Inputs) ||
		prior.State == "PLANNED" && len(prior.Steps) == 0 {
		return Status{}, ErrTrainStale
	}
	d, err := prior.deciding(outcome, terminal)
	if err != nil {
		return Status{}, err
	}
	s, _, err := j.change(held, prior, queueEntry{ID: prior.ID, Disposition: d})
	return s, err
}

func (j Journal) inspect(id string) (idx *journalIndex, err error) {
	if !state.Hex(id, 64) {
		return nil, ErrTrainEvidence
	}
	store, err := j.open(false)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	idx, err = j.load(store, false)
	if err != nil {
		return nil, err
	}
	if _, ok := idx.tickets[id]; !ok {
		return nil, errors.New("unknown train ticket")
	}
	return idx, nil
}

func (j Journal) Status(id string) (Status, error) {
	idx, err := j.inspect(id)
	if err != nil {
		return Status{}, err
	}
	return idx.tickets[id], nil
}

func (j Journal) Export(id string) ([]byte, error) {
	idx, err := j.inspect(id)
	if err != nil {
		return nil, err
	}
	return state.Encode(ticketExport{exportSchema, idx.entries[id]})
}

// VerifyExport checks the contiguous ticket against independently retained
// input and head pins. It verifies no earlier ticket, terminal file, trust
// signature, live tip or current authority. A valid prefix is not sufficient.
func VerifyExport(data []byte, expectedID, expectedHead string) (Status, error) {
	var packet ticketExport
	if len(data) > maxTicketEntries*maxEntryBytes+128 || canonicalTrain(data, &packet) != nil ||
		packet.Schema != exportSchema || len(packet.Entries) < 1 || len(packet.Entries) > maxTicketEntries {
		return Status{}, ErrTrainEvidence
	}
	var s Status
	for i, e := range packet.Entries {
		if i > 0 && e.Queue.Sequence != packet.Entries[i-1].Queue.Sequence+1 {
			return Status{}, ErrTrainEvidence
		}
		var err error
		s, err = replay(s, e)
		if err != nil {
			return Status{}, err
		}
	}
	if s.ID != expectedID || s.Head != expectedHead {
		return Status{}, ErrTrainEvidence
	}
	return s, nil
}
