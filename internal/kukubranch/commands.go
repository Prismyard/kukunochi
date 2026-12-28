package kukubranch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/prismyard/kukunochi/internal/kukutrain/journal"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/kukuland"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukusetup"
	"github.com/prismyard/kukunochi/internal/profile"
	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/refcas"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/zshcompat"
)

type Request struct {
	// WorksetOutput selects the public report only. It never changes the
	// record format, bookmark namespace or landing delegate.
	WorksetOutput                                                   bool
	Action, Name, Purpose, RecordSHA256, Candidate, Expected, Actor string
	Destination, Bough                                              string
	Member, With                                                    string
	Index                                                           int
	Commits, Checks                                                 []string
	Compose, Preview, Force                                         bool
}

type Promote func(context.Context, string, string, string, string, []string, bool, guardruntime.Streams) int

type ListEntry struct {
	Name              string `json:"name"`
	State             string `json:"state"`
	Destination       string `json:"destination"`
	Purpose           string `json:"purpose"`
	Base              string `json:"base,omitempty"`
	MemberCount       int    `json:"member_count"`
	AnchorsStatus     string `json:"anchors_status"`
	AnchorError       string `json:"anchor_error,omitempty"`
	ComposedCandidate string `json:"composed_candidate,omitempty"`
	LandedCandidate   string `json:"landed_candidate,omitempty"`
	BoughReceipt      string `json:"bough_receipt,omitempty"`
	RecordSHA256      string `json:"record_sha256"`
}

type Result struct {
	Schema           string          `json:"schema"`
	Authority        bool            `json:"authority"`
	Code             string          `json:"code"`
	State            string          `json:"state"`
	Fix              string          `json:"fix"`
	Error            string          `json:"error,omitempty"`
	Destination      string          `json:"destination,omitempty"`
	Preview          bool            `json:"preview,omitempty"`
	CandidateSource  string          `json:"candidate_source,omitempty"`
	BoughReceipt     string          `json:"bough_receipt,omitempty"`
	Receipt          string          `json:"receipt,omitempty"`
	AnchorsStatus    string          `json:"anchors_status,omitempty"`
	RecordSHA256     string          `json:"record_sha256,omitempty"`
	Record           *Record         `json:"record,omitempty"`
	Worksets         []ListEntry     `json:"worksets,omitempty"`
	RemovedAnchors   []string        `json:"removed_anchors,omitempty"`
	AbandonedCommits []string        `json:"abandoned_commits,omitempty"`
	RetainedCommits  []string        `json:"retained_commits,omitempty"`
	RetainedReason   string          `json:"retained_reason,omitempty"`
	Delegate         json.RawMessage `json:"delegate,omitempty"`
	Composed         *ComposeRecord  `json:"composed,omitempty"`
	Survival         *SurvivalReport `json:"survival,omitempty"`
	ConflictPaths    []string        `json:"conflict_paths,omitempty"`
	ConflictMembers  []string        `json:"conflict_members,omitempty"`
}

// WorksetResult adds the original outcome names to the opt-in public
// schema. Keep Result itself unchanged for strict branch-result.v1 readers.
type WorksetResult struct {
	Result
	BranchSchema string `json:"branch_schema,omitempty"`
	BranchCode   string `json:"branch_code,omitempty"`
}

type RevisionResolver func(ctx context.Context, reference, repository string, names []string, diag io.Writer) ([]string, error)

// Run coordinates durable workset/branch groups without moving protected lines
// directly. Compose builds a clean combined commit from exact collected members
// and refuses conflicts; the promotion callback retains protected-line policy.
func Run(ctx context.Context, reference string, request Request, asJSON bool, streams guardruntime.Streams, admit kukulocal.AdmissionFactory, promote Promote) int {
	return RunWithResolver(ctx, reference, request, asJSON, streams, admit, promote, nil)
}

// RunWithResolver lets the public CLI pin revisions before validation or any
// workset effect. Installed handoffs and signed profiles retain exact-ID inputs.
func RunWithResolver(ctx context.Context, reference string, request Request, asJSON bool, streams guardruntime.Streams, admit kukulocal.AdmissionFactory, promote Promote, resolve RevisionResolver) int {
	if streams.Stdout == nil {
		streams.Stdout = io.Discard
	}
	if streams.Stderr == nil {
		streams.Stderr = io.Discard
	}
	result, err := run(ctx, reference, request, streams, admit, promote, resolve)
	return reportResult(request, result, err, asJSON, streams)
}

// Resolve all inputs for one request together. Exact IDs, oversized lists,
// misplaced flags and unrelated selectors stay on the normal validation path.
func (r *Request) pinRevisions(ctx context.Context, reference string, diag io.Writer, resolve RevisionResolver) error {
	var names []string
	switch r.Action {
	case "collect":
		names = r.Commits
	case "compose", "promote":
		names = []string{r.Expected}
		if r.Action == "promote" && r.Candidate != "" {
			names = append(names, r.Candidate)
		}
	default:
		return nil
	}
	if len(names) > maxMembers {
		return nil
	}
	symbolic := false
	for _, name := range names {
		if name == "" || strings.HasPrefix(name, "-") {
			return nil
		}
		symbolic = symbolic || !state.Hex(name, 40)
	}
	if !symbolic {
		return nil
	}
	ref, err := state.ParseReference(reference)
	if err != nil {
		return err
	}
	cfg, err := settings.Load(ref)
	if err != nil {
		return err
	}
	d := cfg.View()
	if d.JJ.Provenance != settings.LocalBytePin {
		return nil
	}
	ids, err := resolve(ctx, reference, d.Roots.Repository, append([]string(nil), names...), diag)
	if err != nil {
		return err
	}
	if len(ids) != len(names) {
		return errors.New("incomplete workset revision resolution")
	}
	for i, id := range ids {
		if !state.Hex(id, 40) || state.Hex(names[i], 40) && id != names[i] {
			return errors.New("workset revision resolution changed an exact ID or returned an invalid commit")
		}
	}
	if r.Action == "collect" {
		r.Commits = ids
	} else {
		r.Expected = ids[0]
		if len(ids) == 2 {
			r.Candidate = ids[1]
		}
	}
	return nil
}

// Derive the new name from the final outcome, never the retained state.
// Dropping the last member, for example, reports DROPPED while leaving OPEN.
func worksetCode(code string) string {
	if suffix, ok := strings.CutPrefix(code, "BRANCH_"); ok {
		return "WORKSET_" + suffix
	}
	return code
}

func (r Request) diagnostic(code string) string {
	if next := worksetCode(code); r.WorksetOutput && code != next {
		return code + ": (" + next + ")"
	}
	return code + ":"
}

func reportResult(request Request, result Result, err error, asJSON bool, streams guardruntime.Streams) int {
	result.Schema = "kuku.branch-result.v1"
	if err != nil {
		var conflictErr *ComposeConflictError
		switch {
		case errors.As(err, &conflictErr):
			result.Code = "BRANCH_COMPOSE_CONFLICT"
			result.Fix = fmt.Sprintf("no protected ref was moved. Check cleanup errors first. In the same workset, use kuku workset replace %[1]s --member OLD --with NEW for a resolved commit or kuku workset drop %[1]s --member OLD for a redundant member. Then preview with kuku workset compose %[1]s --expected TIP --preview", request.Name)
			result.Error = err.Error()
			result.ConflictPaths = append([]string(nil), conflictErr.Paths...)
			result.ConflictMembers = append([]string(nil), conflictErr.Members...)
		case errors.Is(err, kukulocal.ErrBoughScopeUnverified):
			result.Code = "BOUGH_SCOPE_UNVERIFIED"
			result.Fix = "inspect live Bough ownership and public Bough custody before promoting this candidate; no PROMOTING record was written"
			result.Error = err.Error()
		default:
			result.Code, result.Error = "BRANCH_REFUSED", err.Error()
			if result.Fix == "" || held(result.State) {
				result.Fix = "inspect the selected profile, exact members and retained branch records; never replay an unknown promotion or member-anchor effect"
			}
		}
		if result.State == "" {
			result.State = "REFUSED"
		}
	} else if request.Action == "drop" {

		result.Code = "BRANCH_DROPPED"
	} else {
		result.Code = "BRANCH_" + result.State
	}
	var outputErr error
	if asJSON {
		// Project only the finalized outer result. Stored records and nested
		// delegate receipts keep their own exact schemas.
		var report any = result
		if request.WorksetOutput {
			paired := WorksetResult{Result: result, BranchSchema: result.Schema, BranchCode: result.Code}
			paired.Schema, paired.Code = "kuku.workset-result.v1", worksetCode(result.Code)
			report = paired
		}
		outputErr = json.NewEncoder(streams.Stdout).Encode(report)
	} else if err == nil {
		if request.Action == "list" {
			if len(result.Worksets) == 0 {
				_, outputErr = io.WriteString(streams.Stdout, "No worksets.\n")
			} else {
				for _, entry := range result.Worksets {
					cand := entry.ComposedCandidate
					if cand == "" {
						cand = "-"
					}
					base := entry.Base
					if base == "" {
						base = "-"
					}
					_, outputErr = fmt.Fprintf(streams.Stdout, "%s  state=%s  dest=%s  base=%s  members=%d  anchors=%s  composed=%s\n",
						entry.Name, entry.State, entry.Destination, base, entry.MemberCount, entry.AnchorsStatus, cand)
					if outputErr == nil && entry.AnchorError != "" {
						_, outputErr = fmt.Fprintf(streams.Stdout, "  ANCHOR_ERROR=%s\n", entry.AnchorError)
					}
					if outputErr != nil {
						break
					}
				}
			}
		} else {
			if request.WorksetOutput {
				_, outputErr = fmt.Fprintf(streams.Stdout, "%s %s (%s)\n", result.Code, request.Name, worksetCode(result.Code))
			} else {
				_, outputErr = fmt.Fprintf(streams.Stdout, "%s %s\n", result.Code, request.Name)
			}
			if outputErr == nil && result.Destination != "" && result.Destination != "trunk" {
				_, outputErr = fmt.Fprintf(streams.Stdout, "DESTINATION=%s\n", result.Destination)
			}
			if outputErr == nil && result.CandidateSource != "" {
				_, outputErr = fmt.Fprintf(streams.Stdout, "CANDIDATE_SOURCE=%s\n", result.CandidateSource)
			}
			if outputErr == nil && result.BoughReceipt != "" {
				_, outputErr = fmt.Fprintf(streams.Stdout, "BOUGH_RECEIPT=%s\n", result.BoughReceipt)
			}
			if outputErr == nil && result.Receipt != "" {
				_, outputErr = fmt.Fprintf(streams.Stdout, "Receipt: %s\n", zshcompat.PasteWord(result.Receipt))
			}
			if outputErr == nil && result.AnchorsStatus != "" {
				_, outputErr = fmt.Fprintf(streams.Stdout, "ANCHORS=%s\n", result.AnchorsStatus)
			}
			if outputErr == nil && request.Action == "show" && result.Record != nil {
				record := result.Record
				_, outputErr = fmt.Fprintf(streams.Stdout, "PURPOSE=%s\nMEMBERS=%d\n", strconv.QuoteToGraphic(record.Purpose), len(record.Members))

				for i, member := range record.Members {
					if outputErr != nil {
						break
					}
					_, outputErr = fmt.Fprintf(streams.Stdout, "  MEMBER[%d]=%s\n", i+1, member.Commit)
				}
			}
			if outputErr == nil && len(result.RetainedCommits) > 0 {
				_, outputErr = fmt.Fprintf(streams.Stdout, "RETAINED_COMMITS=%s\nRETAINED_REASON=%s\n", strings.Join(result.RetainedCommits, ","), result.RetainedReason)
			}
			if outputErr == nil && result.Preview {
				_, outputErr = io.WriteString(streams.Stdout, "PREVIEW=true (workset unchanged, preview recorded in the jj operation log)\n")
			}
			if outputErr == nil && request.Action != "reconcile" && result.Composed != nil {
				_, outputErr = fmt.Fprintf(streams.Stdout, "COMPOSED_CANDIDATE=%s EXPECTED=%s\n", result.Composed.Candidate, result.Composed.Expected)
				for _, mc := range result.Composed.MemberCopies {
					if outputErr != nil {
						break
					}
					_, outputErr = fmt.Fprintf(streams.Stdout, "  MEMBER_COPY %s -> %s\n", mc.Original, mc.Applied)
				}
			}
			if outputErr == nil && request.Action != "reconcile" && result.Survival != nil {
				_, outputErr = io.WriteString(streams.Stdout, FormatSurvivalLines(result.Survival))
			}
		}
	}
	if outputErr != nil {
		fmt.Fprintln(streams.Stderr, request.diagnostic("BRANCH_REPORT_FAILED"), "inspect retained branch and landing records before retrying")
		return 1
	}
	if err != nil {
		fmt.Fprintf(streams.Stderr, "%s %s\nfix: %s\n", request.diagnostic(result.Code), strconv.QuoteToGraphic(result.Error), result.Fix)
		return 1
	}
	return 0
}

func run(ctx context.Context, reference string, r Request, streams guardruntime.Streams, admit kukulocal.AdmissionFactory, promote Promote, resolve RevisionResolver) (result Result, err error) {
	if ctx == nil {
		return result, errors.New("an exact neutral purpose-group name and context are required")
	}
	if r.Action != "list" && !validWorksetName(r.Name) {
		result.Fix = "use a workset name like feat/auth (1 to 128 ASCII bytes). Separate nonempty parts with '/'. Start each part with a letter or digit and use only letters, digits, '.', '-' or '_'. Avoid '..' and parts ending in '.' or '.lock'"
		return result, errors.New("invalid workset name")
	}
	if resolve != nil {
		if err := r.pinRevisions(ctx, reference, streams.Stderr, resolve); err != nil {
			result.Fix = "use a jj name that selects one commit in a trusted local project or pass the full lowercase 40-character commit ID"
			return result, err
		}
	}
	if err := validRequest(r); err != nil {
		result.Fix = requestFix(r)
		return result, err
	}
	ref, err := state.ParseReference(reference)
	if err != nil {
		result.Fix = "supply --profile FILE@SHA256 with the canonical absolute file path and its 64 lowercase hex digest"
		return result, err
	}
	configuration, err := settings.Load(ref)
	if err != nil {
		return result, err
	}
	var binding *kukulocal.Binding
	if admit == nil {
		binding, err = kukulocal.Open(ctx, reference)
	} else {
		binding, err = admit(ctx, configuration, ref)
	}
	if err != nil {
		return result, err
	}
	if binding == nil || binding.Close == nil || binding.Recheck == nil || binding.Configuration.Digest() != configuration.Digest() {
		return result, errors.New("source-owned branch admission returned an incomplete or different binding")
	}
	defer func() { err = errors.Join(err, binding.Close()) }()
	d := configuration.View()
	guard, err := receipt.OpenStore(d.Roots.Receipts)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, guard.Close()) }()
	unlock, err := guard.Acquire(ctx)
	if err != nil {
		return result, err
	}
	defer func() {
		if unlock != nil {
			err = errors.Join(err, unlock())
		}
	}()
	if r.Action == "promote" {
		held, e := guard.HeldLease()
		if e != nil {
			return result, e
		}
		if e = journal.CheckClear(held, d.Roots.Receipts); e != nil {
			return result, e
		}
	}
	if err := checkDefaultBeforeMutation(ctx, r.Action, binding); err != nil {
		return result, err
	}
	store, err := state.OpenExistingWriter(d.Roots.State, []string{d.Roots.Repository, d.Roots.Receipts, d.Roots.Workspaces, d.Roots.Install, d.Roots.Boughs})
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	if r.Action == "list" {
		operation, readErr := binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
		if readErr != nil {
			return result, readErr
		}
		entries, listErr := listWorksets(ctx, binding.Reader, store, d, operation)
		if listErr != nil {
			return result, listErr
		}
		result.State = "LIST"
		result.Worksets = entries
		return result, binding.Recheck(ctx)
	}
	h, err := readHistory(store, r.Name, d.Roots.Repository)
	if err != nil {
		return result, err
	}
	setResult := func() {
		if h.count != 0 {
			copy := h.latest
			result.Record, result.RecordSHA256, result.State = &copy, h.digest, copy.State
			result.Destination = effectiveDestination(copy.Destination)
			result.BoughReceipt = copy.BoughReceipt
			result.Composed = copy.Composed
			result.Survival = copy.Survival
		}
	}
	setResult()
	if r.Action == "show" {
		if h.count == 0 {
			result.Fix = "check the name with kuku workset list or create the workset explicitly with kuku workset create NAME --purpose TEXT"
			return result, errors.New("purpose group does not exist; create it explicitly")
		}
		operation, readErr := binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
		if readErr != nil {
			return result, readErr
		}
		if h.latest.State == "CLOSED" {
			result.AnchorsStatus = "released"
		} else if !held(h.latest.State) {
			if err := verifyMembers(ctx, binding.Reader, d, operation, h.latest.Members); err != nil {
				return result, err
			}
			if len(h.latest.Members) == 0 {
				result.AnchorsStatus = "none"
			} else {
				result.AnchorsStatus = "verified"
			}
		}
		return result, binding.Recheck(ctx)
	}
	if r.Action == "reconcile" {
		err = reconcile(ctx, binding, guard, store, configuration, d, configuration.Digest(), r, &h, &result, setResult)
		return result, err
	}
	if err := clearReceipts(guard, d); err != nil {
		return result, err
	}
	if err := binding.Recheck(ctx); err != nil {
		return result, err
	}
	op, err := binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil {
		return result, err
	}
	if r.Action == "create" {
		if h.count != 0 {
			result.Fix = "inspect the existing workset with kuku workset show " + r.Name + " --json or choose an unused name"
			return result, errors.New("purpose group already exists; no group is inferred or replaced")
		}
		dest, destErr := resolveDestination(r.Destination, r.Bough)
		if destErr != nil {
			return result, destErr
		}
		if boughName, isBough := boughNameFromDestination(dest); isBough {
			if boughName == d.Lines().Primary {
				result.Fix = "use --destination trunk for the primary line"
				return result, errors.New("the primary line cannot be selected as a bough destination")
			}
		} else {
			dest = ""
		}
		record := Record{Name: r.Name, Purpose: r.Purpose, Destination: dest, Repository: d.Roots.Repository, ProfileSHA256: configuration.Digest(), Action: "create", State: "OPEN", Operation: op, Members: []Member{}}
		err = h.append(store, record)
		setResult()
		return result, err
	}
	if r.Action == "close" {
		return result, closeWorkset(ctx, binding, guard, store, d, configuration.Digest(), r, &h, op, &result, setResult)
	}
	if h.count == 0 || held(h.latest.State) || h.latest.State == "PROMOTED" || h.latest.State == "CLOSED" {
		if h.count == 0 {
			result.Fix = "check the name with kuku workset list or create the workset explicitly with kuku workset create NAME --purpose TEXT"
		}
		return result, errors.New("branch must exist and be open, with no unresolved lifecycle effect")
	}
	if err := verifyMembers(ctx, binding.Reader, d, op, h.latest.Members); err != nil {
		return result, err
	}
	record := h.latest
	record.ProfileSHA256, record.Operation, record.Action = configuration.Digest(), op, r.Action
	record.Candidate, record.Expected, record.Actor, record.Checks, record.Delegate, record.DelegateExit = "", "", "", nil, nil, nil
	record.LandedCandidate = ""
	record.Composed, record.Survival = nil, nil
	if r.Action == "collect" {
		if len(record.Members)+len(r.Commits) > maxMembers {
			result.Fix = "check kuku workset show " + r.Name + " --json and keep the total at or below 64 members"
			return result, errors.New("purpose group exceeds 64 exact members")
		}
		seen := map[string]bool{}
		for _, member := range record.Members {
			seen[member.Commit] = true
		}
		newMembers := []Member{}
		for _, commit := range r.Commits {
			if seen[commit] {
				result.Fix = "check kuku workset show " + r.Name + " --json and pass each new commit only once"
				return result, errors.New("member is already collected or duplicated in this request")
			}
			seen[commit] = true
			facts, readErr := binding.Reader.RoomCommit(ctx, d.Roots.Repository, op, commit)
			if readErr != nil || facts.Conflict {
				return result, errors.Join(readErr, errors.New("collected commit is unavailable or conflicted"))
			}
			bookmark := memberBookmark(r.Name, commit, d)
			raw, readErr := binding.Reader.Query(ctx, d.Roots.Repository, op, "bookmark", "list", "exact:"+bookmark, "-T", `name ++ "\n"`)
			if readErr != nil || len(raw) != 0 {
				return result, errors.Join(readErr, errors.New("new member anchor is already present"))
			}
			newMembers = append(newMembers, Member{Commit: commit, Bookmark: bookmark})
		}
		before, err := workspaceTargets(ctx, binding.Reader, d.Roots.Repository, op, newMembers)
		if err != nil {
			return result, err
		}
		if err := collectionBookmarksSettled(before); err != nil {
			return result, err
		}
		record.State = "COLLECTING"
		record.Members = append(append([]Member{}, record.Members...), newMembers...)
		if err := h.append(store, record); err != nil {
			setResult()
			return result, err
		}
		setResult()
		file, err := guard.HeldFile()
		if err != nil {
			return result, err
		}
		mutator := refcas.Mutator{Executable: binding.Reader.Executable, Env: binding.Reader.Env, Dir: d.Roots.Repository, ExtraFiles: []*os.File{file}}
		for _, member := range newMembers {
			if err = binding.Recheck(ctx); err != nil {
				break
			}
			var anchor profile.Reference
			anchor, err = profile.ProtectedReference(member.Bookmark)
			if err == nil {
				_, err = mutator.CreateNoProjection(ctx, d.Roots.Repository, anchor, member.Commit)
			}
			if err != nil {
				break
			}
		}
		if err == nil {
			record.Operation, err = binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
		}
		if err == nil {
			err = verifyMembers(ctx, binding.Reader, d, record.Operation, record.Members)
		}
		if err == nil {
			var after []byte
			after, err = workspaceTargets(ctx, binding.Reader, d.Roots.Repository, record.Operation, newMembers)
			if err == nil && !bytes.Equal(before, after) {
				err = errors.New("member anchoring changed workspace targets or protected references")
			}
		}
		if err == nil {
			err = binding.Recheck(ctx)
		}
		record.State = "COLLECTED"
		if err != nil {
			record.State = "UNKNOWN"
		}
		err = errors.Join(err, h.append(store, record))
		setResult()
		return result, err
	}
	if r.Action == "drop" {
		return result, dropMember(ctx, binding, guard, store, d, configuration.Digest(), r, &h, op, &result, setResult)
	}
	if r.Action == "replace" {
		return result, replaceMember(ctx, binding, guard, store, d, configuration.Digest(), r, &h, op, &result, setResult)
	}
	if r.Action == "compose" {
		if len(record.Members) == 0 {
			result.Fix = "add members first with kuku workset collect " + r.Name + " COMMIT using full 40-character commit IDs"
			return result, errors.New("an empty purpose group cannot compose work")
		}
		dest := effectiveDestination(h.latest.Destination)
		boughName, isBough := boughNameFromDestination(dest)
		var warn io.Writer
		if isBough {
			row, boughErr := lookupPublicBough(ctx, configuration, boughName)
			if boughErr != nil {
				return result, boughErr
			}
			if row.Event.Head != r.Expected {
				return result, fmt.Errorf("bough %q is at %s, not at the expected tip %s; nothing was composed or moved", boughName, row.Event.Head, r.Expected)
			}
		} else {
			warn = streams.Stderr
		}
		guardFile, err := guard.HeldFile()
		if err != nil {
			return result, err
		}
		composed, composeOp, preComposeTargets, err := composeGroupWithWarning(ctx, binding.Reader, d, guardFile, r.Name, r.Expected, record.Members, op, binding.Recheck, warn)
		if err != nil {
			return result, err
		}
		if isBough && len(composed.MemberCopies) > 1 {
			composed, composeOp, err = squashStackForBough(ctx, binding.Reader, d, guardFile, r.Name, r.Expected, composed, preComposeTargets, binding.Recheck)
			if err != nil {
				return result, err
			}
		}
		if r.Preview {
			cleanup, cleanupErr := abandonComposedIfUnreferenced(ctx, binding.Reader, d, guardFile, &composed, preComposeTargets)
			survivalCopy := composed.Survival
			result.State = "PREVIEW"
			result.Preview = true
			result.Destination = dest
			result.Composed = &composed
			result.Survival = &survivalCopy
			result.AbandonedCommits = cleanup.Abandoned
			result.RetainedCommits = cleanup.Retained
			result.RetainedReason = cleanup.Reason
			return result, cleanupErr
		}
		priorComposed := h.latest.Composed
		survivalCopy := composed.Survival
		record.Operation = composeOp
		record.State = "COMPOSED"
		record.Candidate = composed.Candidate
		record.Expected = r.Expected
		record.Composed = &composed
		record.Survival = &survivalCopy
		if err := h.append(store, record); err != nil {
			_, cleanupErr := abandonComposedIfUnreferenced(ctx, binding.Reader, d, guardFile, &composed, preComposeTargets)
			return result, errors.Join(err, cleanupErr)
		}
		setResult()
		if priorComposed != nil {
			cleanup, cleanupErr := abandonComposedIfUnreferenced(ctx, binding.Reader, d, guardFile, priorComposed, nil)
			result.AbandonedCommits = cleanup.Abandoned
			result.RetainedCommits = cleanup.Retained
			result.RetainedReason = cleanup.Reason
			if cleanupErr != nil {
				return result, errors.Join(errors.New("new composition persisted; cleaning prior unreferenced composition failed"), cleanupErr)
			}
		}
		return result, nil
	}
	if len(record.Members) == 0 {
		result.Fix = "add members first with kuku workset collect " + r.Name + " COMMIT using full 40-character commit IDs"
		return result, errors.New("an empty purpose group cannot promote work")
	}
	dest := effectiveDestination(h.latest.Destination)
	boughName, isBough := boughNameFromDestination(dest)
	if isBough {
		if len(r.Checks) != 0 {
			return result, errors.New("bough promotion uses the bough wall's configured check sets; omit --check")
		}
		row, boughErr := lookupPublicBough(ctx, configuration, boughName)
		if boughErr != nil {
			return result, boughErr
		}
		if row.Event.Head != r.Expected {
			return result, fmt.Errorf("bough %q is at %s, not at the expected tip %s; nothing was composed or moved", boughName, row.Event.Head, r.Expected)
		}
	}
	var preComposeTargets []byte
	var newlyComposed *ComposeRecord
	priorComposed := h.latest.Composed
	if r.Candidate == "" {

		reusable := false
		staleReason := ""
		if h.latest.State == "COMPOSED" && h.latest.Composed != nil {
			switch {
			case h.latest.Composed.Expected != r.Expected:
				staleReason = fmt.Sprintf("composed candidate base %s differs from expected tip %s", h.latest.Composed.Expected, r.Expected)
			case !composedMatches(h.latest.Composed, r.Expected, record.Members):
				staleReason = "workset members changed since composition"
			default:
				if _, ok := validComposedCandidate(ctx, binding.Reader, d.Roots.Repository, op, h.latest.Composed, r.Expected, h.latest.Composed.Candidate, record.Members); ok {
					reusable = true
				} else {
					staleReason = "composed candidate commit is missing, conflicted, or drifted from the expected stack"
				}
			}
		}
		if reusable {
			r.Candidate = h.latest.Composed.Candidate
			record.Composed = h.latest.Composed
			record.Survival = h.latest.Survival
			result.CandidateSource = "reused"
		} else if !r.Compose {
			result.Fix = "preview the current members with kuku workset compose " + r.Name + " --expected TIP --preview or select an exact candidate with --commit"
			if staleReason != "" {
				return result, fmt.Errorf("saved composed candidate cannot be reused (%s); run compose or pass --compose", staleReason)
			}
			return result, errors.New("promote requires --commit, --compose, or an unchanged composed candidate")
		} else {
			if !isBough {
				primaryRef := d.Lines().Primary
				rawTip, tipErr := binding.Reader.Query(ctx, d.Roots.Repository, op, "--config", "ui.paginate=never", "log", "--no-graph", "-r", "bookmarks(exact:"+quoteJJString(primaryRef)+")", "-T", `commit_id ++ "\n"`)
				if tipErr != nil {
					return result, errors.Join(tipErr, errors.New("could not inspect protected line tip before composing"))
				}
				actualTip := strings.TrimSpace(string(rawTip))
				if actualTip != r.Expected {
					if actualTip == "" {
						actualTip = "<missing>"
					}
					return result, fmt.Errorf("protected line is at %s, not at the expected tip %s; nothing was composed or moved", actualTip, r.Expected)
				}
			}
			guardFile, err := guard.HeldFile()
			if err != nil {
				return result, err
			}
			composed, composeOp, beforeTargets, err := composeGroup(ctx, binding.Reader, d, guardFile, r.Name, r.Expected, record.Members, op, binding.Recheck)
			if err != nil {
				return result, err
			}
			if isBough && len(composed.MemberCopies) > 1 {
				composed, composeOp, err = squashStackForBough(ctx, binding.Reader, d, guardFile, r.Name, r.Expected, composed, beforeTargets, binding.Recheck)
				if err != nil {
					return result, err
				}
			}
			preComposeTargets = beforeTargets
			newlyComposed = &composed
			survivalCopy := composed.Survival
			composeRecord := record
			composeRecord.Action = "compose"
			composeRecord.Operation = composeOp
			composeRecord.State = "COMPOSED"
			composeRecord.Candidate = composed.Candidate
			composeRecord.Expected = r.Expected
			composeRecord.Composed = &composed
			composeRecord.Survival = &survivalCopy
			if err := h.append(store, composeRecord); err != nil {
				_, cleanupErr := abandonComposedIfUnreferenced(ctx, binding.Reader, d, guardFile, newlyComposed, preComposeTargets)
				return result, errors.Join(err, cleanupErr)
			}
			var priorCleanupErr error
			if priorComposed != nil {
				cleanup, cErr := abandonComposedIfUnreferenced(ctx, binding.Reader, d, guardFile, priorComposed, nil)
				result.AbandonedCommits = cleanup.Abandoned
				result.RetainedCommits = cleanup.Retained
				result.RetainedReason = cleanup.Reason
				if cErr != nil {
					priorCleanupErr = errors.Join(errors.New("new composition persisted; cleaning prior unreferenced composition failed"), cErr)
				}
			}
			op = composeOp
			r.Candidate = composed.Candidate
			record.Operation = op
			record.Composed = &composed
			record.Survival = &survivalCopy
			result.CandidateSource = "newly_composed"
			setResult()
			if priorCleanupErr != nil {
				return result, priorCleanupErr
			}
		}
	} else {
		result.CandidateSource = "explicit"
	}
	if _, err := binding.Reader.RoomCommit(ctx, d.Roots.Repository, op, r.Candidate); err != nil {
		return result, err
	}
	carrierSet, composedMatch := validComposedCandidate(ctx, binding.Reader, d.Roots.Repository, op, record.Composed, r.Expected, r.Candidate, record.Members)
	if !composedMatch {
		carrierSet, composedMatch = validComposedCandidate(ctx, binding.Reader, d.Roots.Repository, op, h.latest.Composed, r.Expected, r.Candidate, record.Members)
		if composedMatch {
			record.Composed = h.latest.Composed
		}
	}
	if !composedMatch {
		for _, member := range record.Members {
			raw, err := binding.Reader.Query(ctx, d.Roots.Repository, op, "log", "--no-graph", "-r", "commit_id("+member.Commit+") & ancestors(commit_id("+r.Candidate+"))", "-T", `commit_id ++ "\n"`)
			if err != nil || string(raw) != member.Commit+"\n" {
				return result, errors.Join(err, errors.New("promotion candidate does not contain every collected exact member"))
			}
		}
	}
	if record.Survival == nil {
		var survival SurvivalReport
		var survErr error
		if composedMatch {
			survival, survErr = evaluateSurvivalComposed(ctx, binding.Reader, d.Roots.Repository, op, r.Expected, r.Candidate, record.Composed.MemberCopies, carrierSet)
		} else {
			survival, survErr = evaluateSurvival(ctx, binding.Reader, d.Roots.Repository, op, r.Expected, r.Candidate, record.Members)
		}
		if survErr != nil {
			survival = unknownSurvival(r.Expected, r.Candidate, survErr)
		}
		record.Survival = &survival
	}
	if isBough {
		return promoteBoughWorkset(ctx, binding, guard, store, configuration, ref, d, boughName, r, &h, record, preComposeTargets, newlyComposed, streams, &result, setResult, &unlock)
	}
	held, err := guard.HeldLease()
	if err != nil {
		return result, err
	}
	if err := kukulocal.CheckPrimaryScope(ctx, configuration, ref, held, r.Expected, r.Candidate); err != nil {
		return result, err
	}
	record.State, record.Candidate, record.Expected, record.Actor, record.Checks = "PROMOTING", r.Candidate, r.Expected, r.Actor, append([]string{}, r.Checks...)
	if record.Actor == "" {
		record.Actor = "local"
	}
	if err := h.append(store, record); err != nil {
		return result, err
	}
	setResult()

	if err := unlock(); err != nil {
		return result, err
	}
	if promote == nil {
		promote = kukulocal.Land
	}
	output := limitedOutput{limit: 1 << 20}
	rc := promote(ctx, reference, r.Candidate, r.Expected, record.Actor, r.Checks, true, guardruntime.Streams{Stdin: nil, Stdout: &output, Stderr: streams.Stderr})
	if json.Valid(output.Bytes()) && output.Len() <= 1<<20 {
		record.Delegate = append(json.RawMessage{}, output.Bytes()...)
		result.Delegate = record.Delegate
	}
	record.DelegateExit = &rc

	ctx = context.WithoutCancel(ctx)
	unlock, err = reacquire(ctx, guard, streams.Stderr)
	if err != nil {
		return result, errors.Join(err, errors.New("promotion returned; inspect its retained intent and receipts, never replay"))
	}
	fresh, err := readHistory(store, r.Name, d.Roots.Repository)
	if err != nil || fresh.digest != h.digest {
		return result, errors.Join(err, errors.New("branch changed while promotion was delegated"))
	}
	if err := binding.Recheck(ctx); err != nil {
		return result, err
	}
	record.Operation, err = binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil {
		return result, err
	}
	receiptRequest, nativeResult, refused, unwrapErr := promotionNative(ctx, binding.Reader, d, record.Operation, r, rc, output.Bytes())
	stateValue, outcomeErr := "UNKNOWN", unwrapErr
	landedReceipt := ""
	if unwrapErr == nil {
		stateValue, landedReceipt, outcomeErr = promotionOutcome(guard, d, configuration.Digest(), receiptRequest, rc, nativeResult)
	} else if refused {
		stateValue = "REFUSED"
	}
	record.State = stateValue
	if stateValue == "PROMOTED" {
		record.LandedCandidate = receiptRequest.Candidate
	}
	if stateValue == "REFUSED" && newlyComposed != nil {
		guardFile, fileErr := guard.HeldFile()
		var cleanupErr error
		if fileErr != nil {
			cleanupErr = fileErr
		} else {
			var cleanup abandonOutcome
			cleanup, cleanupErr = abandonComposedIfUnreferenced(ctx, binding.Reader, d, guardFile, newlyComposed, preComposeTargets)
			result.AbandonedCommits = append(result.AbandonedCommits, cleanup.Abandoned...)
			result.RetainedCommits = append(result.RetainedCommits, cleanup.Retained...)
			if cleanup.Reason != "" {
				result.RetainedReason = cleanup.Reason
			}
		}
		if cleanupErr == nil {
			record.Composed = nil
		} else {
			outcomeErr = errors.Join(outcomeErr, cleanupErr)
		}
	}
	err = h.append(store, record)
	setResult()
	if err == nil && stateValue == "PROMOTED" {
		result.Receipt = landedReceipt
	}
	return result, errors.Join(err, outcomeErr)
}

// Reconciliation after a delegated promotion does not pass through this
// check: it must retain its ability to record an outcome after drift.
func checkDefaultBeforeMutation(ctx context.Context, action string, binding *kukulocal.Binding) error {
	switch action {
	case "create", "collect", "drop", "replace", "close", "compose", "promote":
		if binding.CheckDefaultNow != nil {
			return binding.CheckDefaultNow(ctx)
		}
	}
	return nil
}

// These hints apply only before admission. A failed mutation may have effects
// even when the most recent retained record still looks open.
func requestFix(r Request) string {
	switch r.Action {
	case "create":
		if !boundedText(r.Purpose, 1024) {
			return "supply --purpose with one nonblank line of at most 1024 bytes and no tabs"
		}
		return "choose --destination trunk or --bough NAME. Start the bough name with a lowercase letter and use up to 64 lowercase letters, digits, underscores or hyphens"
	case "collect":
		return "place --profile and --json before the first commit, then supply 1 to 64 full lowercase 40-character commit IDs"
	case "drop":
		return "choose one selector from kuku workset show " + r.Name + " --json. Use --member PREFIX, --commit with a full 40-character commit ID, or --index starting at 1"
	case "replace":
		return "select the old member with --member and supply the full lowercase 40-character replacement commit ID with --with"
	case "compose", "promote":
		if !state.Hex(r.Expected, 40) {
			return "pass the destination tip's full lowercase 40-character commit ID as --expected"
		}
		if r.Action == "promote" && r.Candidate != "" && (r.Compose || !state.Hex(r.Candidate, 40) || r.Candidate == r.Expected) {
			return "choose --compose or --commit alone. For --commit use a full lowercase 40-character candidate ID distinct from --expected"
		}
		if r.Action == "promote" {
			return "use a single-line --actor of at most 128 bytes and at most 64 nonempty --check values of up to 1 MiB each"
		}
	case "reconcile":
		return "inspect kuku workset show " + r.Name + " --json and verify the unresolved promotion's record_sha256 before supplying the 64 lowercase hex digits to --record. Never replay the promotion"
	}
	return "check the action and supported options with kuku workset --help"
}

type requestField uint32

const (
	reqFieldName requestField = 1 << iota
	reqFieldPurpose
	reqFieldDestination
	reqFieldBough
	reqFieldMember
	reqFieldWith
	reqFieldIndex
	reqFieldRecordSHA256
	reqFieldCommits
	reqFieldCandidate
	reqFieldExpected
	reqFieldActor
	reqFieldChecks
	reqFieldCompose
	reqFieldPreview
	reqFieldForce
)

func presentRequestFields(r Request) requestField {
	var mask requestField
	if r.Name != "" {
		mask |= reqFieldName
	}
	if r.Purpose != "" {
		mask |= reqFieldPurpose
	}
	if r.Destination != "" {
		mask |= reqFieldDestination
	}
	if r.Bough != "" {
		mask |= reqFieldBough
	}
	if r.Member != "" {
		mask |= reqFieldMember
	}
	if r.With != "" {
		mask |= reqFieldWith
	}
	if r.Index != 0 {
		mask |= reqFieldIndex
	}
	if r.RecordSHA256 != "" {
		mask |= reqFieldRecordSHA256
	}
	if len(r.Commits) != 0 {
		mask |= reqFieldCommits
	}
	if r.Candidate != "" {
		mask |= reqFieldCandidate
	}
	if r.Expected != "" {
		mask |= reqFieldExpected
	}
	if r.Actor != "" {
		mask |= reqFieldActor
	}
	if len(r.Checks) != 0 {
		mask |= reqFieldChecks
	}
	if r.Compose {
		mask |= reqFieldCompose
	}
	if r.Preview {
		mask |= reqFieldPreview
	}
	if r.Force {
		mask |= reqFieldForce
	}
	return mask
}

// Option presence and primary value failures share the same diagnostic.
// Check the action's mask first so a bad option cannot expose a secondary
// value error (for example, a malformed commit on an invalid selector).
var requestRules = map[string]struct {
	allowed  requestField
	refusal  string
	validate func(Request, string) error
}{
	"list":      {0, "list accepts only --profile and --json", nil},
	"create":    {reqFieldName | reqFieldPurpose | reqFieldDestination | reqFieldBough, "create requires one explicit purpose and optional destination/bough", validateCreateRequest},
	"show":      {reqFieldName, "show accepts only the group name and profile", nil},
	"collect":   {reqFieldName | reqFieldCommits, "collect requires 1 to 64 explicit full commit IDs and no promotion options", validateCollectRequest},
	"drop":      {reqFieldName | reqFieldMember | reqFieldCandidate | reqFieldIndex, "drop requires exactly one of --member, --commit, or 1-based --index", validateDropRequest},
	"replace":   {reqFieldName | reqFieldMember | reqFieldWith, "replace requires --member and a full lowercase 40-character --with commit ID", validateReplaceRequest},
	"close":     {reqFieldName | reqFieldForce, "close accepts only the group name, --profile, optional --force, and --json", nil},
	"compose":   {reqFieldName | reqFieldExpected | reqFieldPreview, "compose requires one exact expected commit ID and optional --preview", validateComposeRequest},
	"promote":   {reqFieldName | reqFieldCandidate | reqFieldExpected | reqFieldActor | reqFieldChecks | reqFieldCompose, "promote requires an exact expected commit, with optional --commit/--compose, attribution, and additive checks", validatePromotionRequest},
	"reconcile": {reqFieldName | reqFieldRecordSHA256, "reconcile requires one exact 64-character SHA-256 record digest and no creation, collection or promotion options", validateReconcileRequest},
}

func validRequest(r Request) error {
	rule, ok := requestRules[r.Action]
	if !ok {
		return errors.New("expected workset/branch list, create, collect, drop, replace, compose, show, promote, close or reconcile")
	}
	present := presentRequestFields(r)
	if present&^rule.allowed != 0 {
		return errors.New(rule.refusal)
	}
	if rule.validate != nil {
		return rule.validate(r, rule.refusal)
	}
	return nil
}

func validateCreateRequest(r Request, refusal string) error {
	if !boundedText(r.Purpose, 1024) {
		return errors.New(refusal)
	}
	_, err := resolveDestination(r.Destination, r.Bough)
	return err
}

func validateCollectRequest(r Request, refusal string) error {
	if len(r.Commits) == 0 || len(r.Commits) > maxMembers {
		return errors.New(refusal)
	}
	for _, commit := range r.Commits {
		if !state.Hex(commit, 40) {
			return errors.New("collect accepts only full lowercase 40-character commit IDs")
		}
	}
	return nil
}

func validateDropRequest(r Request, refusal string) error {
	switch presentRequestFields(r) & (reqFieldMember | reqFieldCandidate | reqFieldIndex) {
	case reqFieldMember:
		return nil
	case reqFieldIndex:
		if r.Index > 0 {
			return nil
		}
	case reqFieldCandidate:
		if !state.Hex(r.Candidate, 40) {
			return errors.New("drop --commit requires a full lowercase 40-character commit ID")
		}
		return nil
	}
	return errors.New(refusal)
}

func validateReplaceRequest(r Request, refusal string) error {
	if r.Member == "" || !state.Hex(r.With, 40) {
		return errors.New(refusal)
	}
	return nil
}

func validateComposeRequest(r Request, refusal string) error {
	if !state.Hex(r.Expected, 40) {
		return errors.New(refusal)
	}
	return nil
}

func validateReconcileRequest(r Request, refusal string) error {
	if !state.Hex(r.RecordSHA256, 64) {
		return errors.New(refusal)
	}
	return nil
}

func validatePromotionRequest(r Request, refusal string) error {
	if !state.Hex(r.Expected, 40) || (r.Actor != "" && !boundedText(r.Actor, 128)) || len(r.Checks) > 64 {
		return errors.New(refusal)
	}
	if r.Compose {
		if r.Candidate != "" {
			return errors.New("promote accepts either --compose or --commit, not both")
		}
	} else if r.Candidate != "" && (!state.Hex(r.Candidate, 40) || r.Candidate == r.Expected) {
		return errors.New("promote requires exact distinct candidate and expected commits, with optional attribution and additive checks")
	}
	for _, check := range r.Checks {
		if len(check) == 0 || len(check) > 1<<20 || strings.ContainsRune(check, 0) {
			return errors.New("promotion check is empty or exceeds its bound")
		}
	}
	return nil
}

func clearReceipts(guard *receipt.Store, d settings.DTO) error {
	snapshot, err := guard.Snapshot()
	if err != nil {
		return err
	}
	report := receipt.ValidateSnapshot(snapshot, receipt.ValidationPolicy{ReceiptRoot: d.Roots.Receipts, RepositoryRoot: d.Roots.Repository, PrimaryReference: d.Lines().Primary})
	if report.PairState != receipt.PairClear && report.PairState != receipt.PairNoLocalEvidence {
		return errors.New("protected-line receipt history is held")
	}
	return guard.Recheck()
}

func memberBookmark(name, commit string, d settings.DTO) string {
	for index := 0; ; index++ {
		namespace := "branch-member"
		if index > 0 {
			namespace += "-" + strconv.Itoa(index)
		}
		bookmark := namespace + memberSuffix(name, commit)
		if bookmark != d.Lines().Primary && !strings.HasPrefix(bookmark, d.Lines().BoughPrefix) && !(d.HistoricalMain != "" && bookmark == "main") {
			return bookmark
		}
	}
}

func verifyMembers(ctx context.Context, reader jj.Reader, d settings.DTO, operation string, members []Member) error {
	for _, member := range members {
		if member.Bookmark == d.Lines().Primary || strings.HasPrefix(member.Bookmark, d.Lines().BoughPrefix) {
			return errors.New("member anchor overlaps the selected protected-line policy")
		}
		raw, err := reader.Query(ctx, d.Roots.Repository, operation, "log", "--no-graph", "-r", "bookmarks(exact:"+strconv.Quote(member.Bookmark)+")", "-T", `commit_id ++ "\n"`)
		if err != nil || string(raw) != member.Commit+"\n" {
			return errors.Join(err, errors.New("collected member anchor is missing, conflicted or moved"))
		}
	}
	return nil
}

func workspaceTargets(ctx context.Context, reader jj.Reader, repository, operation string, additions []Member) ([]byte, error) {
	view, err := captureWorkspaceTargets(ctx, reader, repository, operation, additions)
	if err != nil {
		return nil, err
	}
	return json.Marshal(view)
}

type branchTargets struct {
	Rooms []branchWorkspace    `json:"rooms"`
	Refs  []jj.BookmarkBinding `json:"refs"`
}

func captureWorkspaceTargets(ctx context.Context, reader jj.Reader, repository, operation string, additions []Member) (branchTargets, error) {
	rooms, err := reader.RegisteredRooms(ctx, repository, operation)
	if err != nil {
		return branchTargets{}, err
	}
	bookmarks, err := reader.BookmarkBindings(ctx, repository, operation)
	if err != nil {
		return branchTargets{}, err
	}
	allowed := map[string]string{}
	for _, member := range additions {
		allowed[member.Bookmark] = member.Commit
	}

	kept := []jj.BookmarkBinding{}
	for _, row := range bookmarks {

		if target, added := allowed[row.Name]; added && (row.Remote == nil || *row.Remote == "git") {
			if !row.Present || row.Conflict || row.Normal == nil || *row.Normal != target || len(row.Removed) != 0 || len(row.Added) != 1 || row.Added[0] != target || row.Remote != nil && !row.Tracked {
				return branchTargets{}, errors.New("new member anchor or its Git mirror differs from the exact clean collected commit")
			}
			continue
		}
		kept = append(kept, row)
	}
	workspaces := make([]branchWorkspace, 0, len(rooms))
	for _, room := range rooms {
		workspaces = append(workspaces, branchWorkspace{Name: room.Name, Root: room.Root, Target: room.Target})
	}
	sort.Slice(workspaces, func(i, j int) bool { return workspaces[i].Name < workspaces[j].Name })
	return branchTargets{workspaces, kept}, nil
}

type branchWorkspace struct {
	Name   string  `json:"name"`
	Root   *string `json:"root"`
	Target string  `json:"target"`
}

// Like replica admission, collection must not export a pre-existing local
// bookmark as a side effect of an unrelated exact anchor creation.
func collectionBookmarksSettled(snapshot []byte) error {
	var view branchTargets
	if err := state.Decode(snapshot, &view); err != nil {
		return err
	}
	return jj.RequireSettledGitBookmarks(view.Refs)
}

// reacquireWait bounds how long a returned promotion waits for the shared
// lock before it gives up recording the outcome.
var reacquireWait = 2 * time.Minute

// reacquire takes the lock the delegate has just released. Another guarded
// command can win it first; that is contention, not a failure, so the wait is
// repeated up to reacquireWait. The context carries no cancellation here.
func reacquire(ctx context.Context, guard *receipt.Store, diagnostics io.Writer) (func() error, error) {
	deadline := time.Now().Add(reacquireWait)
	announced := false
	for {
		unlock, err := guard.Acquire(ctx)
		if !errors.Is(err, receipt.ErrLockHeld) || !time.Now().Before(deadline) {
			return unlock, err
		}
		if !announced && diagnostics != nil {
			_, _ = fmt.Fprintln(diagnostics, "kuku branch: the promotion has returned; waiting for another guarded command to release this profile's receipt lock before recording its outcome")
		}
		announced = true
		time.Sleep(50 * time.Millisecond)
	}
}

func promotionNative(ctx context.Context, reader jj.Reader, d settings.DTO, operation string, request Request, rc int, raw []byte) (Request, []byte, bool, error) {
	var envelope struct {
		Schema string `json:"schema"`
	}
	if len(raw) > 1<<20 || json.Unmarshal(raw, &envelope) != nil {
		return request, nil, false, errors.New("promotion returned no bounded structured result")
	}
	if envelope.Schema != "kuku.branch-train-result.v1" {
		return request, raw, false, nil
	}
	var result struct {
		Schema             string          `json:"schema"`
		State              string          `json:"state"`
		RequestedCandidate string          `json:"requested_candidate"`
		Expected           string          `json:"expected"`
		LandedCandidate    string          `json:"landed_candidate"`
		Invoked            bool            `json:"invoked"`
		ExactBaseRefused   bool            `json:"exact_base_refused_before_composition,omitempty"`
		NativeResult       json.RawMessage `json:"native_result"`
		NativeOutput       []byte          `json:"native_output,omitempty"`
		NativeExit         int             `json:"native_exit"`
		Code               string          `json:"code,omitempty"`
		Fix                string          `json:"fix,omitempty"`
	}
	if err := state.Decode(raw, &result); err != nil {
		return request, nil, false, err
	}
	if result.RequestedCandidate != request.Candidate || result.Expected != request.Expected || result.NativeExit != rc || d.Mode() != settings.LandingProjected {
		return request, nil, false, errors.New("train wrapper differs from the requested source head, expected base, profile or return status")
	}
	if !result.Invoked && result.State == "REFUSED_BEFORE_TRAIN" && rc != 0 && result.LandedCandidate == "" && bytes.Equal(result.NativeResult, []byte("null")) && len(result.NativeOutput) == 0 {
		return request, nil, true, errors.New("projected promotion refused before invoking Train: " + result.Code)
	}
	if result.Invoked && result.ExactBaseRefused && result.State == "REFUSED_BEFORE_COMPOSITION" && rc != 0 && result.LandedCandidate == "" {
		return request, nil, true, errors.New("projected promotion's exact base was refused before composition or qualification")
	}
	var native struct {
		Schema    string `json:"schema"`
		State     string `json:"state"`
		Candidate string `json:"candidate"`
	}
	if !result.Invoked || result.ExactBaseRefused || result.State != "LANDED" || !state.Hex(result.LandedCandidate, 40) || len(result.NativeOutput) != 0 || json.Unmarshal(result.NativeResult, &native) != nil || native.Schema != "bifrost.guard-qualified-landing-result.v1" || native.State != result.State || native.Candidate != result.LandedCandidate {
		return request, nil, false, errors.New("train wrapper does not contain one exact native LANDED result")
	}
	rawAncestry, err := reader.Query(ctx, d.Roots.Repository, operation, "log", "--no-graph", "-r", "commit_id("+request.Candidate+") & ancestors(commit_id("+result.LandedCandidate+"))", "-T", `commit_id ++ "\n"`)
	if err != nil || string(rawAncestry) != request.Candidate+"\n" {
		return request, nil, false, errors.Join(err, errors.New("requested source head is not an ancestor of the actual train landing candidate"))
	}
	request.Candidate = result.LandedCandidate
	return request, result.NativeResult, false, nil
}

// promotionOutcome proves what a delegated promotion did. For a proven,
// error-free trunk landing it also names the landing's terminal receipt as
// FILE@SHA256, the digest taken of the validated bytes, as kuku land prints it.
func promotionOutcome(guard *receipt.Store, d settings.DTO, settingsDigest string, r Request, rc int, raw []byte) (string, string, error) {
	var output struct {
		Schema              string                    `json:"schema"`
		State               string                    `json:"state"`
		Candidate           string                    `json:"candidate"`
		Transaction         string                    `json:"transaction_id"`
		PlanSHA256          string                    `json:"plan_sha256"`
		QualificationSHA256 string                    `json:"qualification_sha256"`
		IntentPath          string                    `json:"intent_path"`
		TerminalPath        string                    `json:"terminal_path"`
		IntentPublished     bool                      `json:"intent_published"`
		TerminalPublished   bool                      `json:"terminal_published"`
		MutationTried       bool                      `json:"mutation_tried"`
		Before              receipt.LocalObservation  `json:"before"`
		After               *receipt.LocalObservation `json:"after"`
	}
	if len(raw) > 1<<20 || json.Unmarshal(raw, &output) != nil {
		return "UNKNOWN", "", errors.New("promotion returned no bounded structured result; inspect retained landing evidence")
	}
	local := output.Schema == "kuku.local-land-result.v1"
	signed := output.Schema == "bifrost.guard-qualified-landing-result.v1" || output.Schema == "bifrost.guard-landing-result.v1"
	policy := receipt.ValidationPolicy{ReceiptRoot: d.Roots.Receipts, RepositoryRoot: d.Roots.Repository, PrimaryReference: d.Lines().Primary}

	namedPair := func(terminalState string) (intent, terminal []byte, err error) {
		if filepath.Dir(output.IntentPath) != d.Roots.Receipts || filepath.Dir(output.TerminalPath) != d.Roots.Receipts {
			return nil, nil, errors.New("promotion receipt paths differ from the selected profile")
		}
		intent, intentErr := state.Read(d.Roots.Receipts, filepath.Base(output.IntentPath), maxRecordBytes)
		terminal, terminalErr := state.Read(d.Roots.Receipts, filepath.Base(output.TerminalPath), maxRecordBytes)
		if intentErr != nil || terminalErr != nil {
			return nil, nil, errors.Join(intentErr, terminalErr, errors.New("promotion landing receipts are unreadable"))
		}
		if output.Transaction == "" || filepath.Base(output.IntentPath) != output.Transaction+".intent.json" || filepath.Base(output.TerminalPath) != output.Transaction+".terminal.json" {
			return nil, nil, errors.New("promotion receipt filenames do not bind the reported transaction")
		}
		snapshot, snapErr := guard.Snapshot()
		if snapErr != nil {
			return nil, nil, errors.Join(snapErr, errors.New("promotion receipt root snapshot is unreadable"))
		}
		report := receipt.ValidateSnapshot(snapshot, policy)
		if report.PairState != receipt.PairClear {
			return nil, nil, errors.Join(report.Err, errors.New("promotion lacks a validated exact "+terminalState+" receipt pair"))
		}
		matched := false
		for _, pair := range report.Pairs {
			if pair.Transaction == output.Transaction && pair.TerminalState == terminalState {
				matched = true
				break
			}
		}
		if !matched {
			return nil, nil, errors.New("promotion lacks a validated exact " + terminalState + " receipt pair")
		}
		intentName, terminalName := filepath.Base(output.IntentPath), filepath.Base(output.TerminalPath)
		seenIntent, seenTerminal := false, false
		for _, rec := range snapshot.Records {
			if rec.Name == intentName && bytes.Equal(rec.Raw, intent) {
				seenIntent = true
			}
			if rec.Name == terminalName && bytes.Equal(rec.Raw, terminal) {
				seenTerminal = true
			}
		}
		if !seenIntent || !seenTerminal {
			return nil, nil, errors.New("promotion receipt bytes differ from the validated receipt snapshot")
		}
		return intent, terminal, nil
	}
	if (local || signed) && output.State == "LANDED" && output.Candidate == r.Candidate {
		intent, terminal, pairErr := namedPair("LANDED")
		if pairErr != nil {
			return "UNKNOWN", "", pairErr
		}
		if local {
			i, t, pairErr := receipt.DecodeLocalPair(intent, terminal, policy)
			if pairErr != nil || i.Expected != r.Expected || i.Candidate != r.Candidate || i.SettingsSHA256 != settingsDigest || t.State != "LANDED" || !output.IntentPublished || !output.TerminalPublished || !output.MutationTried || output.Before.Primary != r.Expected || output.After == nil || output.After.Primary != r.Candidate || output.After.Git != r.Candidate {
				return "UNKNOWN", "", errors.Join(pairErr, errors.New("local promotion result and selected-profile receipt binding differ"))
			}
		} else {
			var exact struct {
				Candidate string `json:"candidate"`
				Expected  struct {
					Local string `json:"local_trunk"`
					Git   string `json:"git_trunk"`
				} `json:"expected"`
			}
			if json.Unmarshal(intent, &exact) != nil || exact.Candidate != r.Candidate || exact.Expected.Local != r.Expected || exact.Expected.Git != r.Expected || !state.Hex(output.PlanSHA256, 64) || output.Schema == "bifrost.guard-qualified-landing-result.v1" && !state.Hex(output.QualificationSHA256, 64) {
				return "UNKNOWN", "", errors.New("signed promotion receipts do not bind the requested candidate and expected tip")
			}
		}
		if err := guard.ConfirmDurableRecords(map[string][]byte{filepath.Base(output.IntentPath): intent, filepath.Base(output.TerminalPath): terminal}); err != nil {
			return "UNKNOWN", "", err
		}
		if rc != 0 {
			return "PROMOTED", "", errors.New("promotion LANDED receipts are proven but the delegate reported a completion error; never replay")
		}
		return "PROMOTED", output.TerminalPath + "@" + state.Digest(terminal), nil
	}
	if rc != 0 && output.Schema == "kuku.local-land-result.v1" && output.State == "REFUSED_BEFORE_MUTATION" && !output.IntentPublished && !output.MutationTried && !output.TerminalPublished {
		return "REFUSED", "", errors.New("protected-line promotion refused before mutation")
	}

	if rc != 0 && local && output.State == "REFUSED_BEFORE_MUTATION" && output.Candidate == r.Candidate && output.IntentPublished && output.TerminalPublished && !output.MutationTried {
		intent, terminal, pairErr := namedPair("REFUSED_BEFORE_MUTATION")
		if pairErr != nil {
			return "UNKNOWN", "", pairErr
		}
		i, t, pairErr := receipt.DecodeLocalPair(intent, terminal, policy)
		if pairErr != nil || i.Expected != r.Expected || i.Candidate != r.Candidate || i.SettingsSHA256 != settingsDigest || t.State != "REFUSED_BEFORE_MUTATION" || t.MutationTried {
			return "UNKNOWN", "", errors.Join(pairErr, errors.New("local promotion refusal and selected-profile receipt binding differ"))
		}
		if err := guard.ConfirmDurableRecords(map[string][]byte{filepath.Base(output.IntentPath): intent, filepath.Base(output.TerminalPath): terminal}); err != nil {
			return "UNKNOWN", "", err
		}
		return "REFUSED", "", errors.New("protected-line promotion refused before mutation, after its intent; the retained receipt pair records the refusal")
	}
	return "UNKNOWN", "", errors.New("promotion outcome is not proven; retain the group and inspect its delegate result and receipts")
}

type limitedOutput struct {
	bytes.Buffer
	limit int
}

func (w *limitedOutput) Write(raw []byte) (int, error) {
	if len(raw) > w.limit-w.Len() {
		return 0, errors.New("promotion result exceeds its output bound")
	}
	return w.Buffer.Write(raw)
}

func composeRecordCommitIDs(composed *ComposeRecord) []string {
	if composed == nil {
		return nil
	}
	seen := map[string]bool{}
	out := []string{}
	add := func(id string) {
		if state.Hex(id, 40) && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if composed.Squashed {
		add(composed.Candidate)
	}
	for _, mc := range composed.MemberCopies {
		add(mc.Applied)
	}
	return out
}

func listWorksets(ctx context.Context, reader jj.Reader, store *state.Store, d settings.DTO, operation string) ([]ListEntry, error) {
	repository := d.Roots.Repository
	files, err := store.List("kuku-branch-")
	if err != nil {
		return nil, err
	}
	seenPrefix := map[string]bool{}
	entries := []ListEntry{}
	for _, file := range files {
		if !strings.HasSuffix(file, "-00000000.json") || len(file) != len("kuku-branch-")+64+len("-00000000.json") {
			continue
		}
		digest := file[len("kuku-branch-") : len("kuku-branch-")+64]
		if !state.Hex(digest, 64) || seenPrefix[digest] {
			continue
		}
		seenPrefix[digest] = true
		raw, err := store.Read(file, maxRecordBytes)
		if err != nil {
			return nil, err
		}
		var first Record
		if err := state.Decode(raw, &first); err != nil {
			return nil, err
		}
		if first.Repository != repository {
			continue
		}
		h, err := readHistory(store, first.Name, repository)
		if err != nil {
			return nil, fmt.Errorf("workset %q history invalid: %w", first.Name, err)
		}
		if h.count == 0 {
			continue
		}
		latest := h.latest
		entry := ListEntry{
			Name:            latest.Name,
			State:           latest.State,
			Destination:     effectiveDestination(latest.Destination),
			Purpose:         latest.Purpose,
			Base:            latest.Expected,
			MemberCount:     len(latest.Members),
			LandedCandidate: latest.LandedCandidate,
			BoughReceipt:    latest.BoughReceipt,
			RecordSHA256:    h.digest,
		}
		switch {
		case latest.State == "CLOSED":
			entry.AnchorsStatus = "released"
		case len(latest.Members) == 0:
			entry.AnchorsStatus = "none"
		default:
			if vErr := verifyMembers(ctx, reader, d, operation, latest.Members); vErr != nil {
				entry.AnchorsStatus = "broken"
				entry.AnchorError = vErr.Error()
			} else {
				entry.AnchorsStatus = "verified"
			}
		}
		if latest.Composed != nil {
			entry.ComposedCandidate = latest.Composed.Candidate
			if entry.Base == "" {
				entry.Base = latest.Composed.Expected
			}
		}
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	return entries, nil
}

func resolveMemberSelection(members []Member, r Request) (int, error) {
	if len(members) == 0 {
		return -1, errors.New("workset has no members")
	}
	if r.Index != 0 {
		if r.Index < 1 || r.Index > len(members) {
			return -1, fmt.Errorf("member index %d is out of range (1..%d)", r.Index, len(members))
		}
		return r.Index - 1, nil
	}
	query := r.Candidate
	if query == "" {
		query = r.Member
	}
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return -1, errors.New("a member commit ID or prefix is required")
	}
	if !state.Hex(query, len(query)) || len(query) < 4 || len(query) > 40 {
		return -1, fmt.Errorf("invalid member selector %q (expected 4..40 lowercase hex characters)", query)
	}
	matched := -1
	for i, m := range members {
		if m.Commit == query {
			return i, nil
		}
		if strings.HasPrefix(m.Commit, query) {
			if matched != -1 {
				return -1, fmt.Errorf("member selector %q is ambiguous; pass the full 40-character commit ID", query)
			}
			matched = i
		}
	}
	if matched == -1 {
		return -1, fmt.Errorf("member %q is not in this workset", query)
	}
	return matched, nil
}

func workspaceTargetsDelta(ctx context.Context, reader jj.Reader, repository, operation string, additions, expectedPresent []Member) ([]byte, error) {
	rooms, err := reader.RegisteredRooms(ctx, repository, operation)
	if err != nil {
		return nil, err
	}
	bookmarks, err := reader.BookmarkBindings(ctx, repository, operation)
	if err != nil {
		return nil, err
	}
	allowedAdd := map[string]string{}
	for _, member := range additions {
		allowedAdd[member.Bookmark] = member.Commit
	}
	allowedRemove := map[string]string{}
	for _, member := range expectedPresent {
		allowedRemove[member.Bookmark] = member.Commit
	}
	kept := []jj.BookmarkBinding{}
	for _, row := range bookmarks {
		if target, added := allowedAdd[row.Name]; added && (row.Remote == nil || *row.Remote == "git") {
			if !row.Present || row.Conflict || row.Normal == nil || *row.Normal != target || len(row.Removed) != 0 || len(row.Added) != 1 || row.Added[0] != target || row.Remote != nil && !row.Tracked {
				return nil, errors.New("new member anchor or its Git mirror differs from the exact clean collected commit")
			}
			continue
		}
		if target, removed := allowedRemove[row.Name]; removed && (row.Remote == nil || *row.Remote == "git") {
			if !row.Present || row.Conflict || row.Normal == nil || *row.Normal != target {
				return nil, errors.New("removed member anchor differs from its expected recorded commit")
			}
			continue
		}
		kept = append(kept, row)
	}
	workspaces := make([]branchWorkspace, 0, len(rooms))
	for _, room := range rooms {
		workspaces = append(workspaces, branchWorkspace{Name: room.Name, Root: room.Root, Target: room.Target})
	}
	sort.Slice(workspaces, func(i, j int) bool { return workspaces[i].Name < workspaces[j].Name })
	return json.Marshal(struct {
		Rooms []branchWorkspace    `json:"rooms"`
		Refs  []jj.BookmarkBinding `json:"refs"`
	}{workspaces, kept})
}

func dropMember(ctx context.Context, binding *kukulocal.Binding, guard *receipt.Store, store *state.Store, d settings.DTO, profileSHA string, r Request, h *history, op string, result *Result, setResult func()) error {
	idx, err := resolveMemberSelection(h.latest.Members, r)
	if err != nil {
		result.Fix = "inspect kuku workset show " + r.Name + " --json and select an existing member by its full commit ID with --member"
		return err
	}
	dropped := h.latest.Members[idx]
	if !validMemberBookmark(r.Name, dropped.Bookmark, dropped.Commit) {
		return errors.New("refusing to remove an anchor not owned by this workset")
	}
	beforeTargets, err := workspaceTargetsDelta(ctx, binding.Reader, d.Roots.Repository, op, nil, []Member{dropped})
	if err != nil {
		return err
	}
	if err := collectionBookmarksSettled(beforeTargets); err != nil {
		return err
	}
	guardFile, err := guard.HeldFile()
	if err != nil {
		return err
	}
	var cleanup abandonOutcome
	if h.latest.Composed != nil {
		var cleanupErr error
		cleanup, cleanupErr = abandonComposedIfUnreferenced(ctx, binding.Reader, d, guardFile, h.latest.Composed, nil)
		if cleanupErr != nil {
			return cleanupErr
		}
		if len(cleanup.Abandoned) > 0 {
			op, err = binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
			if err != nil {
				return err
			}
		}
	}
	mutator := refcas.Mutator{Executable: binding.Reader.Executable, Env: binding.Reader.Env, Dir: d.Roots.Repository, ExtraFiles: []*os.File{guardFile}}
	anchor, err := profile.ProtectedReference(dropped.Bookmark)
	if err != nil {
		return err
	}
	if err := binding.Recheck(ctx); err != nil {
		return err
	}
	if _, err := mutator.DeleteNoProjectionAtOperation(ctx, d.Roots.Repository, anchor, op); err != nil {
		return errors.Join(err, errors.New("failed to remove dropped member anchor"))
	}
	afterOp, err := binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil {
		return err
	}
	afterTargets, err := workspaceTargetsDelta(ctx, binding.Reader, d.Roots.Repository, afterOp, nil, nil)
	if err != nil || !bytes.Equal(beforeTargets, afterTargets) {
		return errors.Join(err, errors.New("dropping member anchor changed unrelated workspace targets or protected references"))
	}
	nextMembers := make([]Member, 0, len(h.latest.Members)-1)
	nextMembers = append(nextMembers, h.latest.Members[:idx]...)
	nextMembers = append(nextMembers, h.latest.Members[idx+1:]...)
	if err := verifyMembers(ctx, binding.Reader, d, afterOp, nextMembers); err != nil {
		return err
	}
	if err := binding.Recheck(ctx); err != nil {
		return err
	}
	record := h.latest
	record.ProfileSHA256, record.Operation, record.Action = profileSHA, afterOp, "drop"
	record.Members = nextMembers
	record.State = "COLLECTED"
	if len(nextMembers) == 0 {
		record.State = "OPEN"
	}
	record.Candidate, record.Expected, record.Actor, record.Checks, record.Delegate, record.DelegateExit = "", "", "", nil, nil, nil
	record.LandedCandidate, record.BoughReceipt = "", ""
	record.Composed, record.Survival = nil, nil
	if err := h.append(store, record); err != nil {
		return err
	}
	setResult()
	result.RemovedAnchors = []string{dropped.Bookmark}
	result.AbandonedCommits = cleanup.Abandoned
	result.RetainedCommits = cleanup.Retained
	result.RetainedReason = cleanup.Reason
	return nil
}

func replaceMember(ctx context.Context, binding *kukulocal.Binding, guard *receipt.Store, store *state.Store, d settings.DTO, profileSHA string, r Request, h *history, op string, result *Result, setResult func()) error {
	idx, err := resolveMemberSelection(h.latest.Members, r)
	if err != nil {
		result.Fix = "inspect kuku workset show " + r.Name + " --json and select an existing member by its full commit ID with --member"
		return err
	}
	oldMember := h.latest.Members[idx]
	if !validMemberBookmark(r.Name, oldMember.Bookmark, oldMember.Commit) {
		return errors.New("refusing to replace an anchor not owned by this workset")
	}
	for _, m := range h.latest.Members {
		if m.Commit == r.With {
			result.Fix = "inspect kuku workset show " + r.Name + " --json and choose a commit outside the workset for --with"
			return errors.New("replacement commit is already a member of this workset")
		}
	}
	facts, readErr := binding.Reader.RoomCommit(ctx, d.Roots.Repository, op, r.With)
	if readErr != nil || facts.Conflict {
		return errors.Join(readErr, errors.New("replacement commit is unavailable or conflicted"))
	}
	newBookmark := memberBookmark(r.Name, r.With, d)
	raw, readErr := binding.Reader.Query(ctx, d.Roots.Repository, op, "bookmark", "list", "exact:"+newBookmark, "-T", `name ++ "\n"`)
	if readErr != nil || len(raw) != 0 {
		return errors.Join(readErr, errors.New("replacement member anchor is already present"))
	}
	newMember := Member{Commit: r.With, Bookmark: newBookmark}
	beforeTargets, err := workspaceTargetsDelta(ctx, binding.Reader, d.Roots.Repository, op, nil, []Member{oldMember})
	if err != nil {
		return err
	}
	if err := collectionBookmarksSettled(beforeTargets); err != nil {
		return err
	}
	guardFile, err := guard.HeldFile()
	if err != nil {
		return err
	}
	mutator := refcas.Mutator{Executable: binding.Reader.Executable, Env: binding.Reader.Env, Dir: d.Roots.Repository, ExtraFiles: []*os.File{guardFile}}
	newAnchor, err := profile.ProtectedReference(newMember.Bookmark)
	if err != nil {
		return err
	}
	oldAnchor, err := profile.ProtectedReference(oldMember.Bookmark)
	if err != nil {
		return err
	}
	if err := binding.Recheck(ctx); err != nil {
		return err
	}

	if _, err := mutator.CreateNoProjection(ctx, d.Roots.Repository, newAnchor, newMember.Commit); err != nil {
		return errors.Join(err, errors.New("failed to anchor replacement member"))
	}
	midOp, err := binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil {
		return errors.Join(err, fmt.Errorf("replacement anchor %s created before failure; old anchor %s retained", newMember.Bookmark, oldMember.Bookmark))
	}
	if err := verifyMembers(ctx, binding.Reader, d, midOp, []Member{newMember, oldMember}); err != nil {
		return errors.Join(err, fmt.Errorf("replacement anchor %s created before failure; old anchor %s retained", newMember.Bookmark, oldMember.Bookmark))
	}
	midTargets, err := workspaceTargetsDelta(ctx, binding.Reader, d.Roots.Repository, midOp, []Member{newMember}, []Member{oldMember})
	if err != nil || !bytes.Equal(beforeTargets, midTargets) {
		return errors.Join(err, fmt.Errorf("anchoring replacement %s changed unrelated workspace targets; old anchor %s retained", newMember.Bookmark, oldMember.Bookmark))
	}
	var cleanup abandonOutcome
	if h.latest.Composed != nil {
		var cleanupErr error
		cleanup, cleanupErr = abandonComposedIfUnreferenced(ctx, binding.Reader, d, guardFile, h.latest.Composed, nil)
		if cleanupErr != nil {
			return errors.Join(cleanupErr, fmt.Errorf("replacement anchor %s created before failure; old anchor %s retained", newMember.Bookmark, oldMember.Bookmark))
		}
		if len(cleanup.Abandoned) > 0 {
			midOp, err = binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
			if err != nil {
				return err
			}
		}
	}
	if err := binding.Recheck(ctx); err != nil {
		return errors.Join(err, fmt.Errorf("replacement anchor %s created before failure; old anchor %s retained", newMember.Bookmark, oldMember.Bookmark))
	}
	if _, err := mutator.DeleteNoProjectionAtOperation(ctx, d.Roots.Repository, oldAnchor, midOp); err != nil {
		return errors.Join(err, fmt.Errorf("replacement anchor %s is active; failed to delete old anchor %s", newMember.Bookmark, oldMember.Bookmark))
	}
	afterOp, err := binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil {
		return err
	}
	afterTargets, err := workspaceTargetsDelta(ctx, binding.Reader, d.Roots.Repository, afterOp, []Member{newMember}, nil)
	if err != nil || !bytes.Equal(beforeTargets, afterTargets) {
		return errors.Join(err, errors.New("replacing member anchor changed unrelated workspace targets or protected references"))
	}
	nextMembers := append([]Member(nil), h.latest.Members...)
	nextMembers[idx] = newMember
	if err := verifyMembers(ctx, binding.Reader, d, afterOp, nextMembers); err != nil {
		return err
	}
	if err := binding.Recheck(ctx); err != nil {
		return err
	}
	record := h.latest
	record.ProfileSHA256, record.Operation, record.Action, record.State = profileSHA, afterOp, "replace", "COLLECTED"
	record.Members = nextMembers
	record.Candidate, record.Expected, record.Actor, record.Checks, record.Delegate, record.DelegateExit = "", "", "", nil, nil, nil
	record.LandedCandidate, record.BoughReceipt = "", ""
	record.Composed, record.Survival = nil, nil
	if err := h.append(store, record); err != nil {
		return err
	}
	setResult()
	result.RemovedAnchors = []string{oldMember.Bookmark}
	result.AbandonedCommits = cleanup.Abandoned
	result.RetainedCommits = cleanup.Retained
	result.RetainedReason = cleanup.Reason
	return nil
}

func closeWorkset(ctx context.Context, binding *kukulocal.Binding, guard *receipt.Store, store *state.Store, d settings.DTO, profileSHA string, r Request, h *history, op string, result *Result, setResult func()) error {
	if h.count == 0 {
		return errors.New("purpose group does not exist; create it explicitly")
	}
	if h.latest.State == "CLOSED" {
		return errors.New("workset is already closed")
	}
	if held(h.latest.State) {
		return errors.New("workset has an unresolved lifecycle effect; reconcile before closing")
	}
	if h.latest.State != "PROMOTED" && len(h.latest.Members) > 0 && !r.Force {
		return errors.New("unpromoted workset has collected members; pass --force to close and remove its anchors and unpromoted composed commits")
	}
	guardFile, err := guard.HeldFile()
	if err != nil {
		return err
	}
	mutator := refcas.Mutator{Executable: binding.Reader.Executable, Env: binding.Reader.Env, Dir: d.Roots.Repository, ExtraFiles: []*os.File{guardFile}}

	presentOwned := []Member{}
	for _, m := range h.latest.Members {
		if !validMemberBookmark(r.Name, m.Bookmark, m.Commit) {
			return fmt.Errorf("member anchor %q is not owned by workset %q", m.Bookmark, r.Name)
		}
		if m.Bookmark == d.Lines().Primary || strings.HasPrefix(m.Bookmark, d.Lines().BoughPrefix) {
			return errors.New("member anchor overlaps protected-line policy")
		}
		raw, qErr := binding.Reader.Query(ctx, d.Roots.Repository, op, "log", "--no-graph", "-r", "bookmarks(exact:"+strconv.Quote(m.Bookmark)+")", "-T", `commit_id ++ "\n"`)
		if qErr != nil {
			return qErr
		}
		got := strings.TrimSpace(string(raw))
		if got == "" {
			continue
		}
		if got != m.Commit {
			return fmt.Errorf("member anchor %q moved from %s to %s; refusing to delete a foreign ref", m.Bookmark, m.Commit, got)
		}
		presentOwned = append(presentOwned, m)
	}
	beforeTargets, err := workspaceTargetsDelta(ctx, binding.Reader, d.Roots.Repository, op, nil, presentOwned)
	if err != nil {
		return err
	}
	if len(presentOwned) > 0 {
		if err := collectionBookmarksSettled(beforeTargets); err != nil {
			return err
		}
	}

	// Only abandon unpromoted, unreferenced composed commits. Promoted commits
	// and any commits referenced by external descendants, workspaces, or
	// bookmarks (including other worksets' anchors) are preserved intact.
	var cleanup abandonOutcome
	curOp := op
	if h.latest.State != "PROMOTED" && h.latest.Composed != nil {
		var cleanupErr error
		cleanup, cleanupErr = abandonComposedIfUnreferenced(ctx, binding.Reader, d, guardFile, h.latest.Composed, nil)
		if cleanupErr != nil {
			return cleanupErr
		}
		if len(cleanup.Abandoned) > 0 {
			curOp, err = binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
			if err != nil {
				return err
			}
		}
	}

	removed := []string{}
	for _, m := range presentOwned {
		if err := binding.Recheck(ctx); err != nil {
			return err
		}
		anchor, pErr := profile.ProtectedReference(m.Bookmark)
		if pErr != nil {
			return pErr
		}
		if _, dErr := mutator.DeleteNoProjectionAtOperation(ctx, d.Roots.Repository, anchor, curOp); dErr != nil {
			return errors.Join(dErr, fmt.Errorf("failed to delete workset anchor %s", m.Bookmark))
		}
		curOp, err = binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
		if err != nil {
			return err
		}
		removed = append(removed, m.Bookmark)
	}
	afterTargets, err := workspaceTargetsDelta(ctx, binding.Reader, d.Roots.Repository, curOp, nil, nil)
	if err != nil || !bytes.Equal(beforeTargets, afterTargets) {
		return errors.Join(err, errors.New("closing workset changed unrelated workspace targets or protected references"))
	}
	if err := binding.Recheck(ctx); err != nil {
		return err
	}
	record := h.latest
	record.ProfileSHA256, record.Operation, record.Action, record.State = profileSHA, curOp, "close", "CLOSED"
	record.Candidate, record.Expected, record.Actor, record.Checks, record.Delegate, record.DelegateExit = "", "", "", nil, nil, nil
	record.Composed, record.Survival = nil, nil
	if err := h.append(store, record); err != nil {
		return err
	}
	setResult()
	result.RemovedAnchors = removed
	result.AbandonedCommits = cleanup.Abandoned
	result.RetainedCommits = cleanup.Retained
	result.RetainedReason = cleanup.Reason
	return nil
}

func publicBoughRoots(cfg settings.Configuration) (boughpublic.Roots, error) {
	d := cfg.View()
	if !state.Hex(cfg.Digest(), 64) || d.RepositoryIdentity == nil || d.Policy != "wild" || d.Mode() != settings.LandingLocal {
		return boughpublic.Roots{}, errors.New("public bough promotion requires a physical local-policy project profile")
	}
	raw, err := state.Encode(*d.RepositoryIdentity)
	if err != nil {
		return boughpublic.Roots{}, err
	}
	return boughpublic.Roots{Boughs: d.Roots.Boughs, State: d.Roots.State, RepositorySHA256: state.Digest(raw)}, nil
}

func lookupPublicBough(ctx context.Context, cfg settings.Configuration, boughName string) (boughpublic.Live, error) {
	if !boughNamePattern.MatchString(boughName) {
		return boughpublic.Live{}, fmt.Errorf("invalid bough name %q", boughName)
	}
	if cfg.View().StonesMode() == settings.StonesOff {
		ctx = qualification.RequireOffDescendantContainment(ctx)
	}
	_, snapshot, err := kukulocal.PublicBoughSnapshot(ctx, cfg)
	if err != nil {
		return boughpublic.Live{}, err
	}
	for _, row := range snapshot.Generations() {
		if row.Formation.Name == boughName {
			if row.Event.Phase != "complete" {
				return row, fmt.Errorf("BOUGH_INCOMPLETE: bough %q has an unfinished %s operation at phase %s", boughName, row.Intent.Kind, row.Event.Phase)
			}
			return row, nil
		}
	}
	return boughpublic.Live{}, fmt.Errorf("BOUGH_UNKNOWN: no current nonterminal bough named %q (missing or retired)", boughName)
}

func promoteBoughWorkset(
	ctx context.Context,
	binding *kukulocal.Binding,
	guard *receipt.Store,
	store *state.Store,
	configuration settings.Configuration,
	ref state.Reference,
	d settings.DTO,
	boughName string,
	r Request,
	h *history,
	record Record,
	preComposeTargets []byte,
	newlyComposed *ComposeRecord,
	streams guardruntime.Streams,
	result *Result,
	setResult func(),
	unlockPtr *func() error,
) (Result, error) {
	roots, err := publicBoughRoots(configuration)
	if err != nil {
		return *result, err
	}
	record.State, record.Candidate, record.Expected, record.Actor, record.Checks = "PROMOTING", r.Candidate, r.Expected, r.Actor, nil
	if record.Actor == "" {
		record.Actor = "local"
	}
	if err := h.append(store, record); err != nil {
		return *result, err
	}
	setResult()

	unlockFn := *unlockPtr
	*unlockPtr = nil
	if err := unlockFn(); err != nil {
		return *result, err
	}
	landCtx := ctx
	if configuration.View().StonesMode() == settings.StonesOff {
		landCtx = qualification.RequireOffDescendantContainment(landCtx)
	}
	var landResult kukuland.Result
	var landErr error
	observation, obsErr := kukulocal.NewPublicBoughObservation(landCtx, configuration, roots, kukusetup.NewOFFDutyVerifier(configuration))
	if obsErr != nil {
		landErr = obsErr
	} else {
		engine, engErr := kukuland.New(configuration, roots, ref, observation)
		if engErr != nil {
			landErr = errors.Join(engErr, observation.Close())
		} else {
			landResult, landErr = engine.Land(landCtx, kukuland.Request{
				Name:      boughName,
				Candidate: r.Candidate,
				Expected:  r.Expected,
				Actor:     record.Actor,
			}, streams)
			landErr = errors.Join(landErr, landCtx.Err(), observation.Close())
		}
	}
	rawDelegate, encErr := json.Marshal(landResult)
	if encErr == nil && json.Valid(rawDelegate) && len(rawDelegate) <= 1<<20 {
		record.Delegate = rawDelegate
		result.Delegate = rawDelegate
	}
	rc := 0
	if landErr != nil {
		rc = 1
	}
	record.DelegateExit = &rc

	reconcileCtx := context.WithoutCancel(ctx)
	reacquired, err := reacquire(reconcileCtx, guard, streams.Stderr)
	if err != nil {
		return *result, errors.Join(err, landErr, errors.New("bough promotion returned; inspect its retained intent and bough receipt, never replay"))
	}
	*unlockPtr = reacquired
	fresh, err := readHistory(store, r.Name, d.Roots.Repository)
	if err != nil || fresh.digest != h.digest {
		return *result, errors.Join(err, landErr, errors.New("workset changed while bough promotion was delegated"))
	}
	if err := binding.Recheck(reconcileCtx); err != nil {
		return *result, errors.Join(err, landErr)
	}
	record.Operation, err = binding.Reader.CaptureOperation(reconcileCtx, d.Roots.Repository)
	if err != nil {
		return *result, errors.Join(err, landErr)
	}

	var outcomeErr error
	stateValue := "UNKNOWN"
	switch {
	case landErr == nil && landResult.State == "LOCAL_LANDED" && landResult.Phase == "complete" && landResult.Head == r.Candidate && landResult.Record != "":

		verifiedRow, verifyErr := lookupPublicBough(reconcileCtx, configuration, boughName)
		if verifyErr != nil || verifiedRow.Key != landResult.Bough || verifiedRow.Event.Head != r.Candidate || verifiedRow.Event.Phase != "complete" {
			stateValue = "UNKNOWN"
			record.BoughReceipt = landResult.Record
			outcomeErr = errors.Join(verifyErr, errors.New("public bough custody did not confirm the landed head after promotion"))
		} else {
			stateValue = "PROMOTED"
			record.LandedCandidate = r.Candidate
			record.BoughReceipt = landResult.Record
		}
	case landResult.Record == "":

		stateValue = "REFUSED"
		outcomeErr = landErr
		if newlyComposed != nil {
			guardFile, fileErr := guard.HeldFile()
			var cleanupErr error
			if fileErr != nil {
				cleanupErr = fileErr
			} else {
				var cleanup abandonOutcome
				cleanup, cleanupErr = abandonComposedIfUnreferenced(reconcileCtx, binding.Reader, d, guardFile, newlyComposed, preComposeTargets)
				result.AbandonedCommits = append(result.AbandonedCommits, cleanup.Abandoned...)
				result.RetainedCommits = append(result.RetainedCommits, cleanup.Retained...)
				if cleanup.Reason != "" {
					result.RetainedReason = cleanup.Reason
				}
			}
			if cleanupErr == nil {
				record.Composed = nil
			} else {
				outcomeErr = errors.Join(outcomeErr, cleanupErr)
			}
		}
	default:
		stateValue = "UNKNOWN"
		record.BoughReceipt = landResult.Record
		outcomeErr = errors.Join(landErr, errors.New("public bough promotion outcome is uncertain; inspect retained bough receipt before retrying"))
	}
	record.State = stateValue
	appendErr := h.append(store, record)
	setResult()
	return *result, errors.Join(appendErr, outcomeErr)
}
