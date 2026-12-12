package kukubranch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/profile"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/refcas"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

type Request struct {
	Action, Name, Purpose, RecordSHA256, Candidate, Expected, Actor string
	Commits, Checks                                                 []string
}

type Promote func(context.Context, string, string, string, string, []string, bool, guardruntime.Streams) int

type Result struct {
	Schema       string          `json:"schema"`
	Authority    bool            `json:"authority"`
	Code         string          `json:"code"`
	State        string          `json:"state"`
	Fix          string          `json:"fix"`
	Error        string          `json:"error,omitempty"`
	RecordSHA256 string          `json:"record_sha256,omitempty"`
	Record       *Record         `json:"record,omitempty"`
	Delegate     json.RawMessage `json:"delegate,omitempty"`
}

func Run(ctx context.Context, reference string, request Request, asJSON bool, streams guardruntime.Streams, admit kukulocal.AdmissionFactory, promote Promote) int {
	if streams.Stdout == nil {
		streams.Stdout = io.Discard
	}
	if streams.Stderr == nil {
		streams.Stderr = io.Discard
	}
	result, err := run(ctx, reference, request, streams, admit, promote)
	result.Schema = "kuku.branch-result.v1"
	if err != nil {
		result.Code, result.Fix, result.Error = "BRANCH_REFUSED", "inspect the selected profile, exact members and retained branch records; never replay an unknown promotion or member-anchor effect", err.Error()
		if errors.Is(err, kukulocal.ErrBoughScopeUnverified) {
			result.Code = "BOUGH_SCOPE_UNVERIFIED"
			result.Fix = "inspect live Bough ownership and public Bough custody before promoting this candidate; no PROMOTING record was written"
		}
		if result.State == "" {
			result.State = "REFUSED"
		}
	} else {
		result.Code = "BRANCH_" + result.State
	}
	var outputErr error
	if asJSON {
		outputErr = json.NewEncoder(streams.Stdout).Encode(result)
	} else if err == nil {
		_, outputErr = fmt.Fprintf(streams.Stdout, "%s %s\n", result.Code, request.Name)
	}
	if outputErr != nil {
		fmt.Fprintln(streams.Stderr, "BRANCH_REPORT_FAILED: inspect retained branch and landing records before retrying")
		return 1
	}
	if err != nil {
		fmt.Fprintf(streams.Stderr, "%s: %s\nfix: %s\n", result.Code, strconv.QuoteToGraphic(result.Error), result.Fix)
		return 1
	}
	return 0
}

func run(ctx context.Context, reference string, r Request, streams guardruntime.Streams, admit kukulocal.AdmissionFactory, promote Promote) (result Result, err error) {
	if ctx == nil || !namePattern.MatchString(r.Name) {
		return result, errors.New("an exact neutral purpose-group name and context are required")
	}
	if err := validRequest(r); err != nil {
		return result, err
	}
	ref, err := state.ParseReference(reference)
	if err != nil {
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
	if err := checkDefaultBeforeMutation(ctx, r.Action, binding); err != nil {
		return result, err
	}
	store, err := state.OpenExistingWriter(d.Roots.State, []string{d.Roots.Repository, d.Roots.Receipts, d.Roots.Workspaces, d.Roots.Install, d.Roots.Boughs})
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	h, err := readHistory(store, r.Name, d.Roots.Repository)
	if err != nil {
		return result, err
	}
	setResult := func() {
		if h.count != 0 {
			copy := h.latest
			result.Record, result.RecordSHA256, result.State = &copy, h.digest, copy.State
		}
	}
	setResult()
	if r.Action == "show" {
		if h.count == 0 {
			return result, errors.New("purpose group does not exist; create it explicitly")
		}
		operation, readErr := binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
		if readErr != nil {
			return result, readErr
		}
		if !held(h.latest.State) {
			if err := verifyMembers(ctx, binding.Reader, d, operation, h.latest.Members); err != nil {
				return result, err
			}
		}
		return result, binding.Recheck(ctx)
	}
	if r.Action == "reconcile" {
		err = reconcile(ctx, binding, guard, store, d, configuration.Digest(), r, &h, &result, setResult)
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
			return result, errors.New("purpose group already exists; no group is inferred or replaced")
		}
		record := Record{Name: r.Name, Purpose: r.Purpose, Repository: d.Roots.Repository, ProfileSHA256: configuration.Digest(), Action: "create", State: "OPEN", Operation: op, Members: []Member{}}
		err = h.append(store, record)
		setResult()
		return result, err
	}
	if h.count == 0 || held(h.latest.State) || h.latest.State == "PROMOTED" {
		return result, errors.New("branch must exist and be open, with no unresolved lifecycle effect")
	}
	if err := verifyMembers(ctx, binding.Reader, d, op, h.latest.Members); err != nil {
		return result, err
	}
	record := h.latest
	record.ProfileSHA256, record.Operation, record.Action = configuration.Digest(), op, r.Action
	record.Candidate, record.Expected, record.Actor, record.Checks, record.Delegate, record.DelegateExit = "", "", "", nil, nil, nil
	record.LandedCandidate = ""
	if r.Action == "collect" {
		if len(record.Members)+len(r.Commits) > maxMembers {
			return result, errors.New("purpose group exceeds 64 exact members")
		}
		seen := map[string]bool{}
		for _, member := range record.Members {
			seen[member.Commit] = true
		}
		newMembers := []Member{}
		for _, commit := range r.Commits {
			if seen[commit] {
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
	if len(record.Members) == 0 {
		return result, errors.New("an empty purpose group cannot promote work")
	}
	if _, err := binding.Reader.RoomCommit(ctx, d.Roots.Repository, op, r.Candidate); err != nil {
		return result, err
	}
	for _, member := range record.Members {
		raw, err := binding.Reader.Query(ctx, d.Roots.Repository, op, "log", "--no-graph", "-r", "commit_id("+member.Commit+") & ancestors(commit_id("+r.Candidate+"))", "-T", `commit_id ++ "\n"`)
		if err != nil || string(raw) != member.Commit+"\n" {
			return result, errors.Join(err, errors.New("promotion candidate does not contain every collected exact member"))
		}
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
	if unwrapErr == nil {
		stateValue, outcomeErr = promotionOutcome(guard, d, configuration.Digest(), receiptRequest, rc, nativeResult)
	} else if refused {
		stateValue = "REFUSED"
	}
	record.State = stateValue
	if stateValue == "PROMOTED" {
		record.LandedCandidate = receiptRequest.Candidate
	}
	err = h.append(store, record)
	setResult()
	return result, errors.Join(err, outcomeErr)
}

func checkDefaultBeforeMutation(ctx context.Context, action string, binding *kukulocal.Binding) error {
	switch action {
	case "create", "collect", "promote":
		if binding.CheckDefaultNow != nil {
			return binding.CheckDefaultNow(ctx)
		}
	}
	return nil
}

func validRequest(r Request) error {
	switch r.Action {
	case "create":
		if !boundedText(r.Purpose, 1024) || r.RecordSHA256 != "" || len(r.Commits) != 0 || r.Candidate != "" || r.Expected != "" || r.Actor != "" || len(r.Checks) != 0 {
			return errors.New("create requires one explicit purpose and no work or promotion options")
		}
	case "show":
		if r.Purpose != "" || r.RecordSHA256 != "" || len(r.Commits) != 0 || r.Candidate != "" || r.Expected != "" || r.Actor != "" || len(r.Checks) != 0 {
			return errors.New("show accepts only the group name and profile")
		}
	case "collect":
		if len(r.Commits) == 0 || len(r.Commits) > maxMembers || r.Purpose != "" || r.RecordSHA256 != "" || r.Candidate != "" || r.Expected != "" || r.Actor != "" || len(r.Checks) != 0 {
			return errors.New("collect requires 1 to 64 explicit full commit IDs and no promotion options")
		}
		for _, commit := range r.Commits {
			if !state.Hex(commit, 40) {
				return errors.New("collect accepts only full lowercase 40-character commit IDs")
			}
		}
	case "promote":
		if r.Purpose != "" || r.RecordSHA256 != "" || len(r.Commits) != 0 || !state.Hex(r.Candidate, 40) || !state.Hex(r.Expected, 40) || r.Candidate == r.Expected || r.Actor != "" && !boundedText(r.Actor, 128) || len(r.Checks) > 64 {
			return errors.New("promote requires exact distinct candidate and expected commits, with optional attribution and additive checks")
		}
		for _, check := range r.Checks {
			if len(check) == 0 || len(check) > 1<<20 || strings.ContainsRune(check, 0) {
				return errors.New("promotion check is empty or exceeds its bound")
			}
		}
	case "reconcile":
		if !state.Hex(r.RecordSHA256, 64) || r.Purpose != "" || len(r.Commits) != 0 || r.Candidate != "" || r.Expected != "" || r.Actor != "" || len(r.Checks) != 0 {
			return errors.New("reconcile requires one exact 64-character SHA-256 record digest and no creation, collection or promotion options")
		}
	default:
		return errors.New("expected branch create, collect, show, promote or reconcile")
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
	rooms, err := reader.RegisteredRooms(ctx, repository, operation)
	if err != nil {
		return nil, err
	}
	bookmarks, err := reader.BookmarkBindings(ctx, repository, operation)
	if err != nil {
		return nil, err
	}
	allowed := map[string]string{}
	for _, member := range additions {
		allowed[member.Bookmark] = member.Commit
	}

	kept := []jj.BookmarkBinding{}
	for _, row := range bookmarks {

		if target, added := allowed[row.Name]; added && (row.Remote == nil || *row.Remote == "git") {
			if !row.Present || row.Conflict || row.Normal == nil || *row.Normal != target || len(row.Removed) != 0 || len(row.Added) != 1 || row.Added[0] != target || row.Remote != nil && !row.Tracked {
				return nil, errors.New("new member anchor or its Git mirror differs from the exact clean collected commit")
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

type branchWorkspace struct {
	Name   string  `json:"name"`
	Root   *string `json:"root"`
	Target string  `json:"target"`
}

func collectionBookmarksSettled(snapshot []byte) error {
	var view struct {
		Rooms []branchWorkspace    `json:"rooms"`
		Refs  []jj.BookmarkBinding `json:"refs"`
	}
	if err := state.Decode(snapshot, &view); err != nil {
		return err
	}
	return jj.RequireSettledGitBookmarks(view.Refs)
}

var reacquireWait = 2 * time.Minute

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

func promotionOutcome(guard *receipt.Store, d settings.DTO, settingsDigest string, r Request, rc int, raw []byte) (string, error) {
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
		return "UNKNOWN", errors.New("promotion returned no bounded structured result; inspect retained landing evidence")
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
			return "UNKNOWN", pairErr
		}
		if local {
			i, t, pairErr := receipt.DecodeLocalPair(intent, terminal, policy)
			if pairErr != nil || i.Expected != r.Expected || i.Candidate != r.Candidate || i.SettingsSHA256 != settingsDigest || t.State != "LANDED" || !output.IntentPublished || !output.TerminalPublished || !output.MutationTried || output.Before.Primary != r.Expected || output.After == nil || output.After.Primary != r.Candidate || output.After.Git != r.Candidate {
				return "UNKNOWN", errors.Join(pairErr, errors.New("local promotion result and selected-profile receipt binding differ"))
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
				return "UNKNOWN", errors.New("signed promotion receipts do not bind the requested candidate and expected tip")
			}
		}
		if err := guard.ConfirmDurableRecords(map[string][]byte{filepath.Base(output.IntentPath): intent, filepath.Base(output.TerminalPath): terminal}); err != nil {
			return "UNKNOWN", err
		}
		if rc != 0 {
			return "PROMOTED", errors.New("promotion LANDED receipts are proven but the delegate reported a completion error; never replay")
		}
		return "PROMOTED", nil
	}
	if rc != 0 && output.Schema == "kuku.local-land-result.v1" && output.State == "REFUSED_BEFORE_MUTATION" && !output.IntentPublished && !output.MutationTried && !output.TerminalPublished {
		return "REFUSED", errors.New("protected-line promotion refused before mutation")
	}

	if rc != 0 && local && output.State == "REFUSED_BEFORE_MUTATION" && output.Candidate == r.Candidate && output.IntentPublished && output.TerminalPublished && !output.MutationTried {
		intent, terminal, pairErr := namedPair("REFUSED_BEFORE_MUTATION")
		if pairErr != nil {
			return "UNKNOWN", pairErr
		}
		i, t, pairErr := receipt.DecodeLocalPair(intent, terminal, policy)
		if pairErr != nil || i.Expected != r.Expected || i.Candidate != r.Candidate || i.SettingsSHA256 != settingsDigest || t.State != "REFUSED_BEFORE_MUTATION" || t.MutationTried {
			return "UNKNOWN", errors.Join(pairErr, errors.New("local promotion refusal and selected-profile receipt binding differ"))
		}
		if err := guard.ConfirmDurableRecords(map[string][]byte{filepath.Base(output.IntentPath): intent, filepath.Base(output.TerminalPath): terminal}); err != nil {
			return "UNKNOWN", err
		}
		return "REFUSED", errors.New("protected-line promotion refused before mutation, after its intent; the retained receipt pair records the refusal")
	}
	return "UNKNOWN", errors.New("promotion outcome is not proven; retain the group and inspect its delegate result and receipts")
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

