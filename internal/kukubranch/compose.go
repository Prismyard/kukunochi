package kukubranch

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"crypto/rand"

	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/refcas"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

const composeCleanupTimeout = 15 * time.Second

// ComposeConflictError reports that composing exact collected members onto the
// expected tip produced a merge conflict. No conflict is resolved silently and
// no protected reference is moved.
type ComposeConflictError struct {
	Expected string
	Paths    []string
	Members  []string
}

func (e *ComposeConflictError) Error() string {
	var parts []string
	if len(e.Paths) > 0 {
		parts = append(parts, "paths="+strings.Join(e.Paths, ","))
	}
	if len(e.Members) > 0 {
		parts = append(parts, "members="+strings.Join(e.Members, ","))
	}
	if len(parts) == 0 {
		return "composing collected members onto expected tip produced a conflict"
	}
	return "composing collected members onto expected tip produced a conflict (" + strings.Join(parts, "; ") + ")"
}

// MemberSurvival records whether one exact collected member commit's intended
// change survived into the candidate by tree-entry identity (without reading
// file contents or guessing from line counts).
type MemberSurvival struct {
	Commit           string   `json:"commit"`
	Survived         bool     `json:"survived"`
	Reason           string   `json:"reason"`
	ExpectedPaths    []string `json:"expected_paths,omitempty"`
	MatchedPaths     []string `json:"matched_paths,omitempty"`
	MissingPaths     []string `json:"missing_paths,omitempty"`
	ChangedPaths     []string `json:"changed_paths,omitempty"`
	ChangedByMembers []string `json:"changed_by_members,omitempty"`
}

// SurvivalReport summarizes member survival and any unrelated work present
// between expected and candidate.
type SurvivalReport struct {
	Expected         string           `json:"expected"`
	Candidate        string           `json:"candidate"`
	AllSurvived      bool             `json:"all_survived"`
	Status           string           `json:"status,omitempty"`
	Reason           string           `json:"reason,omitempty"`
	Members          []MemberSurvival `json:"members"`
	UnrelatedCommits []string         `json:"unrelated_commits,omitempty"`
	UnrelatedPaths   []string         `json:"unrelated_paths,omitempty"`
}

// ComposedMember binds one exact original collected commit to the linear
// single-parent commit applied onto the composition stack.
type ComposedMember struct {
	Original string `json:"original"`
	Applied  string `json:"applied"`
}

// ComposeRecord preserves the exact inputs, per-member linear copies (in
// applied stack order), and resulting single-parent candidate commit produced
// by a workset composition.
type ComposeRecord struct {
	Candidate    string           `json:"candidate"`
	Expected     string           `json:"expected"`
	Members      []string         `json:"members"`
	MemberCopies []ComposedMember `json:"member_copies"`
	Operation    string           `json:"operation"`
	Survival     SurvivalReport   `json:"survival"`
	Squashed     bool             `json:"squashed,omitempty"`
}

// compactDiffEntry uses short JSON keys so large commits stay compact inside
// jj.Reader's bounded output buffer. jj diff compares entire tree entries by
// identity (file type, executable bit, blob/symlink/submodule id, and conflict).
type compactDiffEntry struct {
	Path       string `json:"p"`
	SourcePath string `json:"sp"`
	Status     string `json:"s"`
	Conflict   bool   `json:"c"`
}

const (
	diffEntryTemplate = `"{\"p\":" ++ json(path) ++ if(status == "renamed" || status == "copied", ",\"sp\":" ++ json(source.path()), "") ++ ",\"s\":" ++ json(status) ++ if(target.conflict(), ",\"c\":true", "") ++ "}\n"`
	commitMetaTpl     = `"{\"parents\":" ++ json(parents.map(|p| p.commit_id())) ++ ",\"empty\":" ++ json(empty) ++ ",\"conflict\":" ++ json(conflict) ++ "}\n"`
)

// quoteJJString formats s as a jj double-quoted string literal, escaping only
// backslash, double quote, and ASCII control characters while passing all valid
// UTF-8 (including U+202F, ZWJ, and NBSP) through verbatim.
func quoteJJString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 || c == 0x7f {
				fmt.Fprintf(&b, `\x%02x`, c)
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// composeGroup composes all exact collected members linearly onto expected as a
// single-parent commit chain using the profile's retained jj executable. Each
// original collected commit and its anchor remain untouched. Author commit
// subjects are preserved with a trailing "Kuku-Compose: <name> <nonce>" line.
// On any conflict, cancellation, or error, temporary commits created by this
// call are abandoned on a non-cancelled timeout context; any commit that could
// not be removed is named in the returned error.
func composeGroup(ctx context.Context, reader jj.Reader, d settings.DTO, guardFile *os.File, groupName, expected string, members []Member, beforeOp string, recheck func(context.Context) error) (ComposeRecord, string, []byte, error) {
	return composeGroupWithWarning(ctx, reader, d, guardFile, groupName, expected, members, beforeOp, recheck, nil)
}

// Only standalone trunk composition permits a deliberate off-tip base.
// Compare the local primary from the same snapshot used to detect movement.
func warnComposeBase(w io.Writer, refs []jj.BookmarkBinding, primary, expected string) error {
	for _, ref := range refs {
		if ref.Name != primary || ref.Remote != nil {
			continue
		}
		if !ref.Present || ref.Conflict || ref.Normal == nil || !state.Hex(*ref.Normal, 40) ||
			len(ref.Removed) != 0 || len(ref.Added) != 1 || ref.Added[0] != *ref.Normal {
			break
		}
		if *ref.Normal == expected {
			return nil
		}
		_, err := fmt.Fprintf(w, "warning: --expected %s differs from the current trunk tip %s (%q). Composing on the supplied commit.\n", expected, *ref.Normal, primary)
		return err
	}
	_, err := fmt.Fprintf(w, "warning: cannot verify --expected %s against a single local trunk tip (%q).\n", expected, primary)
	return err
}

func composeGroupWithWarning(
	ctx context.Context,
	reader jj.Reader,
	d settings.DTO,
	guardFile *os.File,
	groupName string,
	expected string,
	members []Member,
	beforeOp string,
	recheck func(context.Context) error,
	warn io.Writer,
) (ComposeRecord, string, []byte, error) {
	var composed ComposeRecord
	if !state.Hex(expected, 40) {
		return composed, "", nil, errors.New("compose requires a full lowercase 40-character expected commit ID")
	}
	if len(members) == 0 {
		return composed, "", nil, errors.New("an empty purpose group cannot compose work")
	}
	if err := recheck(ctx); err != nil {
		return composed, "", nil, err
	}
	expectedFacts, err := reader.RoomCommit(ctx, d.Roots.Repository, beforeOp, expected)
	if err != nil || expectedFacts.Conflict {
		return composed, "", nil, errors.Join(err, errors.New("compose expected commit is unavailable or conflicted"))
	}
	memberIDs := make([]string, 0, len(members))
	for _, m := range members {
		facts, readErr := reader.RoomCommit(ctx, d.Roots.Repository, beforeOp, m.Commit)
		if readErr != nil || facts.Conflict {
			return composed, "", nil, errors.Join(readErr, errors.New("collected member commit is unavailable or conflicted"))
		}
		if len(facts.Parents) > 1 {
			return composed, "", nil, fmt.Errorf("collected member %s is a merge commit with %d parents; collect single-parent commits to compose linearly", m.Commit, len(facts.Parents))
		}
		memberIDs = append(memberIDs, m.Commit)
	}
	ordered, err := orderMembersTopologically(ctx, reader, d.Roots.Repository, beforeOp, memberIDs)
	if err != nil {
		return composed, "", nil, err
	}
	view, err := captureWorkspaceTargets(ctx, reader, d.Roots.Repository, beforeOp, nil)
	if err != nil {
		return composed, "", nil, err
	}
	if warn != nil {
		if err := warnComposeBase(warn, view.Refs, d.Lines().Primary, expected); err != nil {
			return composed, "", nil, errors.Join(errors.New("could not report compose base before composition"), err)
		}
	}
	beforeTargets, err := json.Marshal(view)
	if err != nil {
		return composed, "", nil, err
	}
	mutator := refcas.Mutator{
		Executable: reader.Executable,
		Env:        reader.Env,
		Dir:        d.Roots.Repository,
		ExtraFiles: []*os.File{guardFile},
	}

	current := expected
	copies := make([]ComposedMember, 0, len(ordered))
	created := make([]string, 0, len(ordered))
	attemptedMarkers := make([]string, 0, len(ordered))
	carrierSet := make(map[string]bool, len(ordered)*2)
	for _, id := range memberIDs {
		carrierSet[id] = true
	}
	var afterOp string

	abandonAll := func() error {
		return abandonTempCommits(ctx, reader, mutator, d.Roots.Repository, beforeTargets, created, attemptedMarkers)
	}

	for _, memberID := range ordered {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return composed, "", nil, errors.Join(err, abandonAll())
		}
		marker := "Kuku-Compose: " + groupName + " " + hex.EncodeToString(nonce[:])

		attemptedMarkers = append(attemptedMarkers, marker)
		jjTpl := `if(description.trim_end(), description.trim_end() ++ "\n\n", "") ++ ` + quoteJJString(marker+"\n")
		tpl := "templates.duplicate_description=" + strconv.Quote(jjTpl)
		args := []string{
			"--ignore-working-copy",
			"--config", "ui.paginate=never",
			"--config", tpl,
			"duplicate",
			"-r", "commit_id(" + memberID + ")",
			"-o", "commit_id(" + current + ")",
		}
		if _, err := mutator.Run(ctx, d.Roots.Repository, args...); err != nil {
			var mutFail *refcas.Failure
			if errors.As(err, &mutFail) && len(mutFail.Diagnostic()) > 0 {
				err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(mutFail.Diagnostic())))
			}
			return composed, "", nil, errors.Join(err, errors.New("failed to apply collected member onto composed stack"), abandonAll())
		}
		op, err := reader.CaptureOperation(ctx, d.Roots.Repository)
		if err != nil {
			return composed, "", nil, errors.Join(err, abandonAll())
		}
		rawID, err := reader.Query(ctx, d.Roots.Repository, op, "--config", "ui.paginate=never", "log", "--no-graph", "-r", "description(substring:"+quoteJJString(marker)+")", "-T", `commit_id ++ "\n"`)
		if err != nil || len(rawID) != 41 || rawID[40] != '\n' || !state.Hex(string(rawID[:40]), 40) {
			return composed, "", nil, errors.Join(err, errors.New("composed member copy identity could not be resolved uniquely"), abandonAll())
		}
		copyID := string(rawID[:40])
		created = append(created, copyID)

		existed, err := reader.Query(ctx, d.Roots.Repository, beforeOp, "--config", "ui.paginate=never", "log", "--no-graph", "-r", "present(commit_id("+copyID+"))", "-T", "commit_id")
		if err != nil || len(existed) != 0 {
			return composed, "", nil, errors.Join(err, errors.New("composed member copy was not freshly created"), abandonAll())
		}
		metaRaw, err := reader.Query(ctx, d.Roots.Repository, op, "--config", "ui.paginate=never", "log", "--no-graph", "-r", "commit_id("+copyID+")", "-T", commitMetaTpl)
		if err != nil {
			return composed, "", nil, errors.Join(err, abandonAll())
		}
		var meta struct {
			Parents  []string `json:"parents"`
			Empty    bool     `json:"empty"`
			Conflict bool     `json:"conflict"`
		}
		if err := json.Unmarshal(bytes.TrimSpace(metaRaw), &meta); err != nil {
			return composed, "", nil, errors.Join(err, errors.New("composed member copy metadata is unreadable"), abandonAll())
		}
		if !reflect.DeepEqual(meta.Parents, []string{current}) {
			return composed, "", nil, errors.Join(errors.New("composed member copy is not a single-parent child of the linear stack"), abandonAll())
		}
		if meta.Conflict {
			conflictPaths := listConflictPaths(ctx, reader, d.Roots.Repository, op, copyID)
			conflictMembers := attributeConflictMembers(ctx, reader, d.Roots.Repository, op, members, memberID, conflictPaths)
			cleanupErr := abandonAll()
			return composed, "", nil, errors.Join(&ComposeConflictError{
				Expected: expected,
				Paths:    conflictPaths,
				Members:  conflictMembers,
			}, cleanupErr)
		}
		copies = append(copies, ComposedMember{Original: memberID, Applied: copyID})
		carrierSet[copyID] = true
		current = copyID
		afterOp = op
	}

	afterTargets, err := workspaceTargets(ctx, reader, d.Roots.Repository, afterOp, nil)
	if err != nil || !bytes.Equal(beforeTargets, afterTargets) {
		return composed, "", nil, errors.Join(err, errors.New("composition changed workspace targets or protected references"), abandonAll())
	}
	survival, survErr := evaluateSurvivalComposed(ctx, reader, d.Roots.Repository, afterOp, expected, current, copies, carrierSet)
	if survErr != nil {
		survival = unknownSurvival(expected, current, survErr)
	}
	if err := recheck(ctx); err != nil {
		return composed, "", nil, errors.Join(err, abandonAll())
	}
	composed = ComposeRecord{
		Candidate:    current,
		Expected:     expected,
		Members:      memberIDs,
		MemberCopies: copies,
		Operation:    afterOp,
		Survival:     survival,
	}
	return composed, afterOp, beforeTargets, nil
}

func unknownSurvival(expected, candidate string, cause error) SurvivalReport {
	reason := "survival_not_determined"
	if cause != nil {
		reason = "survival_not_determined: " + cause.Error()
	}
	return SurvivalReport{
		Expected:    expected,
		Candidate:   candidate,
		AllSurvived: false,
		Status:      "not_determined",
		Reason:      reason,
		Members:     []MemberSurvival{},
	}
}

type abandonOutcome struct {
	Abandoned []string
	Retained  []string
	Reason    string
}

// abandonComposedIfUnreferenced abandons the commits owned by composed ONLY if
// none of them are referenced by an external descendant, a registered workspace
// target, or any bookmark (local or remote, including user bookmarks and other
// worksets' anchors). When any external reference exists, it leaves all commits
// untouched and reports them in Retained/Reason instead of abandoning them.
func abandonComposedIfUnreferenced(
	ctx context.Context,
	reader jj.Reader,
	d settings.DTO,
	guardFile *os.File,
	composed *ComposeRecord,
	beforeTargets []byte,
) (abandonOutcome, error) {
	var outcome abandonOutcome
	ids := composeRecordCommitIDs(composed)
	if len(ids) == 0 {
		return outcome, nil
	}
	checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), composeCleanupTimeout)
	defer cancel()

	op, err := reader.CaptureOperation(checkCtx, d.Roots.Repository)
	if err != nil {
		return outcome, err
	}
	allRaw, err := reader.Query(checkCtx, d.Roots.Repository, op, "--config", "ui.paginate=never", "log", "--no-graph", "-r", "all()", "-T", `commit_id ++ "\n"`)
	if err != nil {
		return outcome, err
	}
	visible := map[string]bool{}
	for _, line := range strings.Split(string(allRaw), "\n") {
		if id := strings.TrimSpace(line); id != "" {
			visible[id] = true
		}
	}
	live := make([]string, 0, len(ids))
	liveSet := make(map[string]bool, len(ids))
	revTerms := make([]string, 0, len(ids))
	for _, id := range ids {
		if visible[id] && !liveSet[id] {
			liveSet[id] = true
			live = append(live, id)
			revTerms = append(revTerms, "commit_id("+id+")")
		}
	}
	if len(live) == 0 {
		return outcome, nil
	}

	reasons := []string{}
	seenReason := map[string]bool{}
	addReason := func(msg string) {
		if !seenReason[msg] {
			seenReason[msg] = true
			reasons = append(reasons, msg)
		}
	}

	union := strings.Join(revTerms, " | ")
	descRaw, err := reader.Query(checkCtx, d.Roots.Repository, op, "--config", "ui.paginate=never", "log", "--no-graph", "-r", "descendants("+union+")", "-T", `commit_id ++ "\n"`)
	if err != nil {
		return outcome, err
	}
	descSet := map[string]bool{}
	for _, line := range strings.Split(string(descRaw), "\n") {
		id := strings.TrimSpace(line)
		if id == "" {
			continue
		}
		descSet[id] = true
		if !liveSet[id] {
			addReason("external descendant " + id)
		}
	}

	rooms, err := reader.RegisteredRooms(checkCtx, d.Roots.Repository, op)
	if err != nil {
		return outcome, err
	}
	for _, room := range rooms {
		if liveSet[room.Target] || descSet[room.Target] {
			addReason("workspace " + room.Name + " targets " + room.Target)
		}
	}

	bookmarks, err := reader.BookmarkBindings(checkCtx, d.Roots.Repository, op)
	if err != nil {
		return outcome, err
	}
	for _, bm := range bookmarks {
		if bm.Present && bm.Normal != nil && liveSet[*bm.Normal] {
			addReason("bookmark " + bm.Name + " points to " + *bm.Normal)
			continue
		}
		for _, added := range bm.Added {
			if liveSet[added] {
				addReason("bookmark " + bm.Name + " references " + added)
			}
		}
	}

	if len(reasons) > 0 {
		sort.Strings(reasons)
		outcome.Retained = live
		outcome.Reason = strings.Join(reasons, "; ")
		return outcome, nil
	}

	if len(beforeTargets) == 0 {
		beforeTargets, err = workspaceTargets(checkCtx, reader, d.Roots.Repository, op, nil)
		if err != nil {
			return outcome, err
		}
	}
	mutator := refcas.Mutator{
		Executable: reader.Executable,
		Env:        reader.Env,
		Dir:        d.Roots.Repository,
		ExtraFiles: []*os.File{guardFile},
	}
	if err := abandonTempCommits(checkCtx, reader, mutator, d.Roots.Repository, beforeTargets, live, nil); err != nil {
		return outcome, err
	}
	outcome.Abandoned = live
	return outcome, nil
}

func abandonComposeRecord(ctx context.Context, reader jj.Reader, d settings.DTO, guardFile *os.File, beforeTargets []byte, composed *ComposeRecord) error {
	if composed == nil {
		return nil
	}
	ids := make([]string, 0, len(composed.MemberCopies)+1)
	if composed.Squashed && state.Hex(composed.Candidate, 40) {
		ids = append(ids, composed.Candidate)
	}
	for _, mc := range composed.MemberCopies {
		if state.Hex(mc.Applied, 40) {
			ids = append(ids, mc.Applied)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	mutator := refcas.Mutator{
		Executable: reader.Executable,
		Env:        reader.Env,
		Dir:        d.Roots.Repository,
		ExtraFiles: []*os.File{guardFile},
	}
	return abandonTempCommits(ctx, reader, mutator, d.Roots.Repository, beforeTargets, ids, nil)
}

func composedMatches(composed *ComposeRecord, expected string, members []Member) bool {
	if composed == nil || composed.Expected != expected || len(composed.Members) != len(members) || len(members) == 0 {
		return false
	}
	for i, m := range members {
		if composed.Members[i] != m.Commit {
			return false
		}
	}
	return true
}

// squashStackForBough collapses a verified multi-member linear composition
// stack onto a single-parent child commit whose sole parent is expected and
// whose tree matches the stack tip entry-for-entry. Public Bough custody
// requires candidates to have the current Bough head as their sole parent.
func squashStackForBough(
	ctx context.Context,
	reader jj.Reader,
	d settings.DTO,
	guardFile *os.File,
	groupName string,
	expected string,
	stack ComposeRecord,
	beforeTargets []byte,
	recheck func(context.Context) error,
) (ComposeRecord, string, error) {
	if len(stack.MemberCopies) <= 1 {
		return stack, stack.Operation, nil
	}
	mutator := refcas.Mutator{
		Executable: reader.Executable,
		Env:        reader.Env,
		Dir:        d.Roots.Repository,
		ExtraFiles: []*os.File{guardFile},
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return stack, "", errors.Join(err, abandonComposeRecord(ctx, reader, d, guardFile, beforeTargets, &stack))
	}
	marker := "Kuku-Compose: " + groupName + " " + hex.EncodeToString(nonce[:])
	message := fmt.Sprintf("Compose %d workset members for %s\n\n%s\n", len(stack.MemberCopies), groupName, marker)

	created := []string{}
	abandonAll := func() error {
		allKnown := make([]string, 0, len(created)+len(stack.MemberCopies))
		allKnown = append(allKnown, created...)
		for _, mc := range stack.MemberCopies {
			allKnown = append(allKnown, mc.Applied)
		}
		return abandonTempCommits(ctx, reader, mutator, d.Roots.Repository, beforeTargets, allKnown, []string{marker})
	}

	if _, err := mutator.Run(ctx, d.Roots.Repository, "--ignore-working-copy", "--config", "ui.paginate=never", "new", "--no-edit", "commit_id("+expected+")", "-m", message); err != nil {
		return stack, "", errors.Join(err, errors.New("failed to create single-parent bough composition commit"), abandonAll())
	}
	op1, err := reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil {
		return stack, "", errors.Join(err, abandonAll())
	}
	rawID, err := reader.Query(ctx, d.Roots.Repository, op1, "--config", "ui.paginate=never", "log", "--no-graph", "-r", "description(substring:"+quoteJJString(marker)+")", "-T", `commit_id ++ "\n"`)
	if err != nil || len(rawID) != 41 || rawID[40] != '\n' || !state.Hex(string(rawID[:40]), 40) {
		return stack, "", errors.Join(err, errors.New("single-parent bough composition commit could not be resolved uniquely"), abandonAll())
	}
	seedID := string(rawID[:40])
	created = append(created, seedID)

	if _, err := mutator.Run(ctx, d.Roots.Repository, "--ignore-working-copy", "--config", "ui.paginate=never", "restore", "--from", "commit_id("+stack.Candidate+")", "--to", "commit_id("+seedID+")"); err != nil {
		return stack, "", errors.Join(err, errors.New("failed to copy composed tree onto single-parent bough commit"), abandonAll())
	}
	op2, err := reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil {
		return stack, "", errors.Join(err, abandonAll())
	}
	rawFinal, err := reader.Query(ctx, d.Roots.Repository, op2, "--config", "ui.paginate=never", "log", "--no-graph", "-r", "description(substring:"+quoteJJString(marker)+")", "-T", `commit_id ++ "\n"`)
	if err != nil || len(rawFinal) != 41 || rawFinal[40] != '\n' || !state.Hex(string(rawFinal[:40]), 40) {
		return stack, "", errors.Join(err, errors.New("restored single-parent bough commit could not be resolved uniquely"), abandonAll())
	}
	squashedID := string(rawFinal[:40])
	created = append(created, squashedID)

	facts, err := reader.RoomCommit(ctx, d.Roots.Repository, op2, squashedID)
	if err != nil || facts.Conflict || !reflect.DeepEqual(facts.Parents, []string{expected}) {
		return stack, "", errors.Join(err, errors.New("single-parent bough composition commit is conflicted or lacks exact expected parent"), abandonAll())
	}
	diffRaw, err := diffEntries(ctx, reader, d.Roots.Repository, op2, "commit_id("+stack.Candidate+")", squashedID)
	if err != nil || len(diffRaw) != 0 {
		return stack, "", errors.Join(err, errors.New("single-parent bough composition tree differs from verified stack"), abandonAll())
	}
	afterTargets, err := workspaceTargets(ctx, reader, d.Roots.Repository, op2, nil)
	if err != nil || !bytes.Equal(beforeTargets, afterTargets) {
		return stack, "", errors.Join(err, errors.New("single-parent bough composition changed workspace targets or protected references"), abandonAll())
	}

	stackIDs := make([]string, 0, len(stack.MemberCopies))
	for _, mc := range stack.MemberCopies {
		stackIDs = append(stackIDs, mc.Applied)
	}
	if err := abandonTempCommits(ctx, reader, mutator, d.Roots.Repository, beforeTargets, stackIDs, nil); err != nil {
		return stack, "", errors.Join(err, abandonTempCommits(ctx, reader, mutator, d.Roots.Repository, beforeTargets, []string{squashedID}, []string{marker}))
	}
	finalOp, err := reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil {
		return stack, "", errors.Join(err, abandonTempCommits(ctx, reader, mutator, d.Roots.Repository, beforeTargets, []string{squashedID}, []string{marker}))
	}
	if err := recheck(ctx); err != nil {
		return stack, "", errors.Join(err, abandonTempCommits(ctx, reader, mutator, d.Roots.Repository, beforeTargets, []string{squashedID}, []string{marker}))
	}
	survival := stack.Survival
	survival.Candidate = squashedID
	result := ComposeRecord{
		Candidate:    squashedID,
		Expected:     expected,
		Members:      stack.Members,
		MemberCopies: stack.MemberCopies,
		Operation:    finalOp,
		Survival:     survival,
		Squashed:     true,
	}
	return result, finalOp, nil
}

func abandonComposedCopies(ctx context.Context, reader jj.Reader, d settings.DTO, guardFile *os.File, beforeTargets []byte, copies []ComposedMember) error {
	ids := make([]string, 0, len(copies))
	for _, mc := range copies {
		if state.Hex(mc.Applied, 40) {
			ids = append(ids, mc.Applied)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	mutator := refcas.Mutator{
		Executable: reader.Executable,
		Env:        reader.Env,
		Dir:        d.Roots.Repository,
		ExtraFiles: []*os.File{guardFile},
	}
	return abandonTempCommits(ctx, reader, mutator, d.Roots.Repository, beforeTargets, ids, nil)
}

func abandonTempCommits(ctx context.Context, reader jj.Reader, mutator refcas.Mutator, repo string, beforeTargets []byte, known []string, markers []string) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), composeCleanupTimeout)
	defer cancel()

	ordered := make([]string, 0, len(known)+len(markers))
	seen := make(map[string]bool, len(known)+len(markers))
	add := func(id string) {
		if state.Hex(id, 40) && !seen[id] {
			seen[id] = true
			ordered = append(ordered, id)
		}
	}

	if len(markers) > 0 {
		if op, err := reader.CaptureOperation(cleanupCtx, repo); err == nil {
			for i := len(markers) - 1; i >= 0; i-- {
				raw, qErr := reader.Query(cleanupCtx, repo, op, "--config", "ui.paginate=never", "log", "--no-graph", "-r", "description(substring:"+quoteJJString(markers[i])+")", "-T", `commit_id ++ "\n"`)
				if qErr != nil {
					continue
				}
				for _, line := range strings.Split(string(raw), "\n") {
					add(strings.TrimSpace(line))
				}
			}
		}
	}
	for i := len(known) - 1; i >= 0; i-- {
		add(known[i])
	}
	if len(ordered) == 0 {
		return nil
	}

	var cleanupErr error
	var failed []string
	failedSet := map[string]bool{}
	for _, id := range ordered {
		if _, err := mutator.Run(cleanupCtx, repo, "--ignore-working-copy", "--config", "ui.paginate=never", "abandon", "commit_id("+id+")"); err != nil {
			cleanupErr = errors.Join(cleanupErr, err)
			if !failedSet[id] {
				failedSet[id] = true
				failed = append(failed, id)
			}
		}
	}
	if finalOp, opErr := reader.CaptureOperation(cleanupCtx, repo); opErr == nil {

		if allRaw, qErr := reader.Query(cleanupCtx, repo, finalOp, "--config", "ui.paginate=never", "log", "--no-graph", "-r", "all()", "-T", `commit_id ++ "\n"`); qErr == nil {
			visibleSet := map[string]bool{}
			for _, line := range strings.Split(string(allRaw), "\n") {
				if c := strings.TrimSpace(line); c != "" {
					visibleSet[c] = true
				}
			}
			for _, id := range ordered {
				if visibleSet[id] && !failedSet[id] {
					failedSet[id] = true
					failed = append(failed, id)
				}
			}
		}
		if len(beforeTargets) > 0 {
			afterTargets, targetErr := workspaceTargets(cleanupCtx, reader, repo, finalOp, nil)
			if targetErr != nil || !bytes.Equal(beforeTargets, afterTargets) {
				cleanupErr = errors.Join(cleanupErr, targetErr, errors.New("compose cleanup changed workspace targets or protected references"))
			}
		}
	} else {
		cleanupErr = errors.Join(cleanupErr, opErr)
	}
	if len(failed) > 0 {
		sort.Strings(failed)
		cleanupErr = errors.Join(cleanupErr, fmt.Errorf("leftover_commits=%s", strings.Join(failed, ",")))
	}
	return cleanupErr
}

// orderMembersTopologically orders member commit IDs so any collected ancestor
// is applied before its collected descendant, preserving collected order for
// independent siblings.
func orderMembersTopologically(ctx context.Context, reader jj.Reader, repo, op string, memberIDs []string) ([]string, error) {
	if len(memberIDs) <= 1 {
		return append([]string(nil), memberIDs...), nil
	}
	memberSet := make(map[string]bool, len(memberIDs))
	for _, id := range memberIDs {
		memberSet[id] = true
	}
	deps := make(map[string][]string, len(memberIDs))
	for _, id := range memberIDs {
		raw, err := reader.Query(ctx, repo, op, "--config", "ui.paginate=never", "log", "--no-graph", "-r", "ancestors(commit_id("+id+"))", "-T", `commit_id ++ "\n"`)
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(raw), "\n") {
			anc := strings.TrimSpace(line)
			if anc != "" && anc != id && memberSet[anc] {
				deps[id] = append(deps[id], anc)
			}
		}
	}
	placed := make(map[string]bool, len(memberIDs))
	ordered := make([]string, 0, len(memberIDs))
	for len(ordered) < len(memberIDs) {
		progressed := false
		for _, id := range memberIDs {
			if placed[id] {
				continue
			}
			ready := true
			for _, dep := range deps[id] {
				if !placed[dep] {
					ready = false
					break
				}
			}
			if ready {
				placed[id] = true
				ordered = append(ordered, id)
				progressed = true
			}
		}
		if !progressed {
			return nil, errors.New("collected member commits contain an ancestry cycle")
		}
	}
	return ordered, nil
}

func validComposedCandidate(ctx context.Context, reader jj.Reader, repo, op string, composed *ComposeRecord, expected, candidate string, members []Member) (map[string]bool, bool) {
	if composed == nil || composed.Candidate != candidate || composed.Expected != expected || len(composed.MemberCopies) != len(members) || len(members) == 0 {
		return nil, false
	}

	allRaw, err := reader.Query(ctx, repo, op, "--config", "ui.paginate=never", "log", "--no-graph", "-r", "all()", "-T", `commit_id ++ "\n"`)
	if err != nil {
		return nil, false
	}
	visible := map[string]bool{}
	for _, line := range strings.Split(string(allRaw), "\n") {
		if id := strings.TrimSpace(line); id != "" {
			visible[id] = true
		}
	}
	if !visible[candidate] {
		return nil, false
	}
	expectedMembers := make(map[string]bool, len(members))
	for _, m := range members {
		expectedMembers[m.Commit] = true
	}
	if composed.Squashed {
		seenOriginal := make(map[string]bool, len(members))
		carriers := make(map[string]bool, len(members)+1)
		for _, mc := range composed.MemberCopies {
			if !state.Hex(mc.Original, 40) || !state.Hex(mc.Applied, 40) || !expectedMembers[mc.Original] || seenOriginal[mc.Original] {
				return nil, false
			}
			seenOriginal[mc.Original] = true
			carriers[mc.Original] = true
		}
		facts, err := reader.RoomCommit(ctx, repo, op, candidate)
		if err != nil || facts.Conflict || !reflect.DeepEqual(facts.Parents, []string{expected}) {
			return nil, false
		}
		carriers[candidate] = true
		return carriers, true
	}
	carriers := make(map[string]bool, len(members)*2)
	seenOriginal := make(map[string]bool, len(members))
	for _, mc := range composed.MemberCopies {
		if !state.Hex(mc.Original, 40) || !state.Hex(mc.Applied, 40) || !expectedMembers[mc.Original] || seenOriginal[mc.Original] || !visible[mc.Applied] {
			return nil, false
		}
		seenOriginal[mc.Original] = true
		raw, err := reader.Query(ctx, repo, op, "--config", "ui.paginate=never", "log", "--no-graph", "-r", "commit_id("+mc.Applied+") & ancestors(commit_id("+candidate+"))", "-T", `commit_id ++ "\n"`)
		if err != nil || string(raw) != mc.Applied+"\n" {
			return nil, false
		}
		carriers[mc.Original] = true
		carriers[mc.Applied] = true
	}
	return carriers, true
}

// listConflictPaths reads exact repo-relative conflict paths using jj's
// conflicted_files template (handling deletions, renames, spaces, and Unicode
// without parsing human text output from jj resolve --list).
func listConflictPaths(ctx context.Context, reader jj.Reader, repo, op, commit string) []string {
	tplRaw, tplErr := reader.Query(ctx, repo, op, "--config", "ui.paginate=never", "log", "--no-graph", "-r", "commit_id("+commit+")", "-T", `conflicted_files.map(|f| json(f.path()) ++ "\n").join("")`)
	if tplErr != nil {
		return nil
	}
	paths := []string{}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(tplRaw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var p string
		if json.Unmarshal([]byte(line), &p) == nil && p != "" && !seen[p] {
			seen[p] = true
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	return paths
}

func attributeConflictMembers(ctx context.Context, reader jj.Reader, repo, op string, members []Member, failingMember string, conflictPaths []string) []string {
	involved := []string{}
	seen := map[string]bool{}
	if failingMember != "" {
		seen[failingMember] = true
		involved = append(involved, failingMember)
	}
	if len(conflictPaths) == 0 {
		for _, m := range members {
			if !seen[m.Commit] {
				seen[m.Commit] = true
				involved = append(involved, m.Commit)
			}
		}
		sort.Strings(involved)
		return involved
	}
	wanted := map[string]bool{}
	for _, p := range conflictPaths {
		wanted[p] = true
	}
	for _, m := range members {
		if seen[m.Commit] {
			continue
		}
		base, err := memberDiffBase(ctx, reader, repo, op, m.Commit)
		if err != nil {
			continue
		}
		entries, err := diffEntries(ctx, reader, repo, op, base, m.Commit)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if wanted[e.Path] || (e.SourcePath != "" && wanted[e.SourcePath]) {
				seen[m.Commit] = true
				involved = append(involved, m.Commit)
				break
			}
		}
	}
	sort.Strings(involved)
	return involved
}

// evaluateSurvival judges each collected member's survival against candidate by
// tree-entry identity (via jj diff only — no file bodies, no line counts).
func evaluateSurvival(ctx context.Context, reader jj.Reader, repo, op, expected, candidate string, members []Member) (SurvivalReport, error) {
	memberSet := make(map[string]bool, len(members))
	memberIDs := make([]string, 0, len(members))
	for _, m := range members {
		memberSet[m.Commit] = true
		memberIDs = append(memberIDs, m.Commit)
	}
	ordered, err := orderMembersTopologically(ctx, reader, repo, op, memberIDs)
	if err != nil {
		return SurvivalReport{}, err
	}

	laterByMember := make(map[string][]string, len(members))
	for i, id := range ordered {
		descRaw, err := reader.Query(ctx, repo, op, "--config", "ui.paginate=never", "log", "--no-graph", "-r", "descendants(commit_id("+id+"))", "-T", `commit_id ++ "\n"`)
		if err != nil {
			return SurvivalReport{}, err
		}
		descSet := map[string]bool{}
		for _, line := range strings.Split(string(descRaw), "\n") {
			c := strings.TrimSpace(line)
			if c != "" && c != id {
				descSet[c] = true
			}
		}
		for _, other := range ordered[i+1:] {
			if descSet[other] {
				laterByMember[id] = append(laterByMember[id], other)
			}
		}
	}
	refs := make([]survivalTarget, 0, len(members))
	for _, m := range members {
		refs = append(refs, survivalTarget{
			original:     m.Commit,
			reference:    m.Commit,
			laterMembers: laterByMember[m.Commit],
		})
	}
	return evaluateSurvivalTargets(ctx, reader, repo, op, expected, candidate, refs, memberSet)
}

// evaluateSurvivalComposed judges each composed member against its own applied
// single-parent copy in MemberCopies, attributing any later change on the same
// path strictly to the later applied members.
func evaluateSurvivalComposed(ctx context.Context, reader jj.Reader, repo, op, expected, candidate string, copies []ComposedMember, carrierSet map[string]bool) (SurvivalReport, error) {
	refs := make([]survivalTarget, 0, len(copies))
	for i, mc := range copies {
		later := make([]string, 0, len(copies)-i-1)
		for _, other := range copies[i+1:] {
			later = append(later, other.Original)
		}
		refs = append(refs, survivalTarget{
			original:     mc.Original,
			reference:    mc.Applied,
			laterMembers: later,
		})
	}
	return evaluateSurvivalTargets(ctx, reader, repo, op, expected, candidate, refs, carrierSet)
}

type survivalTarget struct {
	original     string
	reference    string
	laterMembers []string
}

func evaluateSurvivalTargets(ctx context.Context, reader jj.Reader, repo, op, expected, candidate string, targets []survivalTarget, carrierSet map[string]bool) (SurvivalReport, error) {
	report := SurvivalReport{
		Expected:    expected,
		Candidate:   candidate,
		AllSurvived: true,
		Status:      "determined",
		Members:     make([]MemberSurvival, 0, len(targets)),
	}
	memberEntries := make(map[string][]compactDiffEntry, len(targets))
	memberTouched := make(map[string]map[string]bool, len(targets))
	allMemberPaths := map[string]bool{}

	for _, t := range targets {
		base, err := memberDiffBase(ctx, reader, repo, op, t.original)
		if err != nil {
			return SurvivalReport{}, err
		}
		entries, err := diffEntries(ctx, reader, repo, op, base, t.original)
		if err != nil {
			return SurvivalReport{}, err
		}
		memberEntries[t.original] = entries
		touched := make(map[string]bool, len(entries)*2)
		for _, e := range entries {
			if e.Path != "" {
				touched[e.Path] = true
				allMemberPaths[e.Path] = true
			}
			if e.SourcePath != "" && e.SourcePath != e.Path {
				touched[e.SourcePath] = true
				allMemberPaths[e.SourcePath] = true
			}
		}
		memberTouched[t.original] = touched
	}

	for _, t := range targets {
		entries := memberEntries[t.original]
		if len(entries) == 0 {
			report.Members = append(report.Members, MemberSurvival{
				Commit:   t.original,
				Survived: true,
				Reason:   "empty_member_no_file_changes",
			})
			continue
		}
		candEntries, err := diffEntries(ctx, reader, repo, op, "commit_id("+t.reference+")", candidate)
		if err != nil {
			return SurvivalReport{}, err
		}
		candByPath := make(map[string]compactDiffEntry, len(candEntries)*2)
		for _, ce := range candEntries {
			if ce.Path != "" {
				candByPath[ce.Path] = ce
			}
			if ce.SourcePath != "" && ce.SourcePath != ce.Path {
				candByPath[ce.SourcePath] = ce
			}
		}

		expectedPaths := make([]string, 0, len(entries))
		matched := []string{}
		missing := []string{}
		changed := []string{}
		changedBySet := map[string]bool{}
		conflicted := false
		unknownChange := false

		for _, e := range entries {
			expectedPaths = append(expectedPaths, e.Path)
			ce, pathChanged := candByPath[e.Path]
			oldCE, oldChanged := compactDiffEntry{}, false
			if e.Status == "renamed" && e.SourcePath != "" && e.SourcePath != e.Path {
				oldCE, oldChanged = candByPath[e.SourcePath]
			}
			if !pathChanged && !oldChanged {
				matched = append(matched, e.Path)
				continue
			}
			if (pathChanged && ce.Conflict) || (oldChanged && oldCE.Conflict) {
				conflicted = true
				changed = append(changed, e.Path)
				continue
			}

			laterTouchers := []string{}
			for _, laterID := range t.laterMembers {
				lt := memberTouched[laterID]
				if lt[e.Path] || (e.Status == "renamed" && e.SourcePath != "" && lt[e.SourcePath]) {
					laterTouchers = append(laterTouchers, laterID)
					changedBySet[laterID] = true
				}
			}
			if len(laterTouchers) > 0 {
				changed = append(changed, e.Path)
				continue
			}
			if pathChanged && e.Status != "removed" && ce.Status == "removed" {
				missing = append(missing, e.Path)
				continue
			}
			if oldChanged && !pathChanged {
				changed = append(changed, e.SourcePath)
			} else {
				changed = append(changed, e.Path)
			}
			unknownChange = true
		}
		sort.Strings(expectedPaths)
		sort.Strings(matched)
		sort.Strings(missing)
		sort.Strings(changed)
		ms := MemberSurvival{
			Commit:        t.original,
			ExpectedPaths: expectedPaths,
			MatchedPaths:  matched,
			MissingPaths:  missing,
			ChangedPaths:  changed,
		}
		if len(changedBySet) > 0 {
			ms.ChangedByMembers = sortedKeys(changedBySet)
		}
		if len(missing) == 0 && len(changed) == 0 {
			ms.Survived = true
			ms.Reason = "all_changes_present"
		} else {
			ms.Survived = false
			report.AllSurvived = false
			switch {
			case conflicted:
				ms.Reason = "path_conflicted_in_candidate"
			case len(ms.ChangedByMembers) > 0:
				ms.Reason = "changed_by_later_member"
			case len(missing) > 0 && len(changed) > 0:
				ms.Reason = "missing_and_changed_paths"
			case len(missing) > 0:
				ms.Reason = "missing_paths"
			case unknownChange:
				ms.Reason = "not_determined"
				report.Status = "not_determined"
			default:
				ms.Reason = "not_determined"
				report.Status = "not_determined"
			}
		}
		report.Members = append(report.Members, ms)
	}

	unrelatedCommits, err := findUnrelatedCommits(ctx, reader, repo, op, expected, candidate, carrierSet)
	if err != nil {
		return SurvivalReport{}, err
	}
	report.UnrelatedCommits = unrelatedCommits

	overallEntries, err := diffEntries(ctx, reader, repo, op, "commit_id("+expected+")", candidate)
	if err != nil {
		return SurvivalReport{}, err
	}
	unrelatedPathSet := map[string]bool{}
	for _, e := range overallEntries {
		if e.Path != "" && !allMemberPaths[e.Path] {
			unrelatedPathSet[e.Path] = true
		}
		if e.SourcePath != "" && e.SourcePath != e.Path && !allMemberPaths[e.SourcePath] {
			unrelatedPathSet[e.SourcePath] = true
		}
	}
	if len(unrelatedPathSet) > 0 {
		report.UnrelatedPaths = sortedKeys(unrelatedPathSet)
	}
	return report, nil
}

func findUnrelatedCommits(ctx context.Context, reader jj.Reader, repo, op, expected, candidate string, members map[string]bool) ([]string, error) {
	revset := "commit_id(" + expected + ")..commit_id(" + candidate + ")"
	raw, err := reader.Query(ctx, repo, op, "--config", "ui.paginate=never", "log", "--no-graph", "-r", revset, "-T", `"{\"id\":" ++ json(commit_id) ++ ",\"empty\":" ++ json(empty) ++ "}\n"`)
	if err != nil {
		return nil, err
	}
	unrelated := []string{}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var row struct {
			ID    string `json:"id"`
			Empty bool   `json:"empty"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			return nil, err
		}
		if members[row.ID] || seen[row.ID] {
			continue
		}
		if row.ID == candidate && row.Empty {
			continue
		}
		seen[row.ID] = true
		unrelated = append(unrelated, row.ID)
	}
	sort.Strings(unrelated)
	return unrelated, nil
}

func memberDiffBase(ctx context.Context, reader jj.Reader, repo, op, commit string) (string, error) {
	raw, err := reader.Query(ctx, repo, op, "--config", "ui.paginate=never", "log", "--no-graph", "-r", "commit_id("+commit+")", "-T", `json(parents.map(|p| p.commit_id())) ++ "\n"`)
	if err != nil {
		return "", err
	}
	var parents []string
	if err := json.Unmarshal(bytes.TrimSpace(raw), &parents); err != nil {
		return "", err
	}
	if len(parents) == 0 {
		return "root()", nil
	}
	return "commit_id(" + parents[0] + ")", nil
}

func diffEntries(ctx context.Context, reader jj.Reader, repo, op, fromExpr, toCommit string) ([]compactDiffEntry, error) {
	if !strings.HasPrefix(fromExpr, "commit_id(") && fromExpr != "root()" {
		fromExpr = "commit_id(" + fromExpr + ")"
	}
	raw, err := reader.Query(ctx, repo, op, "--config", "ui.paginate=never", "diff", "--from", fromExpr, "--to", "commit_id("+toCommit+")", "-T", diffEntryTemplate)
	if err != nil {
		return nil, err
	}
	entries := []compactDiffEntry{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var e compactDiffEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, errors.Join(err, errors.New("could not decode diff entry"))
		}
		entries = append(entries, e)
	}
	return entries, nil
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// FormatSurvivalLines renders a concise human-readable survival and
// unrelated-work report.
func FormatSurvivalLines(s *SurvivalReport) string {
	if s == nil {
		return ""
	}
	var b strings.Builder
	if s.Status == "not_determined" {
		if s.Reason != "" {
			fmt.Fprintf(&b, "SURVIVAL: all_survived=%t status=%s reason=%s\n", s.AllSurvived, s.Status, s.Reason)
		} else {
			fmt.Fprintf(&b, "SURVIVAL: all_survived=%t status=%s\n", s.AllSurvived, s.Status)
		}
	} else {
		fmt.Fprintf(&b, "SURVIVAL: all_survived=%t\n", s.AllSurvived)
	}
	for _, m := range s.Members {
		fmt.Fprintf(&b, "  MEMBER %s survived=%t reason=%s", m.Commit, m.Survived, m.Reason)
		if len(m.MatchedPaths) > 0 {
			fmt.Fprintf(&b, " matched=%s", strings.Join(m.MatchedPaths, ","))
		}
		if len(m.MissingPaths) > 0 {
			fmt.Fprintf(&b, " missing=%s", strings.Join(m.MissingPaths, ","))
		}
		if len(m.ChangedPaths) > 0 {
			fmt.Fprintf(&b, " changed=%s", strings.Join(m.ChangedPaths, ","))
		}
		if len(m.ChangedByMembers) > 0 {
			fmt.Fprintf(&b, " changed_by=%s", strings.Join(m.ChangedByMembers, ","))
		}
		b.WriteByte('\n')
	}
	if len(s.UnrelatedCommits) > 0 {
		fmt.Fprintf(&b, "  UNRELATED_COMMITS: %s\n", strings.Join(s.UnrelatedCommits, ","))
	}
	if len(s.UnrelatedPaths) > 0 {
		fmt.Fprintf(&b, "  UNRELATED_PATHS: %s\n", strings.Join(s.UnrelatedPaths, ","))
	}
	return b.String()
}
