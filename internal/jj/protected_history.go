package jj

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/profile"
)

var ErrProtectedHistory = errors.New("PROTECTED_HISTORY_UNAVAILABLE: retained protected-line operation proof is unavailable")
var ErrProtectedMoved = errors.New("protected bookmark changed in retained operation history")

const protectedHistoryLimit = 65536
const protectedHistoryBatch = 64
const protectedHistoryOutputLimit = 32 << 20

type protectedHistoryFailure struct {
	reason string
	cause  error
}

func (e *protectedHistoryFailure) Error() string {
	return ErrProtectedHistory.Error() + ": " + e.reason
}
func (e *protectedHistoryFailure) Unwrap() error { return errors.Join(ErrProtectedHistory, e.cause) }

// ProtectedHistoryReason distinguishes an unavailable immutable proof from a
// canceled or failed read. Unknown query failures never imply missing history.
func ProtectedHistoryReason(err error) string {
	var failure *protectedHistoryFailure
	if errors.As(err, &failure) {
		return failure.reason
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "canceled"
	}
	return "transient"
}

func historyFailure(reason string, cause error) error {
	return &protectedHistoryFailure{reason: reason, cause: cause}
}

func historyReadFailure(ctx context.Context, id string, err error) error {
	if ctx.Err() != nil {
		return historyFailure("canceled", errors.Join(ctx.Err(), err))
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return historyFailure("canceled", err)
	}
	var failure *QueryFailure
	if errors.As(err, &failure) && failure.Exit == 1 {
		message := strings.TrimSpace(string(failure.Stderr))
		if message == "Error: No operation ID matching "+id || message == "Error: No operation ID matching "+strconv.Quote(id) {
			return historyFailure("missing", err)
		}
	}
	return historyFailure("transient", err)
}

// A whole bounded prefix can exceed the ordinary 1 MiB query ceiling. Only
// history metadata gets this larger hard limit; argv and custody stay pinned.
func (r Reader) protectedOperationPrefix(ctx context.Context, root, id string, limit int) ([]byte, error) {
	args := []string{"-R", root, "--at-operation", id, "--ignore-working-copy", "op", "log", "--no-graph", "-n", strconv.Itoa(limit), "-T", scopeOperationsTemplate}
	result := helpers.RunProcess(ctx, helpers.ProcessSpec{Path: r.Executable, Args: args, Dir: r.Dir, Env: r.Env, OutputLimit: protectedHistoryOutputLimit})
	if result.Err != nil || result.Exit != 0 {
		failure := &QueryFailure{Stderr: append([]byte(nil), result.Stderr...), Exit: result.Exit, Err: result.Err}
		if ctx.Err() == nil && result.Err != nil && (len(result.Stdout) >= protectedHistoryOutputLimit || len(result.Stderr) >= protectedHistoryOutputLimit) {
			return nil, historyFailure("budget", failure)
		}
		return nil, failure
	}
	return result.Stdout, nil
}

// operationPages loads immutable operation metadata in bounded pages. The
// budget bounds memory and process work, not the age of the last receipt.
type operationPages struct {
	query scopeQuery
	root  string
	rows  map[string]scopeOperation
}

func (p *operationPages) page(ctx context.Context, id string, limit int) ([]scopeOperation, error) {
	if limit < 1 || limit > protectedHistoryLimit {
		return nil, historyFailure("invalid", nil)
	}
	var raw []byte
	var err error
	if query, ok := p.query.(interface {
		protectedOperationPrefix(context.Context, string, string, int) ([]byte, error)
	}); ok {
		raw, err = query.protectedOperationPrefix(ctx, p.root, id, limit)
	} else {
		raw, err = p.query.Query(ctx, p.root, id, "op", "log", "--no-graph", "-n", strconv.Itoa(limit), "-T", scopeOperationsTemplate)
	}
	if err != nil {
		var failure *protectedHistoryFailure
		if errors.As(err, &failure) {
			return nil, err
		}
		return nil, historyReadFailure(ctx, id, err)
	}
	rows, err := scopeRows[scopeOperation](raw, []string{"id", "parents"}, nil)
	if err != nil || len(rows) == 0 || len(rows) > limit || rows[0].ID != id {
		return nil, historyFailure("invalid", err)
	}
	seen := map[string]bool{}
	for _, row := range rows {
		if !scopeHex(row.ID, 128) || seen[row.ID] || row.Parents == nil || !scopeIDs(row.Parents, 128) || len(row.Parents) == 0 && row.ID != strings.Repeat("0", 128) {
			return nil, historyFailure("invalid", nil)
		}
		seen[row.ID] = true
		for _, parent := range row.Parents {
			if seen[parent] {
				return nil, historyFailure("invalid", nil)
			}
		}
		if prior, ok := p.rows[row.ID]; ok && strings.Join(prior.Parents, ",") != strings.Join(row.Parents, ",") {
			return nil, historyFailure("invalid", nil)
		}
		p.rows[row.ID] = row
	}
	if len(p.rows) > protectedHistoryLimit {
		return nil, historyFailure("budget", nil)
	}
	return rows, nil
}

func (p *operationPages) row(ctx context.Context, id string) (scopeOperation, error) {
	if row, ok := p.rows[id]; ok {
		return row, nil
	}
	if _, err := p.page(ctx, id, 1024); err != nil {
		return scopeOperation{}, err
	}
	return p.rows[id], nil
}

// Public op-log order is descendant-before-ancestor. Introducing old paint at
// from therefore classifies every old row before it is processed, on all paths.
// A shared pending frontier is a complete cut; no old-log subtraction is needed.
func (p *operationPages) interval(ctx context.Context, from, to string) (map[string]scopeOperation, error) {
	const current, shared = uint8(2), uint8(3)
	for limit := 1024; ; limit *= 2 {
		rows, err := p.page(ctx, to, limit)
		if err != nil {
			return nil, err
		}
		frontier := map[string]uint8{to: current}
		result := map[string]scopeOperation{}
		found := false
		unshared := 1
		for _, row := range rows {
			color := frontier[row.ID]
			if color == 0 {
				return nil, historyFailure("invalid", nil)
			}
			delete(frontier, row.ID)
			if color == current {
				unshared--
			}
			if row.ID == from {
				color, found = shared, true
				result[from] = scopeOperation{ID: from}
			} else if color == current {
				result[row.ID] = row
			}
			for _, parent := range row.Parents {
				prior := frontier[parent]
				frontier[parent] |= color
				if prior == 0 && frontier[parent] == current {
					unshared++
				} else if prior == current && frontier[parent] == shared {
					unshared--
				}
			}
			if found && unshared == 0 {
				return result, nil
			}
		}
		if len(rows) < limit {
			return nil, historyFailure("incomparable", nil)
		}
		if limit == protectedHistoryLimit {
			return nil, historyFailure("budget", nil)
		}
	}
}

// LatestOperation selects by ancestry, never timestamps or log display order.
// Serialized completed receipts must have a unique descendant-most anchor.
func (r Reader) LatestOperation(ctx context.Context, root, head string, candidates []string) (string, error) {
	return latestOperation(ctx, r, root, head, candidates)
}

func latestOperation(ctx context.Context, q scopeQuery, root, head string, candidates []string) (string, error) {
	if ctx.Err() != nil {
		return "", historyFailure("canceled", ctx.Err())
	}
	if !scopeHex(head, 128) || len(candidates) == 0 {
		return "", historyFailure("invalid", nil)
	}
	p := &operationPages{query: q, root: root, rows: map[string]scopeOperation{}}
	wanted := map[string]bool{}
	for _, id := range candidates {
		if !scopeHex(id, 128) {
			return "", historyFailure("invalid", nil)
		}
		wanted[id] = true
	}
	candidates = make([]string, 0, len(wanted))
	for id := range wanted {
		candidates = append(candidates, id)
	}
	sort.Strings(candidates)

	latest := candidates[0]
	for _, other := range candidates[1:] {
		if latest == other {
			continue
		}
		queues := [2][]string{{latest}, {other}}
		seen := [2]map[string]bool{{}, {}}
		targets := [2]string{other, latest}
		found := false
		for (len(queues[0]) != 0 || len(queues[1]) != 0) && !found {
			for side := range queues {
				if len(queues[side]) == 0 {
					continue
				}
				id := queues[side][0]
				queues[side] = queues[side][1:]
				if id == targets[side] {
					if side == 1 {
						latest = other
					}
					found = true
					break
				}
				if seen[side][id] {
					continue
				}
				seen[side][id] = true
				row, err := p.row(ctx, id)
				if err != nil {
					return "", err
				}
				queues[side] = append(queues[side], row.Parents...)
			}
		}
		if !found {
			return "", historyFailure("incomparable", nil)
		}
	}
	return latest, nil
}

// VerifyProtectedUnchanged proves the entire retained DAG interval. Mainline
// views must retain expected; reconciled side branches may retain an older
// fork view, but no side-branch edge may change either protected bookmark.
// at_operation and exactly batch these immutable view checks inside JJ's own
// index, without parsing human op-diff output or private operation objects.
func (r Reader) VerifyProtectedUnchanged(ctx context.Context, root, from, to, primary, expected string) error {
	return verifyProtectedUnchanged(ctx, r, root, from, to, primary, expected)
}

func verifyProtectedUnchanged(ctx context.Context, q scopeQuery, root, from, to, primary, expected string) error {
	if _, err := profile.ProtectedReference(primary); err != nil || !scopeHex(from, 128) || !scopeHex(to, 128) || !scopeHex(expected, 40) {
		return ErrProtectedHistory
	}
	p := &operationPages{query: q, root: root, rows: map[string]scopeOperation{}}
	interval, err := p.interval(ctx, from, to)
	if err != nil {
		return errors.Join(ErrProtectedHistory, err)
	}

	reaches, active := map[string]bool{from: true}, map[string]bool{}
	var find func(string) (bool, error)
	find = func(id string) (bool, error) {
		if active[id] {
			return false, ErrProtectedHistory
		}
		if value, ok := reaches[id]; ok {
			return value, nil
		}
		active[id] = true
		reaches[id] = false
		for _, parent := range interval[id].Parents {
			value, err := find(parent)
			if err != nil {
				return false, err
			}
			reaches[id] = reaches[id] || value
		}
		delete(active, id)
		return reaches[id], nil
	}
	if found, err := find(to); err != nil || !found {
		return errors.Join(ErrProtectedHistory, err)
	}
	view := func(op string) string {
		local := "exactly(at_operation(" + op + ", bookmarks(exact:" + strconv.Quote(primary) + ")), 1)"
		remote := "exactly(at_operation(" + op + ", remote_bookmarks(exact:" + strconv.Quote(primary) + ", exact:\"git\")), 1)"
		return "exactly((" + local + " | " + remote + "), 1)"
	}
	mainChecks, branchChecks := []string{}, []string{}
	ids := make([]string, 0, len(interval))
	for id := range interval {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if reaches[id] {
			mainChecks = append(mainChecks, view(id))
			continue
		}
		for _, parent := range interval[id].Parents {
			branchChecks = append(branchChecks, "(("+view(id)+" ~ "+view(parent)+") | ("+view(parent)+" ~ "+view(id)+"))")
		}
	}
	for _, group := range []struct {
		checks []string
		main   bool
	}{{mainChecks, true}, {branchChecks, false}} {
		for start := 0; start < len(group.checks); start += protectedHistoryBatch {
			end := start + protectedHistoryBatch
			if end > len(group.checks) {
				end = len(group.checks)
			}
			raw, err := q.Query(ctx, root, to, "log", "--no-graph", "-r", strings.Join(group.checks[start:end], " | "), "-T", `commit_id ++ "\n"`)
			if err != nil {
				return fmt.Errorf("%w: %w", ErrProtectedHistory, err)
			}
			if group.main && string(raw) != expected+"\n" {
				return ErrProtectedMoved
			}
			if !group.main && len(raw) != 0 {
				return ErrProtectedMoved
			}
		}
	}
	return nil
}
