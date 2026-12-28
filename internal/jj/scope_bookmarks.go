package jj

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/prismyard/kukunochi/internal/helpers"
)

// These bound one row, one name's duplicate-detection keys, and the retained
// governed projection respectively. None bounds the complete namespace.
const scopeBookmarkBytes = helpers.DefaultOutputLimit

func scopeBookmarkArgs() []string {
	return []string{"--color", "never", "bookmark", "list", "--all-remotes", "--sort", "name", "-T", `json(self) ++ "\n"`}
}

// scopeBookmarksTo is a closed observation, not a general streaming query.
// The pinned JJ sorts names; tracked remotes may precede lexically earlier
// untracked remotes, so no remote-order assumption is made. Like Query, a
// successful child may emit stderr, but its capture remains byte-bounded.
func (r Reader) scopeBookmarksTo(ctx context.Context, root, operation string, dst io.Writer) error {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || strings.IndexByte(root, 0) >= 0 || !scopeHex(operation, 128) || dst == nil {
		return &QueryFailure{Err: errors.New("bookmark census requires an absolute clean repository, exact operation and destination")}
	}
	argv := append([]string{"-R", root, "--at-operation", operation, "--ignore-working-copy"}, scopeBookmarkArgs()...)
	result := helpers.RunProcessTo(ctx, helpers.ProcessSpec{
		Path: r.Executable, Args: argv, Dir: r.Dir, Env: append([]string(nil), r.Env...),
	}, dst)
	if result.Err != nil || result.Exit != 0 || ctx.Err() != nil {
		return &QueryFailure{Stderr: append([]byte(nil), result.Stderr...), Exit: result.Exit, Err: errors.Join(result.Err, ctx.Err())}
	}
	return nil
}

type scopeBookmarkReader interface {
	scopeBookmarksTo(context.Context, string, string, io.Writer) error
}

// JJ represents a deleted side of a bookmark or tracking conflict as an
// explicit null array term. Preserve that term in the governed projection,
// while keeping malformed strings fail-closed on every row.
//
// A conflicted target is serialized as interleaved adds and removes, so a
// conflict between more than two sides legitimately repeats a null or a
// commit ID ([A,null,B,null,C], [A,P,B,P,C]). A repeated term is therefore
// refused only on a governed row, where this guard reads exactly one target;
// on a bookmark the landing does not govern it is another hand's unresolved
// conflict and decides nothing here.
type scopeBookmarkWire struct {
	Target         []json.RawMessage `json:"target"`
	TrackingTarget []json.RawMessage `json:"tracking_target,omitempty"`
}

// scopeBookmarkTerms returns the terms in order, whether any is null, whether
// any term repeats, and whether every term is well formed (null or an exact
// commit ID).
func scopeBookmarkTerms(raw []json.RawMessage) (terms []string, hasNull, repeated, ok bool) {
	if raw == nil {
		return nil, false, false, true
	}
	terms = make([]string, 0, len(raw))
	seen := map[string]bool{}
	for _, value := range raw {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			if hasNull {
				repeated = true
			}
			hasNull = true

			terms = append(terms, "")
			continue
		}
		var id string
		if err := json.Unmarshal(value, &id); err != nil || !scopeHex(id, 40) {
			return nil, false, false, false
		}
		if seen[id] {
			repeated = true
		}
		seen[id] = true
		terms = append(terms, id)
	}
	return terms, hasNull, repeated, true
}

func (s *LandingScope) readBookmarks(ctx context.Context, q scopeQuery, op string) (map[string]scopeBookmark, error) {
	stream := scopeBookmarkStream{governed: s.bookmarks, retained: map[string]scopeBookmark{}}
	var err error
	if reader, ok := q.(scopeBookmarkReader); ok {
		err = reader.scopeBookmarksTo(ctx, s.root, op, &stream)
	} else {
		// Closed observation transcripts keep their existing Query seam. They
		// still pass every byte through the same streaming validator.
		var raw []byte
		raw, err = q.Query(ctx, s.root, op, scopeBookmarkArgs()...)
		if err == nil {
			_, err = stream.Write(raw)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("%w: pinned reference read: %v", ErrScopeEvidence, err)
	}
	if err := stream.finish(); err != nil {
		return nil, err
	}
	return stream.retained, nil
}

type scopeBookmarkStream struct {
	governed  map[string]bool
	retained  map[string]scopeBookmark
	line      []byte
	parseErr  error
	rowErr    error
	name      string
	haveName  bool
	remotes   map[string]bool
	keyBytes  int
	keepBytes int
}

func (s *scopeBookmarkStream) Write(raw []byte) (int, error) {
	consumed := 0
	for len(raw) != 0 {
		end := bytes.IndexByte(raw, '\n')
		if end < 0 {
			if len(raw) > scopeBookmarkBytes-len(s.line) {
				return consumed, fmt.Errorf("%w: bookmark physical row exceeds byte bound", ErrScopeEvidence)
			}
			s.line = append(s.line, raw...)
			return consumed + len(raw), nil
		}
		if end+1 > scopeBookmarkBytes-len(s.line) {
			return consumed, fmt.Errorf("%w: bookmark physical row exceeds byte bound", ErrScopeEvidence)
		}
		s.line = append(s.line, raw[:end]...)
		s.accept()
		s.line = s.line[:0]
		consumed += end + 1
		raw = raw[end+1:]
	}
	return consumed, nil
}

func (s *scopeBookmarkStream) accept() {
	if s.parseErr != nil {
		return
	}
	rows, err := scopeRows[scopeBookmark](append(s.line, '\n'), []string{"name", "target"}, []string{"remote", "tracking_target"})
	if err != nil {
		s.parseErr = err
		return
	}

	if s.rowErr != nil {
		return
	}
	ref := rows[0]
	var wire scopeBookmarkWire
	if err := json.Unmarshal(s.line, &wire); err != nil {
		s.parseErr = fmt.Errorf("%w: JSON field type", ErrScopeEvidence)
		return
	}
	target, targetHasNull, targetRepeated, targetOK := scopeBookmarkTerms(wire.Target)
	tracking, trackingHasNull, trackingRepeated, trackingOK := scopeBookmarkTerms(wire.TrackingTarget)
	if !scopeName(ref.Name) || ref.Remote != "" && !scopeName(ref.Remote) || wire.Target == nil || !targetOK || !trackingOK {
		s.rowErr = fmt.Errorf("%w: bookmark row", ErrScopeEvidence)
		return
	}
	governed := s.governed[ref.Name] && (ref.Remote == "" || ref.Remote == "git")
	if governed && (targetRepeated || trackingRepeated) {
		s.rowErr = fmt.Errorf("%w: bookmark row", ErrScopeEvidence)
		return
	}
	ref.Target = target
	ref.TrackingTarget = tracking
	ref.TargetHasNullTerm = targetHasNull
	ref.TrackingTargetHasNullTerm = trackingHasNull
	if s.haveName && ref.Name < s.name {
		s.rowErr = fmt.Errorf("%w: bookmark name order", ErrScopeEvidence)
		return
	}
	if !s.haveName || ref.Name > s.name {
		s.name, s.haveName = ref.Name, true
		s.remotes, s.keyBytes = map[string]bool{}, 0
	}
	if s.remotes[ref.Remote] {
		s.rowErr = fmt.Errorf("%w: bookmark row", ErrScopeEvidence)
		return
	}

	if len(ref.Remote)+1 > scopeBookmarkBytes-s.keyBytes {
		s.rowErr = fmt.Errorf("%w: bookmark name remote keys exceed byte bound", ErrScopeEvidence)
		return
	}
	s.remotes[ref.Remote] = true
	s.keyBytes += len(ref.Remote) + 1
	if governed {
		if len(s.line)+1 > scopeBookmarkBytes-s.keepBytes {
			s.rowErr = fmt.Errorf("%w: governed bookmark evidence exceeds byte bound", ErrScopeEvidence)
			return
		}
		s.keepBytes += len(s.line) + 1
		s.retained[ref.Name+"\x00"+ref.Remote] = ref
	}
}

func (s *scopeBookmarkStream) finish() error {

	if len(s.line) != 0 {
		return fmt.Errorf("%w: unterminated row", ErrScopeEvidence)
	}
	if s.parseErr != nil {
		return s.parseErr
	}
	return s.rowErr
}
