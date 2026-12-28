package switchgate

import (
	"errors"
	"fmt"
	"strings"

	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

// ValidLineID reports whether id uses the canonical switchgate line identity
// shape ("trunk" or "bough." followed by 32 lowercase hexadecimal digits).
func ValidLineID(id string) bool {
	return validLineID(id)
}

// ValidateEnrollmentLines verifies that lines form an unambiguous, fail-closed
// admitted LineID-to-bookmark map under switchgate rules.
func ValidateEnrollmentLines(lines []EnrollmentLine) error {
	if len(lines) == 0 {
		return errors.New("admitted enrollment line map is empty")
	}
	seenIDs, seenBookmarks := make(map[string]bool, len(lines)), make(map[string]bool, len(lines))
	bookmarks := make([]string, 0, len(lines))
	for _, line := range lines {
		if !validLineID(line.LineID) || seenIDs[line.LineID] {
			return fmt.Errorf("invalid or duplicate enrolled line ID %q", line.LineID)
		}
		if settings.ValidateProtectedReference(line.Bookmark) != nil || strings.HasPrefix(line.Bookmark, "lock.") || seenBookmarks[line.Bookmark] {
			return fmt.Errorf("invalid or duplicate enrolled bookmark %q", line.Bookmark)
		}
		if line.LineID == "trunk" {
			if line.FormationRecordSHA256 != "" {
				return errors.New("trunk enrollment line must not carry a formation digest")
			}
		} else {
			if !strings.Contains(line.Bookmark, "/") || !state.Hex(line.FormationRecordSHA256, 64) {
				return fmt.Errorf("bough enrollment line %q requires a prefixed bookmark and formation digest", line.LineID)
			}
		}
		for _, prior := range bookmarks {
			if bookmarkOverlap(prior, line.Bookmark) {
				return fmt.Errorf("enrolled bookmarks %q and %q overlap", prior, line.Bookmark)
			}
		}
		seenIDs[line.LineID], seenBookmarks[line.Bookmark] = true, true
		bookmarks = append(bookmarks, line.Bookmark)
	}
	return nil
}

func bookmarkOverlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

// RefForEnrollmentLine resolves lineID to "refs/heads/<bookmark>" solely through
// the admitted switchgate enrollment line map, never by rewriting LineID syntax.
func RefForEnrollmentLine(lines []EnrollmentLine, lineID string) (string, error) {
	if !validLineID(lineID) {
		return "", fmt.Errorf("unsupported content line %q", lineID)
	}
	if err := ValidateEnrollmentLines(lines); err != nil {
		return "", err
	}
	for _, line := range lines {
		if line.LineID == lineID {
			return "refs/heads/" + line.Bookmark, nil
		}
	}
	return "", fmt.Errorf("admitted enrollment line map has no mapping for %q", lineID)
}

// LineID uses the supplied formation id, never a transformed bookmark name.
func LineID(primary, boughPrefix, bookmark, boughID string) (string, error) {
	fail := func() (string, error) {
		return "", refused("STONES_LINE_UNMAPPED", "protected bookmark has no admitted line mapping", "use the pinned primary or a valid Bough formation")
	}
	lines := settings.ProtectedLines{Primary: primary, BoughPrefix: boughPrefix}
	if lines.Validate() != nil || settings.ValidateProtectedReference(bookmark) != nil || strings.HasPrefix(bookmark, "lock.") {
		return fail()
	}
	if bookmark == primary {
		if boughID != "" {
			return fail()
		}
		return "trunk", nil
	}
	if !strings.HasPrefix(bookmark, boughPrefix) || len(bookmark) == len(boughPrefix) || !validBoughID(boughID) {
		return fail()
	}
	return "bough." + boughID, nil
}

func validBoughID(id string) bool {
	return state.Hex(id, 32)
}

func settingsValidBookmark(facts SettingsFacts, bookmark string) bool {
	lines := settings.ProtectedLines{Primary: facts.Primary, BoughPrefix: facts.BoughPrefix}
	return lines.Validate() == nil && settings.ValidateProtectedReference(bookmark) == nil && !strings.HasPrefix(bookmark, "lock.")
}
