package switchgate

import (
	"sort"

	"github.com/prismyard/kukunochi/internal/state"
)

// RequireLocalTarget is a necessary local-target fence, not full admission.
// Integration must also enforce the repository decision and the line verdict.
func RequireLocalTarget(line LineVerdict) error {
	if line.Disposition == "LOCAL_TARGET" {
		return nil
	}
	code, reason := line.Code, line.Reason
	if code == "" {
		code, reason = "STONES_LINE_UNMAPPED", "NOT_LOCAL_TARGET"
	}
	return refused(code, reason, "use an independently verified local protected-line target")
}

func censusFault(c *LocalCensusFacts, facts SettingsFacts) string {
	if c == nil {
		return "NOT_CAPTURED"
	}
	if len(c.Boughs) > 256 {
		return "BOUND_EXCEEDED"
	}
	if c.Fault != "" {
		if contains([]string{"NOT_CAPTURED", "UNREADABLE", "INCOMPLETE", "UNVERIFIED", "BOUND_EXCEEDED"}, c.Fault) {
			return c.Fault
		}
		return "UNVERIFIED"
	}
	if !c.Complete {
		return "INCOMPLETE"
	}
	previous := ""
	bookmarks := map[string]bool{}
	for _, b := range c.Boughs {
		if !b.Verified || !state.Hex(b.FormationSHA256, 64) || b.BoughID != b.FormationSHA256[:32] ||
			b.BoughID <= previous || bookmarks[b.Bookmark] {
			return "UNVERIFIED"
		}
		if _, err := LineID(facts.Primary, facts.BoughPrefix, b.Bookmark, b.BoughID); err != nil {
			return "UNVERIFIED"
		}
		previous, bookmarks[b.Bookmark] = b.BoughID, true
	}
	return ""
}

type lineSource struct {
	line     EnrollmentLine
	enrolled bool
	local    *LocalBoughFacts
}

// lineVerdicts reconciles independently captured local identities with signed
// enrollment metadata. It never constructs local facts from enrollment data.
func lineVerdicts(in Inputs, lock *Lock, p *Project) []LineVerdict {
	lines := map[string]lineSource{"trunk": {line: EnrollmentLine{LineID: "trunk", Bookmark: in.Settings.Primary}}}
	enrollmentCode, enrollmentReason := "", ""
	if e := in.Enrollment; e != nil {
		enrollmentCode, enrollmentReason = enrollmentFault(e, p, in.Settings)
		if enrollmentCode == "" && e.Provider != p.Provider {
			enrollmentCode, enrollmentReason = "STONES_PROVIDER_MISMATCH", "request, machine, project and enrollment providers differ"
		}
		for _, line := range e.Lines {
			if line.LineID == "trunk" {
				current := lines["trunk"]
				current.enrolled = true
				lines["trunk"] = current
			} else {
				lines[line.LineID] = lineSource{line: line, enrolled: true}
			}
		}
	}
	fault := censusFault(in.Census, in.Settings)
	if in.Census != nil {
		for i := range in.Census.Boughs {
			b := &in.Census.Boughs[i]

			id, mapErr := LineID(in.Settings.Primary, in.Settings.BoughPrefix, b.Bookmark, b.BoughID)
			if mapErr != nil {
				id = "bough." + b.BoughID
			}
			current, exists := lines[id]
			if !exists {
				current.line = EnrollmentLine{LineID: id, Bookmark: b.Bookmark}
			}
			current.local = b
			lines[id] = current
		}
	}
	ids := make([]string, 0, len(lines))
	for id := range lines {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]LineVerdict, 0, len(ids))
	for _, id := range ids {
		source := lines[id]
		verdict := LineVerdict{LineID: id, Bookmark: source.line.Bookmark, Sync: "PENDING", Disposition: "LOCAL_TARGET"}
		if source.local != nil {
			verdict.Bookmark = source.local.Bookmark
		}

		adoptionUnsupported := id != "trunk" && source.local != nil && in.RequestMode == "nats" && lock.Enabled == "on"
		if adoptionUnsupported {
			verdict.Disposition = "UNKNOWN"
		}
		if id != "trunk" {
			if fault != "" {
				verdict.Sync, verdict.Disposition, verdict.Code, verdict.Reason = "UNMAPPED", "UNKNOWN", "STONES_CENSUS_UNTRUSTED", fault
				out = append(out, verdict)
				continue
			}
			if source.local == nil {
				verdict.Disposition = "STATUS_ONLY"
			}
		}
		if enrollmentCode != "" {
			verdict.Sync, verdict.Code, verdict.Reason = "UNMAPPED", enrollmentCode, enrollmentReason
			out = append(out, verdict)
			continue
		}
		if !validLineID(id) || !settingsValidBookmark(in.Settings, verdict.Bookmark) {
			verdict.Sync, verdict.Code = "UNMAPPED", "STONES_LINE_UNMAPPED"
			out = append(out, verdict)
			continue
		}
		if source.local != nil && source.enrolled &&
			(source.line.Bookmark != source.local.Bookmark || source.line.FormationRecordSHA256 != source.local.FormationSHA256) {
			verdict.Sync, verdict.Code, verdict.Reason = "UNMAPPED", "STONES_LINE_UNMAPPED", "MAPPING_CONFLICT"
			out = append(out, verdict)
			continue
		}
		machineOn, projectOn, class := lock.Lines.Trunk == "on", p.Lines.Trunk == "on", "trunk"
		if id != "trunk" {
			machineOn, projectOn, class = lock.Lines.Boughs == "on", p.Lines.Boughs == "on", "boughs"
		}
		if e := in.Enrollment; e != nil {
			networkOn := e.Classes.Trunk == "on"
			if class == "boughs" {
				networkOn = e.Classes.Boughs == "on"
			}
			switch {
			case e.State == "leaving":
				verdict.Sync = "LEAVE_PENDING"
			case !networkOn || contains(e.LineLeaves, id) || contains(e.NonParticipation, class):
				verdict.Sync = "UNSYNCED"
			case !machineOn || !projectOn:
				verdict.Sync = "LEAVE_PENDING"
			case source.enrolled:
				verdict.Sync = "SYNCED"
			}
		} else if !machineOn || !projectOn {

			verdict.Sync = "UNSYNCED"
		}
		if verdict.Sync == "LEAVE_PENDING" {
			for _, decision := range in.Decisions {
				if decision.LineID == id && validDecisionFacts(decision) {
					verdict.Sync = "LINE_DRAINING"
				}
			}
		}
		if adoptionUnsupported && verdict.Sync != "LEAVE_PENDING" && verdict.Sync != "LINE_DRAINING" {
			verdict.Sync, verdict.Reason = "PENDING", "STONES_LINE_PENDING"
		}
		switch verdict.Sync {
		case "PENDING":
			verdict.Code = "STONES_LINE_PENDING"
		case "LEAVE_PENDING":
			verdict.Code = "STONES_LINE_LEAVE_PENDING"
		case "LINE_DRAINING":
			verdict.Code = "STONES_DRAINING"
		case "SYNCED":
			verdict.Wake = "UNKNOWN"
			for _, wake := range in.Wakes {
				if wake.LineID == id && contains([]string{"UNKNOWN", "CURRENT", "OUT_OF_SYNC", "DIVERGED"}, wake.State) {
					verdict.Wake = wake.State
				}
			}
		}
		out = append(out, verdict)
	}
	return out
}
