package boughpublic

import (
	"context"
	"slices"
	"strings"
)

// LocalCensusFacts is an in-memory fact projection, not another persisted schema
// or an authorization decision. kukusetup.SwitchCensus maps these fields into
// the switch contract.
type LocalCensusFacts struct {
	Complete bool
	Fault    string
	Boughs   []LocalBoughFacts
}

type LocalBoughFacts struct {
	Bookmark        string
	BoughID         string
	FormationSHA256 string
	Verified        bool
}

func (s Snapshot) Version() (uint64, string) {
	if !s.valid {
		return 0, ""
	}
	return s.anchor.Sequence, s.anchorSHA256
}

func (s Snapshot) Generations() []Live {
	if !s.valid {
		return nil
	}
	rows := make([]Live, len(s.live))
	for i, row := range s.live {
		row.Formation.Scope = slices.Clone(row.Formation.Scope)
		row.Wall.Scope = slices.Clone(row.Wall.Scope)
		row.Wall.Checks = slices.Clone(row.Wall.Checks)
		row.Event.Proofs = slices.Clone(row.Event.Proofs)
		rows[i] = row
	}
	return rows
}

func censusFailure(code string) LocalCensusFacts {
	return LocalCensusFacts{Fault: code, Boughs: []LocalBoughFacts{}}
}

// LocalCensus projects only a completed capture; callers cannot construct one
// from an enrollment label or an observed bookmark spelling.
func LocalCensus(s Snapshot) LocalCensusFacts {
	if !s.valid {
		return censusFailure("NOT_CAPTURED")
	}
	if len(s.live) > MaxLive {
		return censusFailure("BOUND_EXCEEDED")
	}
	if len(s.live) != len(s.index.Live) {
		return censusFailure("UNVERIFIED")
	}
	result := LocalCensusFacts{Complete: true, Boughs: make([]LocalBoughFacts, 0, len(s.live))}
	previous := ""
	for _, row := range s.live {
		if !validateKey(row.Key) || row.Key.BoughID <= previous || row.Event.Phase == "retired" || row.Event.Phase == "create_cancelled" {
			return censusFailure("UNVERIFIED")
		}
		previous = row.Key.BoughID
		result.Boughs = append(result.Boughs, LocalBoughFacts{
			Bookmark: row.Formation.Bookmark, BoughID: row.Key.BoughID,
			FormationSHA256: row.Key.FormationSHA256, Verified: true,
		})
	}
	return result
}

// ReadCensus preserves the capture's actual fault instead of accidentally
// projecting every failed read as the zero snapshot's NOT_CAPTURED.
func ReadCensus(ctx context.Context, roots Roots, evidence DutyVerifier) LocalCensusFacts {
	snapshot, fault := ReadSnapshot(ctx, roots, evidence)
	if fault != nil {
		return censusFailure(fault.Code)
	}
	return LocalCensus(snapshot)
}

func censusScopesDisjoint(rows []Live) bool {
	type reservation struct{ path, order, owner string }
	var reservations []reservation
	for _, row := range rows {
		for _, prefix := range row.Formation.Scope {
			reservations = append(reservations, reservation{prefix, prefix + "/", row.Key.FormationSHA256})
		}
	}

	slices.SortFunc(reservations, func(a, b reservation) int { return strings.Compare(a.order, b.order) })
	var enclosing reservation
	for _, current := range reservations {
		if enclosing.path == "" || !within(current.path, enclosing.path) {
			enclosing = current
		} else if current.owner != enclosing.owner {
			return false
		}
	}
	return true
}
