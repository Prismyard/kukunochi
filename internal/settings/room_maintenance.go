package settings

import (
	"errors"
	"strings"
)

// RoomMaintenance selects bounded automatic repair of retained native lifecycle
// journals. It is separate from pool use and from process-observer capability.
type RoomMaintenance struct {
	Enabled             bool   `json:"enabled"`
	RecoverLandedTrains bool   `json:"recover_landed_trains"`
	RecoverPoolReturns  bool   `json:"recover_pool_returns"`
	GraveyardRoot       string `json:"graveyard_root,omitempty"`
	MaxCandidates       int    `json:"max_candidates"`
	MaxEntries          int    `json:"max_entries"`
	MaxBytes            int64  `json:"max_bytes"`
	TimeoutMS           int64  `json:"timeout_ms"`
}

func (v RoomMaintenance) Normalized() (RoomMaintenance, error) {
	if v.MaxCandidates < 0 || v.MaxCandidates > 64 || v.MaxEntries < 0 || v.MaxEntries > 100000 || v.MaxBytes < 0 || v.MaxBytes > 64<<20 || v.TimeoutMS < 0 || v.TimeoutMS > 300000 {
		return v, errors.New("room maintenance bounds are invalid")
	}
	if v.GraveyardRoot != "" && (!absolute(v.GraveyardRoot) || strings.ContainsAny(v.GraveyardRoot, "\x00\r\n\\")) {
		return v, errors.New("room maintenance graveyard must be canonical absolute")
	}
	if !v.Enabled {
		return v, nil
	}
	if !v.RecoverLandedTrains && !v.RecoverPoolReturns {
		return v, errors.New("room maintenance must select a native repair class")
	}
	if v.MaxCandidates == 0 {
		v.MaxCandidates = 8
	}
	if v.MaxEntries == 0 {
		v.MaxEntries = 16384
	}
	if v.MaxBytes == 0 {
		v.MaxBytes = 32 << 20
	}
	if v.TimeoutMS == 0 {
		v.TimeoutMS = 30000
	}
	if v.MaxCandidates > v.MaxEntries || v.MaxBytes < 4096 {
		return v, errors.New("room maintenance bounds are inconsistent")
	}
	return v, nil
}

func normalizeRoomMaintenance(d *DTO) error {
	if d.RoomMaintenance == nil {
		return nil
	}
	v, err := d.RoomMaintenance.Normalized()
	if err != nil {
		return err
	}
	if v.Enabled {
		if d.RoomClose == nil || d.Registrar == nil || d.Registrar.Repository != d.Roots.Repository || d.Registrar.Rooms != d.Roots.Workspaces {
			return errors.New("room maintenance requires exact registrar and observer capabilities")
		}
		if v.RecoverLandedTrains && d.Lines().Primary != "trunk" {
			return errors.New("landed train recovery requires the supported trunk primary")
		}
		if v.RecoverPoolReturns && (d.Registrar.Pool == nil || !d.Registrar.Pool.Enabled) {
			return errors.New("pool return recovery requires the configured pool")
		}
	}
	if v.GraveyardRoot != "" {
		for _, root := range []string{d.Roots.Repository, d.Roots.Workspaces, d.Roots.Receipts, d.Roots.State, d.Roots.Plans, d.Roots.Install, d.Roots.Boughs} {
			if root != "" && overlaps(v.GraveyardRoot, root) {
				return errors.New("room maintenance graveyard must be disjoint from operational roots")
			}
		}
	}
	d.RoomMaintenance = &v
	return nil
}
