package kukusetup

import (
	"context"
	"errors"
	"math"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

type offDutyVerifier struct {
	configuration    settings.DTO
	repositorySHA256 string
	witness          func(context.Context, string) (publicWitness, error)
	holdMu           sync.Mutex
	lastHold         *ErrPublicBoughsHeld
}

// NewOFFDutyVerifier supplies local duty integrity only. Primary reservation
// admission remains with the caller. It never reads the public Bough store.
func NewOFFDutyVerifier(configuration settings.Configuration) boughpublic.DutyVerifier {
	return newOffDutyVerifier(configuration.View(), standardPublicBoughServices())
}

func newOffDutyVerifier(d settings.DTO, services publicBoughServices) *offDutyVerifier {
	var digest string
	if d.RepositoryIdentity != nil {
		if raw, err := state.Encode(*d.RepositoryIdentity); err == nil {
			digest = state.Digest(raw)
		}
	}
	return &offDutyVerifier{configuration: d, repositorySHA256: digest, witness: services.witness}
}

func (v *offDutyVerifier) lastStructuredHold() *ErrPublicBoughsHeld {
	v.holdMu.Lock()
	defer v.holdMu.Unlock()
	if v.lastHold == nil {
		return nil
	}
	copy := *v.lastHold
	return &copy
}

func journalStateBinding(j *publicJournal) bool {
	s, ok := j.dirInfo.Sys().(*syscall.Stat_t)
	return ok && j.attempt.StateIdentity.Path == filepath.Dir(j.path) && j.attempt.StateIdentity.Device == uint64(s.Dev) && j.attempt.StateIdentity.Inode == s.Ino
}

func (v *offDutyVerifier) VerifyCheckpoint(checkpoint boughpublic.Checkpoint) (err error) {
	v.holdMu.Lock()
	v.lastHold = nil
	v.holdMu.Unlock()
	defer func() {
		var held *ErrPublicBoughsHeld
		v.holdMu.Lock()
		defer v.holdMu.Unlock()
		if errors.As(err, &held) {
			copy := *held
			v.lastHold = &copy
		} else {
			v.lastHold = nil
		}
	}()
	d := v.configuration
	path := filepath.Join(d.Roots.State, publicAttemptName)
	hold := func(check string, cause error) error { return publicHold(path, check, false, cause) }
	roots, genesis, anchor, valid := checkpoint.Binding()
	if !valid || d.StonesMode() != settings.StonesOff || d.RepositoryIdentity == nil || d.ConfigHomeIdentity == nil {
		return hold("OFF_CHECKPOINT_REQUIRED", nil)
	}
	if !state.Hex(v.repositorySHA256, 64) || roots != (boughpublic.Roots{Boughs: d.Roots.Boughs, State: d.Roots.State, RepositorySHA256: v.repositorySHA256}) {
		return hold("CHECKPOINT_ROOT_BINDING", nil)
	}
	j, e := readPublicJournal(d.Roots.State, false)
	if e != nil {
		return hold("JOURNAL_UNREADABLE", e)
	}
	defer func() {
		if e := j.close(); e != nil {
			err = hold("JOURNAL_CLOSE", errors.Join(err, e))
		}
	}()
	if !j.done || j.origin == nil || !journalStateBinding(j) || !attemptBindingMatches(j.attempt, d, *d.RepositoryIdentity, v.repositorySHA256, genesis.InitMain, genesis.InitOperation) || j.attempt.Genesis != genesis {
		return hold("SETUP_ORIGIN_BINDING", nil)
	}
	origin := j.origin
	if origin.ProjectID != genesis.ProjectID || origin.GenesisSHA256 != anchor.GenesisSHA256 || origin.IndexBytes == "" || state.Digest([]byte(origin.IndexBytes)) != origin.IndexSHA256 {
		return hold("SETUP_ORIGIN_CHECKPOINT", nil)
	}
	if e = settings.VerifyRepositoryIdentity(d.Roots.Repository, *d.RepositoryIdentity); e != nil {
		return hold("REPOSITORY_CHANGED", e)
	}
	if e = settings.VerifyConfigHome(d); e != nil {
		return hold("HOME_CHANGED", e)
	}
	w, e := v.witness(context.Background(), roots.RepositorySHA256)
	if e != nil {
		return witnessPublicHold(path, e)
	}
	defer func() {
		if e := w.Close(); e != nil {
			err = hold("WITNESS_CLOSE", errors.Join(err, e))
		}
	}()
	anchored, prospective := checkpoint.IndexBytes()
	index, next, hasNext := checkpoint.Indexes()
	if len(anchored) == 0 || len(anchored) > boughpublic.IndexLimit || state.Digest([]byte(anchored)) != anchor.Index.SHA256 || index.Sequence != anchor.Sequence || index.Genesis.SHA256 != origin.GenesisSHA256 || len(index.Live) > boughpublic.MaxLive {
		return hold("INDEX_BINDING", nil)
	}
	if anchor.Sequence == 0 && (anchor.Index.SHA256 != origin.IndexSHA256 || anchored != origin.IndexBytes) {
		return hold("ORIGIN_INDEX_MISMATCH", nil)
	}
	for _, row := range index.Live {
		if row.Adoption != nil {
			return hold("ENROLLED_DUTY_REQUIRES_D_T2", nil)
		}
	}
	if hasNext {

		if prospective == "" || len(prospective) > boughpublic.IndexLimit || state.Digest([]byte(prospective)) == anchor.Index.SHA256 || index.Sequence == math.MaxUint64 || next.Sequence != index.Sequence+1 || next.PreviousIndex != anchor.Index.SHA256 || next.Genesis != index.Genesis || len(next.Live) > boughpublic.MaxLive {
			return hold("PROSPECTIVE_INDEX_BINDING", nil)
		}
		for _, row := range next.Live {
			if row.Adoption != nil {
				return hold("ENROLLED_DUTY_REQUIRES_D_T2", nil)
			}
		}
	} else if prospective != "" {
		return hold("CAPTURE_INDEX_BINDING", nil)
	}
	if e = errors.Join(j.recheck(), w.Recheck()); e != nil {
		return hold("DUTY_RECHECK", e)
	}
	return nil
}
