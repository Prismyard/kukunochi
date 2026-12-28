package room

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/prismyard/kukunochi/internal/state"
)

func reportClosureNames(root *os.Root) ([]string, error) {
	directory, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	names, err := directory.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	result := []string{}
	for _, name := range names {
		if strings.HasPrefix(name, "room-close-") || strings.HasPrefix(name, "room-pending-") || strings.HasPrefix(name, "room-ledger-") {
			result = append(result, name)
		}
	}
	slices.Sort(result)
	return result, nil
}

// readReportClosureJoins inventories every relevant direct leaf before using
// any closure. Orphan intents, outcomes and ledgers cannot disappear merely
// because a reader happened to start from the other side of a join.
func readReportClosureJoins(path string) ([]ClosureJoin, bool, error) {
	if !canonicalPath(path) {
		return nil, false, errors.New("closure history root is not canonical")
	}
	root, rootInfo, err := state.OpenReadRoot(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer root.Close()
	names, err := reportClosureNames(root)
	if err != nil {
		return nil, false, err
	}
	if len(names) > 32768 {
		return nil, false, errors.New("closure history requires shards")
	}
	raws := map[string][]byte{}
	infos := map[string]os.FileInfo{}
	decisions := map[string]CloseRecord{}
	intents := map[string][]byte{}
	ledgers := map[string]LedgerRecord{}
	var total int64
	for _, name := range names {
		raw, info, err := readBoundRegular(root, name, ContractMaxBytes)
		if err != nil {
			return nil, false, err
		}
		identity, err := fileIdentity(info)
		if err != nil || info.Mode().Perm() != 0444 || identity.UID != uint32(os.Geteuid()) || identity.Links != 1 {
			return nil, false, errors.New("closure history leaf custody invalid")
		}
		total += int64(len(raw))
		if total > 256<<20 {
			return nil, false, errors.New("closure history exceeds report byte bound")
		}
		raws[name], infos[name] = raw, info
		switch {
		case strings.HasPrefix(name, "room-close-"):
			record, err := ReadCloseRecord(raw)
			if err != nil || name != "room-close-"+record.Key+"-"+record.ID+".json" {
				return nil, false, errors.Join(err, errors.New("closure decision filename/record differs"))
			}
			decisions[name] = record
		case strings.HasPrefix(name, "room-pending-"):
			pending, err := ReadPending(raw)
			if err != nil || name != "room-pending-"+pending.Key+"-"+pending.AttemptID+".json" {
				return nil, false, errors.Join(err, errors.New("closure intent filename/record differs"))
			}
			digest := state.Digest(raw)
			if _, exists := intents[digest]; exists {
				return nil, false, errors.New("duplicate closure intent bytes")
			}
			intents[digest] = raw
		case strings.HasPrefix(name, "room-ledger-"):
			ledger, err := ReadLedgerRecord(raw)
			if err != nil || filepath.Dir(ledger.Decision.Path) != path {
				return nil, false, errors.Join(err, errors.New("closure ledger escaped history root"))
			}
			decisionName := filepath.Base(ledger.Decision.Path)
			if _, exists := ledgers[decisionName]; exists {
				return nil, false, errors.New("duplicate closure ledger for decision")
			}
			ledgers[decisionName] = ledger
		}
	}
	joins := []ClosureJoin{}
	allRecords := [][]byte{}
	usedIntents := map[string]bool{}
	for _, name := range names {
		record, isDecision := decisions[name]
		if !isDecision {
			continue
		}
		ledger, exists := ledgers[name]
		ledgerName := "room-ledger-" + record.ID + ".json"
		if !exists || raws[ledgerName] == nil || record.PendingSHA256 == nil || intents[*record.PendingSHA256] == nil {
			return nil, false, errors.New("closure history has an unjoined outcome")
		}
		decisionRef := state.Reference{Path: filepath.Join(path, name), SHA256: state.Digest(raws[name])}
		if ledger.Decision != decisionRef {
			return nil, false, errors.New("closure ledger decision digest/path differs")
		}
		intentName := "room-pending-" + record.Key + "-" + record.AttemptID + ".json"
		if raws[intentName] == nil || state.Digest(raws[intentName]) != *record.PendingSHA256 {
			return nil, false, errors.New("closure outcome intent path differs")
		}
		join := ClosureJoin{Decision: decisionRef, Intent: state.Reference{Path: filepath.Join(path, intentName), SHA256: *record.PendingSHA256}, Ledger: state.Reference{Path: filepath.Join(path, ledgerName), SHA256: state.Digest(raws[ledgerName])}}
		if _, err := readClosureJoin(join, false); err != nil {
			return nil, false, err
		}
		joins = append(joins, join)
		allRecords = append(allRecords, raws[name])
		usedIntents[*record.PendingSHA256] = true
	}
	if len(decisions) != len(ledgers) || len(usedIntents) != len(intents) {
		return nil, false, errors.New("closure history has orphan pending or ledger evidence")
	}
	if _, err := JoinCloseEvidence(intents, allRecords, nil); err != nil {
		return nil, false, err
	}
	finalNames, err := reportClosureNames(root)
	if err != nil || !reflect.DeepEqual(names, finalNames) {
		return nil, false, errors.Join(err, errors.New("closure history inventory changed"))
	}
	for _, name := range names {
		raw, info, err := readBoundRegular(root, name, ContractMaxBytes)
		if err != nil || !sameMetadata(info, infos[name]) || state.Digest(raw) != state.Digest(raws[name]) {
			return nil, false, errors.Join(err, errors.New("closure history leaf changed"))
		}
	}
	current, currentInfo, err := state.OpenReadRoot(path)
	if current != nil {
		current.Close()
	}
	if err != nil || !sameMetadata(rootInfo, currentInfo) {
		return nil, false, errors.Join(err, errors.New("closure history root changed"))
	}
	return joins, true, nil
}
