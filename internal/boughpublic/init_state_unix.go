//go:build linux || darwin

package boughpublic

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type initObservation struct {
	dirs       []*censusDirectory
	files      []censusNamedRecord
	budget     censusBudget
	checkpoint Checkpoint
}

func (p *initObservation) open(path string) (*censusDirectory, error) {
	d, err := censusOpenDirectory(path)
	if err != nil {
		return nil, err
	}
	for _, other := range p.dirs {
		if os.SameFile(other.info, d.info) {
			return nil, errors.Join(censusUnsafe, d.root.Close())
		}
	}
	p.dirs = append(p.dirs, d)
	return d, nil
}

func (p *initObservation) read(d *censusDirectory, name string, mode os.FileMode, limit int) ([]byte, os.FileInfo, error) {
	raw, record, err := d.readRecord(name, mode, limit, &p.budget)
	if err == nil {
		p.files = append(p.files, record)
	}
	return raw, record.info, err
}

func (p *initObservation) finish() (err error) {
	for _, f := range p.files {
		after, e := f.directory.root.Lstat(f.name)
		if e != nil || !censusSameRecord(f.info, after) {
			err = errors.Join(err, censusChanged, e)
		}
	}
	for i := len(p.dirs) - 1; i >= 0; i-- {
		d := p.dirs[i]
		after, e := d.root.Stat(".")

		if e != nil || !censusSameRecord(d.info, after) {
			err = errors.Join(err, censusChanged, e)
		}
		err = errors.Join(err, d.recheck(), d.root.Close())
	}
	return err
}

func initNames(d *censusDirectory, maximum int) ([]string, error) {
	f, err := d.root.Open(".")
	if err != nil {
		return nil, err
	}
	names, err := f.Readdirnames(maximum + 1)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	slices.Sort(names)
	return names, errors.Join(err, f.Close())
}

func initNamePresent(d *censusDirectory, name string) (bool, error) {
	_, err := d.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Earlier kuku uses one private directory per Bough ID. Its creation census
// admits at most 1024 pool names, including its optional cooperative lock.
const legacyPoolLimit = 1024

func (p *initObservation) inspectLegacyPool(pool *censusDirectory) (InitState, error) {
	names, err := initNames(pool, legacyPoolLimit)
	if err != nil {
		return InitOther, err
	}
	if len(names) == 0 {
		return InitNone, nil
	}
	if len(names) > legacyPoolLimit {
		return InitOther, &Fault{Code: "BOUND_EXCEEDED", Reason: "legacy pool entries"}
	}
	if slices.Contains(names, "public-v1") || slices.Equal(names, []string{".generation.lock"}) {
		return InitOther, nil
	}
	for _, name := range names {
		if name == ".generation.lock" {
			if _, _, err := p.read(pool, name, 0600, 0); err != nil {
				return InitOther, err
			}
			continue
		}
		if !nameRE.MatchString(name) {
			return InitOther, nil
		}
		child, err := p.open(filepath.Join(pool.path, name))
		if err != nil {
			return InitOther, err
		}
		stores, err := initNames(child, 3)
		if err != nil || !slices.Equal(stores, []string{"generation", "receipts", "records"}) {
			return InitOther, err
		}
		for _, store := range stores {
			dir, err := p.open(filepath.Join(child.path, store))
			if err != nil {
				return InitOther, err
			}
			if err := p.inspectLegacyStore(dir, store); err != nil {
				return InitOther, err
			}
		}
	}
	return InitLegacyOnly, nil
}

func (p *initObservation) inspectLegacyStore(dir *censusDirectory, store string) error {
	names, err := initNames(dir, censusMaxReads-p.budget.reads)
	if err != nil {
		return err
	}
	for _, name := range names {
		if store == "generation" && name == ".generation.lock" {
			if _, _, err := p.read(dir, name, 0600, 0); err != nil {
				return err
			}
			continue
		}
		id, suffix, _ := strings.Cut(name, ".")
		switch store {
		case "records":
			if suffix != "json" || id != "binding" && !isHex(id, 64) {
				return censusUnsafe
			}
		case "receipts":
			if !nameRE.MatchString(id) || !slices.Contains([]string{"intent.json", "terminal.json", "train.json", "successor.json"}, suffix) {
				return censusUnsafe
			}
		default:
			return censusUnsafe
		}
		if err := p.budget.take(0); err != nil {
			return err
		}

		f, info, err := dir.openRecord(name, 0444)
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		p.files = append(p.files, censusNamedRecord{dir, name, info})
	}
	return nil
}

func captureInit(r Roots) (state InitState, checkpoint Checkpoint, err error) {
	var p initObservation
	defer func() {
		err = errors.Join(err, p.finish())
		if err != nil {
			state = InitOther
			checkpoint = Checkpoint{}
		}
	}()
	state, err = p.inspect(r)
	return state, p.checkpoint, err
}

func (p *initObservation) inspect(r Roots) (InitState, error) {
	if !isHex(r.RepositorySHA256, 64) || len(r.State) > 4096 || len(r.Boughs) > 4096 || overlap(r.State, r.Boughs) {
		return InitOther, censusUnsafe
	}
	s, err := p.open(r.State)
	if err != nil {
		return InitOther, err
	}
	boughs, err := p.open(r.Boughs)
	if err != nil {
		return InitOther, err
	}
	marker, err := initNamePresent(s, initFile)
	if err != nil {
		return InitOther, err
	}
	anchored, err := initNamePresent(s, anchorFile)
	if err != nil {
		return InitOther, err
	}
	if !marker && !anchored {
		return p.inspectLegacyPool(boughs)
	}
	names, err := initNames(boughs, 1)
	if err != nil {
		return InitOther, err
	}
	if !marker {
		return InitOther, nil
	}
	raw, _, err := p.read(s, initFile, 0444, AnchorLimit)
	if err != nil {
		return InitOther, err
	}
	var g Genesis
	if err := decode(raw, AnchorLimit, &g); err != nil {
		return InitOther, err
	}
	if err := validateGenesis(g); err != nil || g.RepositorySHA256 != r.RepositorySHA256 {
		return InitOther, errors.Join(censusUnsafe, err)
	}
	if !anchored && len(names) == 0 {
		return InitMarkerOnly, nil
	}
	if !slices.Equal(names, []string{"public-v1"}) {
		return InitOther, nil
	}
	pack, err := p.open(filepath.Join(boughs.path, "public-v1"))
	if err != nil {
		return InitOther, err
	}
	names, err = initNames(pack, 3)
	if err != nil || !slices.Equal(names, []string{"history", "ids", "requests"}) {
		return InitOther, err
	}
	for _, name := range []string{"ids", "requests"} {
		d, err := p.open(filepath.Join(pack.path, name))
		if err != nil {
			return InitOther, err
		}
		entries, err := initNames(d, 0)
		if err != nil || len(entries) != 0 {
			return InitOther, err
		}
	}
	// Use Initialize's framing and canonical index codec. The size limit is
	// the exact two-frame batch, independent of the current history size.
	var b batch
	genesis := b.push(raw)
	initial := Index{Genesis: genesis, Live: []Row{}, Schema: schema("index")}
	index, err := b.record(initial, IndexLimit)
	if err != nil {
		return InitOther, err
	}
	history, info, err := p.read(pack, "history", 0600, b.data.Len())
	if err != nil || !bytes.Equal(history, b.data.Bytes()) {
		return InitOther, err
	}
	if !anchored {
		return InitExactBatchUnanchored, nil
	}
	stamp, err := censusStamp(info)
	if err != nil {
		return InitOther, err
	}
	expected := Anchor{genesis.SHA256, stamp, index, r.RepositorySHA256, schema("anchor"), 0}
	expectedRaw, err := encode(expected)
	if err != nil {
		return InitOther, err
	}
	anchor, _, err := p.read(s, anchorFile, 0600, AnchorLimit)
	if err != nil || !bytes.Equal(anchor, expectedRaw) {
		return InitOther, err
	}

	indexRaw := history[index.Offset : index.Offset+index.Length]
	p.checkpoint, err = captureCheckpoint(r, g, expected, initial, indexRaw)
	if err != nil {
		return InitOther, err
	}
	return InitAnchoredSeq0Exact, nil
}
