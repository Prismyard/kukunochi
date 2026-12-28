package capture

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/prismyard/kukunochi/internal/sysport"
)

const (
	contentFile = "content"
	receiptFile = "receipt.json"
)

// Capture preserves the selected bytes under store/<pin>. The caller provides
// two disjoint stable roots, with no alias mounts, in a trusted namespace.
// ErrPublished returns the pin for reconciliation. All earlier failures
// return an empty pin. Only nil error signals successful durable capture.
func Capture(checkout, store string, want Binding) (string, error) {
	return normal().capture(checkout, store, want)
}

func (b barriers) capture(checkout, store string, want Binding) (string, error) {
	if !want.valid() || checkout == store || strings.HasPrefix(checkout, store+"/") || strings.HasPrefix(store, checkout+"/") {
		return "", refused
	}
	root, err := openDir(sysport.CurrentDir, checkout, false)
	if err != nil {
		return "", err
	}
	defer sysport.Close(root)
	dest, err := openStore(store, true)
	if err != nil {
		return "", err
	}
	defer sysport.Close(dest)
	if sameDir(root, dest) {
		return "", refused
	}
	data, s, err := sampleSource(root, want.Path)
	if err != nil {
		return "", err
	}
	// Make distinct pins even for identical comparisons and bytes.
	var entropy [32]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return "", err
	}
	receipt := Receipt{
		Schema: Schema, Binding: want, Mode: s.Mode & 0777, Size: s.Size,
		SHA256: digest(data), Nonce: hex.EncodeToString(entropy[:]),
	}
	wire, err := json.Marshal(receipt)
	if err != nil {
		return "", err
	}
	pin := digest(wire)
	if err = checkActive(dest, pin); err != nil {
		return "", err
	}
	prepare := func(stage int, proof *stageProof) error {
		if err := b.put(stage, contentFile, data, 0400, proof); err != nil {
			return err
		}
		return b.put(stage, receiptFile, wire, 0400, proof)
	}
	checkBundle := func(stage int) error {
		_, err := readBundle(stage, pin, &want)
		return err
	}
	checkSource := func() error {
		if err := stillRoot(root, checkout, false); err != nil {
			return err
		}
		final, after, err := sampleSource(root, want.Path)
		if err != nil {
			return err
		}
		if !matches(s, after) || !bytes.Equal(final, data) {
			return drift
		}
		return stillRoot(root, checkout, false)
	}
	if err = b.publish(store, dest, pin, prepare, checkBundle, checkSource); err != nil {
		if errors.Is(err, ErrPublished) {
			return pin, err
		}
		return "", err
	}
	return pin, nil
}

// Only the checkout root may contain repository markers. A file, symlink
// (even dangling), directory or inconclusive lookup in any intervening
// directory refuses the entire source. Never read the marker itself.
func sourceParent(root int, components []string) (int, error) {
	parent, err := openDir(root, ".", false)
	if err != nil {
		return -1, err
	}
	for _, name := range components {
		child, err := openDir(parent, name, false)
		sysport.Close(parent)
		if err != nil {
			return -1, err
		}
		for _, marker := range []string{".git", ".jj"} {
			if err = requireAbsent(child, marker); err != nil {
				sysport.Close(child)
				return -1, refused
			}
		}
		parent = child
	}
	return parent, nil
}

func sampleSource(root int, path string) ([]byte, sysport.FileStat, error) {
	parts := strings.Split(path, "/")
	parents, name := parts[:len(parts)-1], parts[len(parts)-1]
	dir, err := sourceParent(root, parents)
	if err != nil {
		return nil, sysport.FileStat{}, err
	}
	defer sysport.Close(dir)
	raw, s, err := sample(dir, name, maxBytes)
	if err != nil {
		return nil, s, err
	}
	again, err := sourceParent(root, parents)
	if err != nil {
		return nil, s, err
	}
	defer sysport.Close(again)
	if !sameDir(dir, again) || checkFile(again, name, s) != nil {
		return nil, s, drift
	}
	return raw, s, nil
}

type bundleData struct {
	receipt    Receipt
	bytes      []byte
	meta, body sysport.FileStat
}

// checkFile ties a fresh resolution to the regular file previously sampled.
func checkFile(dir int, name string, prior sysport.FileStat) error {
	fd, s, err := lookup(dir, name, prior.Size)
	if err != nil {
		return err
	}
	defer sysport.Close(fd)
	if !matches(prior, s) {
		return drift
	}
	return nil
}

// An independent pin is mandatory even when learning a historical binding.
// Validate the shape, exact JSON bytes, and both modes before returning data.
func readBundle(dir int, pin string, want *Binding) (bundleData, error) {
	if err := exactNames(dir, receiptFile, contentFile); err != nil {
		return bundleData{}, err
	}
	wire, m, err := sample(dir, receiptFile, maxReceipt)
	if err != nil {
		return bundleData{}, err
	}
	var r Receipt
	if m.Mode&0777 != 0400 || digest(wire) != pin || json.Unmarshal(wire, &r) != nil ||
		r.Schema != Schema || !hexID(r.Nonce, 64) || !r.Binding.valid() || (want != nil && r.Binding != *want) ||
		r.Mode > 0777 || r.Size < 0 || r.Size > maxBytes || !hexID(r.SHA256, 64) {
		return bundleData{}, refused
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, wire) {
		return bundleData{}, refused
	}
	raw, s, err := sample(dir, contentFile, r.Size)
	if err != nil {
		return bundleData{}, err
	}
	if s.Mode&0777 != 0400 || s.Size != r.Size || digest(raw) != r.SHA256 {
		return bundleData{}, refused
	}
	if err = checkFile(dir, receiptFile, m); err != nil {
		return bundleData{}, err
	}
	if err = exactNames(dir, receiptFile, contentFile); err != nil {
		return bundleData{}, err
	}
	return bundleData{receipt: r, bytes: raw, meta: m, body: s}, nil
}

func checkActive(dir int, pin string) error {
	if err := requireAbsent(dir, quarantine(pin)); err != nil {
		return errors.Join(ErrEraseUncertain, err)
	}

	return requireAbsent(dir, erased(pin))
}

func verify(dir int, store, pin string, want *Binding) (bundleData, error) {
	if err := checkActive(dir, pin); err != nil {
		return bundleData{}, err
	}
	bundle, err := openDir(dir, pin, true)
	if err != nil {
		return bundleData{}, err
	}
	defer sysport.Close(bundle)
	verified, err := readBundle(bundle, pin, want)
	if err != nil {
		return bundleData{}, err
	}
	if err = confirmDir(dir, pin, bundle); err != nil {
		return bundleData{}, err
	}
	if err = stillRoot(dir, store, true); err != nil {
		return bundleData{}, err
	}
	return verified, nil
}

func readSaved(store, pin string, want *Binding) (bundleData, error) {
	if !hexID(pin, 64) || (want != nil && !want.valid()) {
		return bundleData{}, refused
	}
	dir, err := openStore(store, false)
	if err != nil {
		return bundleData{}, err
	}
	defer sysport.Close(dir)
	return verify(dir, store, pin, want)
}

// SavedBinding authenticates the historical claim against the supplied pin,
// including full content verification. It never consults the checkout. The
// caller must compare this claim with the independently trusted identity.
func SavedBinding(store, pin string) (Binding, error) {
	v, err := readSaved(store, pin, nil)
	if err != nil {
		return Binding{}, err
	}
	return v.receipt.Binding, nil
}

// Verify returns the sampled bytes directly. No subsequent pathname read is
// needed. On any failure it returns no data and an empty receipt.
func Verify(store, pin string, want Binding) (Receipt, []byte, error) {
	v, err := readSaved(store, pin, &want)
	if err != nil {
		return Receipt{}, nil, err
	}
	return v.receipt, v.bytes, nil
}
