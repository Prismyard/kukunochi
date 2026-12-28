package capture

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/prismyard/kukunochi/internal/sysport"
)

// Erase is an explicit operation on one verified bundle. It never walks or
// removes any export, incomplete capture, checkout path or unrelated name.
// Unlinking files makes no claim to overwrite storage media or backups.
func Erase(store, pin string, want Binding) error {
	return normal().erase(store, pin, want)
}

func erased(pin string) string     { return "erased-" + pin }
func quarantine(pin string) string { return ".erase-" + pin }

// Hold the actual files across the rename and unlinks, so a replacement
// cannot reuse their inode numbers before we check the final link counts.
func retain(dir int, name string, prior sysport.FileStat) (int, error) {
	fd, s, err := lookup(dir, name, prior.Size)
	if err != nil {
		return -1, err
	}
	if !matches(s, prior) {
		sysport.Close(fd)
		return -1, drift
	}
	return fd, nil
}

func unlinked(fd int) error {
	var s sysport.FileStat
	if err := sysport.Fstat(fd, &s); err != nil {
		return err
	}
	if s.Nlink != 0 {
		return drift
	}
	return nil
}

func (b barriers) erase(store, pin string, want Binding) error {
	if !want.valid() || !hexID(pin, 64) {
		return refused
	}
	dir, err := openStore(store, true)
	if err != nil {
		return err
	}
	defer sysport.Close(dir)
	if err = checkActive(dir, pin); err != nil {
		return err
	}
	bundle, err := openDir(dir, pin, true)
	if err != nil {
		return err
	}
	defer sysport.Close(bundle)
	v, err := readBundle(bundle, pin, &want)
	if err != nil {
		return err
	}
	meta, err := retain(bundle, receiptFile, v.meta)
	if err != nil {
		return err
	}
	defer sysport.Close(meta)
	body, err := retain(bundle, contentFile, v.body)
	if err != nil {
		return err
	}
	defer sysport.Close(body)
	if err = stillRoot(dir, store, true); err != nil {
		return err
	}
	if err = confirmDir(dir, pin, bundle); err != nil {
		return err
	}

	q := quarantine(pin)
	if err = sysport.Renameat2(dir, pin, dir, q, sysport.RenameNoReplace); err != nil {
		return err
	}
	if err = b.removeQuarantined(store, dir, pin, bundle, meta, body, v); err != nil {
		return fmt.Errorf("%w (%s): %w", ErrEraseUncertain, q, err)
	}
	return nil
}

func (b barriers) removeQuarantined(store string, dir int, pin string, bundle, meta, body int, v bundleData) error {
	q := quarantine(pin)

	check := func(names ...string) error {
		if err := stillRoot(dir, store, true); err != nil {
			return err
		}
		if err := requireAbsent(dir, pin); err != nil {
			return err
		}
		if err := requireAbsent(dir, erased(pin)); err != nil {
			return err
		}
		if err := confirmDir(dir, q, bundle); err != nil {
			return err
		}
		return exactNames(bundle, names...)
	}
	if err := b.sync(dir); err != nil {
		return err
	}
	if err := check(receiptFile, contentFile); err != nil {
		return err
	}
	after, err := readBundle(bundle, pin, &v.receipt.Binding)
	if err != nil {
		return err
	}
	if !matches(v.meta, after.meta) || !matches(v.body, after.body) {
		return drift
	}
	if err = check(receiptFile, contentFile); err != nil {
		return err
	}
	if err = checkFile(bundle, contentFile, v.body); err != nil {
		return err
	}
	if err = sysport.Unlinkat(bundle, contentFile); err != nil {
		return err
	}
	if err = unlinked(body); err != nil {
		return err
	}
	if err = b.sync(bundle); err != nil {
		return err
	}

	if err = check(receiptFile); err != nil {
		return err
	}
	if err = checkFile(bundle, receiptFile, v.meta); err != nil {
		return err
	}
	if err = sysport.Unlinkat(bundle, receiptFile); err != nil {
		return err
	}
	if err = unlinked(meta); err != nil {
		return err
	}
	if err = b.sync(bundle); err != nil {
		return err
	}

	if err = check(); err != nil {
		return err
	}

	wire, err := json.Marshal(EraseReceipt{Schema: EraseSchema, Pin: pin})
	if err != nil {
		return err
	}
	if err = b.put(bundle, "erase.json", wire, 0600, nil); err != nil {
		return err
	}
	if err = check("erase.json"); err != nil {
		return err
	}
	if err = checkEraseLink(bundle, wire); err != nil {
		return err
	}
	if err = sysport.Renameat2(dir, q, dir, erased(pin), sysport.RenameNoReplace); err != nil {
		return err
	}
	if err = b.sync(dir); err != nil {
		return err
	}
	published, err := openDir(dir, erased(pin), true)
	if err != nil {
		return err
	}
	defer sysport.Close(published)
	if !sameDir(bundle, published) {
		return drift
	}
	if err = checkEraseLink(published, wire); err != nil {
		return err
	}
	if err = confirmDir(dir, erased(pin), published); err != nil {
		return err
	}
	if err = stillRoot(dir, store, true); err != nil {
		return err
	}
	if err = requireAbsent(dir, pin); err != nil {
		return err
	}
	return requireAbsent(dir, q)
}

func checkEraseLink(dir int, wire []byte) error {
	if err := exactNames(dir, "erase.json"); err != nil {
		return err
	}
	raw, s, err := sample(dir, "erase.json", maxReceipt)
	if err != nil {
		return err
	}
	if s.Mode&0777 != 0600 || !bytes.Equal(raw, wire) {
		return drift
	}
	return nil
}
