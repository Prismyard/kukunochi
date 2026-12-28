package capture

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/prismyard/kukunochi/internal/sysport"
)

// Export creates store/export-NAME/files/<Path> beside private export.json.
// All files are 0600. Original permissions survive only in the receipt.
// An occupied destination always refuses. The returned receipt is the original
// capture receipt. The caller can retain its pin for a later independent read.
func Export(store, pin string, want Binding, leaf string) (Receipt, error) {
	return normal().export(store, pin, want, leaf)
}

func (b barriers) export(store, pin string, want Binding, leaf string) (Receipt, error) {
	if !leafName.MatchString(leaf) || !want.valid() || !hexID(pin, 64) {
		return Receipt{}, refused
	}
	dir, err := openStore(store, true)
	if err != nil {
		return Receipt{}, err
	}
	defer sysport.Close(dir)
	v, err := verify(dir, store, pin, &want)
	if err != nil {
		return Receipt{}, err
	}
	meta, err := json.Marshal(ExportReceipt{Schema: ExportSchema, Pin: pin, Name: leaf, Receipt: v.receipt})
	if err != nil {
		return Receipt{}, err
	}
	prepare := func(stage int, proof *stageProof) error {
		if err := b.put(stage, "files/"+want.Path, v.bytes, 0600, proof); err != nil {
			return err
		}
		return b.put(stage, "export.json", meta, 0600, proof)
	}
	inspect := func(stage int) error {
		return checkExport(stage, meta, v)
	}
	if err = b.publish(store, dir, "export-"+leaf, prepare, inspect, nil); err != nil {
		return Receipt{}, err
	}
	return v.receipt, nil
}

// Verify every new directory and the actual stored bytes. The separate files
// subtree allows any valid source name, including export.json or files.
func checkExport(stage int, meta []byte, v bundleData) error {
	if err := exactNames(stage, "files", "export.json"); err != nil {
		return err
	}
	wire, m, err := sample(stage, "export.json", maxReceipt)
	if err != nil {
		return err
	}
	if m.Mode&0777 != 0600 || !bytes.Equal(wire, meta) {
		return drift
	}
	dir, err := openDir(stage, "files", true)
	if err != nil {
		return err
	}
	defer func() { sysport.Close(dir) }()
	parts := strings.Split(v.receipt.Binding.Path, "/")
	for _, c := range parts[:len(parts)-1] {
		if err := exactNames(dir, c); err != nil {
			return err
		}
		child, err := openDir(dir, c, true)
		if err != nil {
			return err
		}
		sysport.Close(dir)
		dir = child
	}
	name := parts[len(parts)-1]
	if err := exactNames(dir, name); err != nil {
		return err
	}
	data, s, err := sample(dir, name, v.receipt.Size)
	if err != nil {
		return err
	}
	if s.Mode&0777 != 0600 || digest(data) != v.receipt.SHA256 || !bytes.Equal(data, v.bytes) {
		return drift
	}
	return checkFile(stage, "export.json", m)
}
