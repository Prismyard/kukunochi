package capture

import (
	"bytes"

	"github.com/prismyard/kukunochi/internal/sysport"
)

// stageProof records only names this attempt created. A directory's fd is
// retained from creation. For files retain an O_PATH reference while the
// original writer is still open, so its inode cannot be recycled. The proof
// owns its descriptors until publish returns, including after interruption.
type stageProof []stageMember

type stageMember struct {
	parent   int
	name     string
	fd       int
	file     *sysport.FileStat
	written  []byte
	children []string
}

func (p stageProof) close() {
	for _, m := range p {
		sysport.Close(m.fd)
	}
}

func (p *stageProof) keep(parent int, name string, fd int, file *sysport.FileStat) int {
	entry := &(*p)[parent]
	entry.children = append(entry.children, name)
	*p = append(*p, stageMember{parent: parent, name: name, fd: fd, file: file})
	return len(*p) - 1
}

func (p *stageProof) keepFile(parent int, name string, writer int, data []byte, n int) error {
	var s sysport.FileStat
	if err := sysport.Fstat(writer, &s); err != nil {
		return err
	}
	if n < 0 || n > len(data) || s.Size != int64(n) {
		return drift
	}
	fd, err := retain((*p)[parent].fd, name, s)
	if err != nil {
		return err
	}
	i := p.keep(parent, name, fd, &s)
	(*p)[i].written = data[:n]
	return nil
}

// Each name is resolved only through its recorded parent. Directory
// enumeration is a refusal check. It never contributes a deletion target.
func (p stageProof) check(store string, root int) error {
	if err := stillRoot(root, store, true); err != nil {
		return err
	}
	for _, m := range p {
		parent := root
		if m.parent >= 0 {
			parent = p[m.parent].fd
		}
		if m.file != nil {
			if err := checkFile(parent, m.name, *m.file); err != nil {
				return err
			}
			continue
		}
		if err := confirmDir(parent, m.name, m.fd); err != nil {
			return err
		}
		if err := exactNames(m.fd, m.children...); err != nil {
			return err
		}
	}
	return nil
}

// A failed prepare may have stopped in a directory, a payload or a receipt.
// No complete bundle exists to parse. Check every held file against exactly
// the prefix written by this attempt before allowing any removal.
func (p stageProof) checkPartial() error {
	for _, m := range p {
		if m.file == nil {
			continue
		}
		raw, current, err := sample(p[m.parent].fd, m.name, m.file.Size)
		if err != nil {
			return err
		}
		if !matches(current, *m.file) || !bytes.Equal(raw, m.written) {
			return drift
		}
	}
	return nil
}

// Neither the source nor the publication destination is a cleanup target.
// Check the complete proof and contents before the first unlink, then remove
// exactly the created names in reverse order, stopping at the first doubt.
func (p stageProof) discard(store string, root int, checkStage func(int) error, sync func(int) error) error {
	if err := p.check(store, root); err != nil {
		return err
	}
	if checkStage == nil {
		if err := p.checkPartial(); err != nil {
			return err
		}
	} else if err := checkStage(p[0].fd); err != nil {
		return err
	}
	for n := len(p); n > 0; n-- {
		if err := p[:n].check(store, root); err != nil {
			return err
		}
		m := p[n-1]
		parent := root
		if m.parent >= 0 {
			parent = p[m.parent].fd
		}
		remove := sysport.Unlinkat
		if m.file == nil {
			remove = sysport.RemoveDirAt
		}
		if err := remove(parent, m.name); err != nil {
			return err
		}
		if err := unlinked(m.fd); err != nil {
			return err
		}
		if err := sync(parent); err != nil {
			return err
		}
		if err := requireAbsent(parent, m.name); err != nil {
			return err
		}
		if m.parent >= 0 {
			children := p[m.parent].children
			p[m.parent].children = children[:len(children)-1]
		}
	}
	return stillRoot(root, store, true)
}
