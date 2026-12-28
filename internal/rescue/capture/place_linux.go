package capture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/rawtree"
	"github.com/prismyard/kukunochi/internal/sysport"
)

// OnePath binds a fresh source observation to the allowed change. No caller
// supplies replacement bytes. In repair mode they can only come from the
// verified commit. In leaf mode the caller owns fresh registration and the
// proof that this exact, different workspace has the pristine base tree.
type OnePath struct {
	store, pin         string
	opts               rawtree.Options
	binding            Binding
	leaf               bool
	before, after      []byte
	old                object
	root, parent, dest directory
	remove, create     bool
	mode               uint32
}
type directory struct{ dev, ino uint64 }
type object struct {
	directory
	mode, uid, gid     uint32
	size, mtime, ctime int64
}

func dirKey(fd int) (directory, error) {
	var s syscall.Stat_t
	if syscall.Fstat(fd, &s) != nil || s.Mode&syscall.S_IFMT != syscall.S_IFDIR || s.Uid != uint32(os.Geteuid()) || s.Mode&0022 != 0 {
		return directory{}, refused
	}
	return directory{uint64(s.Dev), s.Ino}, nil
}
func sampleKey(dir int, name string) ([]byte, object, error) {
	data, s, e := sample(dir, name, maxBytes)
	if e != nil {
		return nil, object{}, e
	}
	return data, object{directory{uint64(s.Dev), s.Ino}, s.Mode, s.Uid, s.Gid, s.Size, s.Mtim.Nano(), s.Ctim.Nano()}, nil
}
func (p *OnePath) dirs(init bool, fn func(int, int, string) error) error {
	root, e := openDir(-100, p.opts.Workspace, false)
	if e != nil {
		return e
	}
	defer syscall.Close(root)
	dest, e := openStore(p.store, true)
	if e != nil {
		return e
	}
	defer syscall.Close(dest)
	parts := strings.Split(p.binding.Path, "/")
	parent, e := sourceParent(root, parts[:len(parts)-1])
	if e != nil {
		return e
	}
	defer syscall.Close(parent)
	a, e1 := dirKey(root)
	b, e2 := dirKey(parent)
	d, e3 := dirKey(dest)
	if e1 != nil || e2 != nil || e3 != nil || a.dev != b.dev || b.dev != d.dev || a == d || b == d {
		return refused
	}
	if init {
		p.root, p.parent, p.dest = a, b, d
	}
	if p.root != a || p.parent != b || p.dest != d {
		return drift
	}
	check := func() error {
		if stillRoot(root, p.opts.Workspace, false) != nil || stillRoot(dest, p.store, true) != nil {
			return drift
		}
		q, e := sourceParent(root, parts[:len(parts)-1])
		if e != nil {
			return e
		}
		defer syscall.Close(q)
		if !sameDir(parent, q) {
			return drift
		}
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	return errors.Join(fn(dest, parent, parts[len(parts)-1]), check())
}

// PlanOnePath consumes the exact capture and a fresh full inventory. leafRoot
// is empty for repair, otherwise it names a newly registered leaf. It retains
// no open workspace descriptor that would pollute the subsequent census.
func PlanOnePath(ctx context.Context, store, pin string, b Binding, opts rawtree.Options, leafRoot string) (*OnePath, error) {
	if ctx == nil || ctx.Err() != nil || b.Base != opts.Commit || opts.Workspace == "" || !b.valid() {
		return nil, refused
	}
	receipt, body, e := Verify(store, pin, b)
	if e != nil {
		return nil, e
	}
	p := &OnePath{store: store, pin: pin, binding: b, opts: opts, leaf: leafRoot != ""}
	if p.leaf {
		if related(leafRoot, opts.Workspace) || !filepath.IsAbs(leafRoot) || filepath.Clean(leafRoot) != leafRoot {
			return nil, refused
		}
		p.opts.Workspace = leafRoot
		if _, e := rawtree.Check(ctx, p.opts); e != nil {
			return nil, refused
		}
		if e := rawtree.RescueIncluded(ctx, opts.GitDir, b.Base, b.ExpectedTree, b.Path); e != nil {
			return nil, refused
		}
		p.create = b.ExpectedAbsent
	}
	if related(store, p.opts.Workspace) {
		return nil, refused
	}
	target := rawtree.RescueTarget{Absent: p.create}
	if !p.create {
		target, e = rawtree.CheckRescue(ctx, p.opts, b.ExpectedTree, b.Path)
		if e != nil || target.Absent != b.ExpectedAbsent || p.leaf && target.Absent {
			return nil, refused
		}
	}
	p.remove = target.Absent && !p.leaf
	p.after = target.Data
	executable := target.Executable
	if p.leaf {
		p.after = body
		executable = receipt.Mode&0100 != 0
	}
	p.mode = 0600
	if executable {
		p.mode = 0700
	}
	err := p.dirs(true, func(dest, parent int, name string) error {
		if requireAbsent(dest, p.stage()) != nil {
			return refused
		}
		if p.create {
			return requireAbsent(parent, name)
		}
		raw, old, err := sampleKey(parent, name)
		if err != nil {
			return err
		}
		if p.leaf {
			if !bytes.Equal(target.Data, raw) || (old.mode&0100 != 0) != target.Executable {
				return drift
			}
		} else if !bytes.Equal(body, raw) || receipt.Mode != old.mode&0777 {
			return drift
		}
		if !p.remove && bytes.Equal(raw, p.after) && (old.mode&0100 != 0) == executable {
			return refused
		}
		p.old, p.before = old, raw
		return nil
	})
	if err != nil || ctx.Err() != nil {
		return nil, refused
	}
	return p, nil
}
func related(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}
func (p *OnePath) stage() string {
	if p.leaf {
		return "leaf-stage-" + p.pin
	}
	return "repair-stage-" + p.pin
}
func (p *OnePath) beforeNow(parent int, name string) error {
	if p.create {
		return requireAbsent(parent, name)
	}
	data, old, e := sampleKey(parent, name)
	if e != nil || old != p.old || !bytes.Equal(data, p.before) {
		return drift
	}
	return nil
}
func (p *OnePath) targetNow(parent int, name string) error {
	if p.remove {
		return requireAbsent(parent, name)
	}
	data, s, e := sampleKey(parent, name)
	if e != nil || s.mode&0777 != p.mode || !bytes.Equal(data, p.after) {
		return drift
	}
	return nil
}
func (p *OnePath) Recheck(ctx context.Context) error {
	if p == nil || ctx == nil || ctx.Err() != nil {
		return refused
	}
	if _, _, err := Verify(p.store, p.pin, p.binding); err != nil {
		return err
	}
	if p.leaf {
		if _, err := rawtree.Check(ctx, p.opts); err != nil {
			return drift
		}
	} else {
		t, e := rawtree.CheckRescue(ctx, p.opts, p.binding.ExpectedTree, p.binding.Path)
		if e != nil || t.Absent != p.remove || t.Executable != (p.mode == 0700) || !bytes.Equal(t.Data, p.after) {
			return drift
		}
	}
	return p.dirs(false, func(_, parent int, name string) error { return p.beforeNow(parent, name) })
}

// Apply must follow an immutable intent. Guard is the caller's fresh lease,
// grant and process proof, called *without* an open target descriptor. Keep
// all unexpected residue on uncertainty. Never automatically retry a move.
func (p *OnePath) Apply(ctx context.Context, guard func() error) error {
	return p.apply(ctx, guard, normal())
}
func (p *OnePath) apply(ctx context.Context, guard func() error, b barriers) error {
	if guard == nil || p.Recheck(ctx) != nil {
		return refused
	}
	stage := p.stage()
	var staged object
	if e := p.dirs(false, func(dest, parent int, name string) error {
		if e := requireAbsent(dest, stage); e != nil {
			return e
		}
		if p.remove {
			return nil
		}
		if e := b.put(dest, stage, p.after, 0600, nil); e != nil {
			return e
		}
		if p.mode == 0700 {
			fd, e := sysport.Openat(dest, stage, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
			if e != nil {
				return e
			}
			defer syscall.Close(fd)
			raw, k, e := sampleKey(dest, stage)
			var st syscall.Stat_t
			if e != nil || !bytes.Equal(raw, p.after) || syscall.Fstat(fd, &st) != nil || k.ino != st.Ino || k.dev != uint64(st.Dev) || syscall.Fchmod(fd, p.mode) != nil || b.sync(fd) != nil {
				return drift
			}
		}
		raw, k, e := sampleKey(dest, stage)
		if e != nil || k.mode&0777 != p.mode || !bytes.Equal(raw, p.after) {
			return drift
		}
		staged = k
		return b.sync(dest)
	}); e != nil {
		return e
	}
	if p.Recheck(ctx) != nil || guard() != nil || ctx.Err() != nil {
		return drift
	}
	return p.dirs(false, func(dest, parent int, name string) error {
		if p.remove {
			if requireAbsent(dest, stage) != nil {
				return drift
			}
		} else {
			raw, k, e := sampleKey(dest, stage)
			if e != nil || k != staged || !bytes.Equal(raw, p.after) {
				return drift
			}
		}
		if p.beforeNow(parent, name) != nil || ctx.Err() != nil {
			return drift
		}
		// Linux renameat2. Neither operation can create a missing repair target.
		const noReplace, exchange = 1, 2
		var err error
		switch {
		case p.remove:
			err = b.rename(parent, name, dest, stage, noReplace)
		case p.create:
			err = b.rename(dest, stage, parent, name, noReplace)
		default:
			err = b.rename(dest, stage, parent, name, exchange)
		}
		if err != nil {
			return err
		}
		if errors.Join(b.sync(parent), b.sync(dest)) != nil || p.targetNow(parent, name) != nil {
			return ErrPublished
		}
		if !p.remove {
			_, target, e := sampleKey(parent, name)
			if e != nil || target.directory != staged.directory {
				return ErrPublished
			}
		}
		if p.create {
			return requireAbsent(dest, stage)
		}

		old, moved, e := sampleKey(dest, stage)
		moved.ctime = p.old.ctime
		if e != nil || moved != p.old || !bytes.Equal(old, p.before) {
			return ErrPublished
		}
		if sysport.Unlinkat(dest, stage) != nil || b.sync(dest) != nil {
			return ErrPublished
		}
		return requireAbsent(dest, stage)
	})
}
func (p *OnePath) Confirm(ctx context.Context) error {
	if p == nil || ctx == nil || ctx.Err() != nil {
		return refused
	}
	if !p.leaf {
		if _, e := rawtree.Check(ctx, p.opts); e != nil {
			return drift
		}
	} else {
		if _, e := rawtree.CheckRescue(ctx, p.opts, p.binding.ExpectedTree, p.binding.Path); e != nil {
			return drift
		}
	}
	if _, _, e := Verify(p.store, p.pin, p.binding); e != nil {
		return drift
	}
	return p.dirs(false, func(dest, parent int, name string) error {
		if requireAbsent(dest, p.stage()) != nil {
			return drift
		}
		return p.targetNow(parent, name)
	})
}

// VerifyExport requires the exact S1 private copy-out tree, including its
// immutable capture reference. The leaf writer uses the capture, not the export.
func VerifyExport(store, pin string, want Binding, name string) error {
	if !want.valid() || !leafName.MatchString(name) || !hexID(pin, 64) {
		return refused
	}
	dir, err := openStore(store, false)
	if err != nil {
		return err
	}
	defer syscall.Close(dir)
	v, err := verify(dir, store, pin, &want)
	if err != nil {
		return err
	}
	meta, err := json.Marshal(ExportReceipt{Schema: ExportSchema, Pin: pin, Name: name, Receipt: v.receipt})
	if err != nil {
		return err
	}
	folder := "export-" + name
	export, err := openDir(dir, folder, true)
	if err != nil {
		return err
	}
	defer syscall.Close(export)
	return errors.Join(checkExport(export, meta, v), confirmDir(dir, folder, export), stillRoot(dir, store, true))
}

// BoundTo ties the openat2 workspace identity to the registrar's original
// directory witness, not merely the root name returned by registration.
func (p *OnePath) BoundTo(info os.FileInfo) bool {
	if p == nil || info == nil || !info.IsDir() {
		return false
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	return ok && s != nil && p.root == (directory{uint64(s.Dev), s.Ino})
}
