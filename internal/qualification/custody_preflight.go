package qualification

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

type custodyPopulationEntry struct {
	Path    string `json:"path"`
	Type    string `json:"type"`
	Dev     uint64 `json:"dev"`
	Ino     uint64 `json:"ino"`
	UID     int    `json:"uid"`
	GID     int    `json:"gid"`
	Mode    uint32 `json:"mode"`
	MountID uint64 `json:"mount_id"`
	Size    *int64 `json:"size,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
}
type custodyPopulation struct {
	Schema         string                   `json:"schema"`
	Authority      bool                     `json:"authority"`
	CreationSHA256 string                   `json:"creation_sha256"`
	Entries        []custodyPopulationEntry `json:"entries"`
}
type custodyFact struct {
	Dev     uint64
	Ino     uint64
	UID     uint32
	GID     uint32
	Mode    os.FileMode
	Size    int64
	MountID uint64
	SHA256  string
}

// CustodyPreflight holds the original parent, child and input descriptors across
// every transport effect. Recheck independently reopens names and recensuses
// inputs; held descriptors prevent unlinked input inodes from being recycled.
type CustodyPreflight struct {
	manifest      HostTransport
	manifestSHA   string
	creation      SupervisorCustodyCreation
	population    custodyPopulation
	parent        *os.Root
	root          *os.Root
	parentInfo    os.FileInfo
	rootInfo      os.FileInfo
	parentMountID uint64
	targetMountID uint64
	mountinfoSHA  string
	facts         map[string]custodyFact
	inputs        []*os.File
}

// CustodyTopologyObservation is namespace-local evidence, not proof that the
// host source parent was masked. The transport namespace observer must supply
// and join that independent proof before any v2 effect is authorized.
type CustodyTopologyObservation struct {
	Schema              string        `json:"schema"`
	Authority           bool          `json:"authority"`
	Source              TransportRoot `json:"source"`
	SourceMountID       uint64        `json:"source_mount_id"`
	Target              TransportRoot `json:"target"`
	TargetMountID       uint64        `json:"target_mount_id"`
	TargetParent        TransportRoot `json:"target_parent"`
	TargetParentMountID uint64        `json:"target_parent_mount_id"`
	MountinfoSHA256     string        `json:"mountinfo_sha256"`
	CreationSHA256      string        `json:"creation_sha256"`
	PopulationSHA256    string        `json:"population_sha256"`
	ManifestSHA256      string        `json:"manifest_sha256"`
	ParentMaskProven    bool          `json:"parent_mask_proven"`
}

func (p *CustodyPreflight) Observation() (CustodyTopologyObservation, error) {
	if p == nil || p.Recheck() != nil {
		return CustodyTopologyObservation{}, ErrTransport
	}
	parent, ok := p.parentInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return CustodyTopologyObservation{}, ErrTransport
	}
	child := p.creation.Child
	source := TransportRoot{Path: child.Path, Device: child.Dev, Inode: child.Ino, UID: child.UID, GID: child.GID}
	return CustodyTopologyObservation{Schema: "bifrost.guard-custody-topology-observation.v1", Source: source,
		SourceMountID: child.MountID, Target: source, TargetMountID: p.targetMountID,
		TargetParent:        TransportRoot{Path: filepath.Dir(child.Path), Device: uint64(parent.Dev), Inode: parent.Ino, UID: int(parent.Uid), GID: int(parent.Gid)},
		TargetParentMountID: p.parentMountID, MountinfoSHA256: p.mountinfoSHA,
		CreationSHA256: p.manifest.CustodyCreation.SHA256, PopulationSHA256: p.manifest.CustodyPopulation.SHA256,
		ManifestSHA256: p.manifestSHA, ParentMaskProven: false}, nil
}

func (p *CustodyPreflight) Close() error {
	if p == nil {
		return nil
	}
	var err error
	for _, f := range p.inputs {
		err = errors.Join(err, f.Close())
	}
	p.inputs = nil
	return errors.Join(err, p.root.Close(), p.parent.Close())
}

func readPrivateRecord(root *os.Root, name string, ref *TransportFile, uid, gid int, limit int64) ([]byte, error) {
	if ref == nil {
		return nil, ErrTransport
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrTransport
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, ErrTransport
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0400 || st.Nlink != 1 || st.Uid != uint32(uid) || st.Gid != uint32(gid) || info.Size() < 0 || info.Size() > limit {
		return nil, ErrTransport
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit || runnerDigest(raw) != ref.SHA256 {
		return nil, ErrTransport
	}
	after, err := f.Stat()
	if err != nil || !sameTransportMountIdentity(info, after) || info.Size() != after.Size() {
		return nil, ErrTransport
	}
	return raw, nil
}

func OpenCustodyPreflight(m HostTransport, manifestPath, manifestSHA string) (*CustodyPreflight, error) {
	if m.Schema != HostTransportSchemaV2 || m.CustodyCreation == nil || m.CustodyPopulation == nil ||
		m.CustodyCreation.Path != filepath.Join(m.CustodyRoot, "custody-creation.json") ||
		m.CustodyPopulation.Path != filepath.Join(m.CustodyRoot, "custody-population.json") ||
		!nonzeroTransportSHA(m.CustodyCreation.SHA256) || !nonzeroTransportSHA(m.CustodyPopulation.SHA256) ||
		manifestPath != filepath.Join(m.CustodyRoot, "host-transport.json") || !nonzeroTransportSHA(manifestSHA) {
		return nil, ErrTransport
	}
	parentPath := filepath.Dir(m.CustodyRoot)
	parent, parentInfo, err := state.OpenReadRoot(parentPath)
	if err != nil {
		return nil, ErrTransport
	}
	root, rootInfo, err := state.OpenReadRoot(m.CustodyRoot)
	if err != nil {
		parent.Close()
		return nil, ErrTransport
	}
	p := &CustodyPreflight{manifest: m, manifestSHA: manifestSHA, parent: parent, root: root, parentInfo: parentInfo, rootInfo: rootInfo}
	fail := func() (*CustodyPreflight, error) { p.Close(); return nil, ErrTransport }
	cr, err := readPrivateRecord(root, "custody-creation.json", m.CustodyCreation, m.UID, m.GID, supervisorTranscriptRecordLimit)
	if err != nil || decodeSortedRecord(cr, &p.creation) != nil {
		return fail()
	}
	pr, err := readPrivateRecord(root, "custody-population.json", m.CustodyPopulation, m.UID, m.GID, 1<<20)
	if err != nil || decodeSortedRecord(pr, &p.population) != nil {
		return fail()
	}
	if p.population.Schema != "bifrost.guard-fresh-custody-population.v1" || p.population.Authority || p.population.CreationSHA256 != m.CustodyCreation.SHA256 || len(p.population.Entries) == 0 || len(p.population.Entries) > 512 {
		return fail()
	}
	c := p.creation
	pi, ok := parentInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return fail()
	}
	ri, ok := rootInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return fail()
	}
	if c.Schema != "bifrost.guard-fresh-custody-creation.v1" || c.Authority || !c.InitiallyEmpty || !nonzeroTransportSHA(c.Nonce) || c.Parent.Path != parentPath || c.Child.Path != m.CustodyRoot || filepath.Base(m.CustodyRoot) != "context-"+c.Nonce || c.Parent.Dev == 0 || c.Parent.Ino == 0 || c.Parent.MountID == 0 || c.Parent.Mode != 0700 || c.Child.Dev != uint64(ri.Dev) || c.Child.Ino != ri.Ino || c.Child.UID != int(ri.Uid) || c.Child.GID != int(ri.Gid) || c.Child.Mode != 0700 || c.Child.MountID == 0 || c.Child.MountID != c.Parent.MountID || c.Child.Dev != c.Parent.Dev || parentInfo.Mode().Perm() != 0700 || rootInfo.Mode().Perm() != 0700 || int(pi.Uid) != m.UID || int(pi.Gid) != m.GID || c.Child.UID != m.UID || c.Child.GID != m.GID || c.Parent.UID != m.UID || c.Parent.GID != m.GID {
		return fail()
	}
	if c.Child.Ino == 0 || c.Child.Ino == c.Parent.Ino {
		return fail()
	}
	parentFD, err := parent.Open(".")
	if err != nil {
		return fail()
	}
	p.parentMountID, err = transportDescriptorMountID(parentFD)
	closeErr := parentFD.Close()
	if err != nil || closeErr != nil || p.parentMountID == 0 {
		return fail()
	}
	rootFD, err := root.Open(".")
	if err != nil {
		return fail()
	}
	p.targetMountID, err = transportDescriptorMountID(rootFD)
	closeErr = rootFD.Close()
	if err != nil || closeErr != nil || p.targetMountID == 0 {
		return fail()
	}
	digest, err := HostCustodyDigest(TransportRoot{Path: c.Child.Path, Device: c.Child.Dev, Inode: c.Child.Ino, UID: c.Child.UID, GID: c.Child.GID})
	if err != nil || digest != m.HostCustodySHA256 {
		return fail()
	}
	if err = p.recheck(false); err != nil {
		return fail()
	}
	return p, nil
}
func (p *CustodyPreflight) Recheck() error { return p.recheck(true) }

// checkCustodyMountGraph rejects hidden as well as visible descendant mounts.
// Source and target mount IDs are namespace-local and are never equated.
func checkCustodyMountGraph(raw []byte, root string, targetMountID uint64) error {
	if len(raw) == 0 || len(raw) >= 1<<20 || !transportPath(root) || targetMountID == 0 {
		return ErrTransport
	}
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	rootRows := 0
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			return ErrTransport
		}
		id, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || id == 0 {
			return ErrTransport
		}
		mount := unescape.Replace(fields[4])
		if strings.Contains(mount, `\`) || !filepath.IsAbs(mount) || filepath.Clean(mount) != mount {
			return ErrTransport
		}
		if strings.HasPrefix(mount, root+"/") {
			return ErrTransport
		}
		if mount == root {
			rootRows++
			if rootRows > 1 || id != targetMountID {
				return ErrTransport
			}
		}
	}
	return nil
}

func (p *CustodyPreflight) recheck(compare bool) error {
	parent, pi, err := state.OpenReadRoot(filepath.Dir(p.manifest.CustodyRoot))
	if err != nil {
		return ErrTransport
	}
	defer parent.Close()
	root, ri, err := state.OpenReadRoot(p.manifest.CustodyRoot)
	if err != nil {
		return ErrTransport
	}
	defer root.Close()
	if !os.SameFile(pi, p.parentInfo) || !os.SameFile(ri, p.rootInfo) {
		return ErrTransport
	}
	rootFile, err := p.root.Open(".")
	if err != nil {
		return ErrTransport
	}
	defer rootFile.Close()
	parentFile, err := p.parent.Open(".")
	if err != nil {
		return ErrTransport
	}
	defer parentFile.Close()
	pm, err := transportDescriptorMountID(parentFile)
	if err != nil || pm != p.parentMountID {
		return ErrTransport
	}
	rm, err := transportDescriptorMountID(rootFile)
	if err != nil || rm != p.targetMountID {
		return ErrTransport
	}
	mountFile, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return ErrTransport
	}
	mountRaw, readErr := io.ReadAll(io.LimitReader(mountFile, 1<<20))
	closeErr := mountFile.Close()
	if readErr != nil || closeErr != nil || checkCustodyMountGraph(mountRaw, p.manifest.CustodyRoot, rm) != nil {
		return ErrTransport
	}
	expected := map[string]custodyPopulationEntry{}
	prior := ""
	for _, v := range p.population.Entries {
		if v.Path == "" || filepath.IsAbs(v.Path) || filepath.Clean(v.Path) != v.Path || strings.HasPrefix(v.Path, "../") || v.Path <= prior || len(strings.Split(v.Path, "/")) > 32 || v.Dev != p.creation.Child.Dev || v.MountID != p.creation.Child.MountID || v.UID != p.manifest.UID || v.GID != p.manifest.GID || v.Ino == 0 {
			return ErrTransport
		}
		if v.Path == "custody-creation.json" || v.Path == "custody-population.json" || v.Path == "host-transport.json" {
			return ErrTransport
		}
		if v.Type == "directory" {
			if v.Mode != 0700 || v.Size != nil || v.SHA256 != "" {
				return ErrTransport
			}
		} else if v.Type == "regular" {
			if (v.Mode != 0400 && v.Mode != 0444) || v.Size == nil || *v.Size < 0 || !runnerHex(v.SHA256, 64) {
				return ErrTransport
			}
		} else {
			return ErrTransport
		}
		expected[v.Path] = v
		prior = v.Path
	}
	refs := []TransportFile{p.manifest.Config, p.manifest.Identity, p.manifest.KnownHosts, p.manifest.Archive, p.manifest.Manifest}
	if p.manifest.NativeSettings == nil || p.manifest.NativeNodeAdapter == nil {
		return ErrTransport
	}
	refs = append(refs, *p.manifest.NativeSettings, *p.manifest.NativeNodeAdapter)
	if strings.HasPrefix(p.manifest.Runner.Path, p.manifest.CustodyRoot+"/") {
		refs = append(refs, p.manifest.Runner)
	}
	allowed := map[string]string{}
	allowedDirs := map[string]bool{}
	for _, ref := range refs {
		rel, err := filepath.Rel(p.manifest.CustodyRoot, ref.Path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, "../") || rel == "." || allowed[rel] != "" {
			return ErrTransport
		}
		allowed[rel] = ref.SHA256
		for dir := filepath.Dir(rel); dir != "."; dir = filepath.Dir(dir) {
			allowedDirs[dir] = true
		}
	}
	for path, v := range expected {
		if v.Type == "directory" && !allowedDirs[path] {
			return ErrTransport
		}
		if v.Type == "regular" {
			if allowed[path] != v.SHA256 {
				return ErrTransport
			}
			delete(allowed, path)
		}
	}
	if len(allowed) != 0 {
		return ErrTransport
	}
	reserved := map[string]string{"custody-creation.json": p.manifest.CustodyCreation.SHA256, "custody-population.json": p.manifest.CustodyPopulation.SHA256, "host-transport.json": p.manifestSHA}
	facts := map[string]custodyFact{}
	var walk func(*os.File, string, int) error
	walk = func(dir *os.File, prefix string, depth int) error {
		if depth > 32 {
			return ErrTransport
		}
		copyfd, e := sysport.Openat(int(dir.Fd()), ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if e != nil {
			return ErrTransport
		}
		reader := os.NewFile(uintptr(copyfd), "custody-dir")
		names, e := reader.Readdirnames(257)
		reader.Close()
		if e != nil && e != io.EOF || len(names) > 256 {
			return ErrTransport
		}
		sort.Strings(names)
		for _, name := range names {
			if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
				return ErrTransport
			}
			rel := name
			if prefix != "" {
				rel = prefix + "/" + name
			}
			if len(facts) >= 515 {
				return ErrTransport
			}
			want, known := expected[rel]
			reservedSHA, res := reserved[rel]
			if !known && !res {
				return ErrTransport
			}
			flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
			if known && want.Type == "directory" {
				flags |= syscall.O_DIRECTORY
			}
			fd, e := sysport.Openat(int(dir.Fd()), name, flags, 0)
			if e != nil {
				return ErrTransport
			}
			f := os.NewFile(uintptr(fd), rel)
			info, e := f.Stat()
			if e != nil {
				f.Close()
				return ErrTransport
			}
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				f.Close()
				return ErrTransport
			}
			id, e := transportDescriptorMountID(f)
			if e != nil || id != rm || uint64(st.Dev) != p.creation.Child.Dev || st.Uid != uint32(p.manifest.UID) || st.Gid != uint32(p.manifest.GID) {
				f.Close()
				return ErrTransport
			}
			fact := custodyFact{Dev: uint64(st.Dev), Ino: st.Ino, UID: st.Uid, GID: st.Gid, Mode: info.Mode(), Size: info.Size(), MountID: id}
			if known && want.Type == "directory" {
				if !info.IsDir() || info.Mode().Perm() != 0700 || st.Ino != want.Ino {
					f.Close()
					return ErrTransport
				}
				facts[rel] = fact
				if walk(f, rel, depth+1) != nil {
					f.Close()
					return ErrTransport
				}
			} else {
				sha := reservedSHA
				if known {
					sha = want.SHA256
				}
				if !info.Mode().IsRegular() || st.Nlink != 1 || (info.Mode().Perm() != 0400 && (!known || info.Mode().Perm() != 0444)) || info.Size() < 0 || info.Size() > 8<<30 || known && (st.Ino != want.Ino || info.Size() != *want.Size || uint32(info.Mode().Perm()) != want.Mode) {
					f.Close()
					return ErrTransport
				}
				hasher := sha256.New()
				count, e := io.Copy(hasher, io.LimitReader(f, (8<<30)+1))
				if e != nil || count != info.Size() || hex.EncodeToString(hasher.Sum(nil)) != sha {
					f.Close()
					return ErrTransport
				}
				after, e := f.Stat()
				if e != nil || !sameTransportMountIdentity(info, after) || info.Size() != after.Size() || !info.ModTime().Equal(after.ModTime()) {
					f.Close()
					return ErrTransport
				}
				fact.SHA256 = sha
				facts[rel] = fact
			}
			reopenedFD, e := sysport.Openat(int(dir.Fd()), name, flags, 0)
			if e != nil {
				f.Close()
				return ErrTransport
			}
			reopened := os.NewFile(uintptr(reopenedFD), rel)
			reopenedInfo, e := reopened.Stat()
			reopenedMount, mountErr := transportDescriptorMountID(reopened)
			reopened.Close()
			if e != nil || mountErr != nil || reopenedMount != id || !sameTransportMountIdentity(info, reopenedInfo) ||
				info.Size() != reopenedInfo.Size() || !info.ModTime().Equal(reopenedInfo.ModTime()) {
				f.Close()
				return ErrTransport
			}
			if compare {
				f.Close()
			} else {
				p.inputs = append(p.inputs, f)
			}
		}
		againFD, e := sysport.Openat(int(dir.Fd()), ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if e != nil {
			return ErrTransport
		}
		again := os.NewFile(uintptr(againFD), "custody-dir-recheck")
		againNames, e := again.Readdirnames(257)
		again.Close()
		if e != nil && e != io.EOF {
			return ErrTransport
		}
		sort.Strings(againNames)
		if !reflect.DeepEqual(names, againNames) {
			return ErrTransport
		}
		return nil
	}
	if walk(rootFile, "", 0) != nil || len(facts) != len(expected)+len(reserved) {
		return ErrTransport
	}
	lastMountFile, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return ErrTransport
	}
	lastMountRaw, readErr := io.ReadAll(io.LimitReader(lastMountFile, 1<<20))
	closeErr = lastMountFile.Close()
	if readErr != nil || closeErr != nil || !bytes.Equal(mountRaw, lastMountRaw) {
		return ErrTransport
	}
	mountSHA := runnerDigest(mountRaw)
	if compare && p.mountinfoSHA != mountSHA {
		return ErrTransport
	}
	if !compare {
		p.mountinfoSHA = mountSHA
	}
	if compare && !reflect.DeepEqual(facts, p.facts) {
		return ErrTransport
	}
	if !compare {
		p.facts = facts
	}
	return nil
}
