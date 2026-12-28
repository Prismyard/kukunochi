package qualification

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/prismyard/kukunochi/internal/state"
)

func (r SupervisorResponse) hasCompactFields() bool {
	return r.State != "" || r.ResultFile != nil || r.LeaseRequest != nil || r.LeaseIntent != nil || r.LeaseTerminal != nil || r.LeaseCleanup != nil || r.SettingsAdmissionIntent != nil || r.SettingsAdmissionTerminal != nil
}

// CheckTransportRoot reopens the exact physical directory without following
// symlink components. Host-held descriptors must also be checked by the host;
// this sampled read is not exclusion against a hostile same-UID writer.
func CheckTransportRoot(expected TransportRoot, private bool) error {
	if !expected.Valid() {
		return ErrTransport
	}
	var info os.FileInfo
	if expected.Path == "/" {
		var err error
		info, err = os.Lstat("/")
		if err != nil {
			return err
		}
	} else {
		root, observed, err := state.OpenReadRoot(expected.Path)
		if err != nil {
			return err
		}
		root.Close()
		info = observed
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || uint64(st.Dev) != expected.Device || st.Ino != expected.Inode || st.Uid != uint32(expected.UID) || st.Gid != uint32(expected.GID) || private && info.Mode().Perm() != 0700 {
		return errors.New("qualification transport root identity")
	}
	return nil
}
func transportCensus(path string, names ...string) error {
	root, _, err := state.OpenReadRoot(path)
	if err != nil {
		return err
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return err
	}
	allowed := map[string]bool{}
	for _, n := range names {
		allowed[n] = true
	}
	if len(entries) != len(allowed) {
		return errors.New("qualification public readback census")
	}
	for _, entry := range entries {
		if !allowed[entry.Name()] || entry.Type()&os.ModeSymlink != 0 {
			return errors.New("qualification public readback extra or symlink")
		}
	}
	return nil
}
func readTransportArtifact(f *TransportFile, expected string, uid, gid int, max int64) ([]byte, error) {
	if f == nil || f.Path != expected || !runnerHex(f.SHA256, 64) {
		return nil, ErrTransport
	}
	root, _, err := state.OpenReadRoot(filepath.Dir(expected))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Lstat(filepath.Base(expected))
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0444 || st.Uid != uint32(uid) || st.Gid != uint32(gid) || st.Nlink != 1 {
		return nil, ErrTransport
	}
	raw, err := state.Read(filepath.Dir(expected), filepath.Base(expected), max)
	if err != nil {
		return nil, err
	}
	if runnerDigest(raw) != f.SHA256 {
		return nil, ErrTransport
	}
	return raw, nil
}
func (r SupervisorResponse) readContextResult(q SupervisorRequest, c SupervisorContext) ([]byte, error) {
	if r.Schema != SupervisorResponseSchemaV2 || r.State != "SUCCEEDED" || len(r.Result) != 0 || r.ResultFile == nil || !runnerHex(r.ResultSHA256, 64) || r.ResultFile.SHA256 != r.ResultSHA256 || r.LeaseRequest == nil || r.LeaseRequest.SHA256 != q.RequestSHA256 || r.LeaseTerminal == nil || r.LeaseTerminal.SHA256 != r.TerminalSHA256 || r.LeaseCleanup == nil || r.LeaseCleanup.SHA256 != r.CleanupSHA256 || c.LeaseDirectory != filepath.Join(c.ReadbackRoot.Path, "leases") {
		return nil, ErrTransport
	}
	if err := CheckTransportRoot(c.ReadbackRoot, true); err != nil {
		return nil, err
	}
	public := c.ReadbackRoot.Path
	results := filepath.Join(public, "results")
	lease := c.LeaseDirectory
	check := func() error {
		if err := CheckTransportRoot(c.ReadbackRoot, true); err != nil {
			return err
		}
		if err := transportCensus(public, "control", "leases", "results"); err != nil {
			return err
		}
		if err := transportCensus(filepath.Join(public, "control"), "qual.sock"); err != nil {
			return err
		}
		control, _, err := state.OpenReadRoot(filepath.Join(public, "control"))
		if err != nil {
			return err
		}
		socket, err := control.Lstat("qual.sock")
		control.Close()
		if err != nil {
			return err
		}
		st, ok := socket.Sys().(*syscall.Stat_t)
		if !ok || socket.Mode() != os.ModeSocket|0600 || st.Nlink != 1 || st.Uid != uint32(c.UID) || st.Gid != uint32(c.GID) {
			return ErrTransport
		}
		for _, path := range []string{lease, results, filepath.Join(public, "control")} {
			root, info, err := state.OpenReadRoot(path)
			if err != nil {
				return err
			}
			root.Close()
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok || st.Uid != uint32(c.UID) || st.Gid != uint32(c.GID) || info.Mode().Perm() != 0700 {
				return ErrTransport
			}
		}
		if err := transportCensus(results, r.ResultSHA256+".json"); err != nil {
			return err
		}
		return transportCensus(lease, leaseName("request", q.RequestSHA256), leaseName("intent", q.RequestSHA256), leaseName("terminal", q.RequestSHA256), leaseName("evidence", r.CleanupSHA256), settingsIntentName(q.RequestSHA256), settingsTerminalName(q.RequestSHA256))
	}
	if err := check(); err != nil {
		return nil, err
	}
	request, err := readTransportArtifact(r.LeaseRequest, filepath.Join(lease, leaseName("request", q.RequestSHA256)), c.UID, c.GID, MaxBytes)
	if err != nil || !bytes.Equal(request, q.Request) {
		return nil, ErrTransport
	}
	for _, ref := range []struct {
		f    *TransportFile
		name string
	}{{r.LeaseIntent, leaseName("intent", q.RequestSHA256)}, {r.LeaseTerminal, leaseName("terminal", q.RequestSHA256)}, {r.LeaseCleanup, leaseName("evidence", r.CleanupSHA256)}} {
		if _, err := readTransportArtifact(ref.f, filepath.Join(lease, ref.name), c.UID, c.GID, MaxBytes); err != nil {
			return nil, err
		}
	}
	raw, err := readTransportArtifact(r.ResultFile, filepath.Join(results, r.ResultSHA256+".json"), c.UID, c.GID, MaxRunnerResponseBytes)
	if err != nil {
		return nil, err
	}
	result, err := DecodeRunnerResult(raw)
	if err != nil || result.Lease == nil || result.Lease.Directory != lease || r.LeaseIntent.SHA256 != result.Lease.IntentSHA256 {
		return nil, ErrTransport
	}
	if err := check(); err != nil {
		return nil, err
	}
	return raw, nil
}
