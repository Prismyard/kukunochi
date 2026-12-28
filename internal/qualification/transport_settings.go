package qualification

import (
	"bytes"
	"errors"
	"path/filepath"
	"time"

	"github.com/prismyard/kukunochi/internal/state"
)

const SettingsAdmissionIntentSchema = "bifrost.guard-settings-admission-intent.v1"
const SettingsAdmissionTerminalSchema = "bifrost.guard-settings-admission-terminal.v1"

type SettingsAdmissionIntent struct {
	Schema                      string        `json:"schema"`
	ContextCapabilitySHA256     string        `json:"context_capability_sha256"`
	RequestSHA256               string        `json:"request_sha256"`
	ProfileSHA256               string        `json:"profile_sha256"`
	SettingsSource              TransportFile `json:"settings_source"`
	SettingsCustody             TransportFile `json:"settings_custody"`
	RunnerSource                TransportFile `json:"runner_source"`
	Node                        NodeBinding   `json:"node"`
	TransportManifestSHA256     string        `json:"transport_manifest_sha256"`
	Operation                   string        `json:"operation"`
	ReceivedRoot                string        `json:"received_root"`
	SettingsBasename            string        `json:"settings_basename"`
	LeaseDirectory              string        `json:"lease_directory"`
	ExpectedLeaseTerminalPath   string        `json:"expected_lease_terminal_path"`
	ExpectedLeaseTerminalSchema string        `json:"expected_lease_terminal_schema"`
	ExpectedTerminalPath        string        `json:"expected_terminal_path"`
	ExpectedTerminalSchema      string        `json:"expected_terminal_schema"`
	CreatedAt                   string        `json:"created_at"`
	NodeAdapterSHA256           string        `json:"node_adapter_sha256"`
	AdapterBasename             string        `json:"adapter_basename"`
}
type SettingsAdmissionTerminal struct {
	Schema                  string `json:"schema"`
	ContextCapabilitySHA256 string `json:"context_capability_sha256"`
	RequestSHA256           string `json:"request_sha256"`
	IntentSHA256            string `json:"intent_sha256"`
	ResultSHA256            string `json:"result_sha256,omitempty"`
	LeaseIntentSHA256       string `json:"lease_intent_sha256"`
	LeaseTerminalSHA256     string `json:"lease_terminal_sha256"`
	CleanupSHA256           string `json:"cleanup_sha256"`
	SettingsPath            string `json:"settings_path"`
	SettingsRemoved         bool   `json:"settings_removed"`
	Outcome                 string `json:"outcome"`
	FinishedAt              string `json:"finished_at"`
	NodeAdapterSHA256       string `json:"node_adapter_sha256"`
	AdapterPath             string `json:"adapter_path"`
	AdapterRemoved          bool   `json:"adapter_removed"`
}

func (r SettingsAdmissionIntent) CanonicalJSON() ([]byte, error)   { return runnerCanonical(r) }
func (r SettingsAdmissionTerminal) CanonicalJSON() ([]byte, error) { return runnerCanonical(r) }
func settingsIntentName(sha string) string                         { return "settings-admission-intent-" + sha + ".json" }
func settingsTerminalName(sha string) string                       { return "settings-admission-terminal-" + sha + ".json" }

type SettingsAdmissionWriter struct {
	store     *state.Store
	intent    SettingsAdmissionIntent
	intentRef TransportFile
}

// BeginSettingsAdmission publishes/fsyncs the immutable authorization before
// the first transport effect. A second reservation, including an equal replay,
// refuses. Existing v1 request/lease/result artifacts are never rewritten.
func BeginSettingsAdmission(m HostTransport, manifestSHA string, raw []byte) (*SettingsAdmissionWriter, error) {
	request, err := DecodeRunnerRequest(raw)
	if err != nil {
		return nil, err
	}
	if err = m.Validate(request, raw); err != nil {
		return nil, err
	}
	if m.Schema != HostTransportSchemaV2 || !runnerHex(manifestSHA, 64) {
		return nil, ErrTransport
	}
	s, err := state.OpenWriter(m.LeaseDirectory, nil)
	if err != nil {
		return nil, err
	}

	if err = transportCensus(m.LeaseDirectory); err != nil {
		s.Close()
		return nil, err
	}
	i := SettingsAdmissionIntent{Schema: SettingsAdmissionIntentSchema, ContextCapabilitySHA256: m.ContextCapabilitySHA256, RequestSHA256: runnerDigest(raw), ProfileSHA256: m.ProfileSHA256, SettingsSource: *m.SettingsSource, SettingsCustody: *m.NativeSettings, RunnerSource: *m.RunnerSource, Node: m.Node, TransportManifestSHA256: manifestSHA, Operation: "node-verified", ReceivedRoot: m.ReceivedRoot, SettingsBasename: m.NativeSettings.SHA256 + ".settings.json", LeaseDirectory: m.LeaseDirectory, ExpectedLeaseTerminalPath: filepath.Join(m.LeaseDirectory, leaseName("terminal", runnerDigest(raw))), ExpectedLeaseTerminalSchema: RunnerLeaseTerminalSchema, ExpectedTerminalPath: filepath.Join(m.LeaseDirectory, settingsTerminalName(runnerDigest(raw))), ExpectedTerminalSchema: SettingsAdmissionTerminalSchema, CreatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	i.NodeAdapterSHA256 = m.NativeNodeAdapter.SHA256
	i.AdapterBasename = m.NativeNodeAdapter.SHA256 + ".node-adapter.json"
	encoded, err := i.CanonicalJSON()
	if err == nil {
		err = s.Publish(settingsIntentName(i.RequestSHA256), encoded)
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	return &SettingsAdmissionWriter{store: s, intent: i, intentRef: TransportFile{Path: filepath.Join(m.LeaseDirectory, settingsIntentName(i.RequestSHA256)), SHA256: runnerDigest(encoded)}}, nil
}
func (w *SettingsAdmissionWriter) Close() error             { return w.store.Close() }
func (w *SettingsAdmissionWriter) IntentRef() TransportFile { return w.intentRef }
func (w *SettingsAdmissionWriter) Finish(resultRaw []byte) (TransportFile, error) {
	if err := w.store.Recheck(); err != nil {
		return TransportFile{}, err
	}
	retained, err := w.store.Read(settingsIntentName(w.intent.RequestSHA256), MaxBytes)
	if err != nil {
		return TransportFile{}, err
	}
	expected, _ := w.intent.CanonicalJSON()
	if !bytes.Equal(retained, expected) {
		return TransportFile{}, ErrTransport
	}
	lease, err := ReadRunnerLease(w.intent.LeaseDirectory, w.intent.RequestSHA256)
	if err != nil || lease.Terminal == nil || lease.Evidence == nil {
		return TransportFile{}, errors.New("settings admission requires durable lease terminal")
	}
	var resultSHA string
	if len(resultRaw) > 0 {
		result, err := DecodeRunnerResult(resultRaw)
		if err != nil || result.Lease == nil || *result.Lease != lease.Ref || result.RequestSHA256 != w.intent.RequestSHA256 {
			return TransportFile{}, ErrTransport
		}
		resultSHA = runnerDigest(resultRaw)
	}
	if lease.Terminal.Outcome == "SUCCEEDED" && (resultSHA == "" || !lease.Evidence.ReceivedAbsent) {
		return TransportFile{}, errors.New("settings admission success requires result and fresh cleanup")
	}
	t := SettingsAdmissionTerminal{Schema: SettingsAdmissionTerminalSchema, ContextCapabilitySHA256: w.intent.ContextCapabilitySHA256, RequestSHA256: w.intent.RequestSHA256, IntentSHA256: w.intentRef.SHA256, ResultSHA256: resultSHA, LeaseIntentSHA256: lease.Ref.IntentSHA256, LeaseTerminalSHA256: lease.Ref.TerminalSHA256, CleanupSHA256: lease.Terminal.Evidence.SHA256, SettingsPath: filepath.Join(lease.Intent.ReceivedPath, w.intent.SettingsBasename), SettingsRemoved: lease.Evidence.ReceivedAbsent, Outcome: lease.Terminal.Outcome, FinishedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	t.NodeAdapterSHA256 = w.intent.NodeAdapterSHA256
	t.AdapterPath = filepath.Join(lease.Intent.ReceivedPath, w.intent.AdapterBasename)
	t.AdapterRemoved = lease.Evidence.ReceivedAbsent
	raw, err := t.CanonicalJSON()
	if err != nil {
		return TransportFile{}, err
	}
	if err = w.store.Publish(settingsTerminalName(t.RequestSHA256), raw); err != nil {
		return TransportFile{}, err
	}
	return TransportFile{Path: w.intent.ExpectedTerminalPath, SHA256: runnerDigest(raw)}, nil
}
func (r SupervisorResponse) validateSettingsAdmission(q SupervisorRequest, c SupervisorContext, result RunnerResult) error {
	intentRaw, err := readTransportArtifact(r.SettingsAdmissionIntent, filepath.Join(c.LeaseDirectory, settingsIntentName(q.RequestSHA256)), c.UID, c.GID, MaxBytes)
	if err != nil {
		return err
	}
	terminalRaw, err := readTransportArtifact(r.SettingsAdmissionTerminal, filepath.Join(c.LeaseDirectory, settingsTerminalName(q.RequestSHA256)), c.UID, c.GID, MaxBytes)
	if err != nil {
		return err
	}
	var i SettingsAdmissionIntent
	var t SettingsAdmissionTerminal
	if err = decodeLease(intentRaw, &i); err != nil {
		return err
	}
	if err = decodeLease(terminalRaw, &t); err != nil {
		return err
	}
	if i.Schema != SettingsAdmissionIntentSchema || i.ContextCapabilitySHA256 != q.ContextCapabilitySHA256 || i.RequestSHA256 != q.RequestSHA256 || i.ProfileSHA256 != q.ProfileSHA256 || i.SettingsSource != c.Settings || i.SettingsCustody.SHA256 != c.Settings.SHA256 || !transportPath(i.SettingsCustody.Path) || filepath.Base(i.SettingsCustody.Path) != c.Settings.SHA256+".settings.json" || within(i.SettingsCustody.Path, c.ReadbackRoot.Path) || i.RunnerSource != c.Runner || i.Node != c.Node || i.TransportManifestSHA256 != r.TransportManifestSHA256 || i.Operation != "node-verified" || i.ReceivedRoot != c.ReceivedRoot || i.SettingsBasename != c.Settings.SHA256+".settings.json" || i.LeaseDirectory != c.LeaseDirectory || i.ExpectedLeaseTerminalPath != r.LeaseTerminal.Path || i.ExpectedLeaseTerminalSchema != RunnerLeaseTerminalSchema || i.ExpectedTerminalPath != r.SettingsAdmissionTerminal.Path || i.ExpectedTerminalSchema != SettingsAdmissionTerminalSchema {
		return ErrTransport
	}
	if result.Lease == nil {
		return ErrTransport
	}
	lease, err := ReadRunnerLease(c.LeaseDirectory, q.RequestSHA256)
	if err != nil || lease.Terminal == nil || lease.Evidence == nil {
		return ErrTransport
	}
	if !runnerHex(r.NodeAdapterSHA256, 64) || i.NodeAdapterSHA256 != r.NodeAdapterSHA256 || i.AdapterBasename != r.NodeAdapterSHA256+".node-adapter.json" || t.NodeAdapterSHA256 != r.NodeAdapterSHA256 || t.AdapterPath != filepath.Join(lease.Intent.ReceivedPath, i.AdapterBasename) || !t.AdapterRemoved {
		return ErrTransport
	}
	created, err := time.Parse(time.RFC3339Nano, i.CreatedAt)
	if err != nil || created.UTC().Format(time.RFC3339Nano) != i.CreatedAt {
		return ErrTransport
	}
	leaseCreated, err := time.Parse(time.RFC3339Nano, lease.Intent.CreatedAt)
	if err != nil || created.After(leaseCreated) {
		return errors.New("settings admission was not authorized before lease")
	}
	finished, err := time.Parse(time.RFC3339Nano, t.FinishedAt)
	if err != nil || finished.UTC().Format(time.RFC3339Nano) != t.FinishedAt {
		return ErrTransport
	}
	leaseFinished, err := time.Parse(time.RFC3339Nano, lease.Terminal.FinishedAt)
	if err != nil || finished.Before(leaseFinished) {
		return ErrTransport
	}
	if t.Schema != SettingsAdmissionTerminalSchema || t.ContextCapabilitySHA256 != q.ContextCapabilitySHA256 || t.RequestSHA256 != q.RequestSHA256 || t.IntentSHA256 != r.SettingsAdmissionIntent.SHA256 || t.ResultSHA256 != r.ResultSHA256 || t.LeaseIntentSHA256 != r.LeaseIntent.SHA256 || t.LeaseTerminalSHA256 != r.LeaseTerminal.SHA256 || t.CleanupSHA256 != r.CleanupSHA256 || t.SettingsPath != filepath.Join(lease.Intent.ReceivedPath, i.SettingsBasename) || !t.SettingsRemoved || !lease.Evidence.ReceivedAbsent || t.Outcome != "SUCCEEDED" || t.Outcome != lease.Terminal.Outcome {
		return ErrTransport
	}
	return nil
}
