package qualification

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/plan"
	"github.com/prismyard/kukunochi/internal/state"
)

const (
	RunnerLeaseIntentSchema   = "bifrost.guard-runner-lease-intent.v1"
	RunnerLeaseTerminalSchema = "bifrost.guard-runner-lease-terminal.v1"
	RunnerLeaseCleanupSchema  = "bifrost.guard-runner-lease-cleanup.v1"
	// Bound each result-reference path to the qualification path byte budget.
	// Together with the fixed lease identifiers, this bounds the v2 reply envelope.
	maxRunnerLeasePathBytes = 4096
)

var ErrRunnerLease = errors.New("qualification runner lease refused")

// RunnerLeaseIntent is durable before any transport effect. Node and Profile
// are the transport's trusted policy, never identities supplied by the bundle.
// This is private local custody evidence, not a signature or same-UID boundary.
type RunnerLeaseIntent struct {
	Schema         string      `json:"schema"`
	RequestSHA256  string      `json:"request_sha256"`
	ManifestSHA256 string      `json:"manifest_sha256"`
	ProfileSHA256  string      `json:"profile_sha256"`
	Host           string      `json:"host"`
	Node           NodeBinding `json:"node"`
	LeaseID        string      `json:"lease_id"`
	ReceivedPath   string      `json:"received_path"`
	UnitID         string      `json:"unit_id"`
	CreatedAt      string      `json:"created_at"`
}

// RunnerLeaseCleanup contains only fixed cleanup observations, never command
// stderr, environment variables, check output, or transport credentials.
type RunnerLeaseCleanup struct {
	Schema            string `json:"schema"`
	IntentSHA256      string `json:"intent_sha256"`
	RequestSHA256     string `json:"request_sha256"`
	UnitID            string `json:"unit_id"`
	ReceivedPath      string `json:"received_path"`
	NodeAuthenticated bool   `json:"node_authenticated"`
	MkdirAttempted    bool   `json:"mkdir_attempted"`
	ReceivedCreated   bool   `json:"received_created"`
	RunAttempted      bool   `json:"run_attempted"`
	UnitLoadState     string `json:"unit_load_state"`
	UnitActiveState   string `json:"unit_active_state"`
	UnitStopped       bool   `json:"unit_stopped"`
	ReceivedRemoved   bool   `json:"received_removed"`
	ReceivedAbsent    bool   `json:"received_absent"`
	SettledBy         string `json:"settled_by,omitempty"`
}

type RunnerLeaseTerminal struct {
	Schema         string      `json:"schema"`
	IntentSHA256   string      `json:"intent_sha256"`
	RequestSHA256  string      `json:"request_sha256"`
	ManifestSHA256 string      `json:"manifest_sha256"`
	Outcome        string      `json:"outcome"`
	Cleanup        string      `json:"cleanup"`
	Evidence       ArtifactRef `json:"evidence"`
	FinishedAt     string      `json:"finished_at"`
	// Successful lane sends bind the validated response before its lease is attached.
	NodeResponseSHA256 string `json:"node_response_sha256,omitempty"`
}

type RunnerLeaseRef struct {
	Directory      string `json:"directory"`
	RequestSHA256  string `json:"request_sha256"`
	IntentSHA256   string `json:"intent_sha256"`
	TerminalSHA256 string `json:"terminal_sha256"`
	LeaseID        string `json:"lease_id"`
	ReceivedPath   string `json:"received_path"`
	UnitID         string `json:"unit_id"`
}

type RunnerLease struct {
	Request  RunnerRequest
	Intent   RunnerLeaseIntent
	Terminal *RunnerLeaseTerminal
	Evidence *RunnerLeaseCleanup
	Ref      RunnerLeaseRef
}

type RunnerLeaseWriter struct {
	store       *state.Store
	lease       RunnerLease
	requestLock *runnerRequestLock
}

func leaseError(detail string) error    { return fmt.Errorf("%w: %s", ErrRunnerLease, detail) }
func leaseName(kind, sha string) string { return kind + "-" + sha + ".json" }

func RunnerUnitID(leaseID string, daily bool) string {
	prefix := "bifrost-qualify-"
	if daily {
		prefix = "kuku-daily-qualify-"
	}
	return prefix + leaseID + ".service"
}

func validRunnerUnitID(unit, leaseID string) bool {
	return unit == RunnerUnitID(leaseID, false) || unit == RunnerUnitID(leaseID, true)
}

// BeginRunnerLease reserves one exact request exclusively. Equal replays also
// refuse: an interrupted prefix never authorizes a second remote launch. The
// read-only reader remains idempotent. The parent must already exist privately.
func BeginRunnerLease(directory string, raw []byte, host string, node NodeBinding, receivedRoot string) (*RunnerLeaseWriter, error) {
	request, err := DecodeRunnerRequest(raw)
	if err != nil || request.Schema != RunnerRequestSchema || !runnerHex(request.ProfileSHA256, 64) || !runnerHex(request.Bundle.ManifestSHA256, 64) ||
		!recordName(host) || strings.ContainsAny(host, " :@\\") || !recordName(node.Name) || !runnerHex(node.IDSHA256, 64) ||
		!filepath.IsAbs(receivedRoot) || filepath.Clean(receivedRoot) != receivedRoot || receivedRoot == "/" {
		return nil, leaseError("transport identity or request")
	}
	if request.LaneUnit && request.Daily == nil {

		received := filepath.Join(receivedRoot, request.Bundle.ManifestSHA256+"-"+strings.Repeat("0", 32))
		for _, path := range []string{directory, received} {
			if encoded, err := json.Marshal(path); err != nil || len(encoded)-2 > plan.RecordLeasePathBytes {
				return nil, leaseError(fmt.Sprintf("lane lease path %q is longer than the %d bytes a lane record row allows for it; fix: install the runner lease and received roots under shorter paths", path, plan.RecordLeasePathBytes))
			}
		}
	}
	s, err := state.OpenWriter(directory, nil)
	if err != nil {
		return nil, err
	}
	var requestLock *runnerRequestLock
	fail := func(err error) (*RunnerLeaseWriter, error) {
		if requestLock != nil {
			_ = requestLock.Close()
		}
		_ = s.Close()
		return nil, err
	}
	sha := runnerDigest(raw)

	if err := s.Publish(leaseName("request", sha), raw); err != nil {
		return fail(err)
	}
	requestLock, err = lockRunnerRequest(directory, sha)
	if err != nil {
		return fail(err)
	}

	for _, kind := range []string{"intent", "terminal"} {
		_, readErr := s.Read(leaseName(kind, sha), MaxBytes)
		if !errors.Is(readErr, os.ErrNotExist) {
			return fail(leaseError("preexisting lease prefix"))
		}
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return fail(err)
	}
	id := request.Bundle.ManifestSHA256 + "-" + hex.EncodeToString(nonce[:])
	i := RunnerLeaseIntent{RunnerLeaseIntentSchema, sha, request.Bundle.ManifestSHA256, request.ProfileSHA256,
		host, node, id, filepath.Join(receivedRoot, id), RunnerUnitID(id, request.Daily != nil), time.Now().UTC().Format(time.RFC3339Nano)}
	data, err := runnerCanonical(i)
	if err != nil {
		return fail(err)
	}
	if err := s.Publish(leaseName("intent", sha), data); err != nil {
		return fail(err)
	}
	w := &RunnerLeaseWriter{store: s, requestLock: requestLock, lease: RunnerLease{Request: request, Intent: i,
		Ref: RunnerLeaseRef{Directory: directory, RequestSHA256: sha, IntentSHA256: runnerDigest(data), LeaseID: id, ReceivedPath: i.ReceivedPath, UnitID: i.UnitID}}}
	return w, nil
}

func (w *RunnerLeaseWriter) Close() error {
	return errors.Join(w.store.Close(), w.requestLock.Close())
}
func (w *RunnerLeaseWriter) Intent() RunnerLeaseIntent { return w.lease.Intent }
func (w *RunnerLeaseWriter) Ref() RunnerLeaseRef       { return w.lease.Ref }

type runnerCargoCleanup struct {
	Schema       string          `json:"schema"`
	Request      string          `json:"request_sha256"`
	Intent       string          `json:"intent_sha256"`
	Unit         string          `json:"unit_id"`
	Received     string          `json:"received_path"`
	NodeEvidence json.RawMessage `json:"node_evidence"`
}

// PublishCargoCleanup retains the node's owned-target cleanup evidence beside
// the existing lease. It does not change v1's received-tree ABSENT meaning.
func (w *RunnerLeaseWriter) PublishCargoCleanup(raw []byte) error {
	if len(raw) == 0 || len(raw) > 4096 || !json.Valid(raw) {
		return leaseError("invalid Cargo cleanup record")
	}
	if err := w.Recheck(); err != nil {
		return err
	}
	data, err := runnerCanonical(runnerCargoCleanup{"bifrost.guard-cargo-cleanup.v1", w.lease.Ref.RequestSHA256, w.lease.Ref.IntentSHA256,
		w.lease.Intent.UnitID, w.lease.Intent.ReceivedPath, json.RawMessage(raw)})
	if err != nil {
		return err
	}
	return w.store.Publish(leaseName("cargo-cleanup", w.lease.Ref.RequestSHA256), data)
}

// Recheck keeps a replaced root, changed prefix, or planted terminal from
// authorizing later transport effects through a retained in-memory intent.
func (w *RunnerLeaseWriter) Recheck() error {
	if err := w.requestLock.Recheck(); err != nil {
		return err
	}
	if err := w.store.Recheck(); err != nil {
		return err
	}
	joined, err := ReadRunnerLease(w.store.Path(), w.lease.Intent.RequestSHA256)
	if err != nil || joined.Ref != w.lease.Ref {
		return leaseError("retained lease prefix changed")
	}
	return nil
}

// Finish publishes a hash-joined terminal and evidence once. Repeating the
// exact terminal is idempotent; a different outcome or changed prefix refuses.
func (w *RunnerLeaseWriter) Finish(outcome string, evidence RunnerLeaseCleanup) (RunnerLeaseRef, error) {
	return w.finish(outcome, evidence, "")
}

// FinishLane commits the validated node response before the sender wraps it
// in a lease. Excluding that wrapper avoids a terminal-digest cycle.
func (w *RunnerLeaseWriter) FinishLane(result RunnerResult, evidence RunnerLeaseCleanup) (RunnerLeaseRef, error) {
	request := w.lease.Request
	if !request.LaneUnit || result.Schema != RunnerResultSchema || result.Lease != nil ||
		result.RequestSHA256 != w.lease.Intent.RequestSHA256 ||
		result.Bundle != (RunnerBundleIdentity{request.Bundle.ManifestSHA256, request.Bundle.Paths, request.Bundle.Bytes}) {
		return RunnerLeaseRef{}, leaseError("lane response does not bind the reserved request")
	}
	digest, err := laneNodeResponseDigest(result)
	if err != nil {
		return RunnerLeaseRef{}, err
	}
	return w.finish("SUCCEEDED", evidence, digest)
}

func laneNodeResponseDigest(result RunnerResult) (string, error) {
	result.Schema, result.Lease = RunnerResultSchema, nil
	raw, err := result.CanonicalJSON()
	if err != nil {
		return "", err
	}
	return runnerDigest(raw), nil
}

func verifyLaneNodeResponse(terminal *RunnerLeaseTerminal, result RunnerResult) error {
	digest, err := laneNodeResponseDigest(result)
	if err != nil || terminal.Outcome != "SUCCEEDED" || terminal.NodeResponseSHA256 != digest {
		return leaseError("lane response differs from retained transport evidence")
	}
	return nil
}

func (w *RunnerLeaseWriter) finish(outcome string, evidence RunnerLeaseCleanup, responseSHA string) (RunnerLeaseRef, error) {
	i := w.lease.Intent
	evidence.Schema, evidence.IntentSHA256, evidence.RequestSHA256 = RunnerLeaseCleanupSchema, w.lease.Ref.IntentSHA256, i.RequestSHA256
	evidence.UnitID, evidence.ReceivedPath = i.UnitID, i.ReceivedPath
	cleanup := "RETAINED"
	if evidence.ReceivedAbsent && (!evidence.RunAttempted || terminalUnit(evidence.UnitLoadState, evidence.UnitActiveState)) {
		cleanup = "ABSENT"
	}
	raw, err := runnerCanonical(evidence)
	if err != nil {
		return RunnerLeaseRef{}, err
	}
	t := RunnerLeaseTerminal{
		Schema: RunnerLeaseTerminalSchema, IntentSHA256: w.lease.Ref.IntentSHA256, RequestSHA256: i.RequestSHA256, ManifestSHA256: i.ManifestSHA256,
		Outcome: outcome, Cleanup: cleanup, Evidence: ArtifactRef{runnerDigest(raw), int64(len(raw))}, FinishedAt: time.Now().UTC().Format(time.RFC3339Nano),
		NodeResponseSHA256: responseSHA,
	}
	if w.lease.Terminal != nil {
		t.FinishedAt = w.lease.Terminal.FinishedAt
	}
	if err := validateLeaseTerminal(i, w.lease.Ref.IntentSHA256, t, evidence, w.lease.Request.LaneUnit); err != nil {
		return RunnerLeaseRef{}, err
	}

	if err := w.Recheck(); err != nil {
		return RunnerLeaseRef{}, err
	}
	retained, err := ReadRunnerLease(w.store.Path(), i.RequestSHA256)
	if err != nil || retained.Ref.IntentSHA256 != w.lease.Ref.IntentSHA256 {
		return RunnerLeaseRef{}, leaseError("intent changed before terminal")
	}
	if err := w.store.PublishContent(leaseName("evidence", t.Evidence.SHA256), raw); err != nil {
		return RunnerLeaseRef{}, err
	}
	terminalRaw, err := runnerCanonical(t)
	if err != nil {
		return RunnerLeaseRef{}, err
	}
	if err := w.store.PublishContent(leaseName("terminal", i.RequestSHA256), terminalRaw); err != nil {
		return RunnerLeaseRef{}, err
	}
	joined, err := ReadRunnerLease(w.store.Path(), i.RequestSHA256)
	if err != nil || joined.Terminal == nil || joined.Ref.IntentSHA256 != w.lease.Ref.IntentSHA256 || joined.Ref.TerminalSHA256 != runnerDigest(terminalRaw) {
		return RunnerLeaseRef{}, leaseError("terminal readback")
	}
	w.lease = joined
	return joined.Ref, nil
}

func decodeLease(raw []byte, value any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(value); err != nil {
		return leaseError("record shape")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return leaseError("record trailing bytes")
	}
	canonical, err := runnerCanonical(value)
	if err != nil || !bytes.Equal(raw, canonical) {
		return leaseError("noncanonical record")
	}
	return nil
}

func terminalUnit(load, active string) bool {
	return (load == "not-found" || load == "loaded") && active == "inactive"
}

func validateLeaseIntent(i RunnerLeaseIntent, r RunnerRequest, sha string) error {
	stamp, err := time.Parse(time.RFC3339Nano, i.CreatedAt)
	suffix := strings.TrimPrefix(i.LeaseID, i.ManifestSHA256+"-")
	if r.Schema != RunnerRequestSchema || !runnerHex(r.ProfileSHA256, 64) || !runnerHex(r.Bundle.ManifestSHA256, 64) ||
		i.Schema != RunnerLeaseIntentSchema || i.RequestSHA256 != sha || i.ManifestSHA256 != r.Bundle.ManifestSHA256 || i.ProfileSHA256 != r.ProfileSHA256 ||
		!recordName(i.Host) || strings.ContainsAny(i.Host, " :@\\") || !recordName(i.Node.Name) || !runnerHex(i.Node.IDSHA256, 64) ||
		!runnerHex(suffix, 32) || i.LeaseID != i.ManifestSHA256+"-"+suffix || !filepath.IsAbs(i.ReceivedPath) || filepath.Clean(i.ReceivedPath) != i.ReceivedPath ||
		filepath.Base(i.ReceivedPath) != i.LeaseID || i.UnitID != RunnerUnitID(i.LeaseID, r.Daily != nil) || err != nil || stamp.UTC().Format(time.RFC3339Nano) != i.CreatedAt {
		return leaseError("intent binding")
	}
	return nil
}

func validateLeaseTerminal(i RunnerLeaseIntent, intentSHA string, t RunnerLeaseTerminal, e RunnerLeaseCleanup, laneUnit bool) error {
	if laneUnit && t.Outcome == "SUCCEEDED" {
		if !runnerHex(t.NodeResponseSHA256, 64) {
			return leaseError("successful lane terminal requires a node response digest")
		}
	} else if t.NodeResponseSHA256 != "" {
		return leaseError("node response digest requires a successful lane terminal")
	}
	stamp, err := time.Parse(time.RFC3339Nano, t.FinishedAt)
	start, _ := time.Parse(time.RFC3339Nano, i.CreatedAt)
	raw, _ := runnerCanonical(e)
	if t.Schema != RunnerLeaseTerminalSchema || t.IntentSHA256 != intentSHA || t.RequestSHA256 != i.RequestSHA256 || t.ManifestSHA256 != i.ManifestSHA256 ||
		!oneOf(t.Outcome, "SUCCEEDED", "FAILED", "CANCELLED") || !oneOf(t.Cleanup, "ABSENT", "RETAINED") ||
		t.Evidence != (ArtifactRef{runnerDigest(raw), int64(len(raw))}) || err != nil || stamp.UTC().Format(time.RFC3339Nano) != t.FinishedAt || stamp.Before(start) ||
		e.Schema != RunnerLeaseCleanupSchema || e.IntentSHA256 != intentSHA || e.RequestSHA256 != i.RequestSHA256 || e.UnitID != i.UnitID || e.ReceivedPath != i.ReceivedPath {
		return leaseError("terminal binding or cleanup evidence")
	}
	if e.SettledBy != "" {
		if !validOrphanSettlement(e) || t.Outcome != "CANCELLED" || t.Cleanup != "ABSENT" || laneUnit || i.UnitID != RunnerUnitID(i.LeaseID, false) {
			return leaseError("orphan settlement evidence")
		}
		return nil
	}
	if e.MkdirAttempted && !e.NodeAuthenticated || e.ReceivedCreated && !e.MkdirAttempted || e.RunAttempted && !e.ReceivedCreated || e.ReceivedRemoved && !e.ReceivedCreated || e.ReceivedAbsent && !e.ReceivedRemoved ||
		e.UnitStopped && !e.RunAttempted || (e.UnitLoadState == "") != (e.UnitActiveState == "") || e.UnitLoadState != "" && !e.RunAttempted ||
		!oneOf(e.UnitLoadState, "", "loaded", "not-found") || !oneOf(e.UnitActiveState, "", "active", "inactive", "failed", "activating", "deactivating") ||
		(t.Cleanup == "ABSENT") != (e.ReceivedAbsent && (!e.RunAttempted || terminalUnit(e.UnitLoadState, e.UnitActiveState))) ||
		t.Outcome == "SUCCEEDED" && (t.Cleanup != "ABSENT" || !e.RunAttempted) {
		return leaseError("terminal binding or cleanup evidence")
	}
	return nil
}

// ReadRunnerLease performs no recovery or transport. No terminal means an
// interrupted/unknown prefix, never permission to relaunch or assume absence.
// Every file is immutable, caller-owned, no-follow, bounded, and hash-joined.
func ReadRunnerLease(directory, requestSHA string) (RunnerLease, error) {
	var joined RunnerLease
	if !runnerHex(requestSHA, 64) {
		return joined, leaseError("request digest")
	}
	root, identity, err := openArtifactDirectory(directory)
	if err != nil {
		return joined, err
	}
	defer root.Close()
	return readRunnerLeaseRecords(directory, requestSHA, func(name string) ([]byte, error) {
		return state.Read(directory, name, MaxBytes)
	}, func(records map[string][]byte) error {
		return confirmRunnerLeaseRead(directory, root, identity, records)
	})
}

// Share the exact record joins. Only the original recovery reader confirms
// durability. A census never syncs or repairs an interrupted publication.
func readRunnerLeaseRecords(directory, requestSHA string, read func(string) ([]byte, error), confirm func(map[string][]byte) error) (RunnerLease, error) {
	var joined RunnerLease
	raw, err := read(leaseName("request", requestSHA))
	if err != nil || runnerDigest(raw) != requestSHA {
		return joined, leaseError("request custody or digest")
	}
	joined.Request, err = DecodeRunnerRequest(raw)
	if err != nil {
		return joined, err
	}
	intentRaw, err := read(leaseName("intent", requestSHA))
	if err != nil {
		return joined, err
	}
	if err = decodeLease(intentRaw, &joined.Intent); err != nil {
		return joined, err
	}
	if err = validateLeaseIntent(joined.Intent, joined.Request, requestSHA); err != nil {
		return joined, err
	}
	i := joined.Intent
	joined.Ref = RunnerLeaseRef{directory, requestSHA, runnerDigest(intentRaw), "", i.LeaseID, i.ReceivedPath, i.UnitID}
	records := map[string][]byte{leaseName("request", requestSHA): raw, leaseName("intent", requestSHA): intentRaw}
	terminalRaw, err := read(leaseName("terminal", requestSHA))
	if errors.Is(err, os.ErrNotExist) {
		return joined, confirm(records)
	}
	if err != nil {
		return joined, err
	}
	var terminal RunnerLeaseTerminal
	if err = decodeLease(terminalRaw, &terminal); err != nil {
		return joined, err
	}
	if !validArtifact(terminal.Evidence) {
		return joined, leaseError("evidence ref")
	}
	evidenceRaw, err := read(leaseName("evidence", terminal.Evidence.SHA256))
	if err != nil || runnerDigest(evidenceRaw) != terminal.Evidence.SHA256 || int64(len(evidenceRaw)) != terminal.Evidence.Bytes {
		return joined, leaseError("evidence custody or digest")
	}
	var evidence RunnerLeaseCleanup
	if err = decodeLease(evidenceRaw, &evidence); err != nil {
		return joined, err
	}
	if err = validateLeaseTerminal(i, joined.Ref.IntentSHA256, terminal, evidence, joined.Request.LaneUnit); err != nil {
		return joined, err
	}
	joined.Terminal, joined.Evidence, joined.Ref.TerminalSHA256 = &terminal, &evidence, runnerDigest(terminalRaw)
	records[leaseName("terminal", requestSHA)], records[leaseName("evidence", terminal.Evidence.SHA256)] = terminalRaw, evidenceRaw
	return joined, confirm(records)
}

// Reentry can observe a link whose former publisher died before the final
// directory fsync. Confirm that boundary and the exact stable retained bytes;
// this writes no records and never repairs or replays an interrupted attempt.
func confirmRunnerLeaseRead(directory string, root *os.Root, identity os.FileInfo, records map[string][]byte) error {
	if err := checkArtifactDirectory(directory, root, identity); err != nil {
		return err
	}
	if err := syncArtifactDirectory(root); err != nil {
		return err
	}
	for name, expected := range records {
		raw, err := state.Read(directory, name, int64(len(expected))+1)
		if err != nil || !bytes.Equal(raw, expected) {
			return leaseError("lease changed across durability confirmation")
		}
	}
	return checkArtifactDirectory(directory, root, identity)
}

func validateRunnerLeaseRef(ref *RunnerLeaseRef) error {
	if ref == nil {
		return nil
	}
	if len(ref.Directory) > maxRunnerLeasePathBytes || len(ref.ReceivedPath) > maxRunnerLeasePathBytes {
		return leaseError("result ref path exceeds 4096-byte budget")
	}
	manifest, nonce, ok := strings.Cut(ref.LeaseID, "-")
	if !filepath.IsAbs(ref.Directory) || filepath.Clean(ref.Directory) != ref.Directory || !runnerHex(ref.RequestSHA256, 64) || !runnerHex(ref.IntentSHA256, 64) || !runnerHex(ref.TerminalSHA256, 64) ||
		!ok || !runnerHex(manifest, 64) || !runnerHex(nonce, 32) ||
		!filepath.IsAbs(ref.ReceivedPath) || filepath.Clean(ref.ReceivedPath) != ref.ReceivedPath || filepath.Base(ref.ReceivedPath) != ref.LeaseID || !validRunnerUnitID(ref.UnitID, ref.LeaseID) {
		return leaseError("result ref")
	}
	return nil
}

// VerifyRunnerLeaseRef authenticates local custody and exact request/Profile/
// node joins. An external observer must still authenticate its own session and
// query the exact retained unit and path; terminal evidence is not live proof.
func VerifyRunnerLeaseRef(ref RunnerLeaseRef, requestSHA, manifestSHA, profileSHA string, node NodeBinding) error {
	_, err := verifyRunnerLeaseRef(ref, requestSHA, manifestSHA, profileSHA, node)
	return err
}

func verifyRunnerLeaseRef(ref RunnerLeaseRef, requestSHA, manifestSHA, profileSHA string, node NodeBinding) (RunnerLease, error) {
	if err := validateRunnerLeaseRef(&ref); err != nil {
		return RunnerLease{}, err
	}
	joined, err := ReadRunnerLease(ref.Directory, requestSHA)
	if err != nil || joined.Ref != ref || joined.Terminal == nil || joined.Terminal.Cleanup != "ABSENT" || joined.Intent.ManifestSHA256 != manifestSHA || joined.Intent.ProfileSHA256 != profileSHA || joined.Intent.Node != node {
		return RunnerLease{}, leaseError("result custody or exact joins")
	}
	return joined, nil
}

func verifyRecordRunnerLease(record *Record) error {
	if record == nil {
		return leaseError("missing receipt")
	}
	lease := record.RunnerLease()
	if lease == nil {
		return nil
	}
	return VerifyRecordRunnerLease(record)
}

// VerifyRecordRunnerLease is the singular v2 observer boundary. Rebind
// verifies each v4 lane separately against the selected plan and Profile.
func VerifyRecordRunnerLease(record *Record) error {
	if record == nil || record.Schema() != RecordSchemaV2 || record.RunnerLease() == nil {
		return leaseError("external cleanup requires a v2 qualification receipt")
	}
	v, lease := record.View(), record.RunnerLease()
	ref := *lease
	if err := VerifyRunnerLeaseRef(ref, ref.RequestSHA256, v.Bundle.ManifestSHA256, v.ProfileSHA256, v.Node); err != nil {
		return err
	}
	joined, err := ReadRunnerLease(ref.Directory, ref.RequestSHA256)
	if err != nil {
		return err
	}
	r := joined.Request
	if r.PlanSHA256 != v.PlanSHA256 || r.CheckSetSHA256 != v.CheckSet.SHA256 || r.Commit != v.Candidate || r.Tree != v.Tree || r.Bundle.Paths != v.Bundle.Paths || r.Bundle.Bytes != v.Bundle.Bytes || len(r.Checks) != len(v.Checks) {
		return leaseError("receipt request joins")
	}
	for n, check := range r.Checks {
		actual := v.Checks[n]
		raw, _ := runnerCanonical(check.Argv)
		want, _ := runnerCanonical(actual.Argv)
		if check.ID != actual.ID || check.SHA256 != actual.SHA256 || !bytes.Equal(raw, want) {
			return leaseError("receipt check joins")
		}
	}
	return nil
}
