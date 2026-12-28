package nativehelperport

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"
)

// ConfigSource carries an explicit environment; it never reads process-global
// environment or executes Jujutsu. The zero environment fails closed.
type ConfigSource struct{ Environment []string }

func (c ConfigSource) env(k string) (string, bool) {
	var v string
	ok := false
	for _, e := range c.Environment {
		if strings.HasPrefix(e, k+"=") {
			v = strings.TrimPrefix(e, k+"=")
			ok = true
		}
	}
	return v, ok
}
func (c ConfigSource) home() (string, error) {
	xdg, _ := c.env("XDG_CONFIG_HOME")
	if xdg != "" {
		return xdg, absolute(xdg, "XDG_CONFIG_HOME")
	}
	home, _ := c.env("HOME")
	if err := absolute(home, "HOME"); err != nil {
		return "", err
	}
	return strings.TrimRight(home, "/") + "/.config", nil
}

type captureBuilder struct {
	locations, records []object
	sources            []source
	defaultDispatch    bool
	nativePaths        *[]string
}

func (b *captureBuilder) nativePath(path string) {
	if b.nativePaths != nil {
		*b.nativePaths = append(*b.nativePaths, path)
	}
}

func (b *captureBuilder) addLocation(v object) error {
	if len(b.locations) >= 128 {
		return configError("LOCATION_LIMIT", "too many config locations")
	}
	b.locations = append(b.locations, v)
	return nil
}
func (b *captureBuilder) addSource(layer, role, path string, optional bool) (bool, error) {
	data, rec, err := readRegular(path, byteLimit, role, optional)
	if err != nil || rec == nil {
		return false, err
	}
	if len(b.sources) >= 256 {
		return false, configError("SOURCE_LIMIT", "too many config sources")
	}
	rec["layer"] = layer
	rec["role"] = role
	b.sources = append(b.sources, source{layer, role, normpath(path), data, rec})
	b.nativePath(normpath(path))
	return true, nil
}
func (b *captureBuilder) location(layer, role, path string, required bool) error {
	s, p, err := lstatPath(path, role, !required)
	if err != nil {
		return err
	}
	if s == nil {
		return b.addLocation(absent(path, role))
	}
	switch kind(s) {
	case "regular":
		data, rec, err := readRegular(p, byteLimit, role, false)
		if err != nil {
			return err
		}

		if err = b.addLocation(object{"role": role, "path_sha256": pathDigest(p), "state": "file", "identity": id(s)}); err != nil {
			return err
		}
		if len(b.sources) >= 256 {
			return configError("SOURCE_LIMIT", "too many config sources")
		}
		rec["layer"], rec["role"] = layer, role
		b.sources = append(b.sources, source{layer, role, normpath(p), data, rec})
		b.nativePath(normpath(p))
		return nil
	case "symlink":
		return configError("UNSAFE_LINK", role+" is a symlink")
	case "directory":
	default:
		return configError("SOURCE_NOT_REGULAR", role+" is neither a config file nor a directory")
	}
	rec, entries, p, err := directoryRecord(p, role, false)
	if err != nil {
		return err
	}
	if err = b.addLocation(rec); err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasSuffix(e.name, ".toml") {
			if kind(&e.s) != "regular" {
				return configError("SOURCE_NOT_REGULAR", role+" contains a non-regular TOML source")
			}
			if _, err := b.addSource(layer, role+":toml", strings.TrimRight(p, "/")+"/"+e.name, false); err != nil {
				return err
			}
		}
	}
	return nil
}
func (c ConfigSource) locations(b *captureBuilder) (string, error) {
	if value, ok := c.env("JJ_CONFIG"); ok {
		if value == "" {
			return "jj-config-empty", nil
		}
		parts := strings.Split(value, ":")
		if len(parts) > 128 {
			return "", configError("JJ_CONFIG_INVALID", "JJ_CONFIG has an empty entry or exceeds its path ceiling")
		}
		for _, p := range parts {
			if p == "" {
				return "", configError("JJ_CONFIG_INVALID", "JJ_CONFIG has an empty entry or exceeds its path ceiling")
			}
		}
		for i, p := range parts {
			if err := absolute(p, "JJ_CONFIG entry"); err != nil {
				return "", err
			}
			if err := b.location("jj-config", fmt.Sprintf("jj-config-%d", i), p, true); err != nil {
				return "", err
			}
		}
		return "jj-config", nil
	}
	home, _ := c.env("HOME")
	if err := absolute(home, "HOME"); err != nil {
		return "", err
	}
	cfg, err := c.home()
	if err != nil {
		return "", err
	}
	for _, x := range [][3]string{{"system", "system-config", systemJJDir + "/config.toml"}, {"system", "system-conf-d", systemJJDir + "/conf.d"}, {"user", "user-jjconfig", strings.TrimRight(home, "/") + "/.jjconfig.toml"}, {"user", "user-config", strings.TrimRight(cfg, "/") + "/jj/config.toml"}, {"user", "user-conf-d", strings.TrimRight(cfg, "/") + "/jj/conf.d"}} {
		if err := b.location(x[0], x[1], x[2], false); err != nil {
			return "", err
		}
	}
	return "standard", nil
}

// CheckHomeLayers validates the configuration sources that exist whatever the
// repository is: the system and user layers, or the JJ_CONFIG entries. It
// reads them exactly as a capture does and applies the same closed profile to
// them, so every refusal it returns also refuses a Capture of any workspace
// under the same environment. A nil result says nothing about a repository:
// its own sources and the protection aliases are only seen by Capture.
func (c ConfigSource) CheckHomeLayers() error {
	b := captureBuilder{locations: []object{}, records: []object{}, sources: []source{}}
	if _, err := c.locations(&b); err != nil {
		return err
	}

	return validateProfile(b.sources, "configure-bootstrap")
}
func directoryIdentity(path, label string) (string, *syscall.Stat_t, error) {
	fd, p, err := walkDirectory(path, label, false)
	if err != nil {
		return "", nil, err
	}
	defer syscall.Close(fd)
	var s syscall.Stat_t
	if err := syscall.Fstat(fd, &s); err != nil {
		return "", nil, configError("PATH_UNREADABLE", label+" cannot be inspected safely")
	}
	return p, &s, nil
}
func parsePointer(data []byte, dot string) (string, error) {
	if !utf8.Valid(data) {
		return "", configError("REPO_POINTER_INVALID", "the workspace repository pointer is not UTF-8")
	}
	v := strings.TrimSuffix(string(data), "\n")
	if v == "" || strings.ContainsAny(v, "\r\n\x00") || strings.TrimFunc(v, pythonSpace) != v {
		return "", configError("REPO_POINTER_INVALID", "the workspace repository pointer is not one exact path")
	}
	if strings.HasPrefix(v, "/") {
		return v, nil
	}
	return strings.TrimRight(dot, "/") + "/" + v, nil
}
func (b *captureBuilder) secureID(path, role string, optional bool) (string, error) {
	data, rec, err := readRegular(path, 256, role, optional)
	if err != nil {
		return "", err
	}
	if rec == nil {
		b.records = append(b.records, absent(path, role))
		return "", nil
	}
	rec["layer"] = "identity"
	rec["role"] = role
	b.records = append(b.records, rec)
	for _, v := range data {
		if v >= 128 {
			return "", configError("CONFIG_ID_INVALID", role+" is not ASCII")
		}
	}
	v := strings.TrimFunc(string(data), pythonSpace)
	if len(v) == 0 || len(v) > 128 || strings.Trim(v, "0123456789abcdef") != "" {
		return "", configError("CONFIG_ID_INVALID", role+" is not a lowercase hexadecimal ID")
	}
	return v, nil
}
func (b *captureBuilder) secureEntry(kind, identifier, owner, home string) (string, error) {
	base := strings.TrimRight(home, "/") + "/jj/" + kind + "/" + identifier
	rec, entries, p, err := directoryRecord(base, "secure-"+kind+"-directory", false)
	if err != nil {
		return "", err
	}
	if err = b.addLocation(rec); err != nil {
		return "", err
	}
	var listed bool
	if b.defaultDispatch {
		listed, err = dispatchConfigMember(entries)
		if err != nil {
			return "", err
		}
	}
	metadata, record, err := readRegular(p+"/metadata.binpb", 4096, "secure "+kind+" metadata", false)
	if err != nil {
		return "", err
	}
	record["layer"] = "identity"
	record["role"] = "secure-" + kind + "-metadata"
	b.records = append(b.records, record)
	b.nativePath(p + "/metadata.binpb")
	if !utf8.ValidString(owner) {
		return "", configError("UNSUPPORTED_ENCODING", "non-UTF-8 secure owner paths require surrogateescape equivalence")
	}
	var encoded [10]byte
	n := binary.PutUvarint(encoded[:], uint64(len(owner)))
	expected := append([]byte{'\n'}, encoded[:n]...)
	expected = append(expected, []byte(owner)...)
	if !bytes.Equal(metadata, expected) {
		return "", configError("SECURE_OWNER_MISMATCH", "the secure "+kind+" metadata does not name this exact owner")
	}
	path := p + "/config.toml"
	layer := "workspace"
	if kind == "repos" {
		layer = "repo"
	}
	role := "secure-" + kind + "-config"
	present, err := b.addSource(layer, role, path, b.defaultDispatch)
	if !b.defaultDispatch || err != nil {
		return path, err
	}
	if listed != present {
		return "", configError("DIRECTORY_CHANGED", role+" changed during its census")
	}
	if !present {
		return "", b.addLocation(absent(path, role))
	}
	return path, err
}
func (b *captureBuilder) legacy(path, role, target string) error {
	s, p, err := lstatPath(path, role, true)
	if err != nil {
		return err
	}
	if s == nil {
		b.records = append(b.records, absent(path, role))
		return nil
	}
	if kind(s) != "symlink" {
		return configError("LEGACY_CONFIG", role+" is a legacy migration input")
	}
	if target == "" {
		return configError("LEGACY_CONFIG", role+" exists without a secure config identity")
	}
	fd, _, name, err := parentEntry(p, role, false)
	if err != nil {
		return err
	}
	got, e := linkAt(fd, name)
	syscall.Close(fd)
	if e != nil {
		return configError("LEGACY_LINK_INVALID", role+" cannot be read safely")
	}
	if got != target {
		return configError("LEGACY_LINK_INVALID", role+" does not name its exact migrated secure config")
	}
	b.records = append(b.records, object{"role": role, "path_sha256": pathDigest(p), "state": "migrated-symlink", "identity": id(s), "target_sha256": pathDigest(got)})
	return nil
}
func sortRecords(rows []object, keys ...string) {
	sort.Slice(rows, func(i, j int) bool {
		for _, k := range keys {
			a, _ := rows[i][k].(string)
			b, _ := rows[j][k].(string)
			if a != b {
				return a < b
			}
		}
		return false
	})
}
func (c ConfigSource) captureOnce(workspaceArgument, profile string, defaultDispatch bool) (object, error) {
	return c.captureOnceNative(workspaceArgument, profile, defaultDispatch, nil)
}

func (c ConfigSource) captureOnceNative(workspaceArgument, profile string, defaultDispatch bool, nativePaths *[]string) (object, error) {
	profileName, err := profileID(profile)
	if err != nil {
		return nil, err
	}
	workspace, ws, err := directoryIdentity(workspaceArgument, "workspace")
	if err != nil {
		return nil, err
	}
	dot, ds, err := directoryIdentity(strings.TrimRight(workspace, "/")+"/.jj", "workspace .jj")
	if err != nil {
		return nil, err
	}
	_, wc, err := directoryIdentity(dot+"/working_copy", "workspace working_copy")
	if err != nil {
		return nil, err
	}
	b := captureBuilder{locations: []object{}, records: []object{}, sources: []source{}, defaultDispatch: defaultDispatch, nativePaths: nativePaths}
	marker := dot + "/repo"
	ms, mp, err := lstatPath(marker, "workspace repository marker", false)
	if err != nil {
		return nil, err
	}
	binding := "embedded"
	storePath := mp
	if kind(ms) == "regular" {
		data, rec, e := readRegular(mp, 4096, "workspace repository pointer", false)
		if e != nil {
			return nil, e
		}
		rec["layer"] = "identity"
		rec["role"] = "workspace-repo-pointer"
		b.records = append(b.records, rec)
		storePath, err = parsePointer(data, dot)
		if err != nil {
			return nil, err
		}
		binding = "pointer"
	} else if kind(ms) != "directory" {
		return nil, configError("REPO_POINTER_INVALID", "workspace .jj/repo is neither a directory nor a regular pointer")
	}
	store, ss, err := directoryIdentity(storePath, "shared repository store")
	if err != nil {
		return nil, err
	}
	mode, err := c.locations(&b)
	if err != nil {
		return nil, err
	}
	home, err := c.home()
	if err != nil {
		return nil, err
	}
	repoID, err := b.secureID(store+"/config-id", "repo-config-id", profile == "configure-bootstrap")
	if err != nil {
		return nil, err
	}
	workspaceID, err := b.secureID(dot+"/workspace-config-id", "workspace-config-id", true)
	if err != nil {
		return nil, err
	}
	repoConfig, workspaceConfig := "", ""
	if repoID != "" {
		repoConfig, err = b.secureEntry("repos", repoID, store, home)
		if err != nil {
			return nil, err
		}
	}
	if workspaceID != "" {
		workspaceConfig, err = b.secureEntry("workspaces", workspaceID, dot, home)
		if err != nil {
			return nil, err
		}
	}
	if err = b.legacy(store+"/config.toml", "legacy-repo-config", repoConfig); err != nil {
		return nil, err
	}
	if err = b.legacy(dot+"/workspace-config.toml", "legacy-workspace-config", workspaceConfig); err != nil {
		return nil, err
	}
	validationProfile := profile
	if defaultDispatch && repoConfig == "" {
		validationProfile = "configure-bootstrap"
	}
	if err = validateProfile(b.sources, validationProfile); err != nil {
		return nil, err
	}
	sources := make([]object, 0, len(b.sources))
	for _, s := range b.sources {
		sources = append(sources, s.record)
	}
	sortRecords(sources, "layer", "role", "path_sha256")
	sortRecords(b.locations, "role", "path_sha256")
	sortRecords(b.records, "role", "path_sha256")
	state := func(v bool) string {
		if v {
			return "present"
		}
		return "absent"
	}
	result := object{"schema": captureSchema, "profile": profileName, "claim": claim, "config_mode": mode, "workspace": object{"path_sha256": pathDigest(workspace), "identity": id(ws), "dot_jj_identity": id(ds), "working_copy_identity": id(wc), "repo_binding": binding, "workspace_config_state": state(workspaceID != "")}, "store": object{"path_sha256": pathDigest(store), "identity": id(ss), "repo_config_state": state(repoConfig != "")}, "config_home_sha256": pathDigest(home), "locations": b.locations, "sources": sources, "identity_sources": b.records, "limits": object{"config_bytes": byteLimit, "directory_entries": 1024, "locations": 128, "sources": 256, "toml_depth": 16, "toml_nodes": 16384}}
	raw, err := canonical(result)
	if err != nil {
		return nil, err
	}
	if len(raw) > byteLimit {
		return nil, configError("CAPTURE_OVERSIZE", "the canonical capture exceeds its byte ceiling")
	}
	return result, nil
}
func (c ConfigSource) stableCapture(workspace, profile string) (object, error) {
	return stableCapturePair(func() (object, error) { return c.captureOnce(workspace, profile, false) })
}

func stableCapturePair(capture func() (object, error)) (object, error) {
	first, err := capture()
	if err != nil {
		return nil, err
	}
	second, err := capture()
	if err != nil {
		return nil, err
	}
	if !configCaptureEqual(first, second) {
		return nil, sourceChanged("config sources changed during capture", "capture", first, second)
	}
	return second, nil
}

// Capture performs two complete descriptor-rooted captures and emits the same
// one-line ASCII, sorted-key JSON contract as capture.v2.
func (c ConfigSource) Capture(workspace, profile string) ([]byte, error) {
	v, err := c.stableCapture(workspace, profile)
	if err != nil {
		return nil, err
	}
	return emit(v)
}
func captureResult(operation string, v object) object {
	raw, _ := canonical(v)
	return object{"schema": resultSchema, "operation": operation, "status": "GREEN", "profile": v["profile"], "capture_sha256": digest(raw), "workspace": v["workspace"], "store": v["store"], "claim": claim}
}
func (c ConfigSource) Check(workspace, profile string) ([]byte, error) {
	v, err := c.stableCapture(workspace, profile)
	if err != nil {
		return nil, err
	}
	return emit(captureResult("check", v))
}
func (c ConfigSource) SameStore(workspace, other, profile string) ([]byte, error) {
	primary, err := c.stableCapture(workspace, profile)
	if err != nil {
		return nil, err
	}
	secondary, err := c.stableCapture(other, profile)
	if err != nil {
		return nil, err
	}
	a := primary["store"].(object)["identity"]
	b := secondary["store"].(object)["identity"]
	if fmt.Sprint(a) != fmt.Sprint(b) {
		return nil, configError("STORE_MISMATCH", "workspace and other-workspace do not identify the same repository store")
	}
	p, _ := profileID(profile)
	return emit(object{"schema": resultSchema, "operation": "same-store", "status": "GREEN", "profile": p, "claim": claim, "store_identity": a, "workspaces": object{"workspace": captureResult("capture", primary), "other_workspace": captureResult("capture", secondary)}})
}
