// Package checkuser implements portable OS custody auditing, systemd unit
// rendering, and bounded Unix-socket transport for running repository checks
// under a dedicated unprivileged system account with zero supplementary groups.
//
// Every check defaults to NoNewPrivileges=yes with an empty capability bounding
// set. Only explicitly named per-check setuid exceptions may use a separate
// scoped setuid-helper unit.
package checkuser

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/prismyard/kukunochi/internal/kukupolicy"
)

const (
	AuditSchema = "kuku.check-user-audit.v1"
)

// ErrUnsupportedPlatform is returned on platforms where Linux OS custody or
// kernel peer-credential enforcement is unavailable.
var ErrUnsupportedPlatform = errors.New("dedicated check-user OS boundary requires Linux")

// AccountRecord describes one OS user entry observed from the local account
// database.
type AccountRecord struct {
	User                string
	UID                 int
	GID                 int
	PrimaryGroup        string
	SupplementaryGroups []string
	Home                string
	Shell               string
}

// PathInfo describes observed filesystem metadata without following symlinks.
type PathInfo struct {
	Exists    bool
	IsSymlink bool
	IsDir     bool
	IsSocket  bool
	UID       int
	GID       int
	Mode      os.FileMode
}

// SystemLookup abstracts local OS account and filesystem inspection so custody
// audits remain pure and fully testable without root privileges.
type SystemLookup interface {
	LookupUser(name string) (AccountRecord, error)
	LookupGroup(name string) (int, error)
	Lstat(path string) (PathInfo, error)
	CurrentUser() (uid, gid int, home string, err error)
}

// Finding reports one custody failure with an exact remediation command or fix.
type Finding struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Fix     string `json:"fix"`
}

// AuditReport is the read-only OS custody report for a dedicated check account.
type AuditReport struct {
	Schema              string    `json:"schema"`
	Outcome             string    `json:"outcome"`
	User                string    `json:"user"`
	Group               string    `json:"group"`
	UID                 int       `json:"uid,omitempty"`
	GID                 int       `json:"gid,omitempty"`
	Home                string    `json:"home,omitempty"`
	Shell               string    `json:"shell,omitempty"`
	Socket              string    `json:"socket,omitempty"`
	SetuidSocket        string    `json:"setuid_socket,omitempty"`
	SupplementaryGroups []string  `json:"supplementary_groups"`
	SetuidExceptions    []string  `json:"setuid_exceptions"`
	Findings            []Finding `json:"findings"`
}

var allowedNologinShells = map[string]bool{
	"/usr/sbin/nologin": true,
	"/sbin/nologin":     true,
	"/usr/bin/nologin":  true,
	"/bin/nologin":      true,
	"/usr/bin/false":    true,
	"/bin/false":        true,
}

// AuditAccount verifies that policy names a dedicated unprivileged account
// distinct from the caller, with zero supplementary groups, a non-login shell,
// a private non-overlapping physical home directory, and safe socket custody.
func AuditAccount(policy *kukupolicy.CheckUserPolicy, lookup SystemLookup) AuditReport {
	report := AuditReport{
		Schema:              AuditSchema,
		Outcome:             "FAIL",
		SupplementaryGroups: []string{},
		SetuidExceptions:    []string{},
		Findings:            []Finding{},
	}
	fail := func(code, message, fix string) {
		report.Findings = append(report.Findings, Finding{Code: code, Message: message, Fix: fix})
	}
	if policy == nil {
		fail("CHECK_USER_POLICY_MISSING", "no dedicated check user is configured", "configure check_user.user or pass --user <name>")
		return report
	}
	report.User = policy.User
	report.Group = policy.EffectiveGroup()
	report.Socket = policy.Socket
	report.SetuidSocket = policy.SetuidSocket
	if exceptions := policy.SetuidCheckList(); len(exceptions) > 0 {
		report.SetuidExceptions = exceptions
	}
	if err := policy.Validate(false); err != nil {
		fail("CHECK_USER_POLICY_INVALID", err.Error(), "select a valid dedicated lowercase check user name and canonical paths")
		return report
	}
	if lookup == nil {
		fail("CHECK_USER_LOOKUP_UNAVAILABLE", "OS account lookup is unavailable on this platform", "run the dedicated check-user audit on Linux")
		return report
	}

	callerUID, callerGID, callerHome, err := lookup.CurrentUser()
	if err != nil {
		fail("CHECK_USER_CALLER_UNAVAILABLE", err.Error(), "inspect the current process user and home directory")
		return report
	}

	rec, err := lookup.LookupUser(policy.User)
	if err != nil {
		fail("CHECK_USER_NOT_FOUND", fmt.Sprintf("account %q does not exist: %v", policy.User, err),
			fmt.Sprintf("create a dedicated system account with zero supplementary groups: groupadd --system %s && useradd --system --gid %s --home-dir /var/lib/%s --no-create-home --shell /usr/sbin/nologin %s", report.Group, report.Group, policy.User, policy.User))
		return report
	}
	report.UID = rec.UID
	report.GID = rec.GID
	report.Home = rec.Home
	report.Shell = rec.Shell
	if len(rec.SupplementaryGroups) > 0 {
		supp := append([]string(nil), rec.SupplementaryGroups...)
		sort.Strings(supp)
		report.SupplementaryGroups = supp
	}

	if rec.UID <= 0 {
		fail("CHECK_USER_UID_INVALID", fmt.Sprintf("account %q has privileged or invalid UID %d", policy.User, rec.UID), "assign a non-root UID (> 0) dedicated solely to checks")
	}
	if rec.UID == callerUID {
		fail("CHECK_USER_SAME_AS_CALLER", fmt.Sprintf("account %q has the same UID (%d) as the caller", policy.User, callerUID), "create a distinct dedicated user account with its own UID")
	}
	if rec.GID <= 0 {
		fail("CHECK_USER_GID_INVALID", fmt.Sprintf("account %q has privileged or invalid primary GID %d", policy.User, rec.GID), "assign a dedicated non-root primary GID (> 0)")
	}
	if rec.GID == callerGID {
		fail("CHECK_USER_PRIMARY_GROUP_SHARED", fmt.Sprintf("account %q shares primary GID %d with the caller", policy.User, callerGID), fmt.Sprintf("assign a dedicated primary group %q distinct from the caller's primary group", report.Group))
	}

	wantGID, gErr := lookup.LookupGroup(report.Group)
	if gErr != nil {
		fail("CHECK_USER_GROUP_NOT_FOUND", fmt.Sprintf("primary group %q does not exist: %v", report.Group, gErr), fmt.Sprintf("create dedicated system group: groupadd --system %s", report.Group))
	} else if rec.GID != wantGID || (rec.PrimaryGroup != "" && rec.PrimaryGroup != report.Group) {
		fail("CHECK_USER_GROUP_MISMATCH", fmt.Sprintf("account %q primary group is %q (gid=%d), expected %q (gid=%d)", policy.User, rec.PrimaryGroup, rec.GID, report.Group, wantGID), fmt.Sprintf("set the account's primary group: usermod --gid %s %s", report.Group, policy.User))
	}

	if len(report.SupplementaryGroups) > 0 {
		fail("CHECK_USER_SUPPLEMENTARY_GROUPS",
			fmt.Sprintf("account %q must have zero supplementary groups; found: %s", policy.User, strings.Join(report.SupplementaryGroups, ", ")),
			fmt.Sprintf("remove every supplementary group: usermod -G '' %s", policy.User))
	}

	if !allowedNologinShells[rec.Shell] {
		fail("CHECK_USER_INTERACTIVE_SHELL",
			fmt.Sprintf("account %q shell is %q; expected a non-login shell", policy.User, rec.Shell),
			fmt.Sprintf("disable interactive login: usermod --shell /usr/sbin/nologin %s", policy.User))
	}

	expectedHome := rec.Home
	if policy.Home != "" {
		expectedHome = policy.Home
		if rec.Home != policy.Home {
			fail("CHECK_USER_HOME_MISMATCH",
				fmt.Sprintf("account %q passwd home is %q, expected %q", policy.User, rec.Home, policy.Home),
				fmt.Sprintf("align account home directory: usermod --home %s %s", policy.Home, policy.User))
		}
	}
	auditHomeDir(expectedHome, callerHome, rec.UID, rec.GID, policy.User, report.Group, lookup, fail)

	if policy.Socket != "" {
		auditSocketPath("socket", policy.Socket, rec.UID, report.Group, lookup, fail)
	}
	if len(report.SetuidExceptions) > 0 && policy.Socket != "" && policy.SetuidSocket == "" {
		fail("CHECK_USER_SETUID_SOCKET_MISSING",
			fmt.Sprintf("setuid_checks (%s) configured without a separate setuid_socket; ordinary socket must remain NoNewPrivileges=yes", strings.Join(report.SetuidExceptions, ", ")),
			"configure a dedicated check_user.setuid_socket served by the scoped <user>-setuid@.service unit")
	}
	if policy.SetuidSocket != "" {
		auditSocketPath("setuid_socket", policy.SetuidSocket, rec.UID, report.Group, lookup, fail)
	}

	if len(report.Findings) == 0 {
		report.Outcome = "PASS"
	}
	return report
}

func auditHomeDir(home, callerHome string, uid, gid int, user, group string, lookup SystemLookup, fail func(string, string, string)) {
	if home == "" || home == "/" || !filepath.IsAbs(home) || filepath.Clean(home) != home {
		fail("CHECK_USER_HOME_INVALID", fmt.Sprintf("home directory %q must be a canonical non-root absolute path", home),
			fmt.Sprintf("assign a dedicated private home directory such as /var/lib/%s", user))
		return
	}
	if pathsOverlap(home, callerHome) {
		fail("CHECK_USER_HOME_OVERLAPS_CALLER", fmt.Sprintf("home directory %q overlaps caller home %q", home, callerHome),
			fmt.Sprintf("move check user home outside the caller home, e.g. /var/lib/%s", user))
	}
	info, err := lookup.Lstat(home)
	if err != nil || !info.Exists {
		fail("CHECK_USER_HOME_MISSING", fmt.Sprintf("home directory %q does not exist", home),
			fmt.Sprintf("create a private home directory: install -d -m 0700 -o %s -g %s %s", user, group, home))
		return
	}
	if info.IsSymlink || !info.IsDir {
		fail("CHECK_USER_HOME_NOT_PHYSICAL_DIR", fmt.Sprintf("home %q must be a physical directory, not a symlink or non-directory", home),
			fmt.Sprintf("replace %s with a real 0700 directory owned by %s:%s", home, user, group))
		return
	}
	if info.UID != uid || info.GID != gid {
		fail("CHECK_USER_HOME_OWNERSHIP", fmt.Sprintf("home %q is owned by %d:%d, expected %d:%d", home, info.UID, info.GID, uid, gid),
			fmt.Sprintf("fix ownership: chown %s:%s %s", user, group, home))
	}
	if info.Mode.Perm()&0o077 != 0 {
		fail("CHECK_USER_HOME_PERMISSIONS", fmt.Sprintf("home %q mode is %04o; expected 0700 (no group or world access)", home, info.Mode.Perm()),
			fmt.Sprintf("restrict permissions: chmod 0700 %s", home))
	}
}

func auditSocketPath(label, sockPath string, userUID int, group string, lookup SystemLookup, fail func(string, string, string)) {
	parent := filepath.Dir(sockPath)
	pInfo, err := lookup.Lstat(parent)
	if err != nil || !pInfo.Exists {
		fail("CHECK_USER_SOCKET_DIR_MISSING", fmt.Sprintf("%s directory %q does not exist", label, parent),
			fmt.Sprintf("ensure the systemd socket unit creates %s with RuntimeDirectoryMode=0750", parent))
		return
	}
	if pInfo.IsSymlink || !pInfo.IsDir {
		fail("CHECK_USER_SOCKET_DIR_INVALID", fmt.Sprintf("%s directory %q must be a physical directory", label, parent),
			fmt.Sprintf("replace %s with a real directory owned by root or the check user", parent))
		return
	}
	if pInfo.UID != 0 {
		fail("CHECK_USER_SOCKET_DIR_OWNERSHIP", fmt.Sprintf("%s directory %q is owned by UID %d; expected root (0)", label, parent, pInfo.UID),
			fmt.Sprintf("let systemd manage %s as root so the check user cannot modify or replace socket entries", parent))
	}
	if pInfo.Mode.Perm()&0o007 != 0 {
		fail("CHECK_USER_SOCKET_DIR_WORLD_ACCESS", fmt.Sprintf("%s directory %q mode is %04o; must not be world-accessible", label, parent, pInfo.Mode.Perm()),
			fmt.Sprintf("restrict directory permissions to 0750: chmod 0750 %s", parent))
	}
	sInfo, err := lookup.Lstat(sockPath)
	if err != nil || !sInfo.Exists {
		fail("CHECK_USER_SOCKET_MISSING", fmt.Sprintf("%s %q is not listening", label, sockPath),
			fmt.Sprintf("enable and start the socket unit (render with `kuku check-user render-units`) for %s", group))
		return
	}
	if sInfo.IsSymlink || !sInfo.IsSocket {
		fail("CHECK_USER_SOCKET_INVALID", fmt.Sprintf("%s %q is not a Unix domain socket", label, sockPath),
			"remove the stray non-socket entry and restart the systemd socket unit")
		return
	}
	if sInfo.UID != 0 {
		fail("CHECK_USER_SOCKET_OWNERSHIP", fmt.Sprintf("%s %q is owned by UID %d; expected root (0), never check user (%d)", label, sockPath, sInfo.UID, userUID),
			"set SocketUser=root in the systemd socket unit so the unprivileged check user cannot connect to its own or the setuid socket")
	}
	if sInfo.Mode.Perm()&0o007 != 0 {
		fail("CHECK_USER_SOCKET_WORLD_ACCESS", fmt.Sprintf("%s %q mode is %04o; must not be world-accessible", label, sockPath, sInfo.Mode.Perm()),
			"set SocketMode=0660 and SocketGroup=<caller-group> in the systemd socket unit")
	}
}

func pathsOverlap(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if ca == cb {
		return true
	}
	relAB, errAB := filepath.Rel(ca, cb)
	if errAB == nil && relAB != ".." && !strings.HasPrefix(relAB, "../") {
		return true
	}
	relBA, errBA := filepath.Rel(cb, ca)
	return errBA == nil && relBA != ".." && !strings.HasPrefix(relBA, "../")
}

// WriteAuditText formats report for human review, highlighting any per-check
// setuid exceptions at the top so reviewers see them immediately.
func WriteAuditText(w io.Writer, report AuditReport) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Outcome: %s\n", report.Outcome)
	fmt.Fprintf(&b, "Check user: %s:%s", report.User, report.Group)
	if report.UID > 0 || report.GID > 0 {
		fmt.Fprintf(&b, " (uid=%d gid=%d)", report.UID, report.GID)
	}
	b.WriteByte('\n')
	if report.Home != "" {
		fmt.Fprintf(&b, "Home: %s\n", report.Home)
	}
	if report.Shell != "" {
		fmt.Fprintf(&b, "Shell: %s\n", report.Shell)
	}
	if len(report.SupplementaryGroups) == 0 {
		b.WriteString("Supplementary groups: none\n")
	} else {
		fmt.Fprintf(&b, "Supplementary groups: %s\n", strings.Join(report.SupplementaryGroups, ", "))
	}
	if len(report.SetuidExceptions) == 0 {
		b.WriteString("Setuid exceptions: none (all checks NoNewPrivileges=yes, empty bounding set)\n")
	} else {
		fmt.Fprintf(&b, "Setuid exceptions: %s (separate scoped setuid unit only)\n", strings.Join(report.SetuidExceptions, ", "))
	}
	if report.Socket != "" {
		fmt.Fprintf(&b, "Socket: %s\n", report.Socket)
	}
	if report.SetuidSocket != "" {
		fmt.Fprintf(&b, "Setuid socket: %s\n", report.SetuidSocket)
	}
	if len(report.Findings) > 0 {
		fmt.Fprintf(&b, "Findings (%d):\n", len(report.Findings))
		for _, f := range report.Findings {
			fmt.Fprintf(&b, "  - %s: %s\n    fix: %s\n", f.Code, f.Message, f.Fix)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// ProcessCreds captures real/effective UID, GID, and supplementary groups of
// the running worker process.
type ProcessCreds struct {
	UID    int
	EUID   int
	GID    int
	EGID   int
	Groups []int
}

// VerifyWorkerCreds enforces that a worker process runs strictly as the
// dedicated unprivileged account with zero supplementary groups.
func VerifyWorkerCreds(creds ProcessCreds, expectedUID, expectedGID, forbiddenCallerUID int) error {
	if expectedUID <= 0 || expectedGID <= 0 {
		return errors.New("worker identity requires positive non-root expected UID and GID")
	}
	if creds.UID <= 0 || creds.EUID <= 0 || creds.UID != creds.EUID {
		return fmt.Errorf("worker must run non-root with equal real/effective UID (got uid=%d euid=%d)", creds.UID, creds.EUID)
	}
	if creds.GID <= 0 || creds.EGID <= 0 || creds.GID != creds.EGID {
		return fmt.Errorf("worker must run non-root with equal real/effective GID (got gid=%d egid=%d)", creds.GID, creds.EGID)
	}
	if creds.UID != expectedUID || creds.GID != expectedGID {
		return fmt.Errorf("worker process identity %d:%d does not match expected %d:%d", creds.UID, creds.GID, expectedUID, expectedGID)
	}
	if forbiddenCallerUID > 0 && creds.UID == forbiddenCallerUID {
		return fmt.Errorf("worker UID %d must be distinct from caller UID %d", creds.UID, forbiddenCallerUID)
	}
	for _, g := range creds.Groups {
		if g != expectedGID {
			return fmt.Errorf("worker process carries supplementary group %d; dedicated check user must have zero supplementary groups", g)
		}
	}
	return nil
}

// VerifyWorkerProcess inspects the live running OS process and validates it
// against expectedUID, expectedGID, and zero supplementary groups.
func VerifyWorkerProcess(expectedUID, expectedGID, forbiddenCallerUID int) error {
	creds, err := currentProcessCreds()
	if err != nil {
		return err
	}
	return VerifyWorkerCreds(creds, expectedUID, expectedGID, forbiddenCallerUID)
}
