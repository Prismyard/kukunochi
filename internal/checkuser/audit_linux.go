package checkuser

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

type linuxLookup struct {
	passwdPath string
	groupPath  string
}

// DefaultSystemLookup returns the live Linux OS account and filesystem lookup.
func DefaultSystemLookup() SystemLookup {
	return linuxLookup{passwdPath: "/etc/passwd", groupPath: "/etc/group"}
}

func (l linuxLookup) CurrentUser() (int, int, string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return 0, 0, "", err
	}
	return os.Getuid(), os.Getgid(), home, nil
}

func (l linuxLookup) LookupUser(name string) (AccountRecord, error) {
	passwdRaw, err := os.ReadFile(l.passwdPath)
	if err != nil {
		return AccountRecord{}, err
	}
	groupRaw, err := os.ReadFile(l.groupPath)
	if err != nil {
		return AccountRecord{}, err
	}
	return lookupUserFromDatabases(name, passwdRaw, groupRaw)
}

func (l linuxLookup) LookupGroup(name string) (int, error) {
	groupRaw, err := os.ReadFile(l.groupPath)
	if err != nil {
		return 0, err
	}
	groupsByName, _, err := parseGroups(groupRaw)
	if err != nil {
		return 0, err
	}
	g, ok := groupsByName[name]
	if !ok {
		return 0, fmt.Errorf("group %q not found", name)
	}
	return g.gid, nil
}

func (l linuxLookup) Lstat(path string) (PathInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return PathInfo{Exists: false}, nil
		}
		return PathInfo{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return PathInfo{}, fmt.Errorf("stat metadata unavailable for %q", path)
	}
	mode := fi.Mode()
	return PathInfo{
		Exists:    true,
		IsSymlink: mode&os.ModeSymlink != 0,
		IsDir:     mode.IsDir(),
		IsSocket:  mode&os.ModeSocket != 0,
		UID:       int(st.Uid),
		GID:       int(st.Gid),
		Mode:      mode,
	}, nil
}

type groupEntry struct {
	name    string
	gid     int
	members []string
}

func parseGroups(raw []byte) (map[string]groupEntry, map[int]string, error) {
	byName := make(map[string]groupEntry)
	byGID := make(map[int]string)
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 4 {
			continue
		}
		gid, err := strconv.Atoi(fields[2])
		if err != nil {
			continue
		}
		var members []string
		if fields[3] != "" {
			for _, m := range strings.Split(fields[3], ",") {
				if m != "" {
					members = append(members, m)
				}
			}
		}
		entry := groupEntry{name: fields[0], gid: gid, members: members}
		byName[fields[0]] = entry
		if _, exists := byGID[gid]; !exists {
			byGID[gid] = fields[0]
		}
	}
	return byName, byGID, scanner.Err()
}

func lookupUserFromDatabases(name string, passwdRaw, groupRaw []byte) (AccountRecord, error) {
	groupsByName, groupsByGID, err := parseGroups(groupRaw)
	if err != nil {
		return AccountRecord{}, err
	}
	scanner := bufio.NewScanner(bytes.NewReader(passwdRaw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 7 || fields[0] != name {
			continue
		}
		uid, err := strconv.Atoi(fields[2])
		if err != nil {
			return AccountRecord{}, fmt.Errorf("invalid UID in passwd for %q", name)
		}
		gid, err := strconv.Atoi(fields[3])
		if err != nil {
			return AccountRecord{}, fmt.Errorf("invalid GID in passwd for %q", name)
		}
		primaryGroup := groupsByGID[gid]
		var supp []string
		for _, g := range groupsByName {
			if g.gid == gid {
				continue
			}
			for _, member := range g.members {
				if member == name {
					supp = append(supp, g.name)
					break
				}
			}
		}
		sort.Strings(supp)
		return AccountRecord{
			User:                fields[0],
			UID:                 uid,
			GID:                 gid,
			PrimaryGroup:        primaryGroup,
			SupplementaryGroups: supp,
			Home:                fields[5],
			Shell:               fields[6],
		}, nil
	}
	if err := scanner.Err(); err != nil {
		return AccountRecord{}, err
	}
	return AccountRecord{}, fmt.Errorf("user %q not found", name)
}

func currentProcessCreds() (ProcessCreds, error) {
	groups, err := syscall.Getgroups()
	if err != nil {
		return ProcessCreds{}, err
	}
	return ProcessCreds{
		UID:    os.Getuid(),
		EUID:   os.Geteuid(),
		GID:    os.Getgid(),
		EGID:   os.Getegid(),
		Groups: groups,
	}, nil
}
