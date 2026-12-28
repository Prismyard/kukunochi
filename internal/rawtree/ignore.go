package rawtree

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/sysport"
)

type ignoreMatch struct{ source, pattern string }

type ignoreRule struct {
	source, directory, pattern, original string
	negative, directoryOnly, anchored    bool
}

func relativeIgnoreSource(source, workspace string) string {
	if filepath.IsAbs(source) {
		var err error
		source, err = filepath.Rel(filepath.Clean(workspace), filepath.Clean(source))
		if err != nil {
			return ""
		}
	} else {
		source = filepath.Clean(source)
	}
	if source == "" || source == "." || source == ".." || strings.HasPrefix(source, "../") {
		return ""
	}
	return source
}

func (o *observation) assertExtrasWithStore(ctx context.Context, store *gitobject.Store, entries map[string]treeEntry, extras []string) error {
	allowed := make(map[string]bool)
	ignorePaths := make([]string, 0)
	for path, entry := range entries {
		if (path == ".gitignore" || strings.HasSuffix(path, "/.gitignore")) && (entry.mode == "100644" || entry.mode == "100755") {
			allowed[path] = true
			ignorePaths = append(ignorePaths, path)
		}
	}
	sort.Strings(ignorePaths)
	rules, err := loadIgnoreRules(ctx, store, entries, ignorePaths)
	if err != nil {
		return err
	}
	pending := append([]string(nil), extras...)
	for len(pending) != 0 {
		sort.Strings(pending)
		matches, err := o.matchIgnoreRules(ctx, rules, pending)
		if err != nil {
			return err
		}
		var descendants []string
		for _, path := range pending {
			if match, present := matches[path]; present {
				if allowed[relativeIgnoreSource(match.source, o.workspace)] && !strings.HasPrefix(match.pattern, "!") {
					continue
				}
				return refuse("extra workspace entry is not admitted by an expected-tree .gitignore: %s", bytesRepr(path))
			}
			full := filepath.Join(o.workspace, path)
			before, err := o.inspect(path, true, "could not inspect extra workspace entry: %s")
			if err != nil {
				return err
			}
			if !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
				return refuse("extra workspace entry: %s", bytesRepr(path))
			}
			listing, scanErr := listDirectory(full, o.listed != nil)
			names := listing.names
			if scanErr != nil {
				failure := refuse("could not enumerate extra workspace directory: %s", bytesRepr(path))

				if scanErr == syscall.ENOENT {
					o.vanished, o.path = failure, path
				}
				return failure
			}
			after, err := o.inspect(path, true, "could not enumerate extra workspace directory: %s")
			if err != nil {
				return err
			}
			if !sameDirectory(before, after) {
				return refuse("extra workspace directory changed while reading: %s", bytesRepr(path))
			}
			if len(names) == 0 {
				return refuse("extra workspace entry: %s", bytesRepr(path))
			}
			if o.listed != nil {
				o.listed[path] = listing
			}
			for _, name := range names {
				descendants = append(descendants, path+"/"+name)
			}
		}
		pending = descendants
	}
	return o.verifyPublication(ctx, rules)
}

// A rename can publish into a directory visited before the source. Check
// all listings. Strict mode requires the name to be absent and every
// other name unchanged. With tracked ignores, only unconditional positive
// matches may rotate. No index, local exclude file or filename heuristic.
func (o *observation) verifyPublication(ctx context.Context, rules []ignoreRule) error {
	if len(o.missing) == 0 {
		return nil
	}

	rotates := func(path string) bool {
		_, tracked := o.tracked[path]
		return !tracked && !o.directories[path] && ignoredRegardlessOfKind(rules, path)
	}
	order := make([]string, 0, len(o.listed))
	for parent := range o.listed {
		order = append(order, parent)
	}
	sort.Strings(order)
	for _, parent := range order {
		if ctx.Err() != nil {
			return refuse("raw Git object reader failed")
		}
		before := o.listed[parent]
		after, err := listDirectory(filepath.Join(o.workspace, parent), true)
		if err != nil || !os.SameFile(before.info, after.info) || before.info.Mode() != after.info.Mode() {
			return refuse("could not confirm workspace directory: %s", bytesRepr(parent))
		}
		if parent != "" && !o.directories[parent] && len(after.names) == 0 {
			return refuse("extra workspace entry: %s", bytesRepr(parent))
		}
		known := make(map[string]bool, len(before.names))
		for _, name := range before.names {
			rel := filepath.Join(parent, name)
			if !o.missing[rel] {
				known[rel] = true
			}
		}
		for _, name := range after.names {
			rel := filepath.Join(parent, name)
			if known[rel] {
				delete(known, rel)
				continue
			}
			if !rotates(rel) {
				return refuse("extra workspace entry during publication: %s", bytesRepr(rel))
			}
		}
		for rel := range known {
			if !rotates(rel) {
				return refuse("workspace directory changed during publication: %s", bytesRepr(parent))
			}
		}
	}
	return nil
}

func sameDirectory(before, after os.FileInfo) bool {
	first, ok1 := before.Sys().(*syscall.Stat_t)
	second, ok2 := after.Sys().(*syscall.Stat_t)
	return ok1 && ok2 && first.Dev == second.Dev && first.Ino == second.Ino && first.Mode == second.Mode && sysport.Mtim(first) == sysport.Mtim(second)
}

func loadIgnoreRules(ctx context.Context, store *gitobject.Store, entries map[string]treeEntry, ignorePaths []string) ([]ignoreRule, error) {
	rules := []ignoreRule{}
	for _, path := range ignorePaths {
		entry := entries[path]
		object, err := store.Read(ctx, entry.id)
		if err != nil || object.Kind != "blob" {
			return nil, refuse("could not read tracked ignore authority")
		}
		directory := strings.TrimSuffix(path, ".gitignore")
		for _, line := range strings.Split(string(object.Data), "\n") {
			line = strings.TrimSuffix(line, "\r")
			for strings.HasSuffix(line, " ") {
				backslashes := 0
				for i := len(line) - 2; i >= 0 && line[i] == '\\'; i-- {
					backslashes++
				}
				if backslashes%2 == 1 {
					break
				}
				line = line[:len(line)-1]
			}
			if line == "" || line[0] == '#' || strings.ContainsRune(line, 0) {
				continue
			}
			r := ignoreRule{source: path, directory: directory, pattern: line, original: line}
			if r.pattern[0] == '!' {
				r.negative = true
				r.pattern = r.pattern[1:]
			}
			if strings.HasSuffix(r.pattern, "/") {
				r.directoryOnly = true
				r.pattern = strings.TrimSuffix(r.pattern, "/")
			}
			r.anchored = strings.Contains(r.pattern, "/")
			if strings.HasPrefix(r.pattern, "/") {
				r.anchored = true
				r.pattern = r.pattern[1:]
			}
			if r.pattern != "" {
				rules = append(rules, r)
			}
		}
	}

	sort.SliceStable(rules, func(i, j int) bool {
		return strings.Count(rules[i].directory, "/") < strings.Count(rules[j].directory, "/")
	})
	return rules, nil
}

func (reader gitReader) ignoreMatches(ctx context.Context, paths []string) (result map[string]ignoreMatch, resultErr error) {
	store, err := gitobject.Open(reader.options.GitDir)
	if err != nil {
		return nil, refuse("could not classify workspace extras against tracked ignore rules")
	}
	defer func() {
		if err := store.Close(); err != nil {
			result = nil
			resultErr = errors.Join(resultErr, refuse("could not classify workspace extras against tracked ignore rules: %v", err))
		}
	}()
	commit, err := store.Commit(ctx, reader.options.Commit)
	if err != nil {
		return nil, err
	}
	rows, err := store.Entries(ctx, commit.Tree)
	if err != nil {
		return nil, err
	}
	entries := make(map[string]treeEntry, len(rows))
	ignorePaths := make([]string, 0)
	for _, row := range rows {
		if (row.Path == ".gitignore" || strings.HasSuffix(row.Path, "/.gitignore")) && (row.Mode == "100644" || row.Mode == "100755") {
			entries[row.Path] = treeEntry{mode: row.Mode, id: row.ID}
			ignorePaths = append(ignorePaths, row.Path)
		}
	}
	rules, err := loadIgnoreRules(ctx, store, entries, ignorePaths)
	if err != nil {
		return nil, err
	}
	o := observation{workspace: reader.options.Workspace, lstat: os.Lstat}
	return o.matchIgnoreRules(ctx, rules, paths)
}

func (o *observation) matchIgnoreRules(ctx context.Context, rules []ignoreRule, paths []string) (map[string]ignoreMatch, error) {
	matches := make(map[string]ignoreMatch)
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		parts := strings.Split(path, "/")
		for depth := 1; depth <= len(parts); depth++ {
			candidate := strings.Join(parts[:depth], "/")
			isDirectory := depth < len(parts)
			if !isDirectory {
				info, err := o.inspect(candidate, true, "could not inspect extra workspace entry: %s")
				if err != nil {
					if o.listed == nil || err != o.vanished || !ignoredRegardlessOfKind(rules, candidate) {
						return nil, err
					}
					o.missing[candidate] = true
				} else {
					isDirectory = info.IsDir() && info.Mode()&os.ModeSymlink == 0
				}
			}
			selected := selectIgnoreRule(rules, candidate, isDirectory)
			if selected != nil {
				if !selected.negative || depth == len(parts) {
					matches[path] = ignoreMatch{selected.source, selected.original}
				}
				if !selected.negative {
					break
				}
			}
		}
	}
	return matches, nil
}

// Called only with the immutable rules loaded from the expected tree.
// A directory-only rule or a later negative rule can change the answer.
func ignoredRegardlessOfKind(rules []ignoreRule, candidate string) bool {
	file := selectIgnoreRule(rules, candidate, false)
	dir := selectIgnoreRule(rules, candidate, true)
	return file != nil && !file.negative && dir != nil && !dir.negative
}

func selectIgnoreRule(rules []ignoreRule, candidate string, isDirectory bool) *ignoreRule {
	var selected *ignoreRule
	for i := range rules {
		r := &rules[i]
		if !strings.HasPrefix(candidate, r.directory) || r.directoryOnly && !isDirectory {
			continue
		}
		relative := strings.TrimPrefix(candidate, r.directory)
		if !r.anchored {
			if at := strings.LastIndexByte(relative, '/'); at >= 0 {
				relative = relative[at+1:]
			}
		}
		if ignoreGlob(r.pattern, relative) {
			selected = r
		}
	}
	return selected
}

// Match raw pathname bytes, including Git's component-boundary double stars.
func ignoreGlob(pattern, name string) bool {
	if !strings.ContainsAny(pattern, "*?[\\") {
		return pattern == name
	}
	type position struct{ p, n int }
	memo := map[position]bool{}
	visited := map[position]bool{}
	var match func(int, int) bool
	match = func(p, n int) bool {
		key := position{p, n}
		if visited[key] {
			return memo[key]
		}
		visited[key] = true
		result := false
		defer func() { memo[key] = result }()
		if p == len(pattern) {
			result = n == len(name)
			return result
		}
		switch pattern[p] {
		case '*':
			end := p
			for end < len(pattern) && pattern[end] == '*' {
				end++
			}
			double := end-p >= 2 && (p == 0 || pattern[p-1] == '/') && (end == len(pattern) || pattern[end] == '/')
			if double && end < len(pattern) && match(end+1, n) {
				result = true
				return true
			}
			if match(end, n) {
				result = true
				return true
			}
			for i := n; i < len(name) && (double || name[i] != '/'); i++ {
				if match(end, i+1) {
					result = true
					return true
				}
				if double && end < len(pattern) && name[i] == '/' && match(end+1, i+1) {
					result = true
					return true
				}
			}
		case '?':
			result = n < len(name) && name[n] != '/' && match(p+1, n+1)
		case '\\':
			result = p+1 < len(pattern) && n < len(name) && pattern[p+1] == name[n] && match(p+2, n+1)
		case '[':
			if n >= len(name) || name[n] == '/' {
				return false
			}
			end, accepted, valid := ignoreClass(pattern, p, name[n])
			if valid {
				result = accepted && match(end, n+1)
			} else {
				result = name[n] == '[' && match(p+1, n+1)
			}
		default:
			result = n < len(name) && pattern[p] == name[n] && match(p+1, n+1)
		}
		return result
	}
	return match(0, 0)
}

func ignoreClass(pattern string, at int, value byte) (int, bool, bool) {
	i := at + 1
	negative := false
	if i < len(pattern) && (pattern[i] == '!' || pattern[i] == '^') {
		negative = true
		i++
	}
	matched, any := false, false
	for i < len(pattern) {
		if pattern[i] == ']' && any {
			return i + 1, matched != negative, true
		}
		if strings.HasPrefix(pattern[i:], "[:") {
			if end := strings.Index(pattern[i+2:], ":]"); end >= 0 {
				class := pattern[i+2 : i+2+end]
				accepted := false
				switch class {
				case "alnum":
					accepted = value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value >= '0' && value <= '9'
				case "alpha":
					accepted = value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z'
				case "blank":
					accepted = value == ' ' || value == '\t'
				case "cntrl":
					accepted = value < 32 || value == 127
				case "digit":
					accepted = value >= '0' && value <= '9'
				case "graph":
					accepted = value >= 33 && value <= 126
				case "lower":
					accepted = value >= 'a' && value <= 'z'
				case "print":
					accepted = value >= 32 && value <= 126
				case "punct":
					accepted = value >= 33 && value <= 126 && !(value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value >= '0' && value <= '9')
				case "space":
					accepted = value == ' ' || value >= '\t' && value <= '\r'
				case "upper":
					accepted = value >= 'A' && value <= 'Z'
				case "xdigit":
					accepted = value >= '0' && value <= '9' || value >= 'a' && value <= 'f' || value >= 'A' && value <= 'F'
				default:
					return 0, false, false
				}
				matched = matched || accepted
				any = true
				i += end + 4
				continue
			}
		}
		first := pattern[i]
		i++
		if first == '\\' && i < len(pattern) {
			first = pattern[i]
			i++
		}
		if i+1 < len(pattern) && pattern[i] == '-' && pattern[i+1] != ']' {
			i++
			last := pattern[i]
			i++
			if last == '\\' && i < len(pattern) {
				last = pattern[i]
				i++
			}
			matched = matched || value >= first && value <= last
		} else {
			matched = matched || value == first
		}
		any = true
	}
	return 0, false, false
}

func parseIgnoreMatches(raw []byte, paths []string) (map[string]ignoreMatch, error) {
	requested := make(map[string]string, len(paths))
	for _, path := range paths {
		requested["./"+path] = path
	}
	fields := bytes.Split(raw, []byte{0})
	if len(fields) != 0 && len(fields[len(fields)-1]) == 0 {
		fields = fields[:len(fields)-1]
	}
	if len(fields)%4 != 0 {
		return nil, refuse("Git returned malformed ignore provenance")
	}
	matches := make(map[string]ignoreMatch, len(fields)/4)
	for offset := 0; offset < len(fields); offset += 4 {
		echoed := string(fields[offset+3])
		path, exact := requested[echoed]
		if !exact {
			return nil, refuse("Git returned unexpected ignore provenance for: %s", bytesRepr(echoed))
		}
		if _, present := matches[path]; present {
			return nil, refuse("Git repeated ignore provenance for: %s", bytesRepr(path))
		}
		matches[path] = ignoreMatch{source: string(fields[offset]), pattern: string(fields[offset+2])}
	}
	return matches, nil
}
