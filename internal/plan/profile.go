package plan

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

// Check is argv, not a shell command. Execution belongs to qualification W5a.
type Check struct {
	Argv   []string `json:"argv"`
	ID     string   `json:"id,omitempty"`
	SHA256 string   `json:"sha256,omitempty"`
	// ParallelSafe is a profile author's explicit assertion that this check
	// may overlap other admitted checks on the same received tree and host.
	// Unmarked checks run exclusively, even when lanes are enabled.
	ParallelSafe bool `json:"parallel_safe,omitempty"`
}

type CheckSet struct {
	Name                string  `json:"name"`
	Execution           string  `json:"execution"`
	Checks              []Check `json:"checks"`
	RequiresEnvironment bool    `json:"requires_environment,omitempty"`
}

// PathClass matches exact Paths or component-delimited Prefixes. Overlapping
// classes select the union of their sets; an unmatched path selects the full set.
type PathClass struct {
	Name          string   `json:"name"`
	Paths         []string `json:"paths"`
	Prefixes      []string `json:"prefixes"`
	CheckSets     []string `json:"check_sets"`
	RequiresCheck string   `json:"requires_check,omitempty"`
	DirectRoute   string   `json:"direct_route,omitempty"`
}

type Profile struct {
	FullCheckSet             string               `json:"full_check_set"`
	CheckSets                []CheckSet           `json:"check_sets"`
	Classes                  []PathClass          `json:"classes"`
	Qualification            *QualificationPolicy `json:"qualification,omitempty"`
	MaxStackDepth            int                  `json:"max_stack_depth,omitempty"`
	QualificationConcurrency int                  `json:"qualification_concurrency,omitempty"`
	TrainAllocatorRoot       string               `json:"train_allocator_root,omitempty"`
	// ExecutionPath is pinned in the Profile digest. Nil denotes the exact
	// legacy v1 environment, not an invitation to inherit ambient PATH.
	ExecutionPath *string `json:"execution_path,omitempty"`
}

const LegacyExecutionPath = "/usr/bin:/bin"

// ValidateExecutionPath admits only explicit absolute directory components.
// Empty components, relative paths and control characters are never safe PATH.
func ValidateExecutionPath(value string) error {
	if value == "" || len(value) > 8192 || !utf8.ValidString(value) {
		return invalid("Profile execution PATH is empty, invalid UTF-8 or oversized")
	}
	parts, seen := strings.Split(value, ":"), map[string]bool{}
	if len(parts) > 64 {
		return invalid("Profile execution PATH has too many components")
	}
	for _, part := range parts {
		if part == "/" || !absolute(part) || seen[part] {
			return invalid("Profile execution PATH requires unique canonical absolute directories")
		}
		seen[part] = true
	}
	return nil
}

// ExecutionPath resolves the exact legacy constant only when the field was
// absent in an older retained profile. It never reads the process environment.
func ExecutionPath(profile Profile) (string, error) {
	if profile.ExecutionPath == nil {
		return LegacyExecutionPath, nil
	}
	if err := ValidateExecutionPath(*profile.ExecutionPath); err != nil {
		return "", err
	}
	return *profile.ExecutionPath, nil
}

type PathSelection struct {
	Path      string   `json:"path"`
	Classes   []string `json:"classes"`
	CheckSets []string `json:"check_sets"`
}

// DefaultProfile is conservative metadata, not a claim that a suite ran. The
// installed Profile must supply actual argv before qualification can execute it.
func DefaultProfile() Profile {
	return Profile{FullCheckSet: "full", CheckSets: []CheckSet{{Name: "full", Execution: "runner", Checks: []Check{}}}, Classes: []PathClass{}}
}

func canonicalProfile(input Profile) (Profile, error) {
	if _, err := ExecutionPath(input); err != nil {
		return Profile{}, err
	}
	if input.TrainAllocatorRoot != "" && !absolute(input.TrainAllocatorRoot) {
		return Profile{}, invalid("Profile train allocator root must be an exact absolute source binding")
	}
	if input.MaxStackDepth < 0 || input.MaxStackDepth > 8 || input.QualificationConcurrency < 0 || input.QualificationConcurrency > 16 {
		return Profile{}, invalid("Profile queue bounds exceed max_stack_depth 8 or qualification concurrency 16")
	}
	qualification, err := canonicalQualificationPolicy(input.Qualification)
	if err != nil {
		return Profile{}, err
	}
	input.Qualification = qualification
	for _, set := range input.CheckSets {
		for _, check := range set.Checks {
			for _, arg := range check.Argv {
				if !utf8.ValidString(arg) {
					return Profile{}, invalid("Profile check argv is invalid UTF-8")
				}
			}
		}
	}
	raw, err := json.Marshal(input)
	if err != nil {
		return Profile{}, err
	}
	var profile Profile
	if err := json.Unmarshal(raw, &profile); err != nil {
		return Profile{}, err
	}
	if !name(profile.FullCheckSet) || len(profile.CheckSets) == 0 {
		return Profile{}, invalid("Profile requires a full check set")
	}
	sets := map[string]bool{}
	checkIDs := map[string]string{}
	checkExecutions := map[string]string{}
	for index := range profile.CheckSets {
		set := &profile.CheckSets[index]
		if !name(set.Name) || sets[set.Name] || set.Execution != "runner" && set.Execution != "local-static" {
			return Profile{}, invalid("Profile check set is invalid or duplicated")
		}
		sets[set.Name] = true
		if set.Checks == nil {
			set.Checks = []Check{}
		}
		if profile.Qualification != nil && len(set.Checks) == 0 {
			return Profile{}, invalid("Profile qualification check sets cannot be empty")
		}
		for _, check := range set.Checks {
			if profile.Qualification != nil || check.ID != "" || check.SHA256 != "" {
				if !name(check.ID) || !hexID(check.SHA256, 64) || checkIDs[check.ID] != "" {
					return Profile{}, invalid("Profile qualification check ID or digest is invalid or duplicated")
				}
				checkIDs[check.ID] = check.SHA256
				checkExecutions[check.ID] = set.Execution
			}
			if len(check.Argv) == 0 || check.Argv[0] == "" {
				return Profile{}, invalid("Profile check requires an executable argv")
			}
			for _, arg := range check.Argv {
				if !utf8.ValidString(arg) || strings.IndexByte(arg, 0) >= 0 {
					return Profile{}, invalid("Profile check argv is invalid UTF-8 or contains NUL")
				}
			}
		}
	}
	if err := validateCargoWallVectors(profile); err != nil {
		return Profile{}, err
	}
	if profile.Qualification != nil && profile.Qualification.CheckUser != nil {
		for _, id := range profile.Qualification.CheckUser.SetuidChecks {
			if checkIDs[id] == "" {
				return Profile{}, invalid("Profile check_user.setuid_checks references an undefined check ID: " + id)
			}
		}
	}
	if !sets[profile.FullCheckSet] {
		return Profile{}, invalid("Profile full check set is undefined")
	}
	classes := map[string]bool{}
	if profile.Classes == nil {
		profile.Classes = []PathClass{}
	}
	for index := range profile.Classes {
		class := &profile.Classes[index]
		if !name(class.Name) || classes[class.Name] || class.Name == "unclassified" {
			return Profile{}, invalid("Profile path class is invalid or duplicated")
		}
		classes[class.Name] = true
		if class.DirectRoute != "" && class.DirectRoute != OrdinaryTrainOnly {
			return Profile{}, invalid("Profile path class direct_route is invalid")
		}
		class.Paths, err = pathSet(class.Paths)
		if err != nil {
			return Profile{}, err
		}
		class.Prefixes, err = pathSet(class.Prefixes)
		if err != nil {
			return Profile{}, err
		}
		if len(class.Paths)+len(class.Prefixes) == 0 {
			return Profile{}, invalid("Profile path class has no paths")
		}
		class.CheckSets, err = stringSet(class.CheckSets, name)
		if err != nil || len(class.CheckSets) == 0 {
			return Profile{}, invalid("Profile path class requires check sets")
		}
		for _, set := range class.CheckSets {
			if !sets[set] {
				return Profile{}, invalid("Profile path class references an undefined check set")
			}
			if class.Name == "docs" {
				for _, declared := range profile.CheckSets {
					if declared.Name == set && declared.Execution != "local-static" {
						return Profile{}, invalid("Profile docs class requires local-static check sets")
					}
				}
			}
		}
		if class.RequiresCheck != "" {
			id, sha, valid := parseRequiredCheck(class.RequiresCheck)
			if !valid || checkIDs[id] != sha {
				return Profile{}, invalid("Profile class requires_check is not an exact declared check pin")
			}
			if class.Name == "docs" && checkExecutions[id] != "local-static" {
				return Profile{}, invalid("Profile docs requires_check must remain local-static")
			}
		}
	}
	if profile.Qualification == nil {
		sort.Slice(profile.CheckSets, func(i, j int) bool { return profile.CheckSets[i].Name < profile.CheckSets[j].Name })
		sort.Slice(profile.Classes, func(i, j int) bool { return profile.Classes[i].Name < profile.Classes[j].Name })
	}
	return profile, nil
}

func selectChecks(profile Profile, paths []string) ([]PathSelection, []CheckSet) {
	selections := make([]PathSelection, 0, len(paths))
	selected := map[string]bool{}
	requiredIDs := map[string]bool{}
	for _, path := range paths {
		row := PathSelection{Path: path, Classes: []string{}, CheckSets: []string{}}
		for _, class := range profile.Classes {
			matches := contains(class.Paths, path)
			for _, prefix := range class.Prefixes {
				matches = matches || path == prefix || strings.HasPrefix(path, prefix+"/")
			}
			if matches {
				row.Classes = append(row.Classes, class.Name)
				row.CheckSets = append(row.CheckSets, class.CheckSets...)
				if id, _, valid := parseRequiredCheck(class.RequiresCheck); valid {
					requiredIDs[id] = true
				}
			}
		}
		if len(row.Classes) == 0 {
			row.Classes = []string{"unclassified"}
			row.CheckSets = []string{profile.FullCheckSet}
		}
		row.CheckSets = uniqueSorted(row.CheckSets)
		for _, set := range row.CheckSets {
			selected[set] = true
		}
		selections = append(selections, row)
	}
	if selected[profile.FullCheckSet] {
		for _, full := range profile.CheckSets {
			if full.Name != profile.FullCheckSet {
				continue
			}
			dominated := map[string]bool{}
			for _, set := range profile.CheckSets {
				if selected[set.Name] && set.Name != full.Name && runnerSetCoveredByFull(full, set, requiredIDs) {
					dominated[set.Name] = true
					delete(selected, set.Name)
				}
			}

			for index := range selections {
				for checkIndex, name := range selections[index].CheckSets {
					if dominated[name] {
						selections[index].CheckSets[checkIndex] = full.Name
					}
				}
				selections[index].CheckSets = uniqueSorted(selections[index].CheckSets)
			}
			break
		}
	}
	sets := []CheckSet{}
	for _, set := range profile.CheckSets {
		if selected[set.Name] {
			sets = append(sets, set)
		}
	}
	return selections, sets
}

func runnerSetCoveredByFull(full, set CheckSet, requiredIDs map[string]bool) bool {
	if full.Execution != "runner" || set.Execution != full.Execution ||
		full.RequiresEnvironment != set.RequiresEnvironment || len(set.Checks) == 0 {
		return false
	}
	next := 0
	for _, check := range set.Checks {
		if !hexID(check.SHA256, 64) || len(check.Argv) == 0 || check.Argv[0] == "" || requiredIDs[check.ID] {
			return false
		}
		covered := false
		for index := next; index < len(full.Checks); index++ {
			candidate := full.Checks[index]
			if candidate.SHA256 == check.SHA256 && candidate.ParallelSafe == check.ParallelSafe && slices.Equal(candidate.Argv, check.Argv) {
				covered = true
				next = index + 1
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

// RequiredPathClasses derives the pinned validators for paths whose legacy
// admission is closed. It reads only path names and Profile metadata; content
// validation belongs to the declared check, never this package.
func RequiredPathClasses(profile Profile, paths []string) ([]RequiredClass, error) {
	canonical, err := canonicalProfile(profile)
	if err != nil {
		return nil, err
	}
	selections, _ := selectChecks(canonical, paths)
	required := map[string]bool{}
	for _, row := range selections {
		pinned := false
		for _, class := range canonical.Classes {
			if contains(row.Classes, class.Name) && class.RequiresCheck != "" {
				required[class.Name], pinned = true, true
			}
		}
		board := row.Path == "_BOARDS" || strings.HasPrefix(row.Path, "_BOARDS/")
		if board && !pinned || pinned && canonical.Qualification == nil {
			return nil, invalid("path requires a qualification class with an exact requires_check pin: " + row.Path)
		}
	}
	result := []RequiredClass{}
	for _, class := range canonical.Classes {
		if required[class.Name] {
			pin := class.RequiresCheck
			result = append(result, RequiredClass{Class: class.Name, RequiresCheck: &pin})
		}
	}
	return result, nil
}

const OrdinaryTrainOnly = "ordinary-train-only"

// DirectRouteRestricted uses the effective profile's component-delimited
// classes. Typed planning remains admitted; only direct/local routes use it.
func DirectRouteRestricted(profile Profile, path string) bool {
	for _, class := range profile.Classes {
		if class.DirectRoute != OrdinaryTrainOnly {
			continue
		}
		if contains(class.Paths, path) {
			return true
		}
		for _, prefix := range class.Prefixes {
			if path == prefix || strings.HasPrefix(path, prefix+"/") {
				return true
			}
		}
	}
	return false
}

func name(value string) bool {
	if value == "" {
		return false
	}
	for _, c := range value {
		if c < 'a' || c > 'z' {
			if c < '0' || c > '9' {
				if c != '-' && c != '_' && c != '.' {
					return false
				}
			}
		}
	}
	return true
}

func stringSet(values []string, valid func(string) bool) ([]string, error) {
	copy := append([]string{}, values...)
	sort.Strings(copy)
	for i, value := range copy {
		if !valid(value) || i > 0 && copy[i-1] == value {
			return nil, invalid(fmt.Sprintf("invalid or duplicate value: %q", value))
		}
	}
	return copy, nil
}

func uniqueSorted(values []string) []string {
	set := map[string]bool{}
	result := []string{}
	for _, value := range values {
		if !set[value] {
			set[value] = true
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}

func contains(values []string, value string) bool {
	for _, existing := range values {
		if existing == value {
			return true
		}
	}
	return false
}
