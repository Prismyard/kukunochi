package plan

import "reflect"

// PathClassBinding is build-owned policy, not an argv or environment input.
// Disabled bindings contribute no class, check, or digest bytes. An enabled
// binding installs one required validator set into the existing Profile format.
type PathClassBinding struct {
	Enabled  bool
	Class    PathClass
	CheckSet CheckSet
}

// BindPathClasses resolves source bindings before planning, qualification,
// recovery and landing. It never replaces a differently bound class or set.
// Validator content and execution remain outside the guard's path classifier.
func BindPathClasses(input Profile, bindings []PathClassBinding) (Profile, error) {
	profile, err := canonicalProfile(input)
	if err != nil {
		return Profile{}, err
	}
	for _, binding := range bindings {
		if !binding.Enabled {
			continue
		}
		if profile.Qualification == nil {
			return Profile{}, invalid("enabled path-class binding requires a qualification execution policy")
		}
		if binding.Class.RequiresCheck == "" || len(binding.Class.CheckSets) != 1 || binding.Class.CheckSets[0] != binding.CheckSet.Name {
			return Profile{}, invalid("path-class binding requires one dedicated validator set and an exact requires_check pin")
		}
		for _, check := range binding.CheckSet.Checks {
			if len(check.Argv) == 0 || !absolute(check.Argv[0]) {
				return Profile{}, invalid("path-class validator requires an exact absolute executable argv")
			}
		}
		bound, err := canonicalProfile(Profile{
			FullCheckSet:  binding.CheckSet.Name,
			CheckSets:     []CheckSet{binding.CheckSet},
			Classes:       []PathClass{binding.Class},
			Qualification: profile.Qualification,
		})
		if err != nil {
			return Profile{}, err
		}
		class, set := bound.Classes[0], bound.CheckSets[0]
		classFound, setFound := false, false
		for _, existing := range profile.Classes {
			if existing.Name == class.Name {
				if !reflect.DeepEqual(existing, class) {
					return Profile{}, invalid("source path-class binding conflicts with an existing class: " + class.Name)
				}
				classFound = true
			}
		}
		for _, existing := range profile.CheckSets {
			if existing.Name == set.Name {
				if !reflect.DeepEqual(existing, set) {
					return Profile{}, invalid("source validator binding conflicts with an existing check set: " + set.Name)
				}
				setFound = true
			}
		}
		if !setFound {
			profile.CheckSets = append(profile.CheckSets, set)
		}
		if !classFound {
			profile.Classes = append(profile.Classes, class)
		}
		profile, err = canonicalProfile(profile)
		if err != nil {
			return Profile{}, err
		}
	}
	return profile, nil
}
