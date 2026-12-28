// Package linepolicy validates protected-line names without reading state or granting authority.
package linepolicy

import (
	"errors"
	"regexp"
	"strings"
)

type Reference struct{ value string }

func (r Reference) Value() string { return r.value }

type Lines struct {
	Primary     string `json:"primary"`
	BoughPrefix string `json:"bough_prefix"`
}

func Default() Lines { return Lines{Primary: "trunk", BoughPrefix: "bough/"} }

func ProtectedReference(name string) (Reference, error) {
	if name == "" || len(name) > 128 || strings.Contains(name, "..") || strings.Contains(name, "//") || strings.HasSuffix(name, "/") {
		return Reference{}, errors.New("invalid protected reference")
	}
	for i, c := range name {
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || c != '.' && c != '_' && c != '-' && c != '/') {
			return Reference{}, errors.New("invalid protected reference")
		}
	}
	for _, part := range strings.Split(name, "/") {
		if strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") || strings.HasSuffix(part, ".") {
			return Reference{}, errors.New("invalid protected reference component")
		}
	}
	return Reference{name}, nil
}

func overlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func (lines Lines) Validate() error {
	if _, err := ProtectedReference(lines.Primary); err != nil {
		return err
	}
	if len(lines.BoughPrefix) == 0 || len(lines.BoughPrefix) > 64 || !strings.HasSuffix(lines.BoughPrefix, "/") {
		return errors.New("invalid protected bough namespace")
	}
	if _, err := ProtectedReference(lines.BoughPrefix + "a"); err != nil {
		return err
	}
	if overlap(lines.Primary, strings.TrimSuffix(lines.BoughPrefix, "/")) {
		return errors.New("primary line overlaps the protected bough namespace")
	}
	return nil
}

func (lines Lines) ValidateHistoricalMain(historical bool) error {
	if err := lines.Validate(); err != nil {
		return err
	}
	if historical && (overlap(lines.Primary, "main") || overlap(strings.TrimSuffix(lines.BoughPrefix, "/"), "main")) {
		return errors.New("historical main overlaps a writable protected line")
	}
	return nil
}

var boughID = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

func (lines Lines) BoughReference(id string) (Reference, error) {
	if err := lines.Validate(); err != nil {
		return Reference{}, err
	}
	if !boughID.MatchString(id) {
		return Reference{}, errors.New("invalid bough identity")
	}
	return ProtectedReference(lines.BoughPrefix + id)
}
