// Package profile holds opaque references admitted by source-owned policy.
package profile

import (
	"errors"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/prismyard/kukunochi/internal/linepolicy"
	"github.com/prismyard/kukunochi/internal/state"
)

type Reference = linepolicy.Reference

type RetainedJJMember struct {
	Node, ReceiptSHA256, RowMode, Addendum, AddendumSHA256, CustodySHA256 string
}

// Only a source-linked installation adapter can reserve a repository path.
// Portable profiles carry no private installation facts or ambient selector.
var reservedRepository func(string) bool

func IsReservedRepository(root string) bool {
	return reservedRepository != nil && reservedRepository(root)
}

// TrunkReference preserves the existing guard's fixed policy. Effect seams
// receive this opaque value rather than selecting a bookmark themselves.
func TrunkReference() Reference { ref, _ := ProtectedReference("trunk"); return ref }

// ProtectedLines names the primary line and the namespace of scoped lines.
// It contains no authority: callers still need the exact installed profile.
type ProtectedLines = linepolicy.Lines

func DefaultProtectedLines() ProtectedLines { return linepolicy.Default() }

func ProtectedReference(name string) (Reference, error) {
	return linepolicy.ProtectedReference(name)
}

// Bough binds one existing protected bough to separate source and receipt
// stores. Constructing a binding does not create or protect a bookmark.
type Bough struct {
	repository, generationRoot, receiptRoot string
	sourceRoot                              string
	dark                                    bool
	ref                                     Reference
	lines                                   ProtectedLines
	historicalMain                          bool
	id                                      string
}

// DarkBough preserves the explicit synthetic fixture API.
type DarkBough = Bough

var boughReference = regexp.MustCompile(`^bough/[a-z][a-z0-9_-]{0,63}$`)

func BindDarkBough(repository, generationRoot, receiptRoot, bookmark string) (DarkBough, error) {
	p, err := bindBough(repository, generationRoot, receiptRoot, bookmark)
	p.dark = true
	return p, err
}

func bindBough(repository, generationRoot, receiptRoot, bookmark string) (Bough, error) {
	for _, p := range []string{repository, generationRoot, receiptRoot} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" || strings.ContainsAny(p, "\x00\r\n") {
			return DarkBough{}, errors.New("dark bough Profile requires exact absolute roots")
		}
	}
	if !boughReference.MatchString(bookmark) {
		return DarkBough{}, errors.New("dark bough Profile reference is invalid")
	}
	roots := []string{repository, generationRoot, receiptRoot}
	for i, p := range roots {
		for j, other := range roots {
			if i != j {
				if err := state.ValidateRoot(p, []string{other}); err != nil {
					return DarkBough{}, err
				}
			}
		}
	}
	ref, err := ProtectedReference(bookmark)
	if err != nil {
		return Bough{}, err
	}
	return Bough{repository: repository, generationRoot: generationRoot, receiptRoot: receiptRoot, ref: ref,
		lines: DefaultProtectedLines(), historicalMain: true, id: strings.TrimPrefix(bookmark, "bough/")}, nil
}

// BindBough is a source-owned binding constructor; product argv cannot choose
// these roots. Live records are read from sourceRoot before every admission.
func BindBough(repository, generationRoot, receiptRoot, sourceRoot, bookmark string) (Bough, error) {
	p, err := bindBough(repository, generationRoot, receiptRoot, bookmark)
	if err != nil {
		return Bough{}, err
	}
	if err := state.ValidateRoot(sourceRoot, []string{repository, generationRoot, receiptRoot}); err != nil {
		return Bough{}, err
	}
	p.sourceRoot = sourceRoot
	return p, nil
}

// ConfiguredBough relocates all three bough-owned stores together. Its
// generation lease never aliases the canonical trunk generation store.
func ConfiguredBough(repository, boughRoot, id string) (Bough, error) {
	return ConfiguredBoughWithLines(repository, boughRoot, id, DefaultProtectedLines(), true)
}

func ConfiguredBoughWithLines(repository, boughRoot, id string, lines ProtectedLines, historicalMain bool) (Bough, error) {
	ref, err := lines.BoughReference(id)
	if err != nil {
		return Bough{}, err
	}
	if err := lines.ValidateHistoricalMain(historicalMain); err != nil {
		return Bough{}, err
	}
	if err := state.ValidateRoot(boughRoot, []string{repository}); err != nil {
		return Bough{}, err
	}
	root := filepath.Join(boughRoot, id)

	p, err := BindBough(repository, filepath.Join(root, "generation"), filepath.Join(root, "receipts"), filepath.Join(root, "records"), "bough/"+id)
	if err != nil {
		return Bough{}, err
	}
	p.ref, p.lines, p.historicalMain, p.id = ref, lines, historicalMain, id
	return p, nil
}

func (p Bough) Repository() string     { return p.repository }
func (p Bough) GenerationRoot() string { return p.generationRoot }
func (p Bough) ReceiptRoot() string    { return p.receiptRoot }
func (p Bough) SourceRoot() string     { return p.sourceRoot }
func (p Bough) Dark() bool             { return p.dark }
func (p Bough) Reference() Reference   { return p.ref }
func (p Bough) ID() string             { return p.id }
func (p Bough) Lines() ProtectedLines  { return p.lines }
func (p Bough) PrimaryReference() Reference {
	ref, _ := ProtectedReference(p.lines.Primary)
	return ref
}
func (p Bough) HistoricalMain() bool { return p.historicalMain }
func (p Bough) Protected(name string) bool {
	return name == p.lines.Primary || strings.HasPrefix(name, p.lines.BoughPrefix) || p.historicalMain && name == "main"
}
func (p Bough) ProtectedNames() map[string]bool {
	names := map[string]bool{p.lines.Primary: true}
	if p.historicalMain {
		names["main"] = true
	}
	return names
}

func (p Bough) Recheck() error {
	ref, err := p.lines.BoughReference(p.id)
	if err != nil || ref != p.ref {
		return errors.New("bough reference differs from its protected-line policy")
	}
	base, err := bindBough(p.repository, p.generationRoot, p.receiptRoot, "bough/"+p.id)
	if err != nil {
		return err
	}
	if p.dark {
		return nil
	}
	if err := state.ValidateRoot(p.sourceRoot, []string{base.repository, base.generationRoot, base.receiptRoot}); err != nil {
		return err
	}
	return p.lines.ValidateHistoricalMain(p.historicalMain)
}
