package jj

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/prismyard/kukunochi/internal/state"
	"reflect"
	"sort"
)

// ScopeProof is retained local observation evidence, not authority or an ABA
// proof from equal endpoints. Every intervening operation view is included.
type ScopeProof struct {
	Schema     string           `json:"schema"`
	Base       string           `json:"base"`
	Head       string           `json:"head"`
	ViewSHA256 string           `json:"view_sha256"`
	Boundary   []string         `json:"boundary"`
	Views      []ScopeProofView `json:"views"`
}

type ScopeProofView struct {
	Operation  string   `json:"operation"`
	Parents    []string `json:"parents"`
	ViewSHA256 string   `json:"view_sha256"`
}

func (s *LandingScope) BoundaryDigest() (string, error) {
	if s == nil || len(s.ancestors) == 0 || len(s.ancestors) > 1024 {
		return "", ErrScopeEvidence
	}
	ids := make([]string, 0, len(s.ancestors))
	for id := range s.ancestors {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	raw, err := json.Marshal(ids)
	if err != nil {
		return "", err
	}
	return scopeDigest(raw), nil
}

// ValidateAnchoredScopeProof binds the declared graph boundary to the one
// captured before intent publication. A branch cannot disappear by being
// reclassified as an old ancestor in a rewritten proof.
func ValidateAnchoredScopeProof(raw []byte, base, head, projection, boundary string) error {
	if !scopeHex(projection, 64) || !scopeHex(boundary, 64) {
		return ErrScopeEvidence
	}
	if err := ValidateScopeProof(raw, base, head); err != nil {
		return err
	}
	var p ScopeProof
	if err := state.Decode(raw, &p); err != nil {
		return err
	}
	ids, err := json.Marshal(p.Boundary)
	if err != nil || p.ViewSHA256 != projection || scopeDigest(ids) != boundary {
		return ErrScopeEvidence
	}
	return nil
}

func (r Reader) LandingScopeProof(ctx context.Context, s *LandingScope) (ScopeProof, error) {
	op, err := r.RecheckLandingScope(ctx, s)
	if err != nil {
		return ScopeProof{}, err
	}
	graph, err := scopeHistory(ctx, r, s.root, op)
	if err != nil {
		return ScopeProof{}, err
	}
	raw, err := json.Marshal(s.view)
	if err != nil {
		return ScopeProof{}, err
	}
	proof := ScopeProof{Schema: "bifrost.governed-ref-scope.v1", Base: s.operation, Head: op, ViewSHA256: scopeDigest(raw), Boundary: []string{}, Views: []ScopeProofView{}}
	for id := range s.ancestors {
		proof.Boundary = append(proof.Boundary, id)
	}
	sort.Strings(proof.Boundary)
	seen := map[string]bool{}
	var visit func(string) error
	visit = func(id string) error {
		if seen[id] || s.ancestors[id] && id != s.operation {
			return nil
		}
		seen[id] = true
		row, ok := graph[id]
		if !ok {
			return ErrScopeEvidence
		}
		view, err := s.readView(ctx, r, id, nil)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(view, s.view) {
			return ErrGovernedRefMoved
		}
		proof.Views = append(proof.Views, ScopeProofView{id, append([]string{}, row.Parents...), proof.ViewSHA256})
		if id == s.operation {
			return nil
		}
		for _, parent := range row.Parents {
			if err := visit(parent); err != nil {
				return err
			}
		}
		return nil
	}
	if err := visit(op); err != nil {
		return ScopeProof{}, err
	}
	sort.Slice(proof.Views, func(i, j int) bool { return proof.Views[i].Operation < proof.Views[j].Operation })
	encoded, err := json.Marshal(proof)
	if err != nil {
		return ScopeProof{}, err
	}
	boundary, err := s.BoundaryDigest()
	if err != nil {
		return ScopeProof{}, err
	}
	if err := ValidateAnchoredScopeProof(encoded, s.operation, op, proof.ViewSHA256, boundary); err != nil {
		return ScopeProof{}, err
	}
	return proof, nil
}

// ValidateScopeProof checks internal graph consistency against its declared
// boundary. A consumer must use ValidateAnchoredScopeProof with independently
// captured baseline digests before accepting it as complete retained evidence.
func ValidateScopeProof(raw []byte, base, head string) error {
	if len(raw) == 0 || len(raw) > 1<<20 {
		return ErrScopeEvidence
	}
	var p ScopeProof
	if err := state.Decode(raw, &p); err != nil {
		return err
	}
	if p.Schema != "bifrost.governed-ref-scope.v1" || p.Base != base || p.Head != head || !scopeHex(base, 128) || !scopeHex(head, 128) || !scopeHex(p.ViewSHA256, 64) || len(p.Views) == 0 || len(p.Views) > 1024 || len(p.Boundary) > 1024 {
		return ErrScopeEvidence
	}
	boundary := map[string]bool{}
	for i, id := range p.Boundary {
		if !scopeHex(id, 128) || i > 0 && p.Boundary[i-1] >= id {
			return ErrScopeEvidence
		}
		boundary[id] = true
	}
	if !boundary[base] {
		return ErrScopeEvidence
	}
	views := map[string]ScopeProofView{}
	for i, v := range p.Views {
		if !scopeHex(v.Operation, 128) || v.ViewSHA256 != p.ViewSHA256 || v.Parents == nil || i > 0 && p.Views[i-1].Operation >= v.Operation || !scopeIDs(v.Parents, 128) {
			return ErrScopeEvidence
		}
		views[v.Operation] = v
	}
	if _, ok := views[base]; !ok {
		return ErrScopeEvidence
	}
	state := map[string]uint8{}
	reachedBase := false
	var visit func(string) error
	visit = func(id string) error {
		if id == base {
			reachedBase = true
		}
		v, ok := views[id]
		if !ok {
			if boundary[id] {
				return nil
			}
			return ErrScopeEvidence
		}
		if state[id] == 1 {
			return errors.New("governed scope cycle")
		}
		if state[id] == 2 {
			return nil
		}
		state[id] = 1
		if id != base {
			for _, parent := range v.Parents {
				if err := visit(parent); err != nil {
					return err
				}
			}
		}
		state[id] = 2
		return nil
	}
	if err := visit(head); err != nil || !reachedBase || len(state) != len(views) {
		return ErrScopeEvidence
	}
	return nil
}
