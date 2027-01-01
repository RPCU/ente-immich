package store

import (
	"slices"
	"strings"
)

// Perm is one thing an API key may do besides seeing (always allowed).
type Perm string

// The permissions a key can be given.
const (
	// Upload adds photos.
	Upload Perm = "upload"
	// Change favourites, archives, edits dates, places and descriptions,
	// and makes, renames, deletes (keeping photos) and fills albums.
	Change Perm = "change"
	// Trash moves photos to Ente's trash.
	Trash Perm = "trash"
)

// AllPerms lists every permission, in the page's order.
var AllPerms = []Perm{Upload, Change, Trash}

// Perms is a set of permissions ("see only" when empty).
type Perms map[Perm]bool

// NewPerms makes a set of the known permissions among ps.
func NewPerms(ps ...Perm) Perms {
	out := Perms{}
	for _, p := range ps {
		if slices.Contains(AllPerms, p) {
			out[p] = true
		}
	}
	return out
}

// ParsePerms reads String's form; unknown names are dropped.
func ParsePerms(s string) Perms {
	var ps []Perm
	for _, p := range strings.Split(s, ",") {
		ps = append(ps, Perm(p))
	}
	return NewPerms(ps...)
}

// String is the canonical form: sorted names joined by commas ("" = see
// only). It is what the secrets' associated data binds.
func (p Perms) String() string {
	var names []string
	for _, q := range AllPerms {
		if p[q] {
			names = append(names, string(q))
		}
	}
	slices.Sort(names)
	return strings.Join(names, ",")
}

// Has says the set allows q; "" (seeing) is always allowed.
func (p Perms) Has(q Perm) bool { return q == "" || p[q] }

// And is the intersection: what both allow.
func (p Perms) And(o Perms) Perms {
	out := Perms{}
	for q := range p {
		if o[q] {
			out[q] = true
		}
	}
	return out
}

// Within says every permission of p is in o.
func (p Perms) Within(o Perms) bool {
	for q := range p {
		if !o[q] {
			return false
		}
	}
	return true
}
