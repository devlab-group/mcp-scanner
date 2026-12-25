package osv

import "sort"

// depGraph is the resolved dependency graph of a JavaScript lockfile: nodes are the lockfile's own
// entry ids, edges are the dependencies each entry records. It is how pnpm and yarn lockfiles,
// which carry no per-entry dev flag, tell a development-only dependency from an installed one.
type depGraph struct {
	edges map[string][]string
	coord map[string]Coordinate // node -> the registry release it installs; absent for a non-registry node
}

func newDepGraph() *depGraph {
	return &depGraph{edges: map[string][]string{}, coord: map[string]Coordinate{}}
}

// reach returns every node reachable from roots, roots included, that the graph knows
func (g *depGraph) reach(roots []string) map[string]bool {
	seen := map[string]bool{}
	stack := append([]string(nil), roots...)
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[n] {
			continue
		}
		if _, known := g.edges[n]; !known {
			if _, known = g.coord[n]; !known {
				continue
			}
		}
		seen[n] = true
		stack = append(stack, g.edges[n]...)
	}
	return seen
}

// split classifies the coordinates reachable from prodRoots and devRoots. A coordinate is
// development-only when a dev root reaches it and no production root does; one production path
// anywhere installs it. coords lists every coordinate either set reaches.
func (g *depGraph) split(prodRoots, devRoots []string) (coords []Coordinate, devOnly map[Coordinate]bool) {
	prod, dev := g.reach(prodRoots), g.reach(devRoots)
	inProd := map[Coordinate]bool{}
	for n := range prod {
		if c, ok := g.coord[n]; ok {
			inProd[c] = true
		}
	}
	all := map[Coordinate]bool{}
	devOnly = map[Coordinate]bool{}
	for n := range prod {
		if c, ok := g.coord[n]; ok {
			all[c] = true
		}
	}
	for n := range dev {
		if c, ok := g.coord[n]; ok {
			all[c] = true
			if !inProd[c] {
				devOnly[c] = true
			}
		}
	}
	coords = make([]Coordinate, 0, len(all))
	for c := range all {
		coords = append(coords, c)
	}
	sortCoords(coords)
	return coords, devOnly
}

func sortCoords(cs []Coordinate) {
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].Name != cs[j].Name {
			return cs[i].Name < cs[j].Name
		}
		return cs[i].Version < cs[j].Version
	})
}

// isPlainVersion reports whether v names a registry release (1.2.3, 1.2.3-rc.1) rather than a
// URL, a path or a git reference
func isPlainVersion(v string) bool {
	if v == "" || v[0] < '0' || v[0] > '9' {
		return false
	}
	for _, r := range v {
		if r == ':' || r == '/' || r == '#' || r == ' ' {
			return false
		}
	}
	return true
}

// splitPackageKey splits "name@rest" or "@scope/name@rest" at the '@' that ends the package name.
// A name never contains '@' after its scope prefix, so a later '@' (git+ssh://git@host) stays in rest.
func splitPackageKey(k string) (name, rest string, ok bool) {
	start := 0
	if len(k) > 0 && k[0] == '@' {
		start = 1
	}
	for i := start; i < len(k); i++ {
		if k[i] == '@' {
			if i == 0 {
				return "", "", false
			}
			return k[:i], k[i+1:], true
		}
	}
	return "", "", false
}
