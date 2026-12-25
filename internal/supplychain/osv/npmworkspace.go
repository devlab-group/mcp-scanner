package osv

import (
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"
)

type npmLockEntry struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Resolved             string            `json:"resolved"`
	Link                 bool              `json:"link"`
	Dependencies         map[string]string `json:"dependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
}

// npmResolve finds the install path a dependency of the package at from resolves to, the way
// Node looks for it: from's own node_modules first, then each enclosing node_modules up to the root
func npmResolve(pkgs map[string]npmLockEntry, from, name string) (string, bool) {
	dir := from
	for {
		cand := "node_modules/" + name
		if dir != "" {
			cand = dir + "/node_modules/" + name
		}
		if _, ok := pkgs[cand]; ok {
			return cand, true
		}
		if dir == "" {
			return "", false
		}
		if i := strings.LastIndex(dir, "/node_modules/"); i >= 0 {
			dir = dir[:i]
		} else if strings.HasPrefix(dir, "node_modules/") {
			dir = ""
		} else if d := path.Dir(dir); d != "." {
			dir = d
		} else {
			dir = ""
		}
	}
}

// ParsePackageLockMember reads an npm package-lock.json (lockfile 2 or 3) of a workspace and
// returns only what the project at member installs, following each dependency the way Node
// resolves it. It returns ErrNotWorkspaceMember when the lockfile has no entry for member.
func ParsePackageLockMember(data []byte, member string) (coords []Coordinate, devOnly map[Coordinate]bool, notes []string, err error) {
	var doc struct {
		Packages map[string]npmLockEntry `json:"packages"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, nil, err
	}
	if _, ok := doc.Packages[member]; !ok || member == "" {
		return nil, nil, nil, ErrNotWorkspaceMember
	}
	g := newDepGraph()
	noted := map[string]bool{}
	var walk func(loc string)
	visited := map[string]bool{}
	walk = func(loc string) {
		if visited[loc] {
			return
		}
		visited[loc] = true
		e := doc.Packages[loc]
		var edges []string
		if e.Link {
			// node_modules/x -> packages/x: the linked project is what is installed
			target := path.Clean(e.Resolved)
			if _, ok := doc.Packages[target]; ok {
				edges = append(edges, target)
				walk(target)
			}
			g.edges[loc] = edges
			return
		}
		for _, m := range []map[string]string{e.Dependencies, e.OptionalDependencies, e.PeerDependencies} {
			for n := range m {
				if to, ok := npmResolve(doc.Packages, loc, n); ok {
					edges = append(edges, to)
					walk(to)
				}
			}
		}
		g.edges[loc] = edges
		if loc == member || e.Version == "" || !strings.Contains(loc, "node_modules/") {
			return // a workspace project itself, not a package from the registry
		}
		name := e.Name
		if name == "" {
			name = packageNameFromPath(loc)
		}
		if src := nonRegistrySource(e.Resolved); src != "" {
			if !noted[loc] {
				noted[loc] = true
				notes = append(notes, fmt.Sprintf(
					"package-lock.json entry %q resolves from %s, so an OSV verdict on the registry release of %s@%s says nothing about the bytes installed", loc, src, name, e.Version))
			}
			return
		}
		g.coord[loc] = Coordinate{Ecosystem: "npm", Name: name, Version: e.Version}
	}

	m := doc.Packages[member]
	var prod, dev []string
	for _, deps := range []map[string]string{m.Dependencies, m.OptionalDependencies, m.PeerDependencies} {
		for n := range deps {
			if to, ok := npmResolve(doc.Packages, member, n); ok {
				prod = append(prod, to)
				walk(to)
			}
		}
	}
	for n := range m.DevDependencies {
		if to, ok := npmResolve(doc.Packages, member, n); ok {
			dev = append(dev, to)
			walk(to)
		}
	}
	coords, devOnly = g.split(prod, dev)
	sort.Strings(notes)
	return coords, devOnly, notes, nil
}
