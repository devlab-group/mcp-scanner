package osv

import (
	"errors"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// ErrNotWorkspaceMember is returned when a workspace lockfile is asked for one project's
// dependencies and does not list that project
var ErrNotWorkspaceMember = errors.New("the lockfile does not list this directory as a workspace project")

// pnpmRef is one resolved dependency: a plain string in lockfile 5.x, {specifier, version} in 6.x and 9.x
type pnpmRef string

func (r *pnpmRef) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		*r = pnpmRef(n.Value)
		return nil
	case yaml.MappingNode:
		var m struct {
			Version string `yaml:"version"`
		}
		if err := n.Decode(&m); err != nil {
			return err
		}
		*r = pnpmRef(m.Version)
		return nil
	}
	return fmt.Errorf("line %d: unexpected dependency entry", n.Line)
}

type pnpmImporter struct {
	Dependencies         map[string]pnpmRef `yaml:"dependencies"`
	DevDependencies      map[string]pnpmRef `yaml:"devDependencies"`
	OptionalDependencies map[string]pnpmRef `yaml:"optionalDependencies"`
}

type pnpmEntry struct {
	Name                 string            `yaml:"name"`
	Version              string            `yaml:"version"`
	Resolution           map[string]any    `yaml:"resolution"`
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
}

type pnpmDoc struct {
	LockfileVersion any                     `yaml:"lockfileVersion"`
	Importers       map[string]pnpmImporter `yaml:"importers"`
	// a lockfile of a single project (no workspace) keeps the importer fields at the top level
	pnpmImporter `yaml:",inline"`
	Packages     map[string]pnpmEntry `yaml:"packages"`
	Snapshots    map[string]pnpmEntry `yaml:"snapshots"`
}

// pnpmLock is a parsed pnpm-lock.yaml with the format differences between lockfile 5.x
// (/name/1.0.0_peer), 6.x (/name@1.0.0(peer)) and 9.x (name@1.0.0, peers in snapshots) resolved
type pnpmLock struct {
	major     int
	importers map[string]pnpmImporter
	graph     *depGraph
	notes     []string
}

func pnpmMajor(v any) (int, error) {
	s := strings.TrimSpace(fmt.Sprint(v))
	if s == "" || s == "<nil>" {
		return 0, errors.New("no lockfileVersion")
	}
	if i := strings.IndexByte(s, '.'); i >= 0 {
		s = s[:i]
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("unrecognized lockfileVersion %q", fmt.Sprint(v))
	}
	return n, nil
}

func parsePnpm(data []byte) (*pnpmLock, error) {
	var doc pnpmDoc
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	major, err := pnpmMajor(doc.LockfileVersion)
	if err != nil {
		return nil, err
	}
	if major < 5 || major > 9 {
		return nil, fmt.Errorf("pnpm lockfileVersion %d is not a format this parser reads", major)
	}
	l := &pnpmLock{major: major, importers: doc.Importers, graph: newDepGraph()}
	if len(l.importers) == 0 {
		l.importers = map[string]pnpmImporter{".": doc.pnpmImporter}
	}

	// In 9.x packages holds what was downloaded (no peers in the key) and snapshots holds the
	// installed instances (peers in the key) with their dependencies. Before 9.x one map has both.
	entries := doc.Packages
	if major >= 9 {
		entries = doc.Snapshots
	}
	noted := map[string]bool{}
	for key, e := range entries {
		meta := e
		if major >= 9 {
			meta = doc.Packages[pnpmStripPeers(key)]
		}
		var deps []string
		for name, ref := range e.Dependencies {
			deps = append(deps, l.nodeID(name, pnpmRef(ref)))
		}
		for name, ref := range e.OptionalDependencies {
			deps = append(deps, l.nodeID(name, pnpmRef(ref)))
		}
		l.graph.edges[key] = deps

		name, version, ok := l.nameVersion(key, meta)
		if !ok {
			continue
		}
		if src := pnpmNonRegistry(version, meta.Resolution); src != "" {
			if !noted[name+"@"+version] {
				noted[name+"@"+version] = true
				l.notes = append(l.notes, fmt.Sprintf(
					"pnpm-lock.yaml entry %q resolves from %s, so an OSV verdict on the registry release of %s says nothing about the bytes installed", key, src, name))
			}
			continue
		}
		l.graph.coord[key] = Coordinate{Ecosystem: "npm", Name: name, Version: version}
	}
	sort.Strings(l.notes)
	return l, nil
}

// pnpmStripPeers drops the peer suffix of a 9.x snapshot key: "a@1.0.0(b@2.0.0)" -> "a@1.0.0"
func pnpmStripPeers(key string) string {
	if i := strings.IndexByte(key, '('); i > 0 {
		return key[:i]
	}
	return key
}

// nameVersion reads the package name and version of one entry from its key, or from the
// name/version fields pnpm writes for an entry whose key is not name and version (a git or
// tarball dependency in 5.x and 6.x)
func (l *pnpmLock) nameVersion(key string, e pnpmEntry) (name, version string, ok bool) {
	if e.Name != "" && e.Version != "" && !strings.HasPrefix(key, "/") && l.major < 9 {
		return e.Name, e.Version, true
	}
	k := pnpmStripPeers(strings.TrimPrefix(key, "/"))
	if l.major == 5 {
		i := strings.LastIndexByte(k, '/')
		if i <= 0 {
			return "", "", false
		}
		name, version = k[:i], k[i+1:]
		if j := strings.IndexByte(version, '_'); j >= 0 {
			version = version[:j]
		}
		return name, version, name != "" && version != ""
	}
	name, version, ok = splitPackageKey(k)
	return name, version, ok && version != ""
}

// nodeID turns a dependency reference into the id of the entry it resolves to. A plain version
// is completed with the name; an alias or a non-registry reference is already an entry key.
func (l *pnpmLock) nodeID(name string, ref pnpmRef) string {
	r := string(ref)
	if strings.HasPrefix(r, "link:") {
		return "link:" + strings.TrimPrefix(r, "link:")
	}
	if r != "" && r[0] >= '0' && r[0] <= '9' {
		switch l.major {
		case 5:
			return "/" + name + "/" + r
		case 6, 7, 8:
			return "/" + name + "@" + r
		default:
			return name + "@" + r
		}
	}
	if l.major >= 9 {
		if _, _, ok := splitPackageKey(r); ok && !strings.Contains(r, "://") {
			return r // an alias: "npm-name@1.0.0"
		}
		return name + "@" + r
	}
	return r // 5.x/6.x: an alias "/other@1.0.0" or a non-registry key "github.com/a/b/sha"
}

// pnpmNonRegistry names the source of an entry that did not come from the npm registry
func pnpmNonRegistry(version string, res map[string]any) string {
	if t, _ := res["type"].(string); t == "git" {
		return "a git reference"
	}
	if d, _ := res["directory"].(string); d != "" {
		return "a local path"
	}
	if t, _ := res["tarball"].(string); t != "" {
		if strings.HasPrefix(t, "file:") {
			return "a local path"
		}
		if strings.Contains(t, "codeload.github.com") || strings.Contains(t, "gitlab.com") || strings.Contains(t, "bitbucket.org") {
			return "a git reference"
		}
	}
	if !isPlainVersion(version) {
		switch {
		case strings.HasPrefix(version, "file:"), strings.HasPrefix(version, "link:"):
			return "a local path"
		case strings.Contains(version, "git"), strings.Contains(version, "github"):
			return "a git reference"
		}
		return "a non-registry source"
	}
	return ""
}

// roots returns the entry ids one importer depends on directly, following workspace links
// (link:../other) into the linked project's own production dependencies
func (l *pnpmLock) roots(importer string) (prod, dev []string) {
	seen := map[string]bool{}
	var walk func(imp string, includeDev bool)
	walk = func(imp string, includeDev bool) {
		if seen[imp] {
			return
		}
		seen[imp] = true
		in := l.importers[imp]
		add := func(m map[string]pnpmRef, out *[]string) {
			for name, ref := range m {
				id := l.nodeID(name, ref)
				if target, ok := strings.CutPrefix(id, "link:"); ok {
					// a link is resolved from the importer's own directory; its production
					// dependencies install with this project, in the same role
					linked := path.Clean(path.Join(imp, target))
					if _, known := l.importers[linked]; known {
						walk(linked, false)
					}
					continue
				}
				*out = append(*out, id)
			}
		}
		add(in.Dependencies, &prod)
		add(in.OptionalDependencies, &prod)
		if includeDev {
			add(in.DevDependencies, &dev)
		}
	}
	walk(importer, true)
	return prod, dev
}

// ParsePnpmLock reads a pnpm-lock.yaml (lockfile 5.x, 6.x and 9.x). With importer "" it returns
// every entry the lockfile resolves; with a workspace project path ("packages/server") it returns
// only what that project installs, and ErrNotWorkspaceMember when the lockfile does not list it.
// devOnly holds the coordinates that only devDependencies pull in.
func ParsePnpmLock(data []byte, importer string) (coords []Coordinate, devOnly map[Coordinate]bool, notes []string, err error) {
	l, err := parsePnpm(data)
	if err != nil {
		return nil, nil, nil, err
	}
	if importer != "" {
		if _, ok := l.importers[importer]; !ok {
			return nil, nil, nil, ErrNotWorkspaceMember
		}
		prod, dev := l.roots(importer)
		coords, devOnly = l.graph.split(prod, dev)
		return coords, devOnly, l.notes, nil
	}

	var prod, dev []string
	for imp := range l.importers {
		p, d := l.roots(imp)
		prod, dev = append(prod, p...), append(dev, d...)
	}
	reached, devSplit := l.graph.split(prod, dev)
	// An entry no project reaches is still in the lockfile and installed by something the
	// graph did not show: it is reported, and never as development-only
	seen := map[Coordinate]bool{}
	for _, c := range reached {
		seen[c] = true
	}
	coords = reached
	reachedNodes := l.graph.reach(append(append([]string(nil), prod...), dev...))
	for n, c := range l.graph.coord {
		if reachedNodes[n] {
			continue
		}
		delete(devSplit, c)
		if !seen[c] {
			seen[c] = true
			coords = append(coords, c)
		}
	}
	sortCoords(coords)
	return coords, devSplit, l.notes, nil
}

// PnpmImporters lists the workspace projects a pnpm-lock.yaml records
func PnpmImporters(data []byte) ([]string, error) {
	l, err := parsePnpm(data)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(l.importers))
	for k := range l.importers {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}
