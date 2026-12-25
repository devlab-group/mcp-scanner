package osv

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// yarnEntry is one resolved package of a yarn.lock, in either format: the classic text format of
// yarn 1 ("# yarn lockfile v1") or the YAML of yarn 2 and later ("__metadata:")
type yarnEntry struct {
	descriptors []string // the "name@range" specs this entry satisfies
	name        string
	version     string
	resolution  string // berry: "name@npm:1.2.3", "name@workspace:packages/x"; classic: the resolved URL
	deps        map[string]string
}

type yarnLock struct {
	berry   bool
	entries []yarnEntry
	byDesc  map[string]int // descriptor -> entry index
}

// ManifestReader returns a package.json by its path relative to the lockfile's directory, and
// false when it is absent or cannot be read
type ManifestReader func(rel string) ([]byte, bool)

func parseYarn(data []byte) (*yarnLock, error) {
	if bytes.Contains(data[:min(len(data), 4096)], []byte("__metadata:")) {
		return parseYarnBerry(data)
	}
	return parseYarnClassic(data)
}

func parseYarnBerry(data []byte) (*yarnLock, error) {
	var doc map[string]struct {
		Version              string            `yaml:"version"`
		Resolution           string            `yaml:"resolution"`
		Dependencies         map[string]string `yaml:"dependencies"`
		OptionalDependencies map[string]string `yaml:"optionalDependencies"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	l := &yarnLock{berry: true, byDesc: map[string]int{}}
	keys := make([]string, 0, len(doc))
	for k := range doc {
		if k != "__metadata" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := doc[k]
		name, _, ok := splitPackageKey(v.Resolution)
		if !ok {
			continue
		}
		deps := map[string]string{}
		for n, r := range v.Dependencies {
			deps[n] = r
		}
		for n, r := range v.OptionalDependencies {
			deps[n] = r
		}
		e := yarnEntry{name: name, version: v.Version, resolution: v.Resolution, deps: deps}
		for _, d := range strings.Split(k, ",") {
			if d = strings.TrimSpace(d); d != "" {
				e.descriptors = append(e.descriptors, d)
				l.byDesc[d] = len(l.entries)
			}
		}
		l.entries = append(l.entries, e)
	}
	return l, nil
}

func parseYarnClassic(data []byte) (*yarnLock, error) {
	l := &yarnLock{byDesc: map[string]int{}}
	sc := lineScanner(data)
	cur := -1
	section := ""
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		switch {
		case indent == 0:
			if !strings.HasSuffix(trimmed, ":") {
				return nil, fmt.Errorf("yarn.lock: unexpected line %q", trimmed)
			}
			e := yarnEntry{deps: map[string]string{}}
			for _, d := range strings.Split(strings.TrimSuffix(trimmed, ":"), ",") {
				d = strings.Trim(strings.TrimSpace(d), `"`)
				if d == "" {
					continue
				}
				e.descriptors = append(e.descriptors, d)
				l.byDesc[d] = len(l.entries)
			}
			if len(e.descriptors) == 0 {
				return nil, fmt.Errorf("yarn.lock: entry without a descriptor: %q", trimmed)
			}
			if n, _, ok := splitPackageKey(e.descriptors[0]); ok {
				e.name = n
			}
			l.entries = append(l.entries, e)
			cur = len(l.entries) - 1
			section = ""
		case cur < 0:
			return nil, fmt.Errorf("yarn.lock: field before the first entry: %q", trimmed)
		case indent == 2:
			key, val := splitYarnField(trimmed)
			section = ""
			switch key {
			case "version":
				l.entries[cur].version = val
			case "resolved":
				l.entries[cur].resolution = val
			case "dependencies", "optionalDependencies":
				section = key
			}
		default:
			if section != "" {
				name, rng := splitYarnField(trimmed)
				l.entries[cur].deps[name] = rng
			}
		}
	}
	if err := scanErr(sc, "yarn.lock"); err != nil {
		return nil, err
	}
	// an alias ("string-width-cjs@npm:string-width@^4.2.0") installs the package it names
	for i := range l.entries {
		e := &l.entries[i]
		for _, d := range e.descriptors {
			if _, rng, ok := splitPackageKey(d); ok && strings.HasPrefix(rng, "npm:") {
				if real, _, ok := splitPackageKey(strings.TrimPrefix(rng, "npm:")); ok {
					e.name = real
				}
			}
		}
	}
	return l, nil
}

// splitYarnField splits a classic yarn.lock field line: `version "1.2.3"`, `"@a/b" "^1.0.0"`, `dependencies:`
func splitYarnField(s string) (key, val string) {
	s = strings.TrimSuffix(s, ":")
	if strings.HasPrefix(s, `"`) {
		if end := strings.Index(s[1:], `"`); end >= 0 {
			key = s[1 : end+1]
			val = strings.TrimSpace(s[end+2:])
			return key, strings.Trim(val, `"`)
		}
	}
	key, val, _ = strings.Cut(s, " ")
	return key, strings.Trim(strings.TrimSpace(val), `"`)
}

// descriptor builds the lookup key of a dependency as the lockfile writes it
func (l *yarnLock) descriptor(name, rng string) string {
	if l.berry && !strings.Contains(rng, ":") {
		rng = "npm:" + rng
	}
	return name + "@" + rng
}

// lookup finds the entry a dependency resolves to, applying the root manifest's resolutions the
// way yarn 2+ does before it writes the descriptor; the descriptor as declared is the fallback
func (l *yarnLock) lookup(resolutions map[string]string, parent, name, rng string) (int, bool) {
	if l.berry && len(resolutions) > 0 {
		for _, key := range []string{parent + "/" + name, "**/" + name, name} {
			if parent == "" && key != name {
				continue
			}
			if v, ok := resolutions[key]; ok {
				if j, ok := l.byDesc[l.descriptor(name, v)]; ok {
					return j, true
				}
			}
		}
	}
	j, ok := l.byDesc[l.descriptor(name, rng)]
	return j, ok
}

// source names a non-registry source of an entry, "" for a registry release, and "workspace"
// for a project of the workspace itself
func (e yarnEntry) source(berry bool) string {
	if berry {
		_, ref, _ := splitPackageKey(e.resolution)
		if inner, ok := strings.CutPrefix(ref, "virtual:"); ok {
			// a peer-dependency instance of another entry: virtual:<hash>#npm:1.2.3
			if _, after, found := strings.Cut(inner, "#"); found {
				ref = after
			}
		}
		switch {
		case strings.HasPrefix(ref, "npm:"):
			return ""
		case strings.HasPrefix(ref, "patch:"):
			// a patched registry release: patch:name@npm%3A1.2.3#... still installs that release
			if strings.Contains(ref, "@npm%3A") {
				return ""
			}
			return "a patched non-registry source"
		case strings.HasPrefix(ref, "workspace:"):
			return "workspace"
		case strings.HasPrefix(ref, "link:"), strings.HasPrefix(ref, "portal:"):
			return "workspace" // a local directory linked in, like a workspace project
		case strings.HasPrefix(ref, "file:"):
			return "a local path"
		}
		if strings.Contains(ref, "git") || strings.Contains(ref, "#commit=") {
			return "a git reference"
		}
		return "a non-registry source"
	}
	if src := nonRegistrySource(e.resolution); src != "" {
		return src
	}
	if strings.Contains(e.resolution, "codeload.github.com") {
		return "a git reference"
	}
	for _, d := range e.descriptors {
		_, rng, _ := splitPackageKey(d)
		switch {
		case strings.HasPrefix(rng, "file:"), strings.HasPrefix(rng, "link:"):
			return "a local path"
		case strings.HasPrefix(rng, "git"), strings.HasPrefix(rng, "github:"), strings.Contains(rng, "github.com/"):
			return "a git reference"
		}
	}
	return ""
}

type yarnManifest struct {
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	Workspaces           json.RawMessage   `json:"workspaces"`
	// Resolutions overrides ranges anywhere in the tree ("minimatch": "^11.0.9") or under one
	// parent ("nx/undici": "^7.30.1"); yarn 2+ writes the overridden range into the lockfile
	Resolutions map[string]string `json:"resolutions"`
}

func (m yarnManifest) workspacePatterns() []string {
	if len(m.Workspaces) == 0 {
		return nil
	}
	var list []string
	if json.Unmarshal(m.Workspaces, &list) == nil {
		return list
	}
	var obj struct {
		Packages []string `json:"packages"`
	}
	if json.Unmarshal(m.Workspaces, &obj) == nil {
		return obj.Packages
	}
	return nil
}

func readYarnManifest(read ManifestReader, rel string) (yarnManifest, bool) {
	if read == nil {
		return yarnManifest{}, false
	}
	data, ok := read(rel)
	if !ok {
		return yarnManifest{}, false
	}
	var m yarnManifest
	if json.Unmarshal(data, &m) != nil {
		return yarnManifest{}, false
	}
	return m, true
}

// matchesWorkspace reports whether a project directory matches one of the root manifest's
// "workspaces" patterns ("packages/*", "apps/web")
func matchesWorkspace(patterns []string, dir string) bool {
	for _, p := range patterns {
		p = strings.TrimSuffix(strings.TrimPrefix(p, "./"), "/")
		if ok, _ := path.Match(p, dir); ok {
			return true
		}
		if strings.HasSuffix(p, "/**") {
			if prefix := strings.TrimSuffix(p, "/**"); strings.HasPrefix(dir, prefix+"/") {
				return true
			}
		}
	}
	return false
}

// project is one package.json the roots come from: the root project, a workspace project
type yarnProject struct {
	dir      string
	manifest yarnManifest
	known    bool
	entry    int // berry: the workspace entry, -1 otherwise
}

// ParseYarnLock reads a yarn.lock of yarn 1 or yarn 2+. read gives access to the package.json
// files beside it, which say which dependencies are devDependencies: the lockfile itself does not.
// With member "" it returns every entry; with a workspace project path it returns only what that
// project installs, and ErrNotWorkspaceMember when the workspace does not include it. When a
// project the lockfile serves cannot be read, nothing is marked development-only.
func ParseYarnLock(data []byte, read ManifestReader, member string) (coords []Coordinate, devOnly map[Coordinate]bool, notes []string, err error) {
	l, err := parseYarn(data)
	if err != nil {
		return nil, nil, nil, err
	}
	root, rootKnown := readYarnManifest(read, "package.json")
	// A yarn 2+ workspace entry lists the project's devDependencies with the rest. Reached from
	// another project, a workspace project installs only its production dependencies.
	workspaceDev := map[int]map[string]bool{}
	if l.berry {
		for i, e := range l.entries {
			_, ref, _ := splitPackageKey(e.resolution)
			dir, ok := strings.CutPrefix(ref, "workspace:")
			if !ok {
				continue
			}
			if m, known := readYarnManifest(read, path.Join(path.Clean(dir), "package.json")); known {
				dev := map[string]bool{}
				for n := range m.DevDependencies {
					_, inProd := m.Dependencies[n]
					_, inOpt := m.OptionalDependencies[n]
					_, inPeer := m.PeerDependencies[n]
					if !inProd && !inOpt && !inPeer {
						dev[n] = true
					}
				}
				workspaceDev[i] = dev
			}
		}
	}
	g := newDepGraph()
	noted := map[string]bool{}
	for i, e := range l.entries {
		id := fmt.Sprint(i)
		var edges []string
		for n, r := range e.deps {
			if workspaceDev[i][n] {
				continue
			}
			if j, ok := l.lookup(root.Resolutions, e.name, n, r); ok {
				edges = append(edges, fmt.Sprint(j))
			}
		}
		g.edges[id] = edges
		switch src := e.source(l.berry); src {
		case "":
			if e.name != "" && e.version != "" {
				g.coord[id] = Coordinate{Ecosystem: "npm", Name: e.name, Version: e.version}
			}
		case "workspace":
		default:
			if !noted[e.name+"@"+e.version] {
				noted[e.name+"@"+e.version] = true
				notes = append(notes, fmt.Sprintf(
					"yarn.lock entry %q resolves from %s, so an OSV verdict on the registry release of %s says nothing about the bytes installed", e.descriptors[0], src, e.name))
			}
		}
	}
	sort.Strings(notes)
	if l.berry {
		// A patched entry (patch:typescript@npm%3A^5.9.3#builtin<compat/typescript>, or a user patch)
		// and the release it patches are one installed package: reaching either reaches both
		for i, e := range l.entries {
			for _, d := range e.descriptors {
				_, ref, _ := splitPackageKey(d)
				inner, ok := strings.CutPrefix(ref, "patch:")
				if !ok {
					continue
				}
				inner, _, _ = strings.Cut(inner, "#")
				if dec, err := url.PathUnescape(inner); err == nil {
					inner = dec
				}
				if j, ok := l.byDesc[inner]; ok && j != i {
					a, b := fmt.Sprint(i), fmt.Sprint(j)
					g.edges[a] = append(g.edges[a], b)
					g.edges[b] = append(g.edges[b], a)
				}
			}
		}
	}

	var projects []yarnProject
	if l.berry {
		for i, e := range l.entries {
			_, ref, _ := splitPackageKey(e.resolution)
			dir, ok := strings.CutPrefix(ref, "workspace:")
			if !ok {
				continue
			}
			dir = path.Clean(dir)
			m, known := readYarnManifest(read, path.Join(dir, "package.json"))
			projects = append(projects, yarnProject{dir: dir, manifest: m, known: known, entry: i})
		}
	} else {
		projects = append(projects, yarnProject{dir: ".", manifest: root, known: rootKnown, entry: -1})
		if member != "" && member != "." {
			if !rootKnown || !matchesWorkspace(root.workspacePatterns(), member) {
				return nil, nil, nil, ErrNotWorkspaceMember
			}
			m, known := readYarnManifest(read, path.Join(member, "package.json"))
			projects = append(projects, yarnProject{dir: member, manifest: m, known: known, entry: -1})
		}
	}

	rootsOf := func(p yarnProject) (prod, dev []string, complete bool) {
		deps := map[string]string{}
		if p.entry >= 0 {
			deps = l.entries[p.entry].deps
		} else {
			for _, m := range []map[string]string{p.manifest.Dependencies, p.manifest.OptionalDependencies, p.manifest.PeerDependencies, p.manifest.DevDependencies} {
				for n, r := range m {
					deps[n] = r
				}
			}
		}
		complete = true
		for n, r := range deps {
			j, ok := l.lookup(root.Resolutions, "", n, r)
			if !ok {
				continue // a workspace sibling or an unresolved peer: no entry to follow
			}
			id := fmt.Sprint(j)
			_, inDev := p.manifest.DevDependencies[n]
			_, inProd := p.manifest.Dependencies[n]
			_, inOpt := p.manifest.OptionalDependencies[n]
			_, inPeer := p.manifest.PeerDependencies[n]
			switch {
			case !p.known:
				complete = false
				prod = append(prod, id)
			case inDev && !inProd && !inOpt && !inPeer:
				dev = append(dev, id)
			default:
				prod = append(prod, id)
			}
		}
		return prod, dev, complete
	}

	if member != "" && member != "." {
		var target *yarnProject
		for i := range projects {
			if projects[i].dir == member {
				target = &projects[i]
			}
		}
		if target == nil {
			return nil, nil, nil, ErrNotWorkspaceMember
		}
		prod, dev, complete := rootsOf(*target)
		coords, devOnly = g.split(prod, dev)
		if !complete {
			devOnly = map[Coordinate]bool{}
		}
		return coords, devOnly, notes, nil
	}

	var prod, dev []string
	complete := len(projects) > 0
	for _, p := range projects {
		pp, dd, c := rootsOf(p)
		prod, dev = append(prod, pp...), append(dev, dd...)
		complete = complete && c
	}
	if !l.berry && rootKnown && len(root.workspacePatterns()) > 0 {
		// yarn 1 keeps no workspace entries: the projects other than the root were not read here
		complete = false
	}
	_, devOnly = g.split(prod, dev)
	reached := g.reach(append(append([]string(nil), prod...), dev...))
	all := map[Coordinate]bool{}
	for n, c := range g.coord {
		all[c] = true
		if !reached[n] {
			complete = false
		}
	}
	if !complete {
		// a project whose dependencies are unknown may install any of these in production
		devOnly = map[Coordinate]bool{}
	}
	for c := range all {
		coords = append(coords, c)
	}
	sortCoords(coords)
	return coords, devOnly, notes, nil
}
