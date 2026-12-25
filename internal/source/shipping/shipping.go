// Package shipping decides whether a released server runs a file: test suites, evaluation
// harnesses, fixtures and benchmarks usually are not run by it, but a folder's name alone proves
// nothing - an evaluation server can be the package's own command, and a fixture demo can have its
// own compose file. The analyzers that weigh code by where it lives (taint, behavioral,
// promptdefense) share this one rule, so a tree reads the same way to each of them.
package shipping

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/devlab-group/mcp-scanner/internal/source/graph"
	"github.com/devlab-group/mcp-scanner/internal/source/targetfs"
	"github.com/devlab-group/mcp-scanner/pkg/model"
)

// Index weighs the files of one scanned tree. It reads only through the scan root, and caches
// what it read: a scan's tree does not change.
type Index struct {
	root string
	g    *graph.Graph
	// lines returns a file's lines: the caller's reader when the caller caches files itself
	lines func(file string) []string
	// refuse records a manifest or folder that could not be read through the scan root
	refuse func(rel string)
	files  map[string][]string
	// elsewhere, manifests and dirs cache what the rule read
	elsewhere *string
	manifests map[string]manifestRead
	dirs      map[string]dirRead
}

// New is an index of the tree at root, whose capabilities g holds (g may be nil). lines and refuse
// may be nil: the index then reads files itself and keeps refusals to itself.
func New(root string, g *graph.Graph, lines func(string) []string, refuse func(string)) *Index {
	x := &Index{root: root, g: g, lines: lines, refuse: refuse, files: map[string][]string{}}
	if x.lines == nil {
		x.lines = x.readLines
	}
	if x.refuse == nil {
		x.refuse = func(string) {}
	}
	return x
}

// readLines reads at most the bytes of a file the source walk read, as the analyzers' own readers do
func (x *Index) readLines(file string) []string {
	if ls, ok := x.files[file]; ok {
		return ls
	}
	b, _, err := targetfs.Read(x.root, file, targetfs.Cap(x.g, file))
	var ls []string
	if err == nil && len(b) < 4<<20 {
		ls = strings.Split(string(b), "\n")
	}
	x.files[file] = ls
	return ls
}

// Capability weighs where a capability is registered. A tool, prompt or resource registered in
// test or evaluation code is not one the released server serves, whatever its handler reaches; a
// shipped handler that a test registers is served through the server's own registration, which is
// a capability of its own.
func (x *Index) Capability(c graph.Capability) (State, string) {
	return x.Of(c.File)
}

// Registrations weighs every registration of one name: shipped when any is, test code when all
// are, unsure otherwise. why and file are those of the first registration in the combined state.
func (x *Index) Registrations(cs []graph.Capability) (state State, why, file string) {
	if len(cs) == 0 {
		return Shipped, "", ""
	}
	states := make([]State, len(cs))
	whys := make([]string, len(cs))
	state = TestCode
	for i, c := range cs {
		states[i], whys[i] = x.Capability(c)
		switch states[i] {
		case Shipped:
			return Shipped, "", ""
		case Unsure:
			state = Unsure
		}
	}
	for i, s := range states {
		if s == state {
			return state, whys[i], cs[i].File
		}
	}
	return state, "", ""
}

// Weigh applies the rule to a finding about what, a capability registered in file. Test code is
// context at LOW: nothing starts the file, and it is a test of a test framework or the tree's
// server lives elsewhere. Unsure sends a HIGH finding that was not already settled to review,
// keeping its severity: the folder's name is all that says a released server does not serve it.
func Weigh(f *model.Finding, state State, why, what, file string) {
	switch state {
	case TestCode:
		original := f.Severity
		if f.Severity.Rank() > model.SeverityLow.Rank() {
			f.Severity = model.SeverityLow
		}
		f.Triage, f.TriageReason = model.TriageContext, fmt.Sprintf(
			"%s is registered in %s, test or evaluation code that no package manifest or deployment file starts, and %s, so a released server does not serve it; severity lowered from %s", what, file, why, original)
	case Unsure:
		if f.Severity.AtLeast(model.SeverityHigh) && (f.Triage == "" || f.Triage == model.TriagePotential) {
			f.Triage, f.TriageReason = model.TriageNeedsReview, fmt.Sprintf(
				"%s is registered in %s, which by its folder is test or evaluation code, but %s; whether a released server serves it decides between a real issue and noise", what, file, why)
		}
	}
}

// notShippedDir and notShippedFile match code a released server usually does not run: test
// suites, evaluation harnesses, fixtures and benchmarks. The folder's name alone proves nothing,
// though: an evaluation server can be the package's own command, and a benchmark server can have
// its own image. Of weighs the rest of the evidence.
var (
	notShippedDir  = regexp.MustCompile(`(^|/)(tests?|__tests__|spec|specs|e2e|evals?|fixtures?|testdata|test_data|benchmarks?)/`)
	notShippedFile = regexp.MustCompile(`\.(test|spec)\.[cm]?[jt]sx?$|_test\.(go|py)$|(^|/)conftest\.py$`)
	pyTestName     = regexp.MustCompile(`(^|/)test_[^/]*\.py$`)
	pyTestMarkers  = regexp.MustCompile(`(?m)^\s*(import pytest|from pytest|import unittest|from unittest|def test_|async def test_|class Test)`)
	// a JavaScript test: an import of a test framework, or the describe/it/test blocks they run
	jsTestMarkers = regexp.MustCompile("(?m)(?:from\\s+[\"'](?:vitest|@jest/globals|node:test|mocha|chai|supertest)[\"']|require\\(\\s*[\"'](?:vitest|node:test|mocha|chai|supertest)[\"']\\s*\\)|^\\s*(?:describe|it|test)\\s*\\(\\s*[\"'`])")
	// package.json scripts that run tests, benchmarks, evaluations or linters rather than the program
	testScript = regexp.MustCompile(`(?i)^(?:pre|post)?(?:test|tests|e2e|bench|benchmark|benchmarks|eval|evals|coverage|lint|format|typecheck)(?:[:._-].*)?$`)
	// files that deploy or start a program: images, compose files, registry and hosting manifests
	deployFile = regexp.MustCompile(`^(?:Dockerfile(?:[.-].*)?|.*\.dockerfile|(?:docker-)?compose(?:[.-][\w.-]*)?\.ya?ml|smithery\.ya?ml|server\.json|Procfile)$`)
	// the words of a command line or of a deployment file
	CommandWord = regexp.MustCompile("[^\\s\"'`\\[\\](),;&|=]+")
)

// State is what a file's path and the tree's manifests say about whether a released server
// runs the file
type State int

const (
	// Shipped: not test or evaluation code by its path, or a package manifest or a deployment
	// file outside such folders starts it
	Shipped State = iota
	// TestCode: test or evaluation code by its path, nothing starts it, and it is a test of a test
	// framework or the tree's server lives elsewhere
	TestCode
	// Unsure: test or evaluation code by its path, but a deployment file inside such a folder
	// starts it, or no server of the tree lives outside such folders, so the folder's name is all
	// that says a released server does not run it
	Unsure
)

// Of weighs one file for the not-shipped rule; why says what the state rests on
func (x *Index) Of(file string) (State, string) {
	if file == "" || !x.NotShippedPath(file) {
		return Shipped, ""
	}
	strong, weak := x.Launch(file)
	switch {
	case strong != "":
		return Shipped, ""
	case weak != "":
		return Unsure, weak
	case notShippedFile.MatchString(file) || x.testFramework(file):
		return TestCode, "it is a test of a test framework"
	}
	if other := x.serverElsewhere(); other != "" {
		return TestCode, "the tree's server lives elsewhere (" + other + ")"
	}
	return Unsure, "no server of the tree lives outside test or evaluation folders, and nothing shows this one is not it"
}

// NotShippedPath reports whether a file is test or evaluation code by its path alone
func (x *Index) NotShippedPath(file string) bool {
	switch {
	case notShippedDir.MatchString(file), notShippedFile.MatchString(file):
		return true
	case pyTestName.MatchString(file):
		// a production module can be called test_runner.py; a test module imports a test framework
		// or defines test functions
		return pyTestMarkers.MatchString(strings.Join(x.lines(file), "\n"))
	}
	return false
}

func (x *Index) testFramework(file string) bool {
	text := strings.Join(x.lines(file), "\n")
	return pyTestMarkers.MatchString(text) || jsTestMarkers.MatchString(text)
}

// serverElsewhere names a file outside test and evaluation folders, or one a manifest starts, that
// registers an MCP handler; "" when the tree has none
func (x *Index) serverElsewhere() string {
	if x.elsewhere != nil {
		return *x.elsewhere
	}
	var files []string
	if x.g != nil {
		for _, c := range x.g.Capabilities {
			f := c.File
			if s := x.g.Symbols[c.Handler]; s != nil {
				f = s.File
			}
			if f != "" {
				files = append(files, f)
			}
		}
	}
	sort.Strings(files)
	other := ""
	for _, f := range files {
		if !x.NotShippedPath(f) {
			other = f
			break
		}
	}
	if other == "" {
		for _, f := range files {
			if strong, _ := x.Launch(f); strong != "" {
				other = f
				break
			}
		}
	}
	x.elsewhere = &other
	return other
}

// Launch looks in the folders above a file for what starts it. strong names a package manifest
// whose entry point or script is the file, or a deployment file outside test and evaluation
// folders that names it. weak says why a person should look: a deployment file inside such a
// folder names it, or a package manifest names it without starting it (files, workspaces, an
// include list). A manifest that exists but cannot be read counts as starting the file: an unread
// manifest is no evidence that nothing starts it.
func (x *Index) Launch(file string) (strong, weak string) {
	for dir := path.Dir(file); ; dir = path.Dir(dir) {
		rel := file
		if dir != "." {
			rel = strings.TrimPrefix(file, dir+"/")
		}
		names, refused := x.DirNames(dir)
		if refused {
			// a folder above the file that cannot be listed may hold what starts it
			return dir, ""
		}
		for _, name := range names {
			p := name
			if dir != "." {
				p = dir + "/" + name
			}
			switch {
			case name == "package.json":
				text, refused := x.ManifestText(p)
				if refused || packageStarts(text, rel) {
					return p, ""
				}
				if weak == "" && mentions(withoutTestScripts(text), rel) {
					weak = p + " names it without starting it"
				}
			case name == "pyproject.toml", name == "setup.cfg", name == "setup.py":
				text, refused := x.ManifestText(p)
				if refused || pythonStarts(text, rel) {
					return p, ""
				}
				if weak == "" && mentions(text, rel) {
					weak = p + " names it without starting it"
				}
			case deployFile.MatchString(name):
				if text, refused := x.ManifestText(p); refused || commandStarts(text, rel) {
					if !notShippedDir.MatchString(p) {
						return p, ""
					}
					if weak == "" {
						weak = p + " in that folder starts it"
					}
				}
			}
		}
		if dir == "." || dir == "/" || dir == "" {
			return "", weak
		}
	}
}

// packageStarts reports whether a package.json runs rel (a path relative to its folder): main,
// module, bin or exports name it, or a script other than a test or tooling script runs it
func packageStarts(text, rel string) bool {
	var pkg struct {
		Main    any            `json:"main"`
		Module  any            `json:"module"`
		Bin     any            `json:"bin"`
		Exports any            `json:"exports"`
		Scripts map[string]any `json:"scripts"`
	}
	if json.Unmarshal([]byte(text), &pkg) != nil {
		return false
	}
	for _, e := range stringLeaves(pkg.Main, pkg.Module, pkg.Bin, pkg.Exports) {
		if samePath(e, rel) {
			return true
		}
	}
	for name, cmd := range pkg.Scripts {
		if s, ok := cmd.(string); ok && !testScript.MatchString(name) && commandStarts(s, rel) {
			return true
		}
	}
	return false
}

// pythonStarts reports whether a pyproject.toml, setup.cfg or setup.py starts rel: an entry point
// (module:function) or a python -m names the file's module
func pythonStarts(text, rel string) bool {
	for _, mod := range pyModules(rel) {
		q := regexp.QuoteMeta(mod)
		if regexp.MustCompile(`(?:^|[\s"'=])` + q + `:[A-Za-z_]|(?:^|\s)-m\s+` + q + `(?:$|[\s"',\]])`).MatchString(text) {
			return true
		}
	}
	return false
}

// commandStarts reports whether a command line or a deployment file names rel: as a word, as the
// end of an absolute path inside an image (/app/tests/server.py), or as the module after -m
func commandStarts(text, rel string) bool {
	mods := pyModules(rel)
	words := CommandWord.FindAllString(text, -1)
	for i, w := range words {
		w = strings.TrimPrefix(w, "./")
		if samePath(w, rel) || strings.HasSuffix(w, "/"+rel) {
			return true
		}
		if i > 0 && words[i-1] == "-m" && slices.Contains(mods, w) {
			return true
		}
	}
	return false
}

// mentions reports whether a manifest names rel by its path or its module, not by a bare word:
// evals/harness.py, evals/harness or evals.harness, but not harness in a description
func mentions(text, rel string) bool {
	needles := append([]string{rel}, pyModules(rel)...)
	if stem := SourceExt.ReplaceAllString(rel, ""); strings.Contains(stem, "/") {
		needles = append(needles, stem)
	}
	for _, n := range needles {
		if (strings.Contains(n, "/") || strings.Contains(n, ".")) && strings.Contains(text, n) {
			return true
		}
	}
	return false
}

// withoutTestScripts is a package.json without the scripts that run tests or tooling, which name
// test files without shipping them
func withoutTestScripts(text string) string {
	var pkg map[string]any
	if json.Unmarshal([]byte(text), &pkg) != nil {
		return text
	}
	if scripts, ok := pkg["scripts"].(map[string]any); ok {
		for name := range scripts {
			if testScript.MatchString(name) {
				delete(scripts, name)
			}
		}
	}
	b, err := json.Marshal(pkg)
	if err != nil {
		return text
	}
	return string(b)
}

// pyModules are the module names a Python file is imported or run as: mypkg/evals/server.py is
// mypkg.evals.server, and with a src/ layout also without src; a package's __init__ or __main__
// is the package
func pyModules(rel string) []string {
	if !strings.HasSuffix(rel, ".py") {
		return nil
	}
	m := strings.TrimSuffix(rel, ".py")
	m = strings.TrimSuffix(strings.TrimSuffix(m, "/__init__"), "/__main__")
	if m == "" || m == "__init__" || m == "__main__" {
		return nil
	}
	out := []string{strings.ReplaceAll(m, "/", ".")}
	if rest, ok := strings.CutPrefix(m, "src/"); ok && rest != "" {
		out = append(out, strings.ReplaceAll(rest, "/", "."))
	}
	return out
}

// samePath reports whether a manifest entry names rel, the source of a build output included:
// dist/evals/server.js is built from src/evals/server.ts
func samePath(entry, rel string) bool {
	entry = path.Clean(strings.TrimPrefix(entry, "./"))
	if entry == rel {
		return true
	}
	return buildStem(entry) != "" && buildStem(entry) == buildStem(rel)
}

var SourceExt = regexp.MustCompile(`\.(?:[cm]?[jt]sx?|py)$`)

func buildStem(p string) string {
	if !SourceExt.MatchString(p) {
		return ""
	}
	p = SourceExt.ReplaceAllString(p, "")
	if first, rest, ok := strings.Cut(p, "/"); ok {
		switch first {
		case "dist", "build", "lib", "out", "src":
			p = rest
		}
	}
	return p
}

// stringLeaves are the strings in JSON values: a bin map's commands, an exports tree's targets
func stringLeaves(vs ...any) []string {
	var out []string
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			out = append(out, x)
		case map[string]any:
			for _, e := range x {
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	for _, v := range vs {
		walk(v)
	}
	return out
}

// ManifestText and DirNames are this file's only reads of the scanned tree, both through the scan
// root. A manifest that is there but cannot be read - a link out of the tree, not a regular file,
// over 1 MiB - is refused: that is no evidence the file is not started, so the caller keeps the
// finding's triage, and the refusal is reported as a coverage limit.
func (x *Index) ManifestText(rel string) (string, bool) {
	if t, ok := x.manifests[rel]; ok {
		return t.text, t.refused
	}
	var t manifestRead
	b, err := targetfs.ReadWhole(x.root, rel, 1<<20-1)
	switch {
	case err == nil:
		t.text = string(b)
	case targetfs.Refused(err):
		t.refused = true
		x.refuse(rel)
	}
	if x.manifests == nil {
		x.manifests = map[string]manifestRead{}
	}
	x.manifests[rel] = t
	return t.text, t.refused
}

type manifestRead struct {
	text    string
	refused bool
}

func (x *Index) DirNames(rel string) ([]string, bool) {
	if d, ok := x.dirs[rel]; ok {
		return d.names, d.refused
	}
	var d dirRead
	names, err := targetfs.ReadDirNames(x.root, rel)
	switch {
	case err == nil:
		d.names = names
	case targetfs.Refused(err):
		d.refused = true
		x.refuse(rel)
	}
	if x.dirs == nil {
		x.dirs = map[string]dirRead{}
	}
	x.dirs[rel] = d
	return d.names, d.refused
}

type dirRead struct {
	names   []string
	refused bool
}
