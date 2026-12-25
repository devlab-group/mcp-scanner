package transport

import (
	"path"
	"regexp"
	"strings"

	"github.com/devlab-group/mcp-scanner/internal/source/language"
)

// quotedText is every string literal of a JavaScript, TypeScript or Python file, template literals
// included: a module specifier, a dynamic import of a computed path, a folder a loader reads
var quotedText = regexp.MustCompile("\"([^\"\\n]{1,300})\"|'([^'\\n]{1,300})'|`([^`]{1,300})`")

// pythonImportLine is an import statement, at any indent (an import inside a function or an if)
// (the names may follow on the next lines, inside parentheses: "from api_client import (")
var pythonImportLine = regexp.MustCompile(`(?m)^[ \t]*(?:from[ \t]+([\w.]+)[ \t]+import[ \t]*\(?([\w ,\t*]*)|import[ \t]+([\w. ,\t]+))`)

// buildDirs are the output folders of a build; a file that imports "../dist/core/index.js" loads
// what src/core/index.ts compiles to when only the source is in the tree
var buildDirs = map[string]bool{"dist": true, "build": true, "out": true, "lib": true, "esm": true, "cjs": true, "es": true}

// folderContext is what comes just before a bare word that names a folder: a path being built or
// a folder being listed (join(__dirname, "tools"), readdirSync("plugins"), os.listdir(...))
var folderContext = regexp.MustCompile(`(?i)(__dirname|__file__|import\.meta\.(dirname|url)|join\(|resolve\(|readdir|opendir|scandir|listdir|iterdir|glob|walk\(|iter_modules|Path\()[^;\n]{0,80}$`)

// moduleContext is what comes just before a specifier that is not a relative path: an import, a
// re-export, a require or a dynamic import. Elsewhere such a string is a name, a label or a URL path
// ("navigation", "api/v1/users"), and a JavaScript file loads no local file by a bare word anyway.
var moduleContext = regexp.MustCompile(`(\bfrom|\bimport|\bimport\s*\(|\brequire\s*\(|\bimport_module\s*\(|__import__\s*\()\s*$`)

// thirdParty is vendored or minified code: it carries its own modules and loads none of the
// project's files by name, so its strings say nothing about what the server loads
var thirdParty = regexp.MustCompile(`(^|/)(third_party|third-party|vendor|vendored|node_modules)/|\.min\.[cm]?js$`)

// dottedName is a Python module path written as a string (importlib.import_module("plugins.weather"))
var dottedName = regexp.MustCompile(`^[A-Za-z_]\w*(\.[A-Za-z_]\w*)+$`)

// codeExt are the extensions a module specifier may carry; any other dot is part of the name
// (an event name such as "crawl.started" names no file)
var codeExt = map[string]bool{".js": true, ".mjs": true, ".cjs": true, ".jsx": true, ".ts": true, ".mts": true, ".cts": true, ".tsx": true, ".py": true}

func stemOf(name string) string {
	name = strings.ToLower(name)
	if ext := path.Ext(name); codeExt[ext] {
		return strings.TrimSuffix(name, ext)
	}
	return name
}

// computed reports whether a path part is filled in at run time or is a pattern
func computed(part string) bool {
	return strings.ContainsAny(part, "*{}$")
}

// moduleRefs are what a file names as other modules
type moduleRefs struct {
	rel   []string // paths relative to the file's folder, resolved by the caller ("./api/index.js")
	trees []string // folders whose every file may load ("./providers/${p}.js", a relative glob)
	stems []string // file names, from aliases, bare specifiers and Python imports
	dirs  []string // folder names: a bare word a loader reads, a Python package, a glob's folder
}

func moduleNames(src string, python bool) moduleRefs {
	var r moduleRefs
	for _, ix := range quotedText.FindAllStringSubmatchIndex(src, -1) {
		part := func(i int) string {
			if ix[2*i] < 0 {
				return ""
			}
			return src[ix[2*i]:ix[2*i+1]]
		}
		s := strings.TrimSpace(part(1) + part(2) + part(3))
		if s == "" {
			continue
		}
		before := src[max(0, ix[0]-120):ix[0]]
		asModule := moduleContext.MatchString(before)
		if python && dottedName.MatchString(s) {
			if !asModule {
				continue
			}
			parts := strings.Split(strings.ToLower(s), ".")
			r.stems = append(r.stems, parts[len(parts)-1])
			r.dirs = append(r.dirs, parts...)
			continue
		}
		parts := strings.FieldsFunc(s, func(c rune) bool { return c == '/' || c == '\\' })
		if len(parts) == 0 {
			continue
		}
		if strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") {
			fixed := 0
			for fixed < len(parts) && !computed(parts[fixed]) {
				fixed++
			}
			if fixed < len(parts) {
				r.trees = append(r.trees, strings.Join(parts[:fixed], "/"))
			} else {
				r.rel = append(r.rel, s)
			}
			continue
		}
		if strings.ContainsAny(s, " \t") {
			continue
		}
		fixed := 0
		for fixed < len(parts) && !computed(parts[fixed]) {
			fixed++
		}
		switch {
		case fixed < len(parts):
			// a glob or a computed path below a named folder ("plugins/*.js")
			if fixed > 0 {
				r.dirs = append(r.dirs, strings.ToLower(parts[fixed-1]))
			}
		case asModule:
			// an alias ("@/lib/client"), a baseUrl import ("utils"), a package
			r.stems = append(r.stems, stemOf(parts[len(parts)-1]))
			if len(parts) == 1 {
				r.dirs = append(r.dirs, strings.ToLower(s))
			}
		case len(parts) == 1 && folderContext.MatchString(before):
			// a folder a loader lists or joins onto the module's own folder
			r.dirs = append(r.dirs, strings.ToLower(s))
		}
	}
	if python {
		for _, m := range pythonImportLine.FindAllStringSubmatch(src, -1) {
			for _, group := range []string{m[1], m[3]} {
				for _, mod := range strings.Split(group, ",") {
					f := strings.Fields(mod) // "a.b as c": the module is the first word
					if len(f) == 0 {
						continue
					}
					parts := strings.Split(strings.ToLower(strings.Trim(f[0], ".")), ".")
					if parts[0] == "" {
						continue
					}
					r.stems = append(r.stems, parts[len(parts)-1])
					r.dirs = append(r.dirs, parts[len(parts)-1])
				}
			}
			for _, name := range strings.Split(m[2], ",") {
				if f := strings.Fields(name); len(f) > 0 && f[0] != "*" {
					r.stems = append(r.stems, strings.ToLower(f[0]))
					r.dirs = append(r.dirs, strings.ToLower(f[0]))
				}
			}
		}
	}
	return r
}

// sourceOf is a path a file names, then the same path with a build folder read as the source one
// (dist/core/index.js -> src/core/index.js, then core/index.js), for a tree that holds only sources
func sourceOf(target string) []string {
	out := []string{target}
	parts := strings.Split(target, "/")
	for i, p := range parts {
		if buildDirs[p] {
			out = append(out,
				strings.Join(append(append(append([]string(nil), parts[:i]...), "src"), parts[i+1:]...), "/"),
				strings.Join(append(append([]string(nil), parts[:i]...), parts[i+1:]...), "/"))
		}
	}
	return out
}

// loadedFiles reports which of the candidate files the server loads: the seeds (its endpoint, the
// files that dispatch or register its tools) and, transitively, every file they name as a module.
// A re-export, a dynamic import of a computed path, an alias and a folder read by a loader all keep
// a file in, so the naming is matched generously; only a file that no loaded file names, a script
// or a harness run on its own, is left out. nil when a seed is in a language whose modules are not
// followed here (Go, Java, Rust: same-package files load without naming each other).
func (a *analysis) loadedFiles(scope string, seeds []string, candidates []string) map[string]bool {
	lang := func(p string) language.ID {
		if gf := a.g.Files[p]; gf != nil {
			return language.ID(gf.Language)
		}
		return ""
	}
	moduleLang := func(p string) bool {
		switch lang(p) {
		case language.Python, language.JavaScript, language.TypeScript:
			return true
		}
		return false
	}
	out := map[string]bool{}
	var frontier []string
	for _, s := range seeds {
		if s == "" || a.g.Files[s] == nil || out[s] {
			continue
		}
		if !moduleLang(s) {
			return nil
		}
		out[s] = true
		frontier = append(frontier, s)
	}
	if len(frontier) == 0 {
		return nil
	}
	want := map[string]bool{}
	missing := 0
	for _, c := range candidates {
		if !want[c] && !out[c] {
			missing++
		}
		want[c] = true
	}
	var files []string
	byStem := map[string][]string{}
	byDir := map[string][]string{}
	byNoExt := map[string][]string{}
	for p := range a.g.Files {
		if !inScope(p, scope) || !moduleLang(p) {
			continue
		}
		files = append(files, p)
		stem := stemOf(path.Base(p))
		byStem[stem] = append(byStem[stem], p)
		byNoExt[strings.TrimSuffix(p, path.Ext(p))] = append(byNoExt[strings.TrimSuffix(p, path.Ext(p))], p)
		if dir := strings.ToLower(path.Base(path.Dir(p))); dir != "." && dir != "/" {
			byDir[dir] = append(byDir[dir], p)
		}
	}
	add := func(p string, next *[]string) {
		if out[p] {
			return
		}
		out[p] = true
		*next = append(*next, p)
		if want[p] {
			missing--
		}
	}
	for len(frontier) > 0 && missing > 0 {
		var next []string
		for _, f := range frontier {
			if gf := a.g.Files[f]; gf.Bundle || thirdParty.MatchString(f) {
				continue // loaded, but it names none of the project's files
			}
			r := moduleNames(a.source(f), lang(f) == language.Python)
			dir := path.Dir(f)
			for _, s := range r.rel {
				for _, target := range sourceOf(path.Join(dir, s)) {
					noExt := strings.TrimSuffix(target, path.Ext(target))
					if !codeExt[path.Ext(target)] {
						noExt = target
					}
					found := append(append(append([]string(nil), byNoExt[noExt]...), byNoExt[path.Join(target, "index")]...), byNoExt[path.Join(target, "__init__")]...)
					for _, p := range found {
						add(p, &next)
					}
					if len(found) > 0 {
						break
					}
				}
			}
			for _, t := range r.trees {
				for _, root := range sourceOf(path.Join(dir, t)) {
					n := 0
					for _, p := range files {
						if strings.HasPrefix(p, root+"/") {
							add(p, &next)
							n++
						}
					}
					if n > 0 {
						break
					}
				}
			}
			for _, s := range r.stems {
				for _, p := range byStem[s] {
					add(p, &next)
				}
			}
			for _, d := range r.dirs {
				for _, p := range byDir[d] {
					add(p, &next)
				}
			}
		}
		frontier = next
	}
	return out
}
