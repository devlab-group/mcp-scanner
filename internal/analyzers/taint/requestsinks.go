package taint

import (
	"regexp"
	"slices"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/devlab-group/mcp-scanner/internal/source/language"
	"github.com/devlab-group/mcp-scanner/internal/source/parser"
	"github.com/devlab-group/mcp-scanner/pkg/model"
)

// nodeHTTPCall is Node's own http and https modules: https.get(url, cb), http.request(options).
// The lower-case module names are JavaScript's (an import alias is expanded to node:https.get);
// Go's http.Get is a separate catalogue entry.
var nodeHTTPCall = regexp.MustCompile(`(?:^|[.:])https?\.(?:get|request)$`)

// pageLikeReceiver is a receiver named for a browser page or tab: page.goto, this.page.goto,
// newPage.goto, tab.goto, frame.goto
var pageLikeReceiver = regexp.MustCompile(`(?i)(?:^|\.)(?:\w*page|tab|frame)$`)

// requestLibrarySink matches the request calls the catalogue tables cannot express by name alone,
// each only where the file (or, for a page object, the project) shows the library:
//   - Node's https.get / http.request (JavaScript and TypeScript only);
//   - a request module called as a function, axios(url) or got(url), bound by this file's import;
//   - a headless browser's page.goto(url), in a file importing a browser library, or on a
//     receiver named for a page in a project that imports one;
//   - a crawler's arun(url=...), in a file importing a crawling library.
//
// It is consulted only for calls that do not resolve to the project's own code.
func (c *ctx) requestLibrarySink(id language.ID, file, sinkText string) (sinkPattern, bool) {
	text := strings.Join(strings.Fields(sinkText), "")
	if text == "" {
		return sinkPattern{}, false
	}
	last := parser.LastSegment(text)
	js := id == language.JavaScript || id == language.TypeScript
	paths := c.fileImportPaths(file)
	switch {
	case js && nodeHTTPCall.MatchString(text):
		return sinkPattern{text: text, category: "ssrf", severity: model.SeverityHigh, argIndex: 0}, true
	case js && isPlainIdent(text) && c.importBinds(file, text, directCallHTTPModules):
		return sinkPattern{text: text, category: "ssrf", severity: model.SeverityHigh, argIndex: 0}, true
	case last == "goto" && strings.Contains(text, "."):
		recv := strings.TrimSuffix(text, ".goto")
		if importsAny(paths, browserImports...) || (pageLikeReceiver.MatchString(recv) && c.projectImports(func(p string) bool { return importsAny([]string{p}, browserImports...) })) {
			return sinkPattern{text: "goto", category: "ssrf", severity: model.SeverityHigh, argIndex: 0}, true
		}
	case last == "arun" && strings.Contains(text, ".") && importsAny(paths, crawlerImports...):
		return sinkPattern{text: "arun", category: "ssrf", severity: model.SeverityHigh, argIndex: 0}, true
	}
	return sinkPattern{}, false
}

// fileImportPaths lists the module paths the file imports
func (c *ctx) fileImportPaths(file string) []string {
	f := c.g.Files[file]
	if f == nil {
		return nil
	}
	out := make([]string, 0, len(f.Imports))
	for _, imp := range f.Imports {
		out = append(out, strings.Trim(imp.Path, "\"' "))
	}
	return out
}

// importBinds reports whether name is bound in the file by an import of one of the modules: an
// import whose alias is name (import axios from "axios", import * as http from "got"), or a
// require of a module of that same name, whose binding the import list does not record
func (c *ctx) importBinds(file, name string, modules []string) bool {
	f := c.g.Files[file]
	if f == nil {
		return false
	}
	for _, imp := range f.Imports {
		p := strings.Trim(imp.Path, "\"' ")
		if !importsAny([]string{p}, modules...) {
			continue
		}
		if imp.Alias == name || (imp.Alias == "" && slices.Contains(modules, name) && p == name) {
			return true
		}
	}
	return false
}

// urlConfigField finds where a request goes when a JavaScript request call takes a config or
// options object: the value of its url, baseURL, host or hostname field (shorthand { url } too).
// It prefers a field whose value is tainted. isObject is false when n is not an object literal;
// spread is true when the object spreads another value, whose fields cannot be seen.
func urlConfigField(n *sitter.Node, src []byte, tainted map[string]taintInfo, category string) (field *sitter.Node, isObject, spread bool) {
	if n == nil || n.Kind() != "object" {
		return nil, false, false
	}
	var first *sitter.Node
	for i := range n.NamedChildCount() {
		ch := n.NamedChild(i)
		if ch == nil {
			continue
		}
		var value *sitter.Node
		switch ch.Kind() {
		case "spread_element":
			spread = true
			continue
		case "shorthand_property_identifier":
			if urlConfigKeys[ch.Utf8Text(src)] {
				value = ch
			}
		case "pair":
			key := ch.ChildByFieldName("key")
			if key == nil {
				continue
			}
			k := key.Utf8Text(src)
			if uq, ok := parser.UnquoteString(k); ok {
				k = uq
			}
			if urlConfigKeys[k] {
				value = ch.ChildByFieldName("value")
			}
		}
		if value == nil {
			continue
		}
		if first == nil {
			first = value
		}
		if _, ok := mentionsAny(value.Utf8Text(src), tainted, category); ok {
			return value, true, spread
		}
	}
	return first, true, spread
}

// nodeText is n's source text, or "" for no node
func nodeText(n *sitter.Node, src []byte) string {
	if n == nil {
		return ""
	}
	return n.Utf8Text(src)
}
