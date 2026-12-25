package registration

import (
	"path"
	"sort"
	"strings"

	"github.com/devlab-group/mcp-scanner/internal/source/graph"
)

// A tool can be declared as one object - { name: "trace_route", inputSchema: ..., handler: async
// (args) => ... } - handed to addTool/registerTool whole, or kept in an array that a low-level
// server's tools/list returns and its tools/call dispatches by name (tools.find(t => t.name ===
// name).handler(args)). Neither form names the handler in a registration call, so the handler was
// never seeded. The parser lists such objects (graph.File.ToolObjects); in a tree that imports an MCP
// SDK each becomes a tool with that handler.
//
// Form is "descriptor" when the tree also registers or serves tools some other way, and
// "descriptor_export" when it does not: a package that only exports tool objects leaves it to the
// application that imports it whether, and how, a client reaches them.

// discoverToolObjects adds a tool for every tool object of the tree whose handler resolves, and drops
// the unresolved registration addTool({ ... }) leaves for the same object
func discoverToolObjects(g *graph.Graph, idx index, mcpTree bool) {
	if !mcpTree {
		return
	}
	served := len(g.Capabilities) > 0
	mcpFiles := mcpReachableFiles(g)
	type at struct {
		file string
		line int
	}
	objects := map[at]bool{}
	var found []graph.Capability
	for _, path := range sortedFiles(g) {
		f := g.Files[path]
		if len(f.ToolObjects) > 0 && !mcpFiles[path] {
			// an agent framework's tool in a tree that also has an MCP server: nothing that
			// imports an MCP SDK reaches this file
			continue
		}
		for _, t := range f.ToolObjects {
			h, ok := toolObjectHandler(g, idx, path, t)
			if !ok {
				continue
			}
			cap := graph.Capability{Kind: graph.CapabilityTool, Form: "descriptor", File: path, Line: t.Line, Handler: h}
			if !served {
				cap.Form = "descriptor_export"
			}
			if s := g.Symbols[h]; s != nil {
				cap.HandlerText = s.Name
			}
			cap.Name, cap.NameResolved = constantText(f, t.Name, t.NameLiteral)
			cap.Description, cap.DescriptionResolved = constantText(f, t.Desc, t.DescLiteral)
			if t.Desc == "" && !t.DescKey {
				// no description key: an empty description, as the SDK would list it
				cap.DescriptionResolved = true
			}
			found = append(found, cap)
			for l := t.Line; l <= t.EndLine; l++ {
				objects[at{path, l}] = true
			}
		}
	}
	if len(found) == 0 {
		return
	}
	// A tool the tree already registers another way under the same name, in the same language: a
	// low-level server's tools/list names it and its dispatcher handles it, or a registration names
	// it without a handler. One with a handler stays and the object adds nothing; one without a
	// handler gives way to the object, which knows it.
	type named struct{ lang, name string }
	lang := func(file string) string {
		if f := g.Files[file]; f != nil {
			return f.Language
		}
		return ""
	}
	withHandler, without := map[named]bool{}, map[named]bool{}
	for _, c := range g.Capabilities {
		if c.Kind != graph.CapabilityTool || !c.NameResolved {
			continue
		}
		if c.Handler != "" {
			withHandler[named{lang(c.File), c.Name}] = true
		} else {
			without[named{lang(c.File), c.Name}] = true
		}
	}
	var added []graph.Capability
	replaced := map[named]bool{}
	for _, c := range found {
		k := named{lang(c.File), c.Name}
		if c.NameResolved && withHandler[k] {
			continue
		}
		if c.NameResolved && without[k] {
			replaced[k] = true
		}
		added = append(added, c)
	}
	// server.addTool({ ... }) also left a registration that names neither the tool nor the handler:
	// the object is the registration, so that one goes
	kept := g.Capabilities[:0]
	for _, c := range g.Capabilities {
		if c.Kind == graph.CapabilityTool && c.Handler == "" && (!c.NameResolved && objects[at{c.File, c.Line}] || c.NameResolved && replaced[named{lang(c.File), c.Name}]) {
			continue
		}
		kept = append(kept, c)
	}
	g.Capabilities = append(kept, added...)
}

// mcpReachableFiles are the files that import an MCP SDK and the files those reach through
// relative imports (./tools/index.js, ../lib/tools): where an MCP server's tool objects live. A
// tool object elsewhere in the tree - an agent framework's extension, a LangChain tool in a
// separate package - is not one of its tools.
func mcpReachableFiles(g *graph.Graph) map[string]bool {
	seen := map[string]bool{}
	var queue []string
	for p, f := range g.Files {
		if FileImportsMCPSDK(f) {
			seen[p] = true
			queue = append(queue, p)
		}
	}
	for depth := 0; depth < 6 && len(queue) > 0; depth++ {
		var next []string
		for _, p := range queue {
			for _, imp := range g.Files[p].Imports {
				if t := relativeImportFile(g, p, imp.Path); t != "" && !seen[t] {
					seen[t] = true
					next = append(next, t)
				}
			}
		}
		queue = next
	}
	return seen
}

// relativeImportFile is the tree's file a relative JavaScript/TypeScript import names, or "":
// ./x.js may be x.ts in the source, ./dir may be dir/index.ts
func relativeImportFile(g *graph.Graph, from, spec string) string {
	if !strings.HasPrefix(spec, "./") && !strings.HasPrefix(spec, "../") {
		return ""
	}
	base := path.Clean(path.Join(path.Dir(from), spec))
	stem := base
	for _, ext := range []string{".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"} {
		if strings.HasSuffix(stem, ext) {
			stem = strings.TrimSuffix(stem, ext)
			break
		}
	}
	for _, c := range []string{base, stem + ".ts", stem + ".tsx", stem + ".mts", stem + ".js", stem + ".mjs", stem + ".cjs", stem + ".jsx", stem + "/index.ts", stem + "/index.js", stem + "/index.tsx", stem + "/index.mjs"} {
		if _, ok := g.Files[c]; ok {
			return c
		}
	}
	return ""
}

// toolObjectHandler is the symbol of a tool object's handler: the function that starts on its
// line in the same file, or the one definition its name resolves to
func toolObjectHandler(g *graph.Graph, idx index, file string, t graph.ToolObject) (graph.SymbolID, bool) {
	if t.HandlerLine > 0 {
		var hit graph.SymbolID
		for id, s := range g.Symbols {
			if s.File == file && s.Line == t.HandlerLine && (s.Kind == graph.KindFunction || s.Kind == graph.KindMethod) {
				if hit != "" && hit != id {
					return "", false
				}
				hit = id
			}
		}
		return hit, hit != ""
	}
	if t.HandlerName == "" || strings.HasPrefix(t.HandlerName, "this.") {
		return "", false
	}
	return idx.resolve(t.HandlerName)
}

// constantText is the value of a tool object's name or description: the literal as written, or
// the file's string constant the identifier names
func constantText(f *graph.File, text string, literal bool) (string, bool) {
	if literal {
		return text, true
	}
	if text == "" {
		return "", false
	}
	if v, ok := f.Constants[text]; ok {
		return v, true
	}
	return "", false
}

func sortedFiles(g *graph.Graph) []string {
	out := make([]string, 0, len(g.Files))
	for p := range g.Files {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}
