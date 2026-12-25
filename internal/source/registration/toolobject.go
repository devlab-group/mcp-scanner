package registration

import (
	"path"
	"slices"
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
	mods := &pyModuleCache{g: g}
	mcpFiles := mcpReachableFiles(g, mods)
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
			if f.Language == pythonLanguage && agentFrameworkCtor(f, t.Ctor, mods) {
				// StructuredTool(name=tool.name, coroutine=_call) wrapping an MCP client's tools
				// for a LangChain agent: a tool of the agent, not of a server
				continue
			}
			h, ok := toolObjectHandler(g, idx, path, t, mods)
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
// relative imports (./tools/index.js, ../lib/tools) or, in Python, through imports of the tree's
// own modules (from .tools import DEFINITIONS, from pkg.tools import specs): where an MCP server's
// tool objects live. A tool object elsewhere in the tree - an agent framework's extension, a
// LangChain tool of a console agent nothing in the server imports - is not one of its tools.
func mcpReachableFiles(g *graph.Graph, mods *pyModuleCache) map[string]bool {
	seen := map[string]bool{}
	var queue []string
	for p, f := range g.Files {
		if FileImportsMCPSDK(f) && !(f.Language == pythonLanguage && pythonMCPClientOnly(f)) {
			seen[p] = true
			queue = append(queue, p)
		}
	}
	for depth := 0; depth < 6 && len(queue) > 0; depth++ {
		var next []string
		for _, p := range queue {
			f := g.Files[p]
			for _, imp := range f.Imports {
				var targets []string
				if f.Language == pythonLanguage {
					targets = pythonImportFiles(mods.get(), p, imp.Path)
				} else if t := relativeImportFile(g, p, imp.Path); t != "" {
					targets = []string{t}
				}
				for _, t := range targets {
					if !seen[t] {
						seen[t] = true
						next = append(next, t)
					}
				}
			}
			// importlib.import_module("pkg.tools.notes"): a module loaded by name
			for _, name := range f.DynamicImports {
				for _, t := range pythonImportFiles(mods.get(), p, name) {
					if !seen[t] {
						seen[t] = true
						next = append(next, t)
					}
				}
			}
		}
		queue = next
	}
	return seen
}

const pythonLanguage = "python"

// pythonMCPClientOnly reports whether every MCP import of a Python file is the client side
// (mcp.client.*, ClientSession, StdioServerParameters) or neutral (mcp, mcp.types), with at least
// one client import: an agent that calls MCP servers and wraps their tools as its own
// (an agent framework's ToolClass(BaseTool) around a ClientSession) serves no tool of its own
func pythonMCPClientOnly(f *graph.File) bool {
	client := false
	for _, imp := range f.Imports {
		p := imp.Path
		if p != "mcp" && !strings.HasPrefix(p, "mcp.") {
			continue
		}
		switch {
		case strings.HasPrefix(p, "mcp.client"), p == "mcp.ClientSession", p == "mcp.StdioServerParameters":
			client = true
		case p == "mcp", p == "mcp.types" || strings.HasPrefix(p, "mcp.types."):
		default:
			return false
		}
	}
	return client
}

// pyModuleCache computes the tree's Python module names once, when first needed
type pyModuleCache struct {
	g *graph.Graph
	m map[string][]string
}

func (c *pyModuleCache) get() map[string][]string {
	if c.m == nil {
		c.m = pythonModules(c.g)
	}
	return c.m
}

// pythonModules maps every dotted name a Python file of the tree can be imported as to the
// files: each suffix of its path, so src/pkg/tools.py is tools, pkg.tools and src.pkg.tools, and
// pkg/__init__.py is pkg and its own suffixes. Where the package root is, the tree does not say;
// a name that more than one file can be is every one of them.
func pythonModules(g *graph.Graph) map[string][]string {
	out := map[string][]string{}
	for _, p := range sortedFiles(g) {
		if g.Files[p].Language != pythonLanguage || !strings.HasSuffix(p, ".py") {
			continue
		}
		segs := strings.Split(strings.TrimSuffix(p, ".py"), "/")
		if segs[len(segs)-1] == "__init__" {
			segs = segs[:len(segs)-1]
		}
		for i := range segs {
			name := strings.Join(segs[i:], ".")
			out[name] = append(out[name], p)
		}
	}
	return out
}

// pythonImportFiles are the tree's files a Python import names: from .tools import X is tools.py
// (or tools/__init__.py) beside the importing file, two dots one folder up; an absolute import is
// every file that module name can be. The last segment may be a name the module defines, not a
// module, so the import without it is tried as well.
func pythonImportFiles(modules map[string][]string, from, spec string) []string {
	spec = strings.TrimSuffix(spec, ".*")
	if spec == "" {
		return nil
	}
	if strings.HasPrefix(spec, ".") {
		dots := len(spec) - len(strings.TrimLeft(spec, "."))
		dir := path.Dir(from)
		for i := 1; i < dots; i++ {
			dir = path.Dir(dir)
		}
		rest := strings.Trim(spec[dots:], ".")
		var segs []string
		if dir != "." && dir != "/" {
			segs = strings.Split(dir, "/")
		}
		if rest != "" {
			segs = append(segs, strings.Split(rest, ".")...)
		}
		// a relative import is a path from the tree's root, so only the full name counts
		for _, n := range []int{len(segs), len(segs) - 1} {
			if n <= 0 {
				continue
			}
			for _, f := range modules[strings.Join(segs[:n], ".")] {
				if strings.TrimSuffix(strings.TrimSuffix(f, ".py"), "/__init__") == strings.Join(segs[:n], "/") {
					return []string{f}
				}
			}
		}
		return nil
	}
	if fs := modules[spec]; len(fs) > 0 {
		return fs
	}
	if i := strings.LastIndexByte(spec, '.'); i > 0 {
		return modules[spec[:i]]
	}
	return nil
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
func toolObjectHandler(g *graph.Graph, idx index, file string, t graph.ToolObject, mods *pyModuleCache) (graph.SymbolID, bool) {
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
	if f := g.Files[file]; f != nil && f.Language == pythonLanguage {
		return pythonToolHandler(g, idx, mods, file, t.Line, t.HandlerName)
	}
	return idx.resolve(t.HandlerName)
}

// pythonToolHandler resolves a Python tool record's handler the way Python scopes a name:
// self.read_note and cls.read_note are the method of that name in the record's own file; a bare
// name is the one definition of that name in the file, or in the module an import binds it from;
// module.fn is the function of the module the file imports as module. A definition elsewhere in
// the tree that nothing imports is not the handler (a test's fn is not a factory's fn), and
// anything else stays unresolved rather than guessed.
func pythonToolHandler(g *graph.Graph, idx index, mods *pyModuleCache, file string, line int, name string) (graph.SymbolID, bool) {
	qual, last := "", name
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		qual, last = name[:i], name[i+1:]
	}
	pick := func(keep func(*graph.Symbol) bool) (graph.SymbolID, bool) {
		var hit graph.SymbolID
		for _, id := range idx[last] {
			s := g.Symbols[id]
			if s == nil || (s.Kind != graph.KindFunction && s.Kind != graph.KindMethod) || !keep(s) {
				continue
			}
			if hit != "" {
				return "", false
			}
			hit = id
		}
		return hit, hit != ""
	}
	inFiles := func(files map[string]bool) func(*graph.Symbol) bool {
		return func(s *graph.Symbol) bool { return files[s.File] }
	}
	switch {
	case qual == "self" || qual == "cls":
		// a Python method is a function definition in a class; the grammar's captures may not
		// mark it a method, so the one definition of that name in the file is the one
		return pick(func(s *graph.Symbol) bool { return s.File == file })
	case qual == "":
		// a name the function around the record takes as a parameter - return
		// CodeToolSpec(fn=fn, ...) in a factory - is whatever the factory's caller passes
		if enclosingParam(g, file, line, last) {
			return "", false
		}
		if id, ok := pick(func(s *graph.Symbol) bool { return s.File == file }); ok {
			return id, true
		}
		if files := pythonBoundFiles(g, mods, file, last); files != nil {
			return pick(inFiles(files))
		}
	case !strings.Contains(qual, "."):
		if files := pythonBoundFiles(g, mods, file, qual); files != nil {
			return pick(inFiles(files))
		}
	}
	return "", false
}

// enclosingParam reports whether name is a parameter of the innermost function of file whose
// body holds line
func enclosingParam(g *graph.Graph, file string, line int, name string) bool {
	var inner *graph.Symbol
	for _, s := range g.Symbols {
		if s.File != file || (s.Kind != graph.KindFunction && s.Kind != graph.KindMethod) || s.Line > line || s.EndLine < line {
			continue
		}
		if inner == nil || s.Line > inner.Line {
			inner = s
		}
	}
	return inner != nil && slices.Contains(inner.Params, name)
}

// agentFrameworks are the packages whose tool classes build an agent's tools, not an MCP
// server's: LangChain's Tool and StructuredTool, LlamaIndex's FunctionTool, CrewAI, AutoGen, the
// OpenAI Agents SDK, Pydantic AI, smolagents, Haystack, Semantic Kernel, Google ADK, Strands, Agno
var agentFrameworks = []string{"langchain", "langchain_core", "langchain_community", "langgraph", "llama_index", "crewai", "crewai_tools", "autogen", "autogen_core", "autogen_agentchat", "agents", "pydantic_ai", "smolagents", "haystack", "semantic_kernel", "google.adk", "strands", "agno", "phi", "camel"}

// agentFrameworkCtor reports whether a Python file binds ctor by an import from an agent
// framework. A package of the tree's own with a framework's name (its own agents/) is not one.
func agentFrameworkCtor(f *graph.File, ctor string, mods *pyModuleCache) bool {
	if ctor == "" {
		return false
	}
	for _, imp := range f.Imports {
		bound := imp.Alias
		if bound == "" {
			bound = imp.Path[strings.LastIndexByte(imp.Path, '.')+1:]
		}
		// from langchain_core.tools import StructuredTool, or import langchain.tools as t then t.Tool
		if bound != ctor && !strings.HasSuffix(imp.Path, ".*") {
			continue
		}
		for _, fw := range agentFrameworks {
			if (imp.Path == fw || strings.HasPrefix(imp.Path, fw+".")) && !treeHasPackage(mods, fw) {
				return true
			}
		}
	}
	return false
}

// treeHasPackage reports whether the tree has a module or package named pkg, a namespace package
// without __init__.py included (agents/tools.py)
func treeHasPackage(mods *pyModuleCache, pkg string) bool {
	for name := range mods.get() {
		if name == pkg || strings.HasPrefix(name, pkg+".") {
			return true
		}
	}
	return false
}

// pythonBoundFiles are the tree's files behind the name a Python file's imports bind: from
// handlers import clients and import handlers.clients as clients bind clients to
// handlers/clients.py; from tools.courses import list_courses binds list_courses to
// tools/courses.py. nil when no import binds the name.
func pythonBoundFiles(g *graph.Graph, mods *pyModuleCache, file, bound string) map[string]bool {
	var files map[string]bool
	for _, imp := range g.Files[file].Imports {
		name := imp.Alias
		if name == "" {
			name = imp.Path[strings.LastIndexByte(imp.Path, '.')+1:]
		}
		if name != bound {
			continue
		}
		if files == nil {
			files = map[string]bool{}
		}
		for _, f := range pythonImportFiles(mods.get(), file, imp.Path) {
			files[f] = true
		}
	}
	return files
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
