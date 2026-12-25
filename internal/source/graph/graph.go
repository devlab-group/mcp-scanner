// Package graph is the exported source-code model shared between the discovery pass and
// every analyzer that reasons about dataflow: symbols, imports, the call graph and the MCP
// capabilities found in it
package graph

import "strconv"

// SymbolKind is what kind of definition a Symbol records
type SymbolKind string

const (
	KindFunction SymbolKind = "function"
	KindMethod   SymbolKind = "method"
	KindClass    SymbolKind = "class"
)

// SymbolID identifies a symbol uniquely within one Graph. It is built from
// the file and name so it stays stable across a rebuild of the same tree.
type SymbolID string

// Symbol is a function, method or class definition
type Symbol struct {
	ID       SymbolID   `json:"id"`
	Kind     SymbolKind `json:"kind"`
	Name     string     `json:"name"`
	Receiver string     `json:"receiver,omitempty"` // method receiver type, or enclosing class
	File     string     `json:"file"`
	Line     int        `json:"line"`
	EndLine  int        `json:"end_line"`
	Params   []string   `json:"params,omitempty"`
	// ParamBinds is, aligned with Params, every name each parameter binds; nil when each binds
	// only its own name. A JavaScript/TypeScript parameter that destructures ({ city, callback })
	// keeps its place in Params under its first name and binds them all here.
	ParamBinds [][]string `json:"param_binds,omitempty"`
	Doc        string     `json:"doc,omitempty"`        // docstring or leading comment, best-effort
	Decorators []string   `json:"decorators,omitempty"` // raw decorator/annotation source text
	// DecoratorArgs holds parsed decorator, annotation or attribute arguments,
	// aligned with Decorators and nil when absent. Registration uses these arguments
	// to avoid mistaking text inside a string for an argument key.
	DecoratorArgs [][]Arg `json:"decorator_args,omitempty"`
	// ReturnLiteral holds the keyed fields of a composite/object/dict literal
	// returned by this function, when its body is simply `return <literal>`.
	// It is how a factory function's static shape (`return &mcp.Tool{Name:
	// "x"}`) is readable without a type checker.
	ReturnLiteral []Arg `json:"return_literal,omitempty"`

	// ReturnText is the raw source text of the same `return <value>` statement ReturnLiteral
	// reads, kept regardless of whether that value is itself a literal ReturnLiteral could
	// flatten
	ReturnText string `json:"return_text,omitempty"`

	// ReturnLine is the line the same returned value starts on, 0 when there is none. A
	// function that returns a function written inline (`return async (args) => {...}`) returns
	// the nested function symbol that starts there.
	ReturnLine int `json:"return_line,omitempty"`
	// ReturnBinding is, when the returned value is a bare name, the one expression this
	// function's own body binds that name to (`const fn = build(ctx); return fn` gives
	// "build(ctx)"); empty when the name is bound more than once or not here
	ReturnBinding string `json:"return_binding,omitempty"`
}

// Import is one import/use/require statement, normalized across languages
type Import struct {
	Path  string `json:"path"` // module/package path as written
	Alias string `json:"alias,omitempty"`
	File  string `json:"file"`
	Line  int    `json:"line"`
}

// Arg is one static argument to a call
type Arg struct {
	Text    string `json:"text"`              // source text of the argument expression
	Literal bool   `json:"literal"`           // true when Text is a plain string literal
	Value   string `json:"value,omitempty"`   // the literal's decoded value, if Literal
	Keyword string `json:"keyword,omitempty"` // keyword/named-argument name, if any

	// HandlerID is set when this argument is itself an inline function literal -
	// `server.tool("x", "y", async ({ path }) => {...})`, the form the MCP SDKs' own examples
	// register a handler with - rather than a reference to a named one
	HandlerID SymbolID `json:"handler_id,omitempty"`
}

// Call is one call expression, resolved within the repo where possible
type Call struct {
	Caller     SymbolID `json:"caller,omitempty"` // "" for module/top-level code
	Callee     SymbolID `json:"callee,omitempty"` // "" when unresolved
	CalleeText string   `json:"callee_text"`      // raw callee expression, always set
	Resolved   bool     `json:"resolved"`
	InLoop     bool     `json:"in_loop,omitempty"`
	// IsDecorator is true when this call is itself a decorator expression (Python's
	// `@mcp.tool()`, a call syntactically), not an invocation at the point it appears
	IsDecorator bool   `json:"is_decorator,omitempty"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Args        []Arg  `json:"args,omitempty"`
}

// CapabilityKind is what an MCP registration declares
type CapabilityKind string

const (
	CapabilityTool     CapabilityKind = "tool"
	CapabilityPrompt   CapabilityKind = "prompt"
	CapabilityResource CapabilityKind = "resource"
)

// Capability is one discovered MCP tool/prompt/resource registration
type Capability struct {
	Kind CapabilityKind `json:"kind"`

	Name         string `json:"name,omitempty"`
	NameResolved bool   `json:"name_resolved"`

	Description         string `json:"description,omitempty"`
	DescriptionResolved bool   `json:"description_resolved"`

	Handler     SymbolID `json:"handler,omitempty"`
	HandlerText string   `json:"handler_text,omitempty"`

	// URI is a resource's URI or URI template when a literal argument spells one
	// ("notes://{name}"); empty for tools and prompts
	URI string `json:"uri,omitempty"`
	// URIFixed is true when the registration spells a fixed resource URI with no URI-template
	// variable: a literal ("notes://today") or a JavaScript template literal whose only
	// substitutions are the server's own values (`${BASE}/llms.txt`). The SDK then calls the
	// handler only for that URI. False when unknown (a variable, a ResourceTemplate object).
	URIFixed bool `json:"uri_fixed,omitempty"`

	// Form is how the registration was found: direct | decorator | wrapper |
	// table | loop | factory | request_handler. request_handler is the
	// low-level SDK's split form - a ListXRequestSchema/@app.list_x()
	// handler declares the capabilities, a separate Call*/Get*RequestSchema
	// handler dispatches every call by name - see the registration package
	Form string `json:"form"`

	File string `json:"file"`
	Line int    `json:"line"`
}

// LocalCall is one assignment of a call's value to a single name: the name, the line, the call's
// source text, and whether it is a package-level declaration rather than a statement in a function
type LocalCall struct {
	Name    string `json:"name"`
	Line    int    `json:"line"`
	Text    string `json:"text"`
	Package bool   `json:"package,omitempty"`
}

// File is one parsed source file
type File struct {
	Path     string   `json:"path"`
	Language string   `json:"language"`
	Imports  []Import `json:"imports,omitempty"`
	// MaxBytes is nonzero when the walk that produced this file found it over the per-file size
	// limit: only the first MaxBytes bytes were read and parsed
	MaxBytes int64 `json:"max_bytes,omitempty"`
	// Bundle is set for a JavaScript bundle read with its node_modules modules blanked (package
	// bundle); every reader that parses the file blanks them the same way
	Bundle bool `json:"bundle,omitempty"`
	// BundledPackages are the npm packages whose modules were blanked, so a tree that bundles the
	// MCP SDK counts as importing it
	BundledPackages []string `json:"bundled_packages,omitempty"`
	// Constants maps unambiguous same-file string constants to their values:
	// Python module assignments, Java string fields, Rust const or static items,
	// JavaScript/TypeScript top-level const declarations and Go package-level consts
	Constants map[string]string `json:"constants,omitempty"`
	// ObjectConstants maps unambiguous top-level JavaScript/TypeScript object-literal constants
	// to their source text, such as a registerTool config object
	ObjectConstants map[string]string `json:"object_constants,omitempty"`
	// TemplateConstants maps unambiguous top-level JavaScript/TypeScript template-literal
	// constants that are not fixed strings to their source text: API = `https://${DOMAIN}/v1/`
	TemplateConstants map[string]string `json:"template_constants,omitempty"`
	// ToolDescriptors are Go assignments of an mcp-go tool descriptor to one name -
	// tool := mcp.NewTool("status", mcp.WithDescription(...)) - so a registration that passes the
	// name, s.AddTool(tool, handler), can read the tool's name and description from that call
	ToolDescriptors []LocalCall `json:"tool_descriptors,omitempty"`
	// ToolObjects are JavaScript/TypeScript object literals that read as an MCP tool: a name, an
	// input schema and a function under a handler key - { name: "x", inputSchema: ..., handler:
	// async (args) => ... } - whether passed to addTool or listed for a low-level server - and
	// Python constructor records of a tool: ToolSpec(name="x", input_schema=..., handler=fn)
	ToolObjects []ToolObject `json:"tool_objects,omitempty"`
	// ObjectMembers maps each top-level const object of a JavaScript/TypeScript file (one binding,
	// never reassigned) to the functions its keys hold - { handler: getFigmaData } is
	// "getFigmaData", an inline function is "@<line>" - so a call tool.handler(params) can be
	// resolved to the function the key names
	ObjectMembers map[string]map[string]string `json:"object_members,omitempty"`
	// ReExports are a JavaScript/TypeScript file's re-exports from relative paths, exported name ->
	// "path#name" (export { getFigmaDataTool } from "./get-figma-data-tool.js"): a barrel file
	ReExports map[string]string `json:"re_exports,omitempty"`
	// DynamicImports are the dotted module names a Python file that calls importlib.import_module
	// or __import__ spells as string literals - _TOOL_MODULES = ("pkg.tools.notes", ...) - the
	// modules it loads at run time without an import statement
	DynamicImports []string `json:"dynamic_imports,omitempty"`
}

// ToolObject is one object literal that declares a tool: where it is, its name and description
// as written, and its handler - the line of an inline function, or a name
type ToolObject struct {
	Line        int    `json:"line"`
	EndLine     int    `json:"end_line"`
	Name        string `json:"name"`
	NameLiteral bool   `json:"name_literal"`
	Desc        string `json:"desc,omitempty"`
	DescLiteral bool   `json:"desc_literal,omitempty"`
	// DescKey is set when the object has a description key at all: one whose value is read
	// neither as a literal nor as a name is unknown, not empty
	DescKey     bool   `json:"desc_key,omitempty"`
	HandlerLine int    `json:"handler_line,omitempty"`
	HandlerName string `json:"handler_name,omitempty"`
	// Ctor is the constructor a Python record is built with (ToolSpec, StructuredTool), so
	// registration can tell an MCP server's own record from an agent framework's tool
	Ctor string `json:"ctor,omitempty"`
}

// Graph is the whole-tree symbol table, call graph and MCP capability list
type Graph struct {
	Root         string               `json:"root"`
	Files        map[string]*File     `json:"files"`
	Symbols      map[SymbolID]*Symbol `json:"symbols"`
	Calls        []Call               `json:"calls"`
	Capabilities []Capability         `json:"capabilities"`
	// SkippedRegistrations are calls shaped like a registration that registration discovery set
	// aside, with the reason, so a reviewer can check that none of them was a real capability
	SkippedRegistrations []SkippedRegistration `json:"skipped_registrations,omitempty"`

	// callIndex is the positions in Calls of each caller's calls, for a graph that is complete
	callIndex    map[SymbolID][]int
	indexedCalls int
}

// SkippedRegistration is a call that matched a registration name but was not counted as one
type SkippedRegistration struct {
	Kind       CapabilityKind `json:"kind"`
	CalleeText string         `json:"callee_text"`
	File       string         `json:"file"`
	Line       int            `json:"line"`
	Reason     string         `json:"reason"`
}

func New(root string) *Graph {
	return &Graph{Root: root, Files: map[string]*File{}, Symbols: map[SymbolID]*Symbol{}}
}

// IndexCalls groups the calls by their caller, so CallsFrom need not read all of them. Build calls
// it once the graph is complete; a graph that grows after it is read in full again.
func (g *Graph) IndexCalls() {
	idx := make(map[SymbolID][]int, len(g.Symbols))
	for i := range g.Calls {
		idx[g.Calls[i].Caller] = append(idx[g.Calls[i].Caller], i)
	}
	g.callIndex, g.indexedCalls = idx, len(g.Calls)
}

// CallsFrom returns every call made directly by id ("" for top-level calls)
func (g *Graph) CallsFrom(id SymbolID) []Call {
	var out []Call
	if g.callIndex != nil && g.indexedCalls == len(g.Calls) {
		for _, i := range g.callIndex[id] {
			out = append(out, g.Calls[i])
		}
		return out
	}
	for _, c := range g.Calls {
		if c.Caller == id {
			out = append(out, c)
		}
	}
	return out
}

// Reachable does a breadth-first walk of the call graph starting at id and returns every
// resolved symbol it can reach, plus whether the walk ever had to cross an unresolved call
// to keep going
func (g *Graph) Reachable(id SymbolID) (symbols map[SymbolID]bool, sawUnknown bool) {
	symbols = map[SymbolID]bool{}
	queue := []SymbolID{id}
	visited := map[SymbolID]bool{id: true}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, c := range g.CallsFrom(cur) {
			if !c.Resolved {
				sawUnknown = true
				continue
			}
			symbols[c.Callee] = true
			if !visited[c.Callee] {
				visited[c.Callee] = true
				queue = append(queue, c.Callee)
			}
		}
	}
	return symbols, sawUnknown
}

// MakeSymbolID builds a stable identifier for a definition at file:line,
// unique
// enough for name-based resolution and readable enough for debugging and
// finding paths
func MakeSymbolID(file, name string, line int) SymbolID {
	return SymbolID(file + ":" + name + ":" + strconv.Itoa(line))
}
