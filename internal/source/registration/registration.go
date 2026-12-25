// Package registration finds where MCP tools, prompts and resources are registered, across
// direct SDK calls, decorators/annotations/attributes, a wrapper function that forwards
// into the SDK, and registration inside a loop - working entirely off the graph the parser
// already built, so it never re-reads source. A registration that cannot be fully resolved is
// retained with unresolved flags so coverage records uncertainty instead of dropping it.
package registration

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/devlab-group/mcp-scanner/internal/source/graph"
	"github.com/devlab-group/mcp-scanner/internal/source/language"
	"github.com/devlab-group/mcp-scanner/internal/source/parser"
)

// argRoles is which argument plays which part in a registration call, found
// by keyword first and position second
type argRoles struct {
	Name, Desc, Handler *graph.Arg
}

func classifyArgs(args []graph.Arg) argRoles {
	var r argRoles
	var positional []*graph.Arg
	for i := range args {
		a := &args[i]
		switch normalize(a.Keyword) {
		case "name":
			r.Name = a
			continue
		case "description":
			r.Desc = a
			continue
		case "handler", "fn", "callback", "func", "handlerfunc", "method", "function":
			r.Handler = a
			continue
		}
		if a.Keyword == "" {
			positional = append(positional, a)
		}
	}

	// server.tool("name", "description", handler): the first two bare
	// string literals, in order
	var lits []*graph.Arg
	for _, a := range positional {
		if a.Literal {
			lits = append(lits, a)
		}
	}
	if r.Name == nil && len(lits) > 0 {
		r.Name = lits[0]
	}
	if r.Desc == nil && len(lits) > 1 {
		r.Desc = lits[1]
	}

	// add_tool(tool, handler): the last positional argument that reads like
	// a function reference, not a literal or a struct/object literal, is
	// the handler - or, just as validly, is itself an inline function
	// literal (HandlerID set - see graph.Arg), the form
	// `server.tool("x", "y", async (args) => {...})` the MCP SDKs' own
	// examples use, which does not read like an identifier at all
	if r.Handler == nil && len(positional) > 0 {
		if last := positional[len(positional)-1]; last.HandlerID != "" || (!last.Literal && isIdentifierText(last.Text)) {
			r.Handler = last
		}
	}

	// A tool descriptor built by a factory call, `add_tool(newTool(), h)`,
	// sits in the first positional slot; it is the name role even before
	// its literal value is known
	if r.Name == nil && len(positional) > 0 {
		if first := positional[0]; first != r.Handler && looksLikeCall(first.Text) {
			r.Name = first
		}
	}

	// server.tool(name, description, fn) forwarded through a wrapper: none
	// of the three are literals (they are the wrapper's own parameters),
	// so nothing above claimed them. The convention is positional either
	// way - name first, description second - so the same slots apply even
	// before their values are known.
	if r.Name == nil && len(positional) > 0 && positional[0] != r.Handler {
		r.Name = positional[0]
	}
	if r.Desc == nil && len(positional) > 1 && positional[1] != r.Handler {
		r.Desc = positional[1]
	}

	// registerTool(name, { title, description, inputSchema }, handler) - the current TypeScript
	// SDK's primary registration form - puts the description role in a config-object argument
	// rather than a bare string literal, so none of the rules above resolved it
	if r.Desc != nil && !r.Desc.Literal {
		if fields := objectLiteralFields(r.Desc.Text); fields != nil {
			if v, ok := literalField(fields, "description"); ok {
				r.Desc = &graph.Arg{Text: r.Desc.Text, Literal: true, Value: v, Keyword: "description"}
			}
			// Guarded to !looksLikeCall so this never preempts the
			// factory-return resolution above, which needs r.Name left
			// as the unresolved call text to find the literal it
			// returns
			if r.Name == nil || (!r.Name.Literal && !looksLikeCall(r.Name.Text)) {
				if v, ok := literalField(fields, "title"); ok {
					r.Name = &graph.Arg{Text: r.Desc.Text, Literal: true, Value: v, Keyword: "title"}
				}
			}
		}
	}
	return r
}

func isIdentifierText(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '_', r == '.', r == ':':
		default:
			return false
		}
	}
	return true
}

func looksLikeCall(s string) bool {
	return len(s) > 0 && s[len(s)-1] == ')'
}

// index resolves a bare or dotted name reference to the one symbol in the
// graph with that name, the same flat, receiver-blind strategy the call
// graph itself resolves with: unambiguous by name is resolved, anything
// else is left alone rather than guessed at
type index map[string][]graph.SymbolID

func buildIndex(g *graph.Graph) index {
	idx := index{}
	for id, sym := range g.Symbols {
		idx[sym.Name] = append(idx[sym.Name], id)
	}
	return idx
}

func (idx index) resolve(text string) (graph.SymbolID, bool) {
	cands := idx[parser.LastSegment(text)]
	if len(cands) == 1 {
		return cands[0], true
	}
	return "", false
}

// template is a wrapper function's forwarding shape: which of its own
// parameters ends up as the SDK call's name, description and handler.
// Index -1 means that role was not a forwarded parameter.
type template struct {
	kind                         graph.CapabilityKind
	nameIdx, descIdx, handlerIdx int
	innerCall                    graph.Call
}

func asTemplate(kind graph.CapabilityKind, roles argRoles, args []graph.Arg, sym *graph.Symbol) (template, bool) {
	t := template{kind: kind, nameIdx: -1, descIdx: -1, handlerIdx: -1}
	if roles.Name == nil || roles.Name.Literal {
		return t, false
	}
	idx, ok := paramIndex(sym, roles.Name.Text)
	if !ok {
		return t, false
	}
	t.nameIdx = idx
	if roles.Desc != nil && !roles.Desc.Literal {
		if di, ok := paramIndex(sym, roles.Desc.Text); ok {
			t.descIdx = di
		}
	}
	if roles.Handler != nil {
		if hi, ok := paramIndex(sym, roles.Handler.Text); ok {
			t.handlerIdx = hi
		}
	}
	if t.handlerIdx < 0 {
		// server.add_tool(offload_to_thread(method), ...) and registerTool(name, config,
		// trackTool(name, callback)): the handler reaches the SDK through a call that receives one
		// of the wrapper's own parameters; that parameter is the handler
		for _, a := range args {
			if a.Literal || !looksLikeCall(a.Text) || (roles.Name != nil && a.Text == roles.Name.Text) {
				continue
			}
			open := strings.IndexByte(a.Text, '(')
			for _, inner := range parser.SplitTopLevel(a.Text[open+1 : len(a.Text)-1]) {
				inner = strings.TrimSpace(inner)
				if hi, ok := paramIndex(sym, inner); ok && hi != t.nameIdx && hi != t.descIdx {
					t.handlerIdx = hi
					break
				}
			}
			if t.handlerIdx >= 0 {
				break
			}
		}
	}
	return t, true
}

func paramIndex(sym *graph.Symbol, name string) (int, bool) {
	i := slices.Index(sym.Params, name)
	return i, i >= 0
}

func argAt(args []graph.Arg, i int) *graph.Arg {
	if i < 0 || i >= len(args) {
		return nil
	}
	return &args[i]
}

// Discover finds every tool, prompt and resource registration reachable
// from the graph's calls, decorators and annotations, and appends them to
// g.Capabilities
func Discover(g *graph.Graph) {
	idx := buildIndex(g)
	mcpTree := TreeImportsMCPSDK(g)
	callsByFile := map[string][]int{}
	for i, c := range g.Calls {
		callsByFile[c.File] = append(callsByFile[c.File], i)
	}
	templates := map[graph.SymbolID]template{}
	reqHandlers := newRequestHandlerState()

	// mcp.tool()(fn) and mcp.tool(name="x")(fn): a decorator applied by a plain call. The inner
	// mcp.tool(...) call on the same line is part of the same registration and is skipped below.
	decoratorCalls := map[string]bool{}
	for _, c := range g.Calls {
		if kind, inner, ok := decoratorCall(c, mcpTree); ok {
			decoratorCalls[fmt.Sprintf("%s:%d:%s", c.File, c.Line, inner)] = true
			emitDecoratorCall(g, idx, kind, c)
		}
	}

	for _, c := range g.Calls {
		if c.IsDecorator {
			// Handled below, through the definition it decorates - not
			// here, or `@mcp.tool()` is found twice: once as the
			// decorator, once as an ordinary call that happens to match
			// the same registration pattern
			continue
		}
		if decoratorCalls[fmt.Sprintf("%s:%d:%s", c.File, c.Line, c.CalleeText)] {
			continue
		}
		if _, _, ok := decoratorCall(c, mcpTree); ok {
			continue
		}
		reqHandlers.addCall(g, idx, callsByFile, c)
		kind, ok := classifyCall(c, mcpTree, callsLocalHelper(g, idx, c))
		if !ok {
			continue
		}
		if why := notARegistration(g, c); why != "" {
			g.SkippedRegistrations = append(g.SkippedRegistrations, graph.SkippedRegistration{
				Kind: kind, CalleeText: c.CalleeText, File: c.File, Line: c.Line, Reason: why})
			continue
		}
		roles := classifyArgs(c.Args)
		if normalize(parser.LastSegment(c.CalleeText)) == "newservertool" && len(c.Args) >= 3 {
			// The Go SDK's mcp.NewServerTool(name, description, handler, options...): the handler is
			// the third argument, not the last
			roles.Handler = &c.Args[2]
		}
		if c.Caller != "" {
			if sym := g.Symbols[c.Caller]; sym != nil {
				if t, isTemplate := asTemplate(kind, roles, c.Args, sym); isTemplate {
					t.innerCall = c
					templates[c.Caller] = t
					continue
				}
			}
		}
		emitDirect(g, idx, callsByFile, kind, c, roles)
	}

	called := map[graph.SymbolID]bool{}
	for _, c := range g.Calls {
		if !c.Resolved {
			continue
		}
		t, ok := templates[c.Callee]
		if !ok {
			continue
		}
		called[c.Callee] = true
		emitWrapper(g, idx, t, c)
	}
	// A wrapper nobody calls through a resolved call is still a real
	// registration the source discovered; record it once, unresolved,
	// rather than dropping it because no call site was found
	// Map order would decide the order of g.Capabilities, and taint seeds a handler from the first
	// capability naming it: walk templates and symbols in a fixed order
	templateIDs := make([]graph.SymbolID, 0, len(templates))
	for id := range templates {
		templateIDs = append(templateIDs, id)
	}
	slices.Sort(templateIDs)
	for _, id := range templateIDs {
		t := templates[id]
		if called[id] {
			continue
		}
		emitDirect(g, idx, callsByFile, t.kind, t.innerCall, classifyArgs(t.innerCall.Args))
	}

	for _, sym := range sortedSymbols(g) {
		for i, dec := range sym.Decorators {
			if role, ok := classifyRequestHandlerDecorator(dec); ok {
				reqHandlers.addDecorator(role, sym)
				continue
			}
			kind, ok := classifyDecorator(dec)
			if !ok {
				continue
			}
			var args []graph.Arg
			if i < len(sym.DecoratorArgs) {
				args = sym.DecoratorArgs[i]
			}
			emitDecorator(g, kind, dec, args, sym)
		}
	}

	reqHandlers.emit(g)
	discoverJSONRPC(g, idx, callsByFile)
	discoverToolObjects(g, idx, mcpTree)

	sort.SliceStable(g.Capabilities, func(i, j int) bool {
		a, b := g.Capabilities[i], g.Capabilities[j]
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
}

// applyFunctionalOptions reads a tool's name and description from a functional-options
// descriptor call, mcp.NewTool("status", mcp.WithDescription("..."), ...), into cap
func applyFunctionalOptions(cap *graph.Capability, text string) bool {
	name, nameOK, fields := functionalOptionFields(text)
	if !nameOK && len(fields) == 0 {
		return false
	}
	cap.Form = "factory"
	if nameOK {
		cap.Name, cap.NameResolved = name, true
	}
	if v, ok := fields["description"]; ok {
		cap.Description, cap.DescriptionResolved = v, true
	}
	if !cap.NameResolved {
		if v, ok := fields["title"]; ok {
			cap.Name, cap.NameResolved = v, true
		}
	}
	return true
}

// toolDescriptorFor returns the NewTool call a registration's name argument holds: the one
// assignment to that name in the calling function after the previous registration call of the
// same kind there, or else the one package-level var of that name in the package (Go allows only
// one). None, or two (an if/else that builds either tool), leaves the name unresolved.
func toolDescriptorFor(g *graph.Graph, callsByFile map[string][]int, c graph.Call, name string) (string, bool) {
	f := g.Files[c.File]
	if f == nil {
		return "", false
	}
	lo := 0
	if s := g.Symbols[c.Caller]; s != nil && s.File == c.File {
		lo = s.Line
	}
	for _, i := range callsByFile[c.File] {
		if o := g.Calls[i]; o.Caller == c.Caller && o.CalleeText == c.CalleeText && o.Line > lo && o.Line < c.Line {
			lo = o.Line
		}
	}
	hit, n := "", 0
	for _, d := range f.ToolDescriptors {
		if d.Name == name && !d.Package && d.Line > lo && d.Line < c.Line {
			hit, n = d.Text, n+1
		}
	}
	if n > 0 {
		return hit, n == 1
	}
	dir := path.Dir(c.File)
	for p, pf := range g.Files {
		if path.Dir(p) != dir || pf.Language != f.Language {
			continue
		}
		for _, d := range pf.ToolDescriptors {
			if d.Name == name && d.Package {
				hit, n = d.Text, n+1
			}
		}
	}
	return hit, n == 1
}

func emitDirect(g *graph.Graph, idx index, callsByFile map[string][]int, kind graph.CapabilityKind, c graph.Call, roles argRoles) {
	form := "direct"
	if c.InLoop {
		form = "loop"
	}
	cap := graph.Capability{Kind: kind, Form: form, File: c.File, Line: c.Line}

	// A factory: the name argument is itself a call to an in-repo function
	// whose body is `return <literal>` - read the literal it returns
	if roles.Name != nil && !roles.Name.Literal && looksLikeCall(roles.Name.Text) {
		if lit := factoryReturn(g, idx, roles.Name.Text); lit != nil {
			cap.Form = "factory"
			applyLiteral(&cap, lit)
		} else {
			// The factory call did not resolve in-repo - mcp.NewTool lives
			// in a dependency - but its own text still carries the tool's
			// name and any With<Role>(...) options, the way
			// mark3labs/mcp-go and the functional-options convention it
			// follows build a tool descriptor
			applyFunctionalOptions(&cap, roles.Name.Text)
		}
	}
	// tool := mcp.NewTool("status", mcp.WithDescription(...)); s.AddTool(tool, handler): the name
	// argument holds that call, so its text names the tool the same way
	if !cap.NameResolved && roles.Name != nil && !roles.Name.Literal && isIdentifierText(roles.Name.Text) {
		if text, ok := toolDescriptorFor(g, callsByFile, c, roles.Name.Text); ok {
			applyFunctionalOptions(&cap, text)
		}
	}
	// server.tool(TOOL_NAME, "description", schema, handler): the first literal was taken for the
	// name, but the slot before it holds a name that resolves to a string constant - that constant
	// is the name and the literal the description. Only a resolved constant: x.tool(client,
	// "send_message") keeps its literal, since client is no name.
	if pos := positionalArgs(c.Args); !cap.NameResolved && len(pos) > 1 && roles.Name == pos[1] && pos[1].Literal &&
		!pos[0].Literal && pos[0].HandlerID == "" && isIdentifierText(pos[0].Text) {
		if v, ok := argValue(g, c.File, pos[0]); ok && v != "" {
			roles.Name = pos[0]
			if roles.Desc == nil {
				roles.Desc = pos[1]
			}
		}
	}
	if !cap.NameResolved {
		cap.Name, cap.NameResolved = argValue(g, c.File, roles.Name)
	}
	if !cap.DescriptionResolved {
		cap.Description, cap.DescriptionResolved = argValue(g, c.File, roles.Desc)
	}
	// registerTool(name, config, handler) with `const config = { title, description }` declared in
	// the same file: the config-object rule in classifyArgs only sees an inline object literal
	if roles.Desc != nil && !roles.Desc.Literal && isIdentifierText(roles.Desc.Text) {
		if f := g.Files[c.File]; f != nil {
			if fields := objectLiteralFields(f.ObjectConstants[roles.Desc.Text]); fields != nil {
				if !cap.DescriptionResolved {
					if v, ok := literalField(fields, "description"); ok {
						cap.Description, cap.DescriptionResolved = v, true
					}
				}
				if !cap.NameResolved && (roles.Name == nil || roles.Name == roles.Desc) {
					if v, ok := literalField(fields, "title"); ok {
						cap.Name, cap.NameResolved = v, true
					}
				}
			}
		}
	}
	if roles.Handler == nil {
		roles.Handler = wrappedHandler(g, idx, callsByFile, c)
	}
	if roles.Handler != nil {
		cap.HandlerText = roles.Handler.Text
		if roles.Handler.HandlerID != "" {
			cap.Handler = roles.Handler.HandlerID
		} else if id, ok := idx.resolve(roles.Handler.Text); ok {
			cap.Handler = id
		}
	}
	// server.tool("x", schema, default_tool("x", ctx)): the handler is a call to the project's
	// own function, and what runs on a call is the function that call returns
	if cap.Handler == "" {
		if a, id := factoryHandler(g, idx, c, roles.Handler); id != "" {
			cap.Handler, cap.HandlerText = id, a.Text
			if roles.Handler == nil {
				roles.Handler = a
			}
		}
	}
	if roles.Desc == nil {
		docstringDescription(g, &cap)
	}
	if kind == graph.CapabilityResource {
		cap.URI = resourceURI(g, c.File, c.Args, roles.Handler)
		cap.URIFixed = fixedResourceURI(c.Args)
		if !cap.URIFixed {
			// registerResource("graph", RESOURCE_URI, ...): a URI held in a same-file string
			// constant is as fixed as one written inline
			if uri, ok := constantResourceURI(g, c.File, c.Args); ok && uri == cap.URI {
				cap.URIFixed = !strings.Contains(uri, "{")
			}
		}
		// server.resource("notes", "notes://{name}", cb): the second literal is the URI, not a
		// description
		if cap.URI != "" && cap.DescriptionResolved && cap.Description == cap.URI {
			cap.Description, cap.DescriptionResolved = "", false
		}
		// registerResource(name, uri, { title, description, mimeType }, handler) and the older
		// server.resource(name, uri, metadata, handler) keep the description in the metadata
		// object - inline or a same-file object constant - never in the URI's slot
		if !cap.DescriptionResolved {
			if v, ok := resourceMetadataDescription(g, c.File, c.Args, roles.Handler); ok {
				cap.Description, cap.DescriptionResolved = v, true
			}
		}
	}
	g.Capabilities = append(g.Capabilities, cap)
}

func emitWrapper(g *graph.Graph, idx index, t template, c graph.Call) {
	cap := graph.Capability{Kind: t.kind, Form: "wrapper", File: c.File, Line: c.Line}
	cap.Name, cap.NameResolved = argValue(g, c.File, argAt(c.Args, t.nameIdx))
	cap.Description, cap.DescriptionResolved = argValue(g, c.File, argAt(c.Args, t.descIdx))
	if !cap.DescriptionResolved {
		// accountTool("x", { description: "..." }, handler): the wrapper spreads the config it is
		// given into the SDK call, so the call site's own config literal carries the description
		for _, a := range c.Args {
			if v, ok := literalField(objectLiteralFields(a.Text), "description"); ok {
				cap.Description, cap.DescriptionResolved = v, true
				break
			}
		}
	}
	if argAt(c.Args, t.descIdx) == nil {
		defer func() { docstringDescription(g, &g.Capabilities[len(g.Capabilities)-1]) }()
	}
	a := argAt(c.Args, t.handlerIdx)
	if a == nil {
		// The wrapper builds the SDK handler from a local value (accountTool turning its handler
		// parameter into a callback first); the function the call site passes is still the
		// capability's handler
		a = classifyArgs(c.Args).Handler
	}
	if a != nil {
		cap.HandlerText = a.Text
		if a.HandlerID != "" {
			cap.Handler = a.HandlerID
		} else if id, ok := idx.resolve(a.Text); ok {
			cap.Handler = id
		}
	}
	g.Capabilities = append(g.Capabilities, cap)
}

func emitDecorator(g *graph.Graph, kind graph.CapabilityKind, dec string, args []graph.Arg, sym *graph.Symbol) {
	cap := graph.Capability{
		Kind: kind, Form: "decorator", File: sym.File, Line: sym.Line,
		Handler: sym.ID, HandlerText: sym.Name,
	}
	var lang language.ID
	if f := g.Files[sym.File]; f != nil {
		lang = language.ID(f.Language)
	}

	// Use a fixed argument when available. Fall back to the function's name or docstring
	// only for absent, empty or None arguments; an unreadable argument must stay unresolved.
	if v, given, ok := decoratorValue(g, sym.File, decoratorName(args, kind, lang)); ok {
		cap.Name, cap.NameResolved = v, true
	} else if !given {
		if sym.Name != "" && sym.Name != "<anonymous>" {
			// A title is a display label, so prefer the function's name for tool identity;
			// use the title only for anonymous functions
			cap.Name, cap.NameResolved = sym.Name, true
		} else if v, ok := decoratorArg(dec, "title"); ok {
			cap.Name, cap.NameResolved = v, true
		}
	}

	if v, given, ok := decoratorValue(g, sym.File, decoratorDescription(args, kind, lang)); ok {
		cap.Description, cap.DescriptionResolved = v, true
	} else if !given && sym.Doc != "" {
		cap.Description, cap.DescriptionResolved = sym.Doc, true
	} else if !given && lang == language.Python {
		// Python without a docstring has a known empty description. Rust doc comments and
		// Java framework fallbacks are not read here, so those descriptions stay unresolved.
		cap.DescriptionResolved = true
	}
	if kind == graph.CapabilityResource {
		cap.URI = resourceURI(g, sym.File, args, nil)
		cap.URIFixed = fixedResourceURI(args)
	}
	g.Capabilities = append(g.Capabilities, cap)
}

// decoratorValue returns ok for a fixed non-empty string. given is false for
// absent, empty or None arguments, and true for other values, including those
// static analysis cannot resolve.
func decoratorValue(g *graph.Graph, file string, a *graph.Arg) (v string, given, ok bool) {
	if a == nil {
		return "", false, false
	}
	v, ok = argValue(g, file, a)
	switch {
	case ok && v != "":
		return v, true, true
	case ok, a.Text == "None":
		return "", false, false
	}
	return "", true, false
}

// decoratorName selects the name keyword or the first positional argument of a
// Python tool or prompt. A Python resource's first positional argument is its URI.
func decoratorName(args []graph.Arg, kind graph.CapabilityKind, lang language.ID) *graph.Arg {
	if a := keywordOrSplat(args, "name"); a != nil {
		return a
	}
	if pos := positionalArgs(args); lang == language.Python && kind != graph.CapabilityResource && len(pos) > 0 {
		return pos[0]
	}
	return nil
}

// decoratorDescription selects the description keyword, the third positional
// argument of a Python tool or prompt, or the value of a Java @Tool annotation
// used by LangChain4j
func decoratorDescription(args []graph.Arg, kind graph.CapabilityKind, lang language.ID) *graph.Arg {
	if a := keywordOrSplat(args, "description"); a != nil {
		return a
	}
	pos := positionalArgs(args)
	switch {
	case lang == language.Python && kind != graph.CapabilityResource && len(pos) >= 3:
		return pos[2]
	case lang == language.Java && kind == graph.CapabilityTool:
		if a := keywordArg(args, "value"); a != nil {
			return a
		}
		if len(pos) > 0 {
			return pos[0]
		}
	}
	return nil
}

// keywordOrSplat finds key or an unpacked *args or **options that could supply
// it with a value static analysis cannot resolve
func keywordOrSplat(args []graph.Arg, key string) *graph.Arg {
	if a := keywordArg(args, key); a != nil {
		return a
	}
	for i := range args {
		if args[i].Keyword == "" && strings.HasPrefix(args[i].Text, "*") {
			return &args[i]
		}
	}
	return nil
}

func positionalArgs(args []graph.Arg) []*graph.Arg {
	var out []*graph.Arg
	for i := range args {
		if args[i].Keyword == "" && !strings.HasPrefix(args[i].Text, "*") {
			out = append(out, &args[i])
		}
	}
	return out
}

func keywordArg(args []graph.Arg, key string) *graph.Arg {
	for i := range args {
		if normalize(args[i].Keyword) == key {
			return &args[i]
		}
	}
	return nil
}

// argValue resolves a literal or a name in the file's string constant map
func argValue(g *graph.Graph, file string, a *graph.Arg) (string, bool) {
	if a == nil {
		return "", false
	}
	if a.Literal {
		return a.Value, true
	}
	if f := g.Files[file]; f != nil {
		if v, ok := f.Constants[a.Text]; ok {
			return v, true
		}
		// TOOLS.open with const TOOLS = { open: "open_doc" } in the same file
		if obj, field, ok := strings.Cut(a.Text, "."); ok && !strings.Contains(field, ".") {
			if fields := objectLiteralFields(f.ObjectConstants[obj]); fields != nil {
				if v, ok := literalField(fields, field); ok {
					return v, true
				}
			}
		}
	}
	// a constant another file of the project defines, when exactly one file defines that name:
	// export const TOOL_X = "x" in names.ts, server.tool(TOOL_X, ...) in server.ts. Only a name
	// spelled like a constant (TOOL_X, ToolName): a lower-case name here is usually a parameter
	if isIdentifierText(a.Text) && !strings.Contains(a.Text, ".") && a.Text[0] >= 'A' && a.Text[0] <= 'Z' {
		found, v := 0, ""
		for _, f := range g.Files {
			if cv, ok := f.Constants[a.Text]; ok {
				found, v = found+1, cv
			}
		}
		if found == 1 {
			return v, true
		}
	}
	return "", false
}

func applyLiteral(cap *graph.Capability, lit []graph.Arg) {
	for _, a := range lit {
		switch normalize(a.Keyword) {
		case "name":
			if a.Literal {
				cap.Name, cap.NameResolved = a.Value, true
			}
		case "description":
			if a.Literal {
				cap.Description, cap.DescriptionResolved = a.Value, true
			}
		}
	}
}

func factoryReturn(g *graph.Graph, idx index, callText string) []graph.Arg {
	name := callText
	for i, r := range name {
		if r == '(' {
			name = name[:i]
			break
		}
	}
	id, ok := idx.resolve(name)
	if !ok {
		return nil
	}
	sym := g.Symbols[id]
	if sym == nil || len(sym.ReturnLiteral) == 0 {
		return nil
	}
	return sym.ReturnLiteral
}

// decoratorCall recognizes a registration decorator applied by a plain call: mcp.tool()(fn) or
// mcp.tool(name="x", description="...")(fn). It returns the kind and the inner call's callee text.
func decoratorCall(c graph.Call, inMCPTree bool) (graph.CapabilityKind, string, bool) {
	t := strings.TrimSpace(c.CalleeText)
	if !inMCPTree || !strings.HasSuffix(t, ")") || len(c.Args) != 1 || !isIdentifierText(c.Args[0].Text) {
		return "", "", false
	}
	open := strings.IndexByte(t, '(')
	if open <= 0 {
		return "", "", false
	}
	inner := t[:open]
	if !strings.Contains(inner, ".") {
		return "", "", false
	}
	switch parser.LastSegment(inner) {
	case "tool":
		return graph.CapabilityTool, inner, true
	case "prompt":
		return graph.CapabilityPrompt, inner, true
	case "resource":
		return graph.CapabilityResource, inner, true
	}
	return "", "", false
}

// emitDecoratorCall records mcp.tool(...)(fn): the name and description come from the inner
// call's arguments when given, otherwise from the function's own name and docstring, as with the
// @mcp.tool() decorator
func emitDecoratorCall(g *graph.Graph, idx index, kind graph.CapabilityKind, c graph.Call) {
	cap := graph.Capability{Kind: kind, Form: "decorator_call", File: c.File, Line: c.Line, HandlerText: c.Args[0].Text}
	var sym *graph.Symbol
	if id, ok := idx.resolve(c.Args[0].Text); ok {
		cap.Handler = id
		sym = g.Symbols[id]
	}
	if v, ok := decoratorArg(c.CalleeText, "name"); ok {
		cap.Name, cap.NameResolved = v, true
	} else if sym != nil {
		cap.Name, cap.NameResolved = sym.Name, true
	}
	if v, ok := decoratorArg(c.CalleeText, "description"); ok {
		cap.Description, cap.DescriptionResolved = v, true
	} else if sym != nil && sym.Doc != "" {
		cap.Description, cap.DescriptionResolved = sym.Doc, true
	}
	if kind == graph.CapabilityResource {
		cap.URI = uriLiteral.FindString(c.CalleeText)
	}
	g.Capabilities = append(g.Capabilities, cap)
}

// docstringDescription applies the Python SDKs' rule for a direct registration with no
// description argument: add_tool(fn) and Tool.from_function(fn) describe the tool with fn's
// docstring. It changes nothing for other languages or when a description argument was given.
func docstringDescription(g *graph.Graph, cap *graph.Capability) {
	if cap.DescriptionResolved || cap.Handler == "" {
		return
	}
	sym := g.Symbols[cap.Handler]
	f := g.Files[cap.File]
	if sym == nil || sym.Doc == "" || f == nil || language.ID(f.Language) != language.Python {
		return
	}
	cap.Description, cap.DescriptionResolved = sym.Doc, true
}

// wrappedHandler finds a handler the registration passes through a wrapping call as its last
// argument - registerTool("x", config, trackedTool("x", async () => {...})) or
// server.tool("x", withAuth(handler)): the wrapper's own function argument is the code that runs.
// It reads the wrapping call's arguments from the graph's record of that call.
func wrappedHandler(g *graph.Graph, idx index, callsByFile map[string][]int, c graph.Call) *graph.Arg {
	var last *graph.Arg
	for i := range c.Args {
		if c.Args[i].Keyword == "" {
			last = &c.Args[i]
		}
	}
	if last == nil || last.Literal || !looksLikeCall(last.Text) {
		return nil
	}
	open := strings.IndexByte(last.Text, '(')
	if open <= 0 {
		return nil
	}
	callee := strings.TrimSpace(last.Text[:open])
	for _, i := range callsByFile[c.File] {
		w := &g.Calls[i]
		if w.CalleeText != callee || w.Line < c.Line || !strings.HasPrefix(last.Text, w.CalleeText) {
			continue
		}
		// The recorded call must be this argument: its arguments appear in the argument's text
		match := true
		for _, a := range w.Args {
			if !strings.Contains(last.Text, a.Text) {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		for j := len(w.Args) - 1; j >= 0; j-- {
			a := &w.Args[j]
			if a.HandlerID != "" {
				return a
			}
			if !a.Literal && isIdentifierText(a.Text) {
				if _, ok := idx.resolve(a.Text); ok {
					return a
				}
			}
		}
		return nil
	}
	return nil
}

// sortedSymbols is every symbol of g by file, line and id
func sortedSymbols(g *graph.Graph) []*graph.Symbol {
	out := make([]*graph.Symbol, 0, len(g.Symbols))
	for _, s := range g.Symbols {
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b *graph.Symbol) int {
		if a.File != b.File {
			return strings.Compare(a.File, b.File)
		}
		if a.Line != b.Line {
			return a.Line - b.Line
		}
		return strings.Compare(string(a.ID), string(b.ID))
	})
	return out
}
