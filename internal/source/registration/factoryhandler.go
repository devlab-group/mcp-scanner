package registration

import (
	"regexp"
	"strings"

	"github.com/devlab-group/mcp-scanner/internal/source/graph"
)

// maxFactoryDepth bounds how many factories deep a handler is followed: default_tool returns
// what build_channel returns, which returns its local fn
const maxFactoryDepth = 3

// factoryHandler resolves a handler argument that is a call to an in-repo function returning a
// function - server.tool("x", schema, listingTool("-la")), add_tool(make_reader(BASE), ...).
// cand is the argument already taken as the handler, nil for the last positional one. It
// returns the argument and the symbol of the function the call returns, or "" when the call
// does not resolve to exactly one project function that visibly returns a function.
func factoryHandler(g *graph.Graph, idx index, c graph.Call, cand *graph.Arg) (*graph.Arg, graph.SymbolID) {
	if cand == nil {
		for i := range c.Args {
			if c.Args[i].Keyword == "" {
				cand = &c.Args[i]
			}
		}
	}
	if cand == nil || cand.Literal || cand.HandlerID != "" {
		return nil, ""
	}
	id, ok := calledFunction(idx, cand.Text)
	if !ok {
		return nil, ""
	}
	if h, ok := returnedFunction(g, idx, id, 0); ok {
		return cand, h
	}
	return nil, ""
}

// calledFunction resolves the callee of call text "f(...)" or "mod.f(...)" to one project symbol
func calledFunction(idx index, text string) (graph.SymbolID, bool) {
	text = strings.TrimSpace(text)
	if !looksLikeCall(text) {
		return "", false
	}
	open := strings.IndexByte(text, '(')
	if open <= 0 {
		return "", false
	}
	callee := strings.TrimSpace(text[:open])
	if !isIdentifierText(callee) {
		return "", false
	}
	return idx.resolve(callee)
}

// functionLiteralText is the start of an inline function in the returned value: an arrow
// function, a function expression or a Go func literal
var functionLiteralText = regexp.MustCompile(`^(async\s+)?(function\b|\(|[A-Za-z_$][\w$]*\s*=>)|^func\s*\(`)

func returnedFunction(g *graph.Graph, idx index, id graph.SymbolID, depth int) (graph.SymbolID, bool) {
	if depth >= maxFactoryDepth {
		return "", false
	}
	f := g.Symbols[id]
	if f == nil || f.Kind == graph.KindClass {
		return "", false
	}
	rt := strings.TrimSpace(f.ReturnText)
	switch {
	case rt == "":
		return "", false
	case functionLiteralText.MatchString(rt) && f.ReturnLine > 0:
		// return async (args) => {...}: the nested function that starts where the value does
		// Two anonymous functions starting on one line share a symbol id, so the one recorded
		// there may be a function inside the returned one: its parameters must be the returned
		// function's own, read from the value's header
		header := functionHeader(rt)
		if s := nestedFunction(g, f, func(s *graph.Symbol) bool { return s.Line == f.ReturnLine }); s != nil && paramsIn(s.Params, header) {
			return s.ID, true
		}
		return "", false
	case isBareName(rt):
		// return handler: a function of that name defined inside this one
		if s := nestedFunction(g, f, func(s *graph.Symbol) bool { return s.Name == rt }); s != nil {
			return s.ID, true
		}
		// const fn = build_channel(ctx); return fn
		if next, ok := calledFunction(idx, f.ReturnBinding); ok && next != id {
			return returnedFunction(g, idx, next, depth+1)
		}
		return "", false
	default:
		// return build_channel(ctx)
		if next, ok := calledFunction(idx, rt); ok && next != id {
			return returnedFunction(g, idx, next, depth+1)
		}
		return "", false
	}
}

// functionHeader is the part of an inline function's text before its body: up to the arrow of
// an arrow function, up to the opening brace of a function expression or a Go func literal
func functionHeader(text string) string {
	if i := strings.Index(text, "=>"); i >= 0 {
		return text[:i]
	}
	if i := strings.IndexByte(text, '{'); i >= 0 {
		return text[:i]
	}
	return text
}

var wordRe = regexp.MustCompile(`[A-Za-z_$][\w$]*`)

// paramsIn reports whether every recorded parameter name is a word of header
func paramsIn(params []string, header string) bool {
	words := map[string]bool{}
	for _, w := range wordRe.FindAllString(header, -1) {
		words[w] = true
	}
	for _, p := range params {
		if !words[p] {
			return false
		}
	}
	return true
}

func isBareName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r == '_' || r == '$' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
		case i > 0 && r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return true
}

// nestedFunction is the one function or method symbol inside f's own lines that match accepts;
// when several start on the same line, the one that ends last. Two matches that cannot be told
// apart that way - separate lines, or the same lines - are ambiguous and give nil.
func nestedFunction(g *graph.Graph, f *graph.Symbol, match func(*graph.Symbol) bool) *graph.Symbol {
	var best *graph.Symbol
	tie := false
	for _, s := range g.Symbols {
		if s.ID == f.ID || s.File != f.File || s.Kind == graph.KindClass || s.Line < f.Line || s.EndLine > f.EndLine || !match(s) {
			continue
		}
		switch {
		case best == nil:
			best = s
		case s.Line != best.Line:
			return nil
		case s.EndLine > best.EndLine:
			best, tie = s, false
		case s.EndLine == best.EndLine:
			tie = true
		}
	}
	if tie {
		return nil
	}
	return best
}
