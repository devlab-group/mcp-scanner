package behavioral

import "github.com/devlab-group/mcp-scanner/internal/source/graph"

// nestedEffect reports whether the handler, or a function it reaches, defines a function inside
// itself - a callback, a lambda, a nested def - that nothing the walk follows calls, and that makes
// a call of the category. The walk follows calls, not the functions handed to them
// (urls.map(u => fetch(u, H)), files.forEach(f => execFileSync("git", ["add", f])),
// asyncio.to_thread(fn, x)): what such a function sends or runs, and with what, is not read, so
// "every request goes to the server's own service" or "every process is a fixed program" cannot be
// claimed. A class the handler reaches is no such function: its methods are read when called.
func nestedEffect(g *graph.Graph, handler graph.SymbolID, reached map[graph.SymbolID]bool, cat category) bool {
	var outer []*graph.Symbol
	add := func(id graph.SymbolID) {
		if s := g.Symbols[id]; s != nil && s.Kind != graph.KindClass && s.EndLine > s.Line {
			outer = append(outer, s)
		}
	}
	add(handler)
	for id := range reached {
		add(id)
	}
	if len(outer) == 0 {
		return false
	}
	files := map[string][]*graph.Symbol{}
	for _, s := range outer {
		files[s.File] = append(files[s.File], s)
	}
	for id, n := range g.Symbols {
		if n == nil || id == handler || reached[id] {
			continue
		}
		in := false
		for _, s := range files[n.File] {
			if n.Line >= s.Line && n.EndLine <= s.EndLine && (n.Line > s.Line || n.EndLine < s.EndLine) {
				in = true
				break
			}
		}
		if !in {
			continue
		}
		for _, c := range g.CallsFrom(id) {
			if got, ok := categoryOf(c.CalleeText); ok && got == cat || cat == catProcess && startsProcess(c.CalleeText) {
				return true
			}
		}
	}
	return false
}
