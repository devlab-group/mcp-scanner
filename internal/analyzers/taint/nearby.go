package taint

import (
	"path"
	"strings"

	"github.com/devlab-group/mcp-scanner/internal/source/graph"
)

// buildOutputDirs are folders that hold a compiled copy of the sources next to them: dist/x.js
// built from src/x.ts. srcDirs are the source side of the same pair.
var buildOutputDirs = map[string]bool{"dist": true, "build": true, "out": true, "esm": true, "cjs": true, "umd": true}
var srcDirs = map[string]bool{"src": true, "lib": true}

// resolveNearby chooses between same-named definitions without the calling file's imports, in
// two cases where the language itself decides:
//   - a committed build copy: src/server.ts and dist/server.js define the same function, so for a
//     caller in the sources the pair is the source definition. A caller inside the build folder is
//     left as before (unresolved while both copies exist), so the compiled copy of a handler does
//     not repeat every finding of the sources;
//   - a call with no receiver, or on this/self/cls, where the calling file defines the name
//     itself: a bare readNote(x) means the function of its own module, and this.save(x) a method
//     of a class in the same file. A bare call only takes a plain function, a this/self call only
//     a method; two such definitions in the file leave the call unresolved as before.
func (c *ctx) resolveNearby(file, calleeText string, cands []graph.SymbolID) (*graph.Symbol, bool) {
	var syms []*graph.Symbol
	for _, id := range cands {
		if sym := c.g.Symbols[id]; sym != nil && (sym.Kind == graph.KindFunction || sym.Kind == graph.KindMethod) {
			syms = append(syms, sym)
		}
	}
	if inBuildOutput(file) {
		return nil, false
	}
	syms = withoutBuildTwins(syms)
	if len(syms) == 1 {
		return syms[0], true
	}
	text := strings.TrimSpace(calleeText)
	bare := isPlainIdent(text)
	onSelf := false
	for _, p := range []string{"this.", "self.", "cls."} {
		if rest, ok := strings.CutPrefix(text, p); ok && isPlainIdent(rest) {
			onSelf = true
		}
	}
	if !bare && !onSelf {
		return nil, false
	}
	var local *graph.Symbol
	for _, sym := range syms {
		if sym.File != file {
			continue
		}
		if bare && sym.Receiver != "" || onSelf && sym.Receiver == "" {
			continue
		}
		if local != nil {
			return nil, false
		}
		local = sym
	}
	return local, local != nil
}

// withoutBuildTwins drops, of each source/build pair defining the same name, the build copy. A
// definition with no twin stays.
func withoutBuildTwins(syms []*graph.Symbol) []*graph.Symbol {
	if len(syms) < 2 {
		return syms
	}
	byKey := map[string][]*graph.Symbol{}
	for _, s := range syms {
		k := twinKey(s.File) + "\x00" + s.Receiver
		byKey[k] = append(byKey[k], s)
	}
	var out []*graph.Symbol
	for _, s := range syms {
		group := byKey[twinKey(s.File)+"\x00"+s.Receiver]
		if len(group) > 1 && hasBothSides(group) && inBuildOutput(s.File) {
			continue
		}
		out = append(out, s)
	}
	return out
}

func hasBothSides(group []*graph.Symbol) bool {
	build, source := false, false
	for _, s := range group {
		if inBuildOutput(s.File) {
			build = true
		} else {
			source = true
		}
	}
	return build && source
}

// inBuildOutput reports whether a file lies under a build output folder (dist/, build/, ...)
func inBuildOutput(file string) bool {
	for _, seg := range strings.Split(strings.ReplaceAll(file, "\\", "/"), "/") {
		if buildOutputDirs[seg] {
			return true
		}
	}
	return false
}

// twinKey is a file's path with its last source or build folder and its extension removed:
// packages/a/src/x.ts and packages/a/dist/x.js both give packages/a/x
func twinKey(file string) string {
	segs := strings.Split(strings.ReplaceAll(file, "\\", "/"), "/")
	for i := len(segs) - 2; i >= 0; i-- {
		if buildOutputDirs[segs[i]] || srcDirs[segs[i]] {
			segs = append(segs[:i:i], segs[i+1:]...)
			break
		}
	}
	p := strings.Join(segs, "/")
	return strings.TrimSuffix(p, path.Ext(p))
}
