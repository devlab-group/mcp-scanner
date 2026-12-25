package parser

import (
	"testing"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/devlab-group/mcp-scanner/internal/source/language"
)

// The TypeScript grammar reads `await f<T>(x)` as a call whose function is `await f`; the function
// called is f, as for `await f(x)`
func TestAwaitedGenericCallee(t *testing.T) {
	for _, c := range []struct{ src, want string }{
		{"async function h(a) { return await runJson<Pod>(a.cmd); }", "runJson"},
		{"async function h(a) { return await this.http.get<Page>(a.url); }", "this.http.get"},
		{"async function h(a) { return await fetchWithRetry<T & { status?: number }>(a.url); }", "fetchWithRetry"},
		{"async function h(a) { return await runJson(a.cmd); }", "runJson"},
		{"function h(a) { return runJson<Pod>(a.cmd); }", "runJson"},
	} {
		lang, err := language.ByID(language.TypeScript).Language()
		if err != nil {
			t.Fatal(err)
		}
		p := sitter.NewParser()
		if err := p.SetLanguage(lang); err != nil {
			t.Fatal(err)
		}
		src := []byte(c.src)
		tree := p.Parse(src, nil)
		var got string
		var walk func(n *sitter.Node)
		walk = func(n *sitter.Node) {
			if got == "" && n.Kind() == "call_expression" {
				got, _, _ = calleeAndArgs(language.TypeScript, n, src, false)
			}
			for i := range n.NamedChildCount() {
				if ch := n.NamedChild(i); ch != nil {
					walk(ch)
				}
			}
		}
		walk(tree.RootNode())
		tree.Close()
		p.Close()
		if got != c.want {
			t.Errorf("%s: callee %q, want %q", c.src, got, c.want)
		}
	}
}
