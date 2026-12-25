package parser

import (
	"context"
	"reflect"
	"sort"
	"testing"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/devlab-group/mcp-scanner/internal/source/language"
)

func paramBindingsOf(t *testing.T, id language.ID, src string) []string {
	t.Helper()
	adapter := language.ByID(id)
	lang, err := adapter.Language()
	if err != nil {
		t.Fatal(err)
	}
	p := sitter.NewParser()
	defer p.Close()
	if err := p.SetLanguage(lang); err != nil {
		t.Fatal(err)
	}
	tree := p.Parse([]byte(src), nil)
	defer tree.Close()

	q, err := adapter.Query("symbols")
	if err != nil {
		t.Fatal(err)
	}
	qc := sitter.NewQueryCursor()
	defer qc.Close()
	matches := qc.Matches(q, tree.RootNode(), []byte(src))
	m := matches.Next()
	if m == nil {
		t.Fatalf("no function found in %q", src)
	}
	def := m.Captures[0].Node
	list := ParamList(&def)
	if list == nil {
		t.Fatalf("no parameter list found in %q", src)
	}
	param := list.NamedChild(0)
	if param == nil {
		t.Fatalf("no parameter found in %q", src)
	}
	names := ParamBindings(id, param, []byte(src))
	sort.Strings(names)
	return names
}

func TestParamBindings_Destructured(t *testing.T) {
	cases := []struct {
		name string
		id   language.ID
		src  string
		want []string
	}{
		{"js plain identifier", language.JavaScript, `const h = (path) => { exec(path); };`, []string{"path"}},
		{"js object shorthand", language.JavaScript, `const h = ({ path }) => { exec(path); };`, []string{"path"}},
		{"js object multiple", language.JavaScript, `const h = ({ a, b }) => { exec(a); };`, []string{"a", "b"}},
		{"js array pattern", language.JavaScript, `const h = ([a, b]) => { exec(a); };`, []string{"a", "b"}},
		{"js rest element", language.JavaScript, `const h = ({ path, ...rest }) => { exec(path); };`, []string{"path", "rest"}},
		{"ts typed destructure", language.TypeScript, `const h = ({ path }: { path: string }) => { exec(path); };`, []string{"path"}},
		{"ts function declaration multi", language.TypeScript, `async function h({ a, b }: { a: string, b: string }) { exec(a); }`, []string{"a", "b"}},
		{"ts renamed binding", language.TypeScript, `async function h({ path: p }: { path: string }) { exec(p); }`, []string{"p"}},
		{"ts nested binding", language.TypeScript, `async function h({ a: { b } }: { a: { b: string } }) { exec(b); }`, []string{"b"}},
		{"ts default value", language.TypeScript, `async function h({ path = "x" }: { path?: string }) { exec(path); }`, []string{"path"}},
		{"go compact multi-name", language.Go, `func h(a, b string) { exec(a); }`, []string{"a", "b"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := paramBindingsOf(t, c.id, c.src)
			if len(got) != len(c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Fatalf("got %v, want %v", got, c.want)
				}
			}
		})
	}
}

// A destructured JavaScript/TypeScript parameter keeps its place under the first name it binds,
// never a name from a default value
func TestParamNamesOfAPatternSkipsDefaults(t *testing.T) {
	res, err := ParseFile(context.Background(), language.ByID(language.TypeScript), "a.ts",
		[]byte("import path from \"node:path\";\nfunction convert({ url, root = path.resolve(\".\") }: any, extra: string) { return url + root + extra; }\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range res.Symbols {
		if s.Name == "convert" {
			if len(s.Params) != 2 || s.Params[0] != "url" || s.Params[1] != "extra" {
				t.Fatalf("params %v, want [url extra]", s.Params)
			}
			return
		}
	}
	t.Fatal("no convert symbol")
}

// A destructured parameter binds every name of its pattern in ParamBinds, also under a JavaScript
// default object (K19); a plain list has none
func TestParamBindsOfPatterns(t *testing.T) {
	for _, c := range []struct {
		id        language.ID
		file, src string
		params    []string
		binds     [][]string
	}{
		{language.TypeScript, "a.ts", "async function handle({ city, callback }: any, extra: string) { return city + callback + extra; }\n",
			[]string{"city", "extra"}, [][]string{{"city", "callback"}, {"extra"}}},
		{language.JavaScript, "a.js", "const T = 5;\nasync function handle({ url, timeout = T } = {}) { return url + timeout; }\n",
			[]string{"url"}, [][]string{{"url", "timeout"}}},
		{language.JavaScript, "a.js", "async function handle(url, timeout = 5) { return url + timeout; }\n",
			[]string{"url", "timeout"}, nil},
	} {
		res, err := ParseFile(context.Background(), language.ByID(c.id), c.file, []byte(c.src))
		if err != nil {
			t.Fatal(err)
		}
		var found bool
		for _, s := range res.Symbols {
			if s.Name != "handle" {
				continue
			}
			found = true
			if !reflect.DeepEqual(s.Params, c.params) || !reflect.DeepEqual(s.ParamBinds, c.binds) {
				t.Errorf("%s: params %v binds %v, want %v %v", c.src, s.Params, s.ParamBinds, c.params, c.binds)
			}
		}
		if !found {
			t.Fatalf("%s: no handle symbol", c.src)
		}
	}
}
