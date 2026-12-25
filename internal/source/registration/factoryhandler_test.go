package registration

import (
	"testing"

	"github.com/devlab-group/mcp-scanner/internal/source/graph"
	"github.com/devlab-group/mcp-scanner/internal/source/language"
)

// handlerAt names the handler symbol of the capability registered on line
func handlerAt(g *graph.Graph, line int) (name string, symLine int) {
	for _, c := range g.Capabilities {
		if c.Line == line {
			if s := g.Symbols[c.Handler]; s != nil {
				return s.Name, s.Line
			}
			return "", 0
		}
	}
	return "<no capability>", 0
}

// A handler passed as a call to the project's own function is what that call returns: an inline
// arrow, a local function of that name, or what another factory returns
func TestDiscover_HandlerReturnedByAFactory(t *testing.T) {
	g := buildGraph(t, map[language.ID]map[string]string{
		language.TypeScript: {
			"tool.ts": `export function listing(flags: string) {
  return async ({ dir }: { dir: string }) => {
    return dir + flags;
  };
}

export function buildChannel(name: string) {
  const invoke = (payload: unknown) => payload;
  const fn = async (args: unknown) => {
    return invoke(args);
  };
  return fn;
}

export function defaultTool(name: string) {
  const fn = buildChannel(name);
  return fn;
}

export function direct(name: string) {
  return buildChannel(name);
}
`,
			"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const server = new McpServer({ name: "x", version: "1" });
server.tool("list", "List.", {}, listing("-la"));
server.tool("two", "Two levels.", {}, defaultTool("two"));
server.tool("call", "Returns a call.", {}, direct("call"));
server.registerTool("reg", { description: "Config form." }, defaultTool("reg"));
`,
		},
	})
	Discover(g)
	for line, want := range map[int]struct {
		name string
		line int
	}{3: {"<anonymous>", 2}, 4: {"fn", 9}, 5: {"fn", 9}, 6: {"fn", 9}} {
		if name, l := handlerAt(g, line); name != want.name || l != want.line {
			t.Errorf("registration on line %d: handler %s:%d, want %s:%d", line, name, l, want.name, want.line)
		}
	}
}

func TestDiscover_PythonFactoryReturnsInnerDef(t *testing.T) {
	g := buildGraph(t, map[language.ID]map[string]string{
		language.Python: {
			"server.py": `from mcp.server.fastmcp import FastMCP
mcp = FastMCP("docs")

def make_reader(base):
    def read_doc(path: str) -> str:
        """Read a document."""
        return base + path
    return read_doc

mcp.add_tool(make_reader("/srv"), name="read_doc", description="Read a document.")
`,
		},
	})
	Discover(g)
	if name, l := handlerAt(g, 10); name != "read_doc" || l != 5 {
		t.Fatalf("handler %s:%d, want read_doc:5 (%+v)", name, l, g.Capabilities)
	}
}

func TestDiscover_GoFactoryReturnsFuncLiteral(t *testing.T) {
	g := buildGraph(t, map[language.ID]map[string]string{
		language.Go: {
			"main.go": `package main

import "github.com/mark3labs/mcp-go/server"

func readHandler(base string) server.ToolHandlerFunc {
	return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return nil, nil
	}
}

func main() {
	s := server.NewMCPServer("x", "1")
	s.AddTool(mcp.NewTool("read"), readHandler("/srv"))
}
`,
		},
	})
	Discover(g)
	if name, l := handlerAt(g, 13); l != 6 {
		t.Fatalf("handler %s:%d, want the func literal on line 6 (%+v)", name, l, g.Capabilities)
	}
}

// What the factory returns is not visibly a function, or the call cannot be followed: the
// handler stays unknown, as before
func TestDiscover_FactoryHandlerStaysUnknown(t *testing.T) {
	g := buildGraph(t, map[language.ID]map[string]string{
		language.TypeScript: {
			"tool.ts": `const HANDLERS: Record<string, any> = {};
export function pick(kind: string) {
  return HANDLERS[kind];
}

export function twoFns(flag: boolean) {
  const a = async () => 1;
  const b = async () => 2;
  let fn = a;
  if (flag) { fn = b; }
  return fn;
}

export function oneLine() {
  return async (xs: string[]) => xs.map((x) => x.trim());
}
`,
			"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const server = new McpServer({ name: "x", version: "1" });
server.tool("pick", "Pick.", {}, pick("a"));
server.tool("two", "Two.", {}, twoFns(true));
server.tool("dep", "Dependency.", {}, makeHandlerFromSomeLibrary("x"));
server.tool("line", "One line.", {}, oneLine());
`,
		},
	})
	Discover(g)
	for _, line := range []int{3, 4, 5} {
		if name, _ := handlerAt(g, line); name != "" {
			t.Errorf("registration on line %d: handler %q, want unknown", line, name)
		}
	}
	// the inner (x) => x.trim() starts on the returned arrow's line and may hold its symbol id:
	// it must never be taken for the handler
	for _, c := range g.Capabilities {
		if s := g.Symbols[c.Handler]; c.Line == 6 && s != nil && (len(s.Params) != 1 || s.Params[0] != "xs") {
			t.Errorf("one-line factory: handler with params %v, want unknown or the outer arrow", s.Params)
		}
	}
}
