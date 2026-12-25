package registration

import (
	"testing"

	"github.com/devlab-group/mcp-scanner/internal/source/graph"
	"github.com/devlab-group/mcp-scanner/internal/source/language"
)

func capByLine(g *graph.Graph, file string, line int) *graph.Capability {
	for i := range g.Capabilities {
		if c := &g.Capabilities[i]; c.File == file && c.Line == line {
			return c
		}
	}
	return nil
}

// server.tool(TOOL_X, "description", ...): the constant is the name and the literal the description,
// whether the constant is in the same file, in a constant map, or exported by another file
func TestDiscover_ToolNameFromConstant(t *testing.T) {
	g := buildGraph(t, map[language.ID]map[string]string{
		language.TypeScript: {
			"names.ts": `export const TOOL_REMOTE = "remote_tool";
`,
			"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { TOOL_REMOTE } from "./names.js";
const server = new McpServer({ name: "x", version: "1" });
export const TOOL_LOCAL = "local_tool";
const TOOLS = { open: "open_doc" } as const;
server.tool(TOOL_LOCAL, "Local description.", {}, async () => ({ content: [] }));
server.tool(TOOLS.open, "Map description.", {}, async () => ({ content: [] }));
server.tool(TOOL_REMOTE, "Remote description.", {}, async () => ({ content: [] }));
server.tool("plain", "Plain description.", {}, async () => ({ content: [] }));
`,
		},
	})
	Discover(g)
	for line, want := range map[int][2]string{
		6: {"local_tool", "Local description."},
		7: {"open_doc", "Map description."},
		8: {"remote_tool", "Remote description."},
		9: {"plain", "Plain description."},
	} {
		c := capByLine(g, "server.ts", line)
		if c == nil || !c.NameResolved || c.Name != want[0] || c.Description != want[1] {
			t.Errorf("line %d: got %+v, want name %q and description %q", line, c, want[0], want[1])
		}
	}
}

// A lower-case name in the first slot is a parameter more often than a constant: another file's
// constant of that name is not taken. (With nothing resolved, the literal rule still applies as
// before: a parameter cannot be told from a name without a constant behind it.)
func TestDiscover_ToolNameParameterIsNotGuessed(t *testing.T) {
	g := buildGraph(t, map[language.ID]map[string]string{
		language.TypeScript: {
			"other.ts": `export const name = "unrelated";
`,
			"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const server = new McpServer({ name: "x", version: "1" });
export function add(name: string) {
  server.tool(name, "Forwarded description.", {}, async () => ({ content: [] }));
}
`,
		},
	})
	Discover(g)
	for _, c := range g.Capabilities {
		if c.File == "server.ts" && c.Line == 4 && c.NameResolved && c.Name == "unrelated" {
			t.Fatalf("name guessed as %q: %+v", c.Name, c)
		}
	}
}

// A test helper that passes a client first and the tool name second keeps the literal as the name
func TestDiscover_ClientBeforeToolNameKeepsTheLiteral(t *testing.T) {
	g := buildGraph(t, map[language.ID]map[string]string{
		language.TypeScript: {
			"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const server = new McpServer({ name: "x", version: "1" });
server.tool("send_message", "Send a message.", {}, async () => ({ content: [] }));
`,
			"test/send.test.ts": `export async function check(h: any, client: any) {
  await h.tool(client, "send_message", { text: "hi" });
}
`,
		},
	})
	Discover(g)
	for _, c := range g.Capabilities {
		if c.File == "test/send.test.ts" && c.NameResolved && c.Name != "send_message" {
			t.Fatalf("name %q, want the literal send_message: %+v", c.Name, c)
		}
	}
}
