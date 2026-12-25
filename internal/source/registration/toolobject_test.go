package registration

import (
	"strings"
	"testing"

	"github.com/devlab-group/mcp-scanner/internal/source/graph"
	"github.com/devlab-group/mcp-scanner/internal/source/language"
)

const lowLevelServer = `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { tools } from "./tools.js";
const server = new Server({ name: "x", version: "1" }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }));
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const tool = tools.find((t) => t.name === request.params.name);
  return tool.handler(request.params.arguments);
});
`

// tool objects keyed by name: form, handler symbol name and line
func toolObjects(g *graph.Graph) map[string]graph.Capability {
	out := map[string]graph.Capability{}
	for _, c := range g.Capabilities {
		if strings.HasPrefix(c.Form, "descriptor") {
			out[c.Name] = c
		}
	}
	return out
}

// A tool declared as one object - a name, an input schema and a function under a handler key -
// is a tool with that handler, whether addTool gets it whole or a low-level server lists it. An
// object without a schema (a chat command, a CLI command), with a handler that is no function, or
// in a tree that imports no MCP SDK is not.
func TestDiscover_ToolObjects(t *testing.T) {
	for _, c := range []struct {
		name  string
		files map[string]string
		want  map[string]string // tool name -> "form handler-line"
	}{
		{"objects in an array a low-level server lists and dispatches", map[string]string{
			"server.ts": lowLevelServer,
			"tools.ts": `const trace = {
  name: "trace_route",
  description: "Show the path to a host",
  inputSchema: { type: "object", properties: { host: { type: "string" } } },
  handler: async (args: any) => args.host,
};
const uptime = { name: "uptime", inputSchema: {}, handler: async () => "up" };
export const tools = [trace, uptime];
`}, map[string]string{"trace_route": "descriptor 5", "uptime": "descriptor 7"}},
		{"addTool with one object and execute", map[string]string{"server.ts": `import { FastMCP } from "fastmcp";
import { z } from "zod";
const server = new FastMCP({ name: "x", version: "1" });
server.addTool({
  name: "read_note",
  description: "Read one note",
  parameters: z.object({ file: z.string() }),
  execute: async (args) => args.file,
});
`}, map[string]string{"read_note": "descriptor 8"}},
		{"a method as the handler", map[string]string{"server.ts": lowLevelServer, "tools.ts": `export const tools = [{
  name: "echo",
  inputSchema: { type: "object" },
  async execute(args: any) {
    return args.text;
  },
}];
`}, map[string]string{"echo": "descriptor 4"}},
		{"a handler named by a function, a name from a constant", map[string]string{"server.ts": lowLevelServer, "tools.ts": `const TOOL_NAME = "lookup";
async function doLookup(args: any) {
  return args.key;
}
export const tools = [{ name: TOOL_NAME, description: "Look a key up", schema: {}, handler: doLookup }];
`}, map[string]string{"lookup": "descriptor 2"}},
		{"objects only exported, nothing registers them", map[string]string{"index.ts": `import type { Tool } from "@modelcontextprotocol/sdk/types.js";
export const save = {
  name: "save",
  inputSchema: { type: "object" } as Tool["inputSchema"],
  handler: async (args: any) => args.path,
};
`}, map[string]string{"save": "descriptor_export 5"}},
		{"a registration that names the tool without a handler gives way", map[string]string{"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { uploadTool } from "./tools.js";
const server = new McpServer({ name: "x", version: "1" });
server.tool("upload_document", "Upload a document", {}, makeHandler(uploadTool));
`, "tools.ts": `export const uploadTool = {
  name: "upload_document",
  inputSchema: { type: "object" },
  handler: async (args: any) => args.path,
};
`}, map[string]string{"upload_document": "descriptor 4"}},
		// controls
		{"a tool listed and dispatched by a low-level server under the same name", map[string]string{"server.ts": `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { loginTool } from "./tools.js";
const server = new Server({ name: "x", version: "1" }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [{ name: "login", description: "Log in", inputSchema: {} }] }));
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  return loginTool.handler(request.params.arguments);
});
`, "tools.ts": `export const loginTool = {
  name: "login",
  inputSchema: { type: "object" },
  handler: async (args: any) => args.token,
};
`}, nil},
		{"a CLI command object", map[string]string{"server.ts": lowLevelServer, "tools.ts": "export const tools = [];\nconst cmd = { command: \"rollback <r>\", describe: \"Roll back\", builder: {}, handler: (argv: any) => argv.r };\n"}, nil},
		{"a chat command with no schema", map[string]string{"server.ts": lowLevelServer, "tools.ts": "export const tools = [];\nconst ping = { name: \"ping\", description: \"Ping!\", execute: async (msg: any) => msg };\n"}, nil},
		{"a handler that is no function", map[string]string{"server.ts": lowLevelServer, "tools.ts": "export const tools = [{ name: \"search\", inputSchema: {}, handler: \"search_v2\" }];\n"}, nil},
		{"an agent framework's tool object that no MCP file reaches", map[string]string{"server.ts": lowLevelServer, "tools.ts": "export const tools = [];\n",
			".pi/extensions/units.ts": "import { Type } from \"@sinclair/typebox\";\nexport const unitTool = { name: \"units\", parameters: Type.Object({}), async execute(id: string, params: any) { return params.query; } };\n"}, nil},
		{"no MCP SDK in the tree", map[string]string{"tools.ts": "export const steps = [{ name: \"build\", schema: {}, run: async (args: any) => args }];\n"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := buildGraph(t, map[language.ID]map[string]string{language.TypeScript: c.files})
			Discover(g)
			got := map[string]string{}
			for name, cp := range toolObjects(g) {
				line := 0
				if s := g.Symbols[cp.Handler]; s != nil {
					line = s.Line
				}
				got[name] = cp.Form + " " + itoa(line)
				if !cp.NameResolved {
					t.Errorf("%s: name not resolved", name)
				}
			}
			if len(got) != len(c.want) {
				t.Fatalf("tool objects %v, want %v", got, c.want)
			}
			for k, v := range c.want {
				if got[k] != v {
					t.Errorf("%s: %q, want %q", k, got[k], v)
				}
			}
			// addTool({ ... }) leaves no second, unresolved registration of the same tool
			for _, cp := range g.Capabilities {
				if cp.Kind == graph.CapabilityTool && !cp.NameResolved && cp.Handler == "" {
					t.Errorf("an unresolved registration is left at %s:%d", cp.File, cp.Line)
				}
			}
		})
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// A tool object's description is what the client lists: literals joined with + are read as the
// joined text, and a value read neither as a literal nor as a name (a template with a
// substitution) is unknown, never an empty description; an object without a description key
// lists an empty one
func TestToolObjectDescription(t *testing.T) {
	for _, c := range []struct {
		name, desc string
		want       string
		resolved   bool
	}{
		{"literals joined with +", `description: "Read one note. " + "Pass the name list_notes returns.",`, "Read one note. Pass the name list_notes returns.", true},
		{"a template with a substitution", "description: `Read a note of ${OWNER}`,", "", false},
		{"no description key", "", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			tools := "const OWNER = process.env.OWNER;\nexport const tools = [{\n  name: \"read_note\",\n  " + c.desc + "\n  inputSchema: { type: \"object\" },\n  handler: async (args: any) => args.name,\n}];\n"
			g := buildGraph(t, map[language.ID]map[string]string{language.TypeScript: {"server.ts": lowLevelServer, "tools.ts": tools}})
			Discover(g)
			cp, ok := toolObjects(g)["read_note"]
			if !ok {
				t.Fatalf("no read_note tool object: %+v", g.Capabilities)
			}
			if cp.Description != c.want || cp.DescriptionResolved != c.resolved {
				t.Fatalf("description %q resolved %v, want %q %v", cp.Description, cp.DescriptionResolved, c.want, c.resolved)
			}
		})
	}
}
