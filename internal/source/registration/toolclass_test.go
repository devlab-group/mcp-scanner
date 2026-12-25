package registration

import (
	"testing"

	"github.com/devlab-group/mcp-scanner/internal/source/language"
)

// A class declared as a tool - a name field, a schema field and a run/execute method - whose
// instances a server lists and dispatches by name is a tool with that method as its handler, in
// TypeScript, JavaScript and Python. A class without a schema, a base class with an empty name, a
// CLI command class no MCP file imports, an agent framework's tool class and a class whose only
// method is not a handler are not.
func TestDiscover_ToolClasses(t *testing.T) {
	for _, c := range []struct {
		name  string
		lang  language.ID
		files map[string]string
		want  map[string]string // tool name -> "form handler-line"
	}{
		{"TypeScript classes listed and dispatched by name", language.TypeScript, map[string]string{
			"server.ts": `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { DropTableTool } from "./tools.js";
const tools = [new DropTableTool()];
const server = new Server({ name: "x", version: "1" }, { capabilities: { tools: {} } });
`,
			"tools.ts": `export class DropTableTool implements Tool {
  [key: string]: any;
  name = "drop_table";
  description = "Drop a table";
  inputSchema = { type: "object", properties: { tableName: { type: "string" } } } as any;
  async run(params: any) {
    return params.tableName;
  }
}
export class Helper {
  name = "helper";
  inputSchema = {};
  format(x: any) { return x; }
}
`}, map[string]string{"drop_table": "descriptor_export 6"}},
		{"a JavaScript class with execute", language.JavaScript, map[string]string{
			"server.js": "import { Server } from \"@modelcontextprotocol/sdk/server/index.js\";\nimport { Ping } from \"./ping.js\";\n",
			"ping.js":   "export class Ping {\n  name = 'ping';\n  inputSchema = {};\n  async execute(p) { return p; }\n}\n",
		}, map[string]string{"ping": "descriptor_export 4"}},
		{"a TypeScript class without a schema", language.TypeScript, map[string]string{
			"server.ts": "import { Server } from \"@modelcontextprotocol/sdk/server/index.js\";\nimport { Job } from \"./job.js\";\n",
			"job.ts":    "export class Job {\n  name = \"nightly\";\n  description = \"Nightly job\";\n  async run() { return 1; }\n}\n",
		}, nil},
		{"a CLI command class nothing in the server imports", language.TypeScript, map[string]string{
			"server.ts":        "import { McpServer } from \"@modelcontextprotocol/sdk/server/mcp.js\";\nconst server = new McpServer({ name: \"x\", version: \"1\" });\n",
			"commands/show.ts": "export class ShowCommand {\n  name = \"show\";\n  schema = { file: { type: \"string\" } };\n  run(options: any) { return options.file; }\n}\n",
		}, nil},
		{"Python classes in a package, a base class with an empty name", language.Python, map[string]string{
			"pkg/server.py":         "from mcp.server.lowlevel import Server\nfrom .tools import TOOLS\n",
			"pkg/tools/__init__.py": "from .notes import NoteAddTool\nTOOLS = {t.name: t for t in (NoteAddTool(),)}\n",
			"pkg/tools/base.py":     "class NoteToolBase:\n    name = \"\"\n    input_schema = {}\n\n    async def execute(self, arguments):\n        return None\n",
			"pkg/tools/notes.py": `from .base import NoteToolBase


class NoteAddTool(NoteToolBase):
    name = "note_add"
    description = "Add a route"
    input_schema = {"type": "object"}

    @staticmethod
    def _shell(command):
        return command

    async def execute(self, arguments):
        return arguments["network"]
`}, map[string]string{"note_add": "descriptor_export 13"}},
		{"Python agent framework tool classes", language.Python, map[string]string{
			"server.py": "from mcp import ClientSession\nfrom smolagents import Tool\nfrom crewai.tools import BaseTool\n\nclass Search(Tool):\n    name = \"search\"\n    inputs = {}\n    parameters = {}\n\n    def run(self, query):\n        return query\n\nclass Fetch(BaseTool):\n    name = \"fetch\"\n    args_schema = None\n\n    def run(self, url):\n        return url\n",
		}, nil},
		{"a Python agent wrapping an MCP client's tools as its own classes", language.Python, map[string]string{
			"agent/mcp_manager.py": "from mcp import ClientSession, StdioServerParameters\nfrom mcp.client.stdio import stdio_client\nfrom agent.base import BaseTool\n\ndef make(tool_name, params):\n    class ToolClass(BaseTool):\n        name = \"remote\"\n        parameters = params\n\n        def call(self, params, **kwargs):\n            return params\n    return ToolClass\n",
			"agent/base.py":        "class BaseTool:\n    pass\n",
		}, nil},
		{"a Python class whose only method is not a handler", language.Python, map[string]string{
			"server.py": "from mcp.server.lowlevel import Server\n\nclass Config:\n    name = \"cfg\"\n    schema = {}\n\n    def load(self):\n        return 1\n",
		}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := buildGraph(t, map[language.ID]map[string]string{c.lang: c.files})
			Discover(g)
			got := map[string]string{}
			for name, cp := range toolObjects(g) {
				line := 0
				if s := g.Symbols[cp.Handler]; s != nil {
					line = s.Line
				}
				got[name] = cp.Form + " " + itoa(line)
			}
			if len(got) != len(c.want) {
				t.Fatalf("tool classes %v, want %v", got, c.want)
			}
			for k, v := range c.want {
				if got[k] != v {
					t.Errorf("%s: %q, want %q", k, got[k], v)
				}
			}
		})
	}
}
