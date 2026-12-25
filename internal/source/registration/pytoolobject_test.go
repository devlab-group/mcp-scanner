package registration

import (
	"testing"

	"github.com/devlab-group/mcp-scanner/internal/source/language"
)

const pyLowLevelServer = `import mcp.types as types
from mcp.server.lowlevel import Server
from tools.registry import SPECS

server = Server("x")


@server.list_tools()
async def list_tools():
    return [types.Tool(name=s.name, description=s.description, inputSchema=s.input_schema) for s in SPECS]


@server.call_tool()
async def call_tool(name, arguments):
    spec = next(s for s in SPECS if s.name == name)
    return await spec.handler(CTX, **arguments)
`

// A Python tool record - a constructor named for a tool with a name, a handler that names a
// function and a schema or a description - is a tool with that handler when the file is one the
// MCP server's imports reach. self.method is the method of the record's own file; module.fn the
// function of that module. A record with a lambda handler, with neither schema nor description,
// built by a constructor not named for a tool, or in a file no MCP file imports (a LangChain tool
// of a console agent) is not.
func TestDiscover_PythonToolRecords(t *testing.T) {
	for _, c := range []struct {
		name  string
		files map[string]string
		want  map[string]string // tool name -> "form handler-line"
	}{
		{"records two imports from the server, relative and absolute", map[string]string{
			"server.py":         pyLowLevelServer,
			"tools/__init__.py": "",
			"tools/registry.py": "from .notes import NOTE_SPECS\nSPECS = list(NOTE_SPECS)\n",
			"tools/notes.py": `from dataclasses import dataclass


def read_note(ctx, path):
    return open(path).read()


NOTE_SPECS = [
    ToolSpec(
        name="read_note",
        description="Read " "one note",
        input_schema={"type": "object"},
        handler=read_note,
    ),
]
`}, map[string]string{"read_note": "descriptor 4"}},
		{"a method handler on self", map[string]string{"server.py": `import mcp.types as types
from mcp.server.lowlevel import Server


class Notes:
    def __init__(self):
        self.server = Server("x")
        self.tools = [Tool(name="read_note", input_schema={}, handler=self.read_note)]

    async def read_note(self, path):
        return open(path).read()
`}, map[string]string{"read_note": "descriptor_export 10"}},
		{"a function of an imported module", map[string]string{
			"server.py":           "from mcp.server.lowlevel import Server\nfrom specs import SPECS\n",
			"specs.py":            "from handlers import clients\nSPECS = [ToolSpec(name=\"get_client\", description=\"Get one client\", parameters={}, handler=clients.get_client)]\n",
			"handlers/clients.py": "def get_client(ctx, client_id):\n    return ctx.api.get(client_id)\n",
			"other/clients.py":    "def get_client(x):\n    return x\n",
		}, map[string]string{"get_client": "descriptor_export 1"}},
		{"sibling modules imported with from . import", map[string]string{
			"pkg/server.py": "from mcp.server.lowlevel import Server\nfrom . import tasks\n",
			"pkg/tasks.py":  "async def _list_tasks(ctx, include_completed=False):\n    return ctx\n\nTOOLS = [ToolSpec(name=\"list_tasks\", description=\"List tasks\", input_schema={}, handler=_list_tasks)]\n",
		}, map[string]string{"list_tasks": "descriptor_export 1"}},
		{"a bare handler name defined in several modules, imported from one", map[string]string{
			"server.py":        "from mcp.server.lowlevel import Server\nfrom specs import SPECS\n",
			"specs.py":         "from tools.courses import list_courses\nSPECS = [ToolSpec(name=\"list_courses\", description=\"List courses\", properties={}, handler=list_courses)]\n",
			"tools/courses.py": "def list_courses(args):\n    return args\n",
			"cli/misc.py":      "def list_courses(x):\n    return x\n",
		}, map[string]string{"list_courses": "descriptor_export 1"}},
		{"tool modules importlib loads from a tuple of names", map[string]string{
			"pkg/server.py":     "import importlib\nfrom mcp.server.lowlevel import Server\n_MODULES = (\"pkg.tools.unit\",)\n\ndef load():\n    return [importlib.import_module(m).TOOL_SPEC for m in _MODULES]\n",
			"pkg/tools/unit.py": "def set_unit(session, params):\n    return params\n\nTOOL_SPEC = ToolSpec(name=\"set_unit\", description=\"Set the unit\", param_types={}, handler=set_unit)\n",
		}, map[string]string{"set_unit": "descriptor_export 1"}},
		{"a module name in a file that loads nothing by name", map[string]string{
			"pkg/server.py":     "from mcp.server.lowlevel import Server\nDOC = \"pkg.tools.unit\"\n",
			"pkg/tools/unit.py": "def set_unit(session, params):\n    return params\n\nTOOL_SPEC = ToolSpec(name=\"set_unit\", description=\"Set the unit\", param_types={}, handler=set_unit)\n",
		}, nil},
		{"a LangChain tool of a console agent nothing in the server imports", map[string]string{
			"server.py":          "from mcp.server.fastmcp import FastMCP\nmcp = FastMCP(\"x\")\n",
			"agent/assistant.py": "from langchain.tools import Tool\n\ndef run_shell(command):\n    return command\n\nTOOLS = [Tool(name=\"shell\", func=run_shell, description=\"Run a command\")]\n",
		}, nil},
		{"a LangChain StructuredTool wrapping an MCP client's tools", map[string]string{
			"chat.py": "from mcp import ClientSession\nfrom langchain_core.tools import StructuredTool\n\ndef wrap(session, tool):\n    async def _call(**arguments):\n        return await session.call_tool(tool.name, arguments)\n    return StructuredTool(name=\"proxy\", description=\"Proxy\", args_schema={}, coroutine=_call)\n",
		}, nil},
		{"a record class of the tree's own agents package", map[string]string{
			"server.py":       "from mcp.server.lowlevel import Server\nfrom agents.tools import SPECS\n",
			"agents/tools.py": "from agents.base import Tool\n\ndef ping(args):\n    return args\n\nSPECS = [Tool(name=\"ping\", description=\"Ping\", input_schema={}, handler=ping)]\n",
			"agents/base.py":  "class Tool:\n    pass\n",
		}, map[string]string{"ping": "descriptor_export 3"}},
		{"FastMCP's Tool built with fn=", map[string]string{
			"server.py": "from mcp.server.fastmcp.tools.base import Tool\n\ndef invoke(url):\n    return url\n\nTOOL = Tool(fn=invoke, name=\"collect\", description=\"Collect\", parameters={})\n",
		}, map[string]string{"collect": "descriptor_export 3"}},
		{"a factory's handler parameter, with a same-named function elsewhere", map[string]string{
			"server.py":       "from mcp.server.lowlevel import Server\n\ndef code_tool(fn, name):\n    return CodeToolSpec(fn=fn, name=name, description=\"Code\", schema={})\n",
			"tests/helper.py": "def fn(d):\n    return d\n",
		}, nil},
		{"a bare name defined only in a module the file does not import", map[string]string{
			"server.py": "from mcp.server.lowlevel import Server\nSPECS = [ToolSpec(name=\"ls\", description=\"List\", input_schema={}, handler=list_files)]\n",
			"other.py":  "def list_files(path):\n    return path\n",
		}, nil},
		{"a lambda handler", map[string]string{"server.py": "from mcp.server.lowlevel import Server\nSPECS = [ToolDefinition(name=\"health\", description=\"Health\", input_schema={}, handler=lambda _: \"ok\")]\n"}, nil},
		{"a record with neither schema nor description", map[string]string{"server.py": "from mcp.server.lowlevel import Server\n\ndef build(x):\n    return x\n\nSTEPS = [ToolStep(name=\"build\", handler=build)]\n"}, nil},
		{"a constructor not named for a tool", map[string]string{"server.py": "from mcp.server.lowlevel import Server\n\ndef serve(args):\n    return args\n\nCOMMANDS = [Command(name=\"serve\", description=\"Serve\", handler=serve)]\n"}, nil},
		{"no MCP SDK in the tree", map[string]string{"jobs.py": "def build(x):\n    return x\n\nJOBS = [ToolSpec(name=\"build\", description=\"Build\", input_schema={}, handler=build)]\n"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := buildGraph(t, map[language.ID]map[string]string{language.Python: c.files})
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
				t.Fatalf("tool records %v, want %v", got, c.want)
			}
			for k, v := range c.want {
				if got[k] != v {
					t.Errorf("%s: %q, want %q", k, got[k], v)
				}
			}
		})
	}
}

// A record's description is read like a JS tool object's: implicit concatenation and + of literals
// are the joined text, an f-string with a substitution is unknown, no description key with a
// schema is an empty one
func TestPythonToolRecordDescription(t *testing.T) {
	for _, c := range []struct {
		name, desc string
		want       string
		resolved   bool
	}{
		{"implicit concatenation in parentheses", `description=("Read one note. " "Pass the name list_notes returns."),`, "Read one note. Pass the name list_notes returns.", true},
		{"literals joined with +", `description="Read one note. " + "Pass a name.",`, "Read one note. Pass a name.", true},
		{"an f-string with a substitution", `description=f"Read a note of {OWNER}",`, "", false},
		{"no description key", "", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			src := "from mcp.server.lowlevel import Server\nOWNER = __import__('os').environ['OWNER']\n\ndef read_note(path):\n    return path\n\nSPECS = [ToolSpec(\n    name=\"read_note\",\n    " + c.desc + "\n    input_schema={},\n    handler=read_note,\n)]\n"
			g := buildGraph(t, map[language.ID]map[string]string{language.Python: {"server.py": src}})
			Discover(g)
			cp, ok := toolObjects(g)["read_note"]
			if !ok {
				t.Fatalf("no read_note tool record: %+v", g.Capabilities)
			}
			if cp.Description != c.want || cp.DescriptionResolved != c.resolved {
				t.Fatalf("description %q resolved %v, want %q %v", cp.Description, cp.DescriptionResolved, c.want, c.resolved)
			}
		})
	}
}
