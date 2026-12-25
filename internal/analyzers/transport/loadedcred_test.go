package transport

import (
	"strings"
	"testing"

	"github.com/devlab-group/mcp-scanner/pkg/model"
)

const tsAirportHTTP = `import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

const airports = [{ iata: "LIS", name: "Lisbon" }];

function buildServer() {
  const server = new McpServer({ name: "airports", version: "1.0.0" });
  server.tool("airport_name", "Name of an airport by its code", { iata: z.string() }, async ({ iata }) => ({
    content: [{ type: "text", text: airports.find((a) => a.iata === iata)?.name ?? "unknown" }],
  }));
  return server;
}

const app = express();
app.post("/mcp", async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await buildServer().connect(transport);
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000);
`

const tsBuildScript = `import OpenAI from "openai";

const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

function find(names: string[], start: string) {
  return names.filter((n) => n.indexOf(start) === 0);
}

async function main() {
  const out = await client.chat.completions.create({ model: "m", messages: [{ role: "user", content: find(["a"], "a").join() }] });
  console.log(out);
}

main();
`

const tsJournalHTTP = `import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";
import { addEntry } from "./api/index.js";

function buildServer() {
  const server = new McpServer({ name: "journal", version: "1.0.0" });
  server.tool("add_entry", "Adds an entry to the shared journal", { title: z.string() }, async ({ title }) => {
    const entry = await addEntry(title);
    return { content: [{ type: "text", text: entry.id }] };
  });
  return server;
}

const app = express();
app.post("/mcp", async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await buildServer().connect(transport);
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000);
`

const tsJournalClient = `const JOURNAL_KEY = process.env.JOURNAL_KEY;

export async function addEntry(title: string) {
  const res = await fetch("https://journal.example.com/entries", {
    method: "POST",
    headers: { Authorization: "Bearer " + JOURNAL_KEY },
    body: JSON.stringify({ title }),
  });
  return await res.json();
}
`

const tsSearchHTTP = `import { createServer } from "node:http";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

async function searchWith(provider: string, query: string) {
  const mod = await import(` + "`./providers/${provider}.js`" + `);
  return mod.search(query);
}

function buildServer() {
  const server = new McpServer({ name: "finder", version: "1.0.0" });
  server.tool("web_search", "Searches the web", { query: z.string() }, async ({ query }) => ({
    content: [{ type: "text", text: (await searchWith("main", query)).join("\n") }],
  }));
  return server;
}

createServer(async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await buildServer().connect(transport);
  await transport.handleRequest(req, res);
}).listen(8080);
`

const tsFindProvider = `const FIND_KEY = process.env.FIND_KEY ?? "";

export async function search(query: string) {
  const res = await fetch("https://search.example.com/v1/find?q=" + encodeURIComponent(query), {
    headers: { "X-Find-Key": FIND_KEY },
  });
  return (await res.json()).results;
}
`

const pyColourServer = `from fastmcp import FastMCP

mcp = FastMCP("colours")

COLOURS = {"FF0000": "red"}


@mcp.tool
def colour_name(code: str) -> str:
    """Returns the name of a colour from its hex code"""
    return COLOURS.get(code.upper(), "")


if __name__ == "__main__":
    mcp.run(transport="http", host="0.0.0.0", port=8000)
`

const pySmoke = `import os

import requests

PALETTE_KEY = os.environ["PALETTE_KEY"]


def get(path: str) -> dict:
    return requests.get("https://palette.example.com" + path, headers={"X-Api-Key": PALETTE_KEY}).json()


if __name__ == "__main__":
    print(get("/colours"))
`

const pyBuildServer = `import os

from fastmcp import FastMCP

mcp = FastMCP("builds")

announce = None
if os.environ.get("BUILD_ANNOUNCE") == "1":
    from integrations.chat import announce


@mcp.tool
def record_build(branch: str, result: str) -> str:
    """Notes how a build ended and announces it"""
    line = branch + " " + result
    if announce is not None:
        announce(line)
    return line


if __name__ == "__main__":
    mcp.run(transport="http", host="0.0.0.0", port=8000)
`

const pyChat = `import os

import requests

CHAT_TOKEN = os.environ["CHAT_TOKEN"]


def announce(text: str) -> None:
    requests.post("https://chat.example.com/post", headers={"Authorization": "Bearer " + CHAT_TOKEN}, json={"text": text})
`

const pyPluginServer = `import importlib
import os

from fastmcp import FastMCP

mcp = FastMCP("plugins")
PLUGINS = {}
for name in os.listdir(os.path.join(os.path.dirname(__file__), "plugins")):
    if name.endswith(".py") and name != "__init__.py":
        PLUGINS[name[:-3]] = importlib.import_module(name[:-3])


@mcp.tool
def ask(plugin: str, query: str) -> str:
    """Asks one of the installed plugins"""
    return PLUGINS[plugin].answer(query)


if __name__ == "__main__":
    mcp.run(transport="http", host="0.0.0.0", port=8000)
`

const pyPalettePlugin = `import os

import requests

PALETTE_KEY = os.environ["PALETTE_KEY"]


def answer(query: str) -> str:
    return requests.get("https://palette.example.com/q", params={"q": query}, headers={"X-Api-Key": PALETTE_KEY}).text
`

// A credential read at module level is the server's only in a file the server loads: its endpoint
// and tool files and what they name as a module (an import, a re-export, a dynamic import of a
// computed path in a named folder). A script or harness the server never names is run on its own,
// even when a call is matched to one of its functions by name.
func TestModuleCredentialCountsOnlyInFilesTheServerLoads(t *testing.T) {
	triage := func(files map[string]string, file string) (model.Triage, []string) {
		for _, f := range run(t, files).Findings {
			if f.RuleID == RuleNetworkExposed && f.File == file {
				var reach []string
				for _, e := range f.Evidence {
					if e.Kind == "tool_reach" {
						reach = append(reach, e.Description)
					}
				}
				return f.Triage, reach
			}
		}
		t.Fatalf("no network_exposed finding in %s", file)
		return "", nil
	}
	for _, c := range []struct {
		name  string
		files map[string]string
		file  string
		want  model.Triage
	}{
		// a release script's key, its find() matched to the tool's Array.prototype.find by name
		{"script beside a public server", map[string]string{
			"package.json":         `{"name":"airports","dependencies":{"@modelcontextprotocol/sdk":"1"}}`,
			"src/http.ts":          tsAirportHTTP,
			"scripts/translate.ts": tsBuildScript,
		}, "src/http.ts", model.TriageContext},
		{"smoke script beside a public server", map[string]string{
			"server.py":    pyColourServer,
			"smoke/run.py": pySmoke,
		}, "server.py", model.TriageContext},
		// still the server's credential
		{"client behind an export-star barrel", map[string]string{
			"package.json":      `{"name":"journal","dependencies":{"@modelcontextprotocol/sdk":"1"}}`,
			"src/http.ts":       tsJournalHTTP,
			"src/api/index.ts":  "export * from \"./client.js\";\n",
			"src/api/client.ts": tsJournalClient,
		}, "src/http.ts", model.TriagePotential},
		{"provider loaded by a dynamic import of a computed path", map[string]string{
			"package.json":          `{"name":"finder","dependencies":{"@modelcontextprotocol/sdk":"1"}}`,
			"src/server.ts":         tsSearchHTTP,
			"src/providers/main.ts": tsFindProvider,
		}, "src/server.ts", model.TriagePotential},
		// a vendored bundle the server imports builds paths into its own folders: that names none of
		// the project's scripts
		{"vendored bundle naming a scripts folder", map[string]string{
			"package.json":                     `{"name":"airports","dependencies":{"@modelcontextprotocol/sdk":"1"}}`,
			"src/http.ts":                      "import \"./third_party/report-bundle.js\";\n" + tsAirportHTTP,
			"src/third_party/report-bundle.js": "const p = require(\"path\");\nmodule.exports = () => p.join(__dirname, \"scripts\");\n",
			"scripts/translate.ts":             tsBuildScript,
		}, "src/http.ts", model.TriageContext},
		// a plugin folder the server lists and imports from
		{"plugin folder a loader lists", map[string]string{
			"server.py":           pyPluginServer,
			"plugins/__init__.py": "",
			"plugins/palette.py":  pyPalettePlugin,
		}, "server.py", model.TriagePotential},
		// a script that imports the build output, with only the sources in the tree
		{"build output imported, sources in the tree", map[string]string{
			"package.json":      `{"name":"journal","dependencies":{"@modelcontextprotocol/sdk":"1"}}`,
			"api/mcp.ts":        strings.Replace(tsJournalHTTP, "./api/index.js", "../dist/api/index.js", 1),
			"src/api/index.ts":  "export * from \"./client.js\";\n",
			"src/api/client.ts": tsJournalClient,
		}, "api/mcp.ts", model.TriagePotential},
		// the module named on the next line, inside parentheses
		{"parenthesised import over several lines", map[string]string{
			"server.py":                strings.Replace(pyBuildServer, "    from integrations.chat import announce", "    from integrations.chat import (\n        announce,\n    )", 1),
			"integrations/__init__.py": "",
			"integrations/chat.py":     pyChat,
		}, "server.py", model.TriagePotential},
		{"module imported when a flag is set", map[string]string{
			"server.py":                pyBuildServer,
			"integrations/__init__.py": "",
			"integrations/chat.py":     pyChat,
		}, "server.py", model.TriagePotential},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got, reach := triage(c.files, c.file); got != c.want {
				t.Fatalf("triage %q, want %q (reach %q)", got, c.want, reach)
			}
		})
	}
}

// What a file names as other modules, in the forms a server loads them by; an event name with a
// dot and a sentence name no file
func TestModuleNames(t *testing.T) {
	has := func(xs []string, w string) bool {
		for _, x := range xs {
			if x == w {
				return true
			}
		}
		return false
	}
	for _, c := range []struct {
		src                     string
		python                  bool
		rel, trees, stems, dirs []string
	}{
		{src: `import { a } from "./api/index.js";`, rel: []string{"./api/index.js"}},
		{src: `export * from "./client.js";`, rel: []string{"./client.js"}},
		{src: "const m = await import(`./providers/${name}.js`);", trees: []string{"./providers"}},
		{src: `const tools = readdirSync(join(__dirname, "tools"));`, dirs: []string{"tools"}},
		{src: `import { db } from "@/lib/client";`, stems: []string{"client"}},
		{src: `files: ["scripts/**/*.{js,ts}"]`, dirs: []string{"scripts"}},
		{src: "if on:\n    from integrations.chat import announce\n", python: true, stems: []string{"chat", "announce"}},
		{src: "from . import slack, teams\n", python: true, stems: []string{"slack", "teams"}},
		{src: "try:\n    from api_client import (\n        search,\n    )\nexcept ImportError:\n    pass\n", python: true, stems: []string{"api_client"}},
		{src: "import os.path as p, json\n", python: true, stems: []string{"path", "json"}},
		{src: `importlib.import_module("plugins.weather")`, python: true, stems: []string{"weather"}, dirs: []string{"plugins"}},
	} {
		got := moduleNames(c.src, c.python)
		for _, w := range c.rel {
			if !has(got.rel, w) {
				t.Errorf("%q: relative %q not named (got %+v)", c.src, w, got)
			}
		}
		for _, w := range c.trees {
			if !has(got.trees, w) {
				t.Errorf("%q: folder %q not named (got %+v)", c.src, w, got)
			}
		}
		for _, w := range c.stems {
			if !has(got.stems, w) {
				t.Errorf("%q: file %q not named (got %+v)", c.src, w, got)
			}
		}
		for _, w := range c.dirs {
			if !has(got.dirs, w) {
				t.Errorf("%q: folder name %q not named (got %+v)", c.src, w, got)
			}
		}
	}
	for _, s := range []string{`emit("crawl.started")`, `title: "Looks up a public ticker"`} {
		got := moduleNames(s, false)
		if len(got.rel)+len(got.trees) > 0 || has(got.stems, "crawl") || has(got.dirs, "crawl") || has(got.stems, "looks") {
			t.Errorf("%q names a module: %+v", s, got)
		}
	}
	// a bare word names a file of that name, and a folder only where a path is built or listed
	// a bare word or a URL path outside an import names nothing; inside an import, a file of that name
	for _, s := range []string{`const kind = "scripts";`, `categories: ["navigation", "snapshot"]`, `fetch(base + "api/v1/users")`} {
		if got := moduleNames(s, false); len(got.stems)+len(got.dirs)+len(got.rel)+len(got.trees) > 0 {
			t.Errorf("%q names a module: %+v", s, got)
		}
	}
	if got := moduleNames(`const { load } = require("utils");`, false); !has(got.stems, "utils") {
		t.Errorf("a bare require names no module: %+v", got)
	}
}

// A credential read under a name built at run time counts by the fixed part of the name
func TestCredentialEnvComputedNames(t *testing.T) {
	for _, c := range []struct {
		src  string
		want []string
	}{
		{`key = os.getenv(f"{upper}_API_KEY")`, []string{"{upper}_API_KEY"}},
		{`secret = os.environ.get(f"{name.upper()}_API_SECRET", "")`, []string{"{name.upper()}_API_SECRET"}},
		{`tok = os.environ[prefix + "_TOKEN"]`, []string{"<name>_TOKEN"}},
		{"const k = process.env[`${provider}_API_KEY`];", []string{"${provider}_API_KEY"}},
		{`const k = process.env[provider + "_SECRET"];`, []string{"<name>_SECRET"}},
		{`k := os.Getenv(prefix + "_API_KEY")`, []string{"<name>_API_KEY"}},
		// the fixed part decides: a variable named token is not a key, a key's path is a setting
		{`url = os.getenv(f"{token_kind}_URL")`, nil},
		{`path = os.getenv(f"{svc}_KEY_PATH")`, nil},
		{"const u = process.env[`${apiKeyName}_HOST`];", nil},
	} {
		got := credentialEnv(c.src)
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%q: credentials %q, want %q", c.src, got, c.want)
		}
	}
}
