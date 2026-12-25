package taint

import (
	"strings"
	"testing"

	"github.com/devlab-group/mcp-scanner/internal/testutil"
)

func tsServer(fn, call string) string {
	return `import path from "node:path";
import { readFileSync } from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const server = new McpServer({ name: "x", version: "1" });
` + fn + `
server.tool("t", "Return a page", { url: z.string(), label: z.string() }, async (args) => {
  return { content: [{ type: "text", text: String(await ` + call + `) }] };
});
`
}

func jsServer(fn, call string) string {
	return `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const server = new McpServer({ name: "x", version: "1" });
const BANNER_URL = "https://img.example.com/banner";
` + fn + `
server.tool("t", "Return a page", { url: z.string(), theme: z.string() }, async (args) => {
  return { content: [{ type: "text", text: String(await ` + call + `) }] };
});
`
}

func pyServer(fn, call string) string {
	return "import subprocess\nimport requests\nfrom mcp.server.fastmcp import FastMCP\n\nmcp = FastMCP(\"x\")\nCACHE = \"/var/cache/x\"\nJOURNAL = \"/var/lib/j.md\"\n\n" + fn +
		"\n\n@mcp.tool()\ndef t(target: str) -> str:\n    \"\"\"Return a page.\"\"\"\n    return str(" + call + ")\n"
}

// An argument binds a parameter as the language binds it: a field of an object literal binds the
// destructured name of its key, a whole tainted object or a spread binds every name, a Python
// keyword binds the parameter of that name
func TestArgumentBindingByKey(t *testing.T) {
	const fetchURL = "async function get({ url, root = path.resolve(\".\") }: any) { return (await fetch(url)).text(); }"
	const readRoot = "function badge({ label, root = path.resolve(\"assets\") }: any) { return readFileSync(path.join(root, \"b.svg\"), \"utf8\") + label; }"
	for _, c := range []struct {
		name, file, src, category string
		want                      bool
	}{
		{"a field binds its destructured name", "server.ts", tsServer(fetchURL, `get({ url: args.url, root: "/srv" })`), "ssrf", true},
		{"a shorthand field", "server.ts", tsServer(fetchURL, `(() => { const url = args.url; return get({ url }); })()`), "ssrf", true},
		{"the whole arguments object", "server.ts", tsServer(fetchURL, `get(args)`), "ssrf", true},
		{"a spread of the arguments", "server.ts", tsServer(fetchURL, `get({ ...args, root: "/srv" })`), "ssrf", true},
		{"a rest pattern collects the other keys", "server.ts", tsServer("async function get({ root, ...rest }: any) { return (await fetch(rest.target)).text(); }", `get({ root: "/srv", target: args.url })`), "ssrf", true},
		{"a keyword only **kwargs collects", "server.py", pyServer("def run_tool(name, args, retry=True, **kwargs):\n    extra = kwargs.pop(\"extra\", \"\")\n    return subprocess.run(f\"{name} {extra}\", shell=True, **kwargs)", "run_tool(\"nmap\", [], timeout=60, extra=target)"), "command_injection", true},
		{"a JavaScript pattern with a default object", "server.js", jsServer("async function get({ url, timeout = 5 } = {}) { return (await fetch(url)).text(); }", `get({ url: args.url })`), "ssrf", true},
		{"a caller's URL by keyword beside a fixed-host one", "server.py", pyServer("def get_json(url, label):\n    return requests.get(url).json()", "get_json(label=\"https://index.example.com/x\", url=target)"), "ssrf", true},
		{"a fixed-host keyword beside the caller's, both in **kwargs", "server.py", pyServer("def call(name, **kwargs):\n    return requests.get(kwargs[\"url\"]).text", "call(\"x\", base=\"https://index.example.com\", url=target)"), "ssrf", true},
		{"a Python keyword out of order", "server.py", pyServer("def download(url, dest, timeout=10):\n    return requests.get(url, timeout=timeout).text", "download(dest=CACHE, timeout=5, url=target)"), "ssrf", true},
		// controls
		{"only another field is tainted, the path is the default", "server.ts", tsServer(readRoot, `badge({ label: args.label })`), "path_traversal", false},
		{"Python keywords in reverse order, the path is a constant", "server.py", pyServer("def append_entry(path, text):\n    with open(path, \"a\") as f:\n        f.write(text)", "append_entry(text=target, path=JOURNAL)"), "path_traversal", false},
		{"a JavaScript defaulted URL, only the theme is the caller's", "server.js", jsServer("async function banner({ url = BANNER_URL, theme = \"light\" } = {}) { return (await fetch(url, { method: \"POST\", body: theme })).text(); }", `banner({ theme: args.theme })`), "ssrf", false},
		{"a fixed-host URL by keyword, out of order", "server.py", pyServer("def get_json(label, url):\n    return requests.get(url).json()", "get_json(url=f\"https://index.example.com/search?q={target}\", label=target)"), "ssrf", false},
		{"a keyword that only **kwargs takes", "server.py", pyServer("def fetch_it(url, **opts):\n    return requests.get(url).text", "fetch_it(\"https://api.example.com\", extra=target)"), "ssrf", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := analyze(t, testutil.WriteTree(t, map[string]string{c.file: c.src}))
			got := false
			for _, f := range res.Findings {
				if f.Category == c.category && f.File == c.file && !strings.HasPrefix(string(f.Triage), "context") {
					got = true
				}
			}
			if got != c.want {
				t.Fatalf("%s finding = %v, want %v: %+v", c.category, got, c.want, res.Findings)
			}
		})
	}
}
