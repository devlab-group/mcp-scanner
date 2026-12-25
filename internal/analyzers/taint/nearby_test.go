package taint

import (
	"fmt"
	"testing"
)

const tsClassServer = `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { writeFileSync } from "node:fs";
%s
class S {
  private server = new McpServer({ name: "t", version: "1" });
  constructor() {
    this.server.tool("t", "A tool", { value: z.string() }, async ({ value }) => { this.%s(value); return { content: [] }; });
  }
%s
}
`

func tsClass(imports, call, methods string) string {
	return fmt.Sprintf(tsClassServer, imports, call, methods)
}

// Same-named definitions: a committed build copy (src/ and dist/) is one definition, and a call
// with no receiver or on this/self means the calling file's own definition. Two definitions in
// the calling file, or none there and no import naming one, leave the call unresolved.
func TestSameNamedDefinitionsNearTheCall(t *testing.T) {
	writer := "  private handleExport(p: string) { writeFileSync(p, \"x\"); }\n"
	distCopy := "import { writeFileSync } from \"node:fs\";\nclass S {\n  handleExport(p) { writeFileSync(p, \"x\"); }\n}\n"
	for _, c := range []struct {
		name     string
		files    map[string]string
		category string
		want     string
	}{
		{"this-method with a committed dist copy", map[string]string{
			"src/server.ts":  tsClass("", "handleExport", writer),
			"dist/server.js": distCopy,
		}, "path_traversal", "potential"},
		{"this-method of the own class next to an imported class's method", map[string]string{
			"exporter.ts": "import { writeFileSync } from \"node:fs\";\nexport class Exporter {\n  save(p: string) { writeFileSync(p, \"x\"); }\n}\n",
			"server.ts":   tsClass("import { Exporter } from \"./exporter.js\";", "save", "  private notes = new Map<string, string>();\n  private save(t: string) { this.notes.set(t, \"\"); }\n"),
		}, "path_traversal", ""},
		{"this-method defined by two classes of the file", map[string]string{
			"other.ts":  "import { writeFileSync } from \"node:fs\";\nexport function save(p: string) { writeFileSync(p, \"x\"); }\n",
			"server.ts": tsClass("", "save", "  private save(p: string) { writeFileSync(p, \"x\"); }\n") + "class T {\n  save(p: string) { return p; }\n}\n",
		}, "path_traversal", ""},
		{"bare local helper next to a same-named helper elsewhere", map[string]string{
			"server.ts": tool("import { readFileSync } from \"node:fs\";", "function readNote(n: string) { return readFileSync(\"/srv/\" + n, \"utf8\"); }",
				"  readNote(value);"),
			"scripts/x.ts": "export function readNote(n: string) { return n.length; }\n",
		}, "path_traversal", "potential"},
		{"bare call, two definitions elsewhere, no import", map[string]string{
			"server.ts": tool("", "", "  readNote(value);"),
			"a/x.ts":    "import { readFileSync } from \"node:fs\";\nexport function readNote(n: string) { return readFileSync(n, \"utf8\"); }\n",
			"b/x.ts":    "import { readFileSync } from \"node:fs\";\nexport function readNote(n: string) { return readFileSync(\"/x/\" + n, \"utf8\"); }\n",
		}, "path_traversal", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := bestTriage(t, c.files, c.category); got != c.want {
				t.Fatalf("triage %q, want %q", got, c.want)
			}
		})
	}
}

func TestPythonBareCallMeansTheModulesOwnFunction(t *testing.T) {
	server := `import subprocess
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")

def run_job(spec: str) -> str:
    return subprocess.run(f"jobctl start {spec}", shell=True, capture_output=True, text=True).stdout

@mcp.tool()
def start(spec: str) -> str:
    """Starts a job"""
    return run_job(spec)
`
	other := "def run_job(name: str) -> str:\n    return {\"a\": \"b\"}.get(name, \"\")\n"
	if got := bestTriage(t, map[string]string{"server.py": server, "worker/jobs.py": other}, "command_injection"); got != "potential" {
		t.Fatalf("triage %q, want potential", got)
	}
}

func TestTwinKey(t *testing.T) {
	for in, want := range map[string]string{
		"src/server.ts":              "server",
		"dist/server.js":             "server",
		"packages/a/src/tools/x.ts":  "packages/a/tools/x",
		"packages/a/dist/tools/x.js": "packages/a/tools/x",
		"server.ts":                  "server",
		"lib/x.py":                   "x",
	} {
		if got := twinKey(in); got != want {
			t.Errorf("twinKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// The compiled copy of a handler does not repeat the finding of its source: a call inside dist/
// stays unresolved while both copies of the method exist.
func TestBuildCopyDoesNotRepeatTheFinding(t *testing.T) {
	files := map[string]string{
		"src/server.ts":  tsClass("", "handleExport", "  private handleExport(p: string) { writeFileSync(p, \"x\"); }\n"),
		"dist/server.js": "import { McpServer } from \"@modelcontextprotocol/sdk/server/mcp.js\";\nimport { z } from \"zod\";\nimport { writeFileSync } from \"node:fs\";\nclass S {\n  server = new McpServer({ name: \"t\", version: \"1\" });\n  constructor() {\n    this.server.tool(\"t\", \"A tool\", { value: z.string() }, async ({ value }) => { this.handleExport(value); return { content: [] }; });\n  }\n  handleExport(p) { writeFileSync(p, \"x\"); }\n}\n",
	}
	var src, dist int
	for _, f := range categoryFindings(analyze(t, mustWriteDir(t, files)), "path_traversal") {
		switch f.File {
		case "src/server.ts":
			src++
		case "dist/server.js":
			dist++
		}
	}
	if src == 0 || dist != 0 {
		t.Fatalf("findings in src/server.ts %d, in dist/server.js %d; want at least one and none", src, dist)
	}
}
