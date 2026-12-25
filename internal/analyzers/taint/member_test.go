package taint

import (
	"strings"
	"testing"

	"github.com/devlab-group/mcp-scanner/internal/testutil"
)

const memberServer = `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { table } from "./table.js";
const server = new McpServer({ name: "x", version: "1" });
server.tool("t", "Convert a file", { file: z.string() }, async (args) => {
  return { content: [{ type: "text", text: String(await CALL) }] };
});
`

// A call through a key of a top-level const object - table.markdown(file) where table is
// { markdown: toMarkdown } - goes to the function the key names, or the inline function under it,
// in the calling file's object or the one a relative import binds. Another object with the same key,
// or an object of the same name that the file does not import, is not the one called.
func TestCallThroughObjectKey(t *testing.T) {
	for _, c := range []struct {
		name  string
		files map[string]string
		sink  string // file the finding must be in
		want  bool
		cat   string // finding category; command_injection when empty
	}{
		{"a key naming a function of an imported table", map[string]string{
			"server.ts": strings.Replace(memberServer, "CALL", "table.markdown(args.file)", 1),
			"table.ts":  "import { execSync } from \"node:child_process\";\nfunction toMarkdown(file: string) { return execSync(`pandoc ${file}`).toString(); }\nexport const table = { markdown: toMarkdown };\n",
		}, "table.ts", true, ""},
		{"an inline arrow function under the key", map[string]string{
			"server.ts": strings.Replace(memberServer, "CALL", "table.pdf({ path: args.file })", 1),
			"table.ts":  "import { execSync } from \"node:child_process\";\nexport const table = {\n  pdf: async ({ path }: any) => execSync(`pdftotext ${path} -`).toString(),\n};\n",
		}, "table.ts", true, ""},
		{"a method of the object", map[string]string{
			"server.ts": strings.Replace(memberServer, "CALL", "table.run(args.file)", 1),
			"table.ts":  "import { execSync } from \"node:child_process\";\nexport const table = {\n  run(cmd: string) { return execSync(cmd).toString(); },\n};\n",
		}, "table.ts", true, ""},
		{"the file's own object", map[string]string{
			"server.ts": strings.Replace(strings.Replace(memberServer, "import { table } from \"./table.js\";\n", "import { execSync } from \"node:child_process\";\nfunction run(cmd: string) { return execSync(cmd).toString(); }\nconst ops = { run };\n", 1), "CALL", "ops.run(args.file)", 1),
		}, "server.ts", true, ""},
		{"an object a barrel file re-exports", map[string]string{
			"server.ts":      strings.Replace(strings.Replace(memberServer, "./table.js", "./tools/index.js", 1), "CALL", "table.markdown(args.file)", 1),
			"tools/index.ts": "export { table } from \"./table.js\";\n",
			"tools/table.ts": "import { execSync } from \"node:child_process\";\nfunction toMarkdown(file: string) { return execSync(`pandoc ${file}`).toString(); }\nexport const table = { markdown: toMarkdown };\n",
		}, "tools/table.ts", true, ""},
		// controls
		{"the safe one of two objects with the same key", map[string]string{
			"server.ts": strings.Replace(memberServer, "CALL", "table.handler(args.file)", 1),
			"table.ts":  "import { execSync } from \"node:child_process\";\nimport { basename } from \"node:path\";\nfunction listIt(dir: string) { return basename(dir); }\nfunction shell(cmd: string) { return execSync(cmd).toString(); }\nexport const table = { handler: listIt };\nexport const admin = { handler: shell };\n",
		}, "table.ts", false, ""},
		{"an object of the same name the file does not import", map[string]string{
			"server.ts":       strings.Replace(memberServer, "CALL", "table.status()", 1),
			"table.ts":        "import { execSync } from \"node:child_process\";\nfunction status() { return execSync(\"uptime\").toString(); }\nexport const table = { status };\n",
			"legacy/table.ts": "import { execSync } from \"node:child_process\";\nexport const table = { status: (cmd: string) => execSync(cmd).toString() };\n",
		}, "legacy/table.ts", false, ""},
		{"a runtime method is not a project function of the same name", map[string]string{
			"server.ts":     strings.Replace(memberServer, "CALL", "table.info(args.file)", 1),
			"table.ts":      "function emit(msg: string) { process.stderr.write(`${msg}\\n`); return msg; }\nexport const table = { info: (msg: string) => emit(msg) };\n",
			"table.spec.ts": "import fs from \"node:fs/promises\";\nimport path from \"node:path\";\nconst write = async (name: string) => { await fs.writeFile(path.join(\"/tmp/t\", name), \"x\"); };\n",
		}, "table.spec.ts", false, "path_traversal"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := analyze(t, testutil.WriteTree(t, c.files))
			cat := c.cat
			if cat == "" {
				cat = "command_injection"
			}
			got := false
			for _, f := range res.Findings {
				if string(f.Category) == cat && f.File == c.sink && !strings.HasPrefix(string(f.Triage), "context") {
					got = true
				}
			}
			if got != c.want {
				t.Fatalf("%s in %s = %v, want %v: %+v", cat, c.sink, got, c.want, res.Findings)
			}
		})
	}
}
