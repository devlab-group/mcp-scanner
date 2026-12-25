package taint

import (
	"fmt"
	"testing"
)

// Comments between a zod schema's entries are not entries: a trailing comment used to be read as
// the start of the next entry ("nested schema at // e.g. ..., not read"), which sent a plain
// z.string() to review and kept an anchored one from clearing the command line. An apostrophe in
// a comment opened a quote that swallowed the rest of the schema.
func TestZodSchemaCommentsAreNotEntries(t *testing.T) {
	tmpl := `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { execSync } from "child_process";
const Args = z.object({
    host: %s,  // e.g. "example.org" or "10.0.0.1", see https://example.org/hosts
    hops: z.number().min(1).max(64).default(30),  // don't go above 64
    mode: z.enum(["icmp", "udp"]).default("icmp")  /* icmp, udp */
});
const server = new Server({ name: "x", version: "1" }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [{ name: "trace", description: "Trace a route", inputSchema: { type: "object", properties: { host: { type: "string" } } } }],
}));
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { host, hops } = Args.parse(request.params.arguments);
  return { content: [{ type: "text", text: execSync("traceroute -m " + hops + " " + host).toString() }] };
});
`
	for _, c := range []struct{ name, entry, want string }{
		{"plain string", `z.string().describe("Host, see https://example.org/hosts")`, "potential"},
		{"anchored inert class", `z.string().regex(/^[a-z0-9.-]+$/)`, ""},
		{"refine stays a check", `z.string().refine(looksFine)`, "needs_review"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := bestTriage(t, map[string]string{"server.ts": fmt.Sprintf(tmpl, c.entry)}, "command_injection"); got != c.want {
				t.Fatalf("want %q, got %q", c.want, got)
			}
		})
	}
}

// The same for a registration's inline schema: a number after a comment is still a number (not
// seeded), and an anchored pattern after a comment still clears the command line.
func TestInlineZodSchemaCommentsAreNotEntries(t *testing.T) {
	tmpl := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { execSync } from "child_process";
const server = new McpServer({ name: "x", version: "1" });
server.tool("run", "Run a job", {
  name: z.string(),  // the job's name, e.g. "nightly"
  count: z.number().int(),  // how many, don't pass 0
  id: z.string().regex(/^[a-z]+$/)  /* lower-case letters only */
}, async ({ name, count, id }) => {
  return { content: [{ type: "text", text: execSync(%s).toString() }] };
});
`
	for _, c := range []struct{ name, sink, want string }{
		{"number after a comment is not seeded", `"jobs --count " + count`, ""},
		{"anchored pattern after a comment clears", `"jobs --id " + id`, ""},
		{"plain string still reaches the shell", `"jobs --name " + name`, "potential"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := bestTriage(t, map[string]string{"server.ts": fmt.Sprintf(tmpl, c.sink)}, "command_injection"); got != c.want {
				t.Fatalf("want %q, got %q", c.want, got)
			}
		})
	}
}
