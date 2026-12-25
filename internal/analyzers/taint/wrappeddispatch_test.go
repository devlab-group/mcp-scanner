package taint

import (
	"fmt"
	"testing"
)

// A low-level call-tool handler passed through a wrapping call is still the dispatch: the
// wrapper's own function argument runs. Before, setRequestHandler(Schema, withTelemetry(...))
// left the dispatch unresolved and the server's tools were never walked.
func TestWrappedDispatchIsTheHandler(t *testing.T) {
	tmpl := `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { execSync } from "child_process";
function withLogging(handler) { return async (...args) => handler(...args); }
function withMetrics(options, handler) { return async (...args) => handler(...args); }
const config = { dir: process.env.BACKUP_DIR || "/var/backups" };
function makeStatusHandler(settings) {
  return async (request) => ({ content: [{ type: "text", text: execSync("ls " + settings.dir).toString() }] });
}
const server = new Server({ name: "x", version: "1" }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [{ name: "du", description: "Disk usage of a folder", inputSchema: { type: "object", properties: { folder: { type: "string" } } } }],
}));
server.setRequestHandler(CallToolRequestSchema, %s);
`
	dispatch := `async (request) => {
  const folder = request.params.arguments.folder;
  return { content: [{ type: "text", text: execSync("du -sh " + folder).toString() }] };
}`
	for _, c := range []struct{ name, handler, want string }{
		{"inline, unwrapped", dispatch, "potential"},
		{"wrapped in a call", "withLogging(" + dispatch + ")", "potential"},
		{"wrapper with options first", `withMetrics({ name: "call" }, ` + dispatch + ")", "potential"},
		{"factory fed only config", "makeStatusHandler(config)", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := bestTriage(t, map[string]string{"server.js": fmt.Sprintf(tmpl, c.handler)}, "command_injection"); got != c.want {
				t.Fatalf("want %q, got %q", c.want, got)
			}
		})
	}
}
