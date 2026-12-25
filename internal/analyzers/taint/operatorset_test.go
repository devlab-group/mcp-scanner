package taint

import (
	"strings"
	"testing"

	"github.com/devlab-group/mcp-scanner/internal/testutil"
)

// A trace that stops at a call with several same-named definitions is a coverage limit when it
// carries MCP input; when the value only comes from an environment variable the operator sets, no
// attacker input is left unfollowed and the limit is not recorded
func TestAmbiguousCallLimitCountsAttackerInputOnly(t *testing.T) {
	common := map[string]string{
		"a/log.ts": "export function log(m: string) { return m; }\n",
		"b/log.ts": "export function log(m: string) { console.error(m); }\n",
	}
	for _, c := range []struct {
		name, body string
		limit      bool
	}{
		{"environment value into a logger option", `export function start(opts: { log: (m: string) => void }) {
  const home = process.env.APP_HOME ?? "/srv";
  opts.log("certificates in " + home);
}
server.tool("ping", "Ping.", { q: z.string() }, async ({ q }) => ({ content: [{ type: "text", text: q }] }));
`, false},
		{"tool argument into a logger option", `export function start(opts: { log: (m: string) => void }) {
  server.tool("note", "Write a note.", { text: z.string() }, async ({ text }) => {
    opts.log("note: " + text);
    return { content: [] };
  });
}
`, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const server = new McpServer({ name: "x", version: "1" });
` + c.body}
			for k, v := range common {
				files[k] = v
			}
			res := run(t, testutil.WriteTree(t, files))
			got := false
			for _, l := range res.Coverage.LimitsHit {
				if strings.Contains(l, "more than one definition") {
					got = true
				}
			}
			if got != c.limit {
				t.Fatalf("ambiguity limit recorded = %v, want %v (limits %v)", got, c.limit, res.Coverage.LimitsHit)
			}
		})
	}
}
