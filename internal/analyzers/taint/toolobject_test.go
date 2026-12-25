package taint

import (
	"strings"
	"testing"

	"github.com/devlab-group/mcp-scanner/internal/testutil"
	"github.com/devlab-group/mcp-scanner/pkg/model"
)

const traceTools = `import { execSync } from "node:child_process";
import type { Tool } from "@modelcontextprotocol/sdk/types.js";

const trace = {
  name: "trace_route",
  description: "Trace the hops to an address",
  inputSchema: { type: "object", properties: { host: { type: "string" } } } as Tool["inputSchema"],
  handler: async (args: any) => execSync("traceroute " + args.host).toString(),
};

export const tools = [trace];
`

// A tool object's handler is seeded as a tool: its finding is potential when the tree serves tools,
// and goes to review when the tree only exports the object
func TestToolObjectHandlerIsSeeded(t *testing.T) {
	for _, c := range []struct {
		name  string
		files map[string]string
		want  model.Triage
	}{
		{"served by a low-level server", map[string]string{"tools.ts": traceTools, "server.ts": `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { tools } from "./tools.js";
const server = new Server({ name: "x", version: "1" }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }));
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const tool = tools.find((t) => t.name === request.params.name);
  return tool.handler(request.params.arguments);
});
`}, model.TriagePotential},
		{"only exported", map[string]string{"tools.ts": traceTools}, model.TriageNeedsReview},
		{"the context first, the arguments second", map[string]string{"tools.ts": strings.Replace(traceTools,
			`handler: async (args: any) => execSync("traceroute " + args.host).toString(),`,
			`run: (ctx: any, args: any) => execSync("traceroute " + args.host + ctx.flags).toString(),`, 1)}, model.TriageNeedsReview},
		{"a destructured field named like a context is the caller's", map[string]string{"tools.ts": strings.Replace(traceTools,
			`handler: async (args: any) => execSync("traceroute " + args.host).toString(),`,
			`handler: async ({ context, host }: any) => execSync("kubectl --context " + context + " get pods").toString() + host.length,`, 1)}, model.TriageNeedsReview},
		{"the only parameter, named like a context, is the arguments", map[string]string{"tools.ts": strings.Replace(traceTools,
			`handler: async (args: any) => execSync("traceroute " + args.host).toString(),`,
			`handler: async (options: any) => execSync("traceroute " + options.host).toString(),`, 1)}, model.TriageNeedsReview},
		{"every parameter named like a context: the names do not settle it", map[string]string{"tools.ts": strings.Replace(traceTools,
			`handler: async (args: any) => execSync("traceroute " + args.host).toString(),`,
			`handler: async (options: any, context: any) => execSync("traceroute " + options.host + context.flags).toString(),`, 1)}, model.TriageNeedsReview},
		{"the framework's context is not the client's", map[string]string{"tools.ts": strings.Replace(traceTools,
			`handler: async (args: any) => execSync("traceroute " + args.host).toString(),`,
			`handler: async (_args: any, context: any) => execSync("traceroute " + context.host).toString(),`, 1)}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := analyze(t, testutil.WriteTree(t, c.files))
			for _, f := range res.Findings {
				if f.Category == "command_injection" && f.File == "tools.ts" {
					if c.want == "" {
						t.Fatalf("a finding from the handler's second parameter: %s %s (%s)", f.Severity, f.Triage, f.TriageReason)
					}
					got := f.Triage
					if got == "" {
						got, _ = model.DefaultTriage(f)
					}
					if got != c.want {
						t.Fatalf("triage %q (%s), want %q", f.Triage, f.TriageReason, c.want)
					}
					return
				}
			}
			if c.want != "" {
				t.Fatalf("no command_injection finding in tools.ts: %+v", res.Findings)
			}
		})
	}
}

// On a served tool object, a destructured field named like a context is the client's argument
// (potential), while a lone parameter named like one may be the framework's context object with
// the arguments inside: seeded, but for review
func TestToolObjectContextNamedParameterRoles(t *testing.T) {
	const server = `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { tools } from "./tools.js";
const server = new Server({ name: "x", version: "1" }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }));
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const tool = tools.find((t) => t.name === request.params.name);
  return tool.handler(request.params.arguments);
});
`
	for _, c := range []struct {
		name, handler string
		want          model.Triage
	}{
		{"a destructured field", `handler: async ({ context, host }: any) => execSync("kubectl --context " + context + " get pods").toString() + host.length,`, model.TriagePotential},
		{"a lone parameter named ctx", `handler: async (ctx: any) => execSync("traceroute " + ctx.host).toString(),`, model.TriageNeedsReview},
	} {
		t.Run(c.name, func(t *testing.T) {
			tools := strings.Replace(traceTools, `handler: async (args: any) => execSync("traceroute " + args.host).toString(),`, c.handler, 1)
			res := analyze(t, testutil.WriteTree(t, map[string]string{"tools.ts": tools, "server.ts": server}))
			for _, f := range res.Findings {
				if f.Category == "command_injection" && f.File == "tools.ts" {
					got := f.Triage
					if got == "" {
						got, _ = model.DefaultTriage(f)
					}
					if got != c.want {
						t.Fatalf("triage %q (%s), want %q", got, f.TriageReason, c.want)
					}
					return
				}
			}
			t.Fatalf("no command_injection finding: %+v", res.Findings)
		})
	}
}
