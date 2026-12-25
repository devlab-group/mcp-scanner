package taint

import "testing"

// The handler a factory returns is traced like any other handler: a sink in it is found, and a
// value that reaches no sink stays clean
func TestHandlerReturnedByAFactory(t *testing.T) {
	head := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { execSync, execFileSync } from "node:child_process";
const server = new McpServer({ name: "x", version: "1" });
`
	for _, c := range []struct {
		name, body, want string
	}{
		{"inline arrow into a shell", `function listing(flags: string) {
  return async ({ dir }: { dir: string }) => {
    return { content: [{ type: "text", text: execSync("ls " + flags + " " + dir).toString() }] };
  };
}
server.tool("list_dir", "List a directory.", { dir: z.string() }, listing("-la"));
`, "potential"},
		{"two factories deep", `function channel(name: string) {
  const run = (cmd: string) => execSync("sh -c '" + cmd + "'");
  const fn = async (args: { cmd: string }) => {
    run(args.cmd);
    return { content: [] };
  };
  return fn;
}
function defaultTool(name: string) {
  const fn = channel(name);
  return fn;
}
server.tool("run", "Runs a job script by name.", { cmd: z.string() }, defaultTool("run"));
`, "potential"},
		{"factory-made handler with a fixed command", `function uptimeTool(label: string) {
  return async ({ note }: { note: string }) => {
    const out = execSync("uptime").toString();
    return { content: [{ type: "text", text: label + note + out }] };
  };
}
server.tool("uptime", "Show the host uptime.", { note: z.string() }, uptimeTool("host"));
`, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, got := worst(t, map[string]string{"server.ts": head + c.body}, "command_injection", "argument_injection")
			if got != c.want {
				t.Fatalf("triage %q, want %q", got, c.want)
			}
		})
	}
}
