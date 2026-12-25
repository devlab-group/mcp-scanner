package taint

import "testing"

// A pattern check that closes the path lowers a MEDIUM argument injection as it lowers a HIGH one;
// a pattern that lets a leading '-' through, or a check on another argument, does not
func TestPatternCheckClosesMediumArgumentInjection(t *testing.T) {
	head := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { execFileSync } from "node:child_process";
const server = new McpServer({ name: "x", version: "1" });
`
	for _, c := range []struct {
		name, body, want string
	}{
		{"anchored name before helm", `server.tool("rows", "Rows of a chart.", { chart: z.string() }, async ({ chart }) => {
  if (!/^[a-z0-9]([-a-z0-9]{0,30}[a-z0-9])?$/.test(chart)) {
    throw new Error("bad");
  }
  return { content: [{ type: "text", text: execFileSync("helm", ["show", chart]).toString() }] };
});
`, "context"},
		{"pattern allows a leading dash", `server.tool("logs", "List logs.", { project: z.string() }, async ({ project }) => {
  if (!/^[a-z0-9_-]+$/.test(project)) {
    throw new Error("bad");
  }
  return { content: [{ type: "text", text: execFileSync("find", [project, "-name", "*.log"]).toString() }] };
});
`, "potential"},
		{"check on another argument", `server.tool("find", "Find files.", { dir: z.string(), glob: z.string() }, async ({ dir, glob }) => {
  if (!/^[a-z0-9*.]+$/.test(glob)) {
    throw new Error("bad");
  }
  return { content: [{ type: "text", text: execFileSync("find", [dir, "-name", glob]).toString() }] };
});
`, "potential"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, got := worst(t, map[string]string{"server.ts": head + c.body}, "command_injection", "argument_injection")
			if got != c.want {
				t.Fatalf("triage %q, want %q", got, c.want)
			}
		})
	}
}

func TestPythonFullmatchClosesMediumArgumentInjection(t *testing.T) {
	src := `import re
import subprocess
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")

@mcp.tool()
def unit_state(unit: str) -> str:
    """State of a unit."""
    if not re.fullmatch(r"[a-z0-9]([-a-z0-9]{0,40}[a-z0-9])?", unit):
        raise ValueError("bad")
    return subprocess.run(["systemctl", "show", unit], capture_output=True, text=True).stdout
`
	if _, got := worst(t, map[string]string{"server.py": src}, "command_injection", "argument_injection"); got != "context" {
		t.Fatalf("triage %q, want context", got)
	}
}
