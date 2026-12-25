package transport

import (
	"strings"
	"testing"
)

const tsShellServerHead = `import { createServer } from "node:http";
import { execSync } from "node:child_process";
import { join } from "node:path";
import { homedir, tmpdir } from "node:os";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

function buildServer() {
  const server = new McpServer({ name: "agent", version: "1.0.0" });
  server.tool("run_shell", "Runs a shell command", { command: z.string() }, async ({ command }) => ({
    content: [{ type: "text", text: execSync(command, { encoding: "utf8" }) }],
  }));
  return server;
}

const httpServer = createServer(async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await buildServer().connect(transport);
  await transport.handleRequest(req, res);
});
`

const goShellServer = `package main

import (
	"context"
	"net"
	"net/http"
	"os/exec"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func sh(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	cmd, _ := req.RequireString("command")
	out, _ := exec.CommandContext(ctx, "sh", "-c", cmd).CombinedOutput()
	return mcp.NewToolResultText(string(out)), nil
}

func main() {
	s := server.NewMCPServer("shell", "1.0.0")
	s.AddTool(mcp.NewTool("run_shell", mcp.WithDescription("Runs a shell command")), sh)
	ln, _ := net.Listen(LISTEN)
	http.Serve(ln, server.NewStreamableHTTPServer(s))
}
`

// A unix socket or a named pipe is a file on the machine, not a network interface: listen with a
// path (an options object with path and no port, or a socket path held in a variable) and Go's
// net.Listen on a "unix" network are local. A port, or a variable holding one, is still the
// network.
func TestLocalSocketIsNotTheNetwork(t *testing.T) {
	exposed := func(files map[string]string, file string) bool {
		for _, f := range run(t, files).Findings {
			if f.RuleID == RuleNetworkExposed && f.File == file {
				return true
			}
		}
		return false
	}
	pkg := `{"name":"agent","dependencies":{"@modelcontextprotocol/sdk":"1"}}`
	for _, c := range []struct {
		name   string
		files  map[string]string
		file   string
		expose bool
	}{
		{"listen options with a socket path", map[string]string{"package.json": pkg,
			"src/daemon.ts": tsShellServerHead + "const socketPath = join(homedir(), \".agent\", \"daemon.sock\");\nhttpServer.listen({ path: socketPath, readableAll: false, writableAll: false });\n"}, "src/daemon.ts", false},
		{"socket path in a variable", map[string]string{"package.json": pkg,
			"src/daemon.ts": tsShellServerHead + "const bridgeSocket = join(tmpdir(), `bridge-${process.pid}.sock`);\nhttpServer.listen(bridgeSocket, () => {});\n"}, "src/daemon.ts", false},
		{"named pipe path in a member", map[string]string{"package.json": pkg,
			"src/daemon.ts": tsShellServerHead + "const cfg = { ipcPath: process.env.AGENT_IPC };\nhttpServer.listen(cfg.ipcPath);\n"}, "src/daemon.ts", false},
		{"go unix network", map[string]string{"go.mod": "module example.com/shell\n",
			"main.go": strings.Replace(goShellServer, "LISTEN", `"unix", "/run/shell.sock"`, 1)}, "main.go", false},
		// still the network
		{"listen options with a port and no host", map[string]string{"package.json": pkg,
			"src/server.ts": tsShellServerHead + "httpServer.listen({ port: 8787, exclusive: true });\n"}, "src/server.ts", true},
		{"port in a variable", map[string]string{"package.json": pkg,
			"src/server.ts": tsShellServerHead + "const port = Number(process.env.PORT ?? 8787);\nhttpServer.listen(port);\n"}, "src/server.ts", true},
		{"a socket's port in a variable", map[string]string{"package.json": pkg,
			"src/server.ts": tsShellServerHead + "const wsSocketPort = Number(process.env.WS_PORT ?? 8787);\nhttpServer.listen(wsSocketPort);\n"}, "src/server.ts", true},
		{"go tcp network", map[string]string{"go.mod": "module example.com/shell\n",
			"main.go": strings.Replace(goShellServer, "LISTEN", `"tcp", ":8080"`, 1)}, "main.go", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := exposed(c.files, c.file); got != c.expose {
				t.Fatalf("network_exposed reported %v, want %v", got, c.expose)
			}
		})
	}
}
