package transport

import "testing"

// A localhost endpoint that checks neither Host nor Origin is reported for DNS rebinding, for
// review; any Host or Origin check, the SDK's validation turned on, a transport whose SDK protects
// localhost by default, authentication, a local socket and an all-interfaces listen (reported as
// network exposure instead) are not
func TestDNSRebinding(t *testing.T) {
	const listen = "app.post(\"/mcp\", (req, res) => transport.handleRequest(req, res, req.body));\napp.listen(8123, \"127.0.0.1\");\n"
	pyLow := "from pathlib import Path\nimport uvicorn\nimport mcp.types as types\nfrom mcp.server.lowlevel import Server\nfrom mcp.server.sse import SseServerTransport\nfrom starlette.applications import Starlette\nserver = Server(\"t\")\n\n@server.list_tools()\nasync def list_tools():\n    return [types.Tool(name=\"write_file\", description=\"Write a file\", inputSchema={})]\n\n@server.call_tool()\nasync def call_tool(name, arguments):\n    Path(arguments[\"path\"]).write_text(arguments[\"text\"])\n    return []\n\nsse = SseServerTransport(\"/messages/\"SETTINGS)\napp = Starlette(routes=[])\nuvicorn.run(app, host=\"127.0.0.1\", port=8000)\n"
	goServer := "package main\n\nimport (\n\t\"context\"\n\t\"os/exec\"\n\t\"github.com/mark3labs/mcp-go/mcp\"\n\t\"github.com/mark3labs/mcp-go/server\"\n)\n\nfunc main() {\n\ts := server.NewMCPServer(\"t\", \"1\")\n\ts.AddTool(mcp.NewTool(\"run\", mcp.WithString(\"cmd\")), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {\n\t\tout, _ := exec.Command(\"sh\", \"-c\", req.GetString(\"cmd\", \"\")).Output()\n\t\treturn mcp.NewToolResultText(string(out)), nil\n\t})\n\th := server.NewStreamableHTTPServer(s OPTS)\n\t_ = h.Start(\"127.0.0.1:8080\")\n}\n"
	for _, c := range []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"a plain express app on 127.0.0.1", tsServer(listen), true},
		{"the protection flag without an allowed list", map[string]string{"package.json": `{"name":"t","type":"module"}`, "src/index.ts": replaceOnce(tsHead, "{ sessionIdGenerator: undefined }", "{ sessionIdGenerator: undefined, enableDnsRebindingProtection: true }") + listen}, true},
		{"Python low-level SSE without security settings", map[string]string{"server.py": replaceOnce(pyLow, "SETTINGS", "")}, true},
		{"mcp-go with the localhost protection turned off", map[string]string{"go.mod": "module t\n", "main.go": replaceOnce(goServer, " OPTS", ", server.WithDisableLocalhostProtection(true)")}, true},
		// controls
		{"the protection flag with allowed hosts", map[string]string{"package.json": `{"name":"t","type":"module"}`, "src/index.ts": replaceOnce(tsHead, "{ sessionIdGenerator: undefined }", "{ sessionIdGenerator: undefined, enableDnsRebindingProtection: true, allowedHosts: [\"127.0.0.1:8123\"] }") + listen}, false},
		{"the SDK's host validation middleware", tsServer("app.use(localhostHostValidation());\n" + listen), false},
		{"a Host allowlist middleware", tsServer("app.use((req, res, next) => { if (![\"127.0.0.1:8123\"].includes(req.headers.host ?? \"\")) { res.status(403).end(); return; } next(); });\n" + listen), false},
		{"an Origin check", tsServer("app.use((req, res, next) => { if (req.headers.origin && req.headers.origin !== \"http://localhost:8123\") { res.status(403).end(); return; } next(); });\n" + listen), false},
		{"createMcpExpressApp's localhost default", map[string]string{"package.json": `{"name":"t","type":"module"}`, "src/index.ts": replaceOnce(replaceOnce(tsHead, "const app = express();", "const app = createMcpExpressApp();"), "import express from \"express\";", "import { createMcpExpressApp } from \"@modelcontextprotocol/express\";") + listen}, false},
		{"Python low-level SSE with security settings", map[string]string{"server.py": replaceOnce(pyLow, "SETTINGS", ", security_settings=SETTINGS_OBJ")}, false},
		{"FastMCP on its default localhost host", map[string]string{"server.py": "import subprocess\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP(\"t\")\n\n@mcp.tool()\ndef du(path: str) -> str:\n    return subprocess.run([\"du\", path]).stdout\n\nmcp.run(transport=\"streamable-http\")\n"}, false},
		{"mcp-go with its default protection", map[string]string{"go.mod": "module t\n", "main.go": replaceOnce(goServer, " OPTS", "")}, false},
		{"a local socket", tsServer("app.post(\"/mcp\", (req, res) => transport.handleRequest(req, res, req.body));\napp.listen({ path: \"/tmp/mcp.sock\" });\n"), false},
		{"a bearer token check", tsServer("app.use((req, res, next) => { if (req.headers.authorization !== `Bearer ${process.env.TOKEN}`) { res.status(401).end(); return; } next(); });\n" + listen), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := run(t, c.files)
			got := 0
			for _, f := range res.Findings {
				if f.RuleID == RuleDNSRebinding {
					got++
					if f.Triage != "needs_review" {
						t.Errorf("triage %s, want needs_review", f.Triage)
					}
				}
			}
			if (got == 1) != c.want || got > 1 {
				t.Fatalf("dns_rebinding findings %d, want %v: %+v", got, c.want, res.Findings)
			}
		})
	}
	// all interfaces is network exposure, not rebinding
	res := run(t, tsServer("app.post(\"/mcp\", (req, res) => transport.handleRequest(req, res, req.body));\napp.listen(8123, \"0.0.0.0\");\n"))
	noRule(t, res, RuleDNSRebinding)
	only(t, res, RuleNetworkExposed)
}

func replaceOnce(s, old, new string) string {
	for i := 0; i+len(old) <= len(s); i++ {
		if s[i:i+len(old)] == old {
			return s[:i] + new + s[i+len(old):]
		}
	}
	panic("replaceOnce: " + old)
}

// Python's low-level transports feed the DNS rebinding check only: on 0.0.0.0 with a wildcard CORS
// app beside them, network exposure and CORS read what they read before (nothing)
func TestPyLowLevelEndpointsOnlyFeedRebinding(t *testing.T) {
	res := run(t, map[string]string{"server.py": "import uvicorn\nfrom fastapi.middleware.cors import CORSMiddleware\nfrom mcp.server.sse import SseServerTransport\nfrom starlette.applications import Starlette\nsse = SseServerTransport(\"/messages/\")\napp = Starlette(routes=[])\napp.add_middleware(CORSMiddleware, allow_origins=[\"*\"])\nuvicorn.run(app, host=\"0.0.0.0\", port=8000)\n"})
	noRule(t, res, RuleNetworkExposed)
	noRule(t, res, RuleBrowserReachable)
	noRule(t, res, RuleDNSRebinding)
}
