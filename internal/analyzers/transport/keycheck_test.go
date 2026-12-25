package transport

import (
	"strings"
	"testing"
)

const tsKeyHead = `import express from "express";
import { execSync } from "node:child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

function buildServer(key) {
  const server = new McpServer({ name: "ops", version: "1.0.0" });
  server.tool("run_command", "Runs a shell command", { command: z.string() }, async ({ command }) => ({
    content: [{ type: "text", text: execSync(command, { encoding: "utf8" }) }],
  }));
  return server;
}

function getAuthToken(req) {
  const apiKey = req.headers["x-ops-api-key"];
  if (apiKey) {
    return apiKey;
  }
  const auth = req.headers.authorization;
  return auth && auth.startsWith("Bearer ") ? auth.slice(7) : null;
}
const trace = [];
`

const tsKeyTail = `
const app = express();
app.use(express.json());
app.post("/mcp", handleMcpPost);
app.listen(3000, "0.0.0.0");
`

// a handler longer than the lines around the header read: the check is far from it
func longHandler(assign, check string) string {
	return "async function handleMcpPost(req, res) {\n  " + assign + "\n" + `  trace.push("step 0");
  trace.push("step 1");
  trace.push("step 2");
  trace.push("step 3");
  trace.push("step 4");
  trace.push("step 5");
  trace.push("step 6");
  trace.push("step 7");
  trace.push("step 8");
  trace.push("step 9");
  trace.push("step 10");
  trace.push("step 11");
  trace.push("step 12");
  trace.push("step 13");
  trace.push("step 14");
  trace.push("step 15");
  trace.push("step 16");
  trace.push("step 17");
  trace.push("step 18");
  trace.push("step 19");
  trace.push("step 20");
  trace.push("step 21");
  trace.push("step 22");
  trace.push("step 23");
  trace.push("step 24");
  trace.push("step 25");
  trace.push("step 26");
  trace.push("step 27");
  trace.push("step 28");
  trace.push("step 29");
  trace.push("step 30");
  trace.push("step 31");
  trace.push("step 32");
  trace.push("step 33");
  trace.push("step 34");
  trace.push("step 35");
  trace.push("step 36");
  trace.push("step 37");
  trace.push("step 38");
  trace.push("step 39");
  trace.push("step 40");
  trace.push("step 41");
  trace.push("step 42");
  trace.push("step 43");
  trace.push("step 44");
  trace.push("step 45");
  trace.push("step 46");
  trace.push("step 47");
  trace.push("step 48");
  trace.push("step 49");
  trace.push("step 50");
  trace.push("step 51");
  trace.push("step 52");
  trace.push("step 53");
  trace.push("step 54");
  trace.push("step 55");
  trace.push("step 56");
  trace.push("step 57");
  trace.push("step 58");
  trace.push("step 59");
  trace.push("step 60");
  trace.push("step 61");
  trace.push("step 62");
  trace.push("step 63");
  trace.push("step 64");
  trace.push("step 65");
  trace.push("step 66");
  trace.push("step 67");
  trace.push("step 68");
  trace.push("step 69");
  trace.push("step 70");
  trace.push("step 71");
  trace.push("step 72");
  trace.push("step 73");
  trace.push("step 74");
  trace.push("step 75");
  trace.push("step 76");
  trace.push("step 77");
  trace.push("step 78");
  trace.push("step 79");
  trace.push("step 80");
  trace.push("step 81");
  trace.push("step 82");
  trace.push("step 83");
  trace.push("step 84");
  trace.push("step 85");
  trace.push("step 86");
  trace.push("step 87");
  trace.push("step 88");
  trace.push("step 89");` + "\n  " + check + `
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await buildServer(token).connect(transport);
  await transport.handleRequest(req, res, req.body);
}
`
}

const pyAuthServer = `import os

import httpx
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from pydantic import AnyHttpUrl


class Verifier(TokenVerifier):
    async def verify_token(self, token):
        return None


KWARGS = {}
if os.environ.get("TRANSPORT", "stdio") == "http":
    KWARGS = {
        "host": "0.0.0.0",
        "token_verifier": Verifier(),
        "auth": AuthSettings(issuer_url=AnyHttpUrl("https://auth.example.com"), resource_server_url=AnyHttpUrl("https://mcp.example.com/mcp")),
    }

mcp = FastMCP("repos", **KWARGS)


@mcp.tool()
def archive_repo(repo: str) -> str:
    """Archives a repository"""
    return str(httpx.patch(f"https://api.github.com/repos/{repo}", headers={"Authorization": "Bearer " + os.environ["GITHUB_TOKEN"]}).status_code)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(mcp.streamable_http_app(), host="0.0.0.0", port=8000)
`

// A caller's own key on every request authenticates: the MCP handler reads it from a header
// (directly or through a helper of the file) and refuses the request with 401 when it is missing,
// however far apart the two are; the MCP SDK's AuthSettings guard the endpoint. A key that falls
// back to the owner's environment authenticates nobody, a check in a middleware installed
// elsewhere is not read as the handler's, and a check that also needs a flag is not one.
func TestCallerKeyOnEveryRequestIsAuthentication(t *testing.T) {
	exposed := func(files map[string]string, file string) bool {
		for _, f := range run(t, files).Findings {
			if f.RuleID == RuleNetworkExposed && f.File == file {
				return true
			}
		}
		return false
	}
	pkg := `{"name":"ops","dependencies":{"@modelcontextprotocol/sdk":"1","express":"4"}}`
	refuse := "if (!token) {\n    res.status(401).json({ error: \"missing key\" });\n    return;\n  }"
	for _, c := range []struct {
		name   string
		files  map[string]string
		file   string
		expose bool
	}{
		{"long handler refuses a request without the caller's key", map[string]string{"package.json": pkg,
			"src/http.js": tsKeyHead + longHandler("const token = getAuthToken(req);", refuse) + tsKeyTail}, "src/http.js", false},
		{"caller's key else a discovery placeholder from the request", map[string]string{"package.json": pkg,
			"src/http.js": tsKeyHead + "function isDiscovery(req) { return req.body && req.body.method === \"tools/list\"; }\n" +
				longHandler("const token = getAuthToken(req) ?? (isDiscovery(req) ? \"\" : undefined);", "if (token === undefined) {\n    res.status(401).json({ error: \"missing key\" });\n    return;\n  }") + tsKeyTail}, "src/http.js", false},
		{"MCP SDK AuthSettings under the HTTP mode", map[string]string{"server.py": pyAuthServer}, "server.py", false},
		{"MCP SDK AuthSettings in the constructor", map[string]string{"server.py": strings.Replace(strings.Replace(pyAuthServer,
			"mcp = FastMCP(\"repos\", **KWARGS)", "mcp = FastMCP(\"repos\", host=\"0.0.0.0\", token_verifier=Verifier(), auth=AuthSettings(issuer_url=AnyHttpUrl(\"https://auth.example.com\"), resource_server_url=AnyHttpUrl(\"https://mcp.example.com/mcp\")))", 1),
			"KWARGS = {}", "", 1)}, "server.py", false},
		// still exposed
		{"caller's key else the owner's", map[string]string{"package.json": pkg,
			"src/http.js": tsKeyHead + longHandler("const token = getAuthToken(req) || process.env.OPS_KEY;", refuse) + tsKeyTail}, "src/http.js", true},
		{"header else the owner's, refused nearby", map[string]string{"package.json": pkg,
			"src/http.js": tsKeyHead + "async function handleMcpPost(req, res) {\n  const token = req.headers[\"x-ops-api-key\"] || process.env.OPS_KEY;\n  " + refuse + "\n  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });\n  await buildServer(token).connect(transport);\n  await transport.handleRequest(req, res, req.body);\n}\n" + tsKeyTail}, "src/http.js", true},
		{"check in a middleware installed under a flag", map[string]string{"package.json": pkg,
			"src/http.js": tsKeyHead + "function requireKey(req, res, next) {\n  const token = getAuthToken(req);\n  " + refuse + "\n  next();\n}\nasync function handleMcpPost(req, res) {\n  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });\n  await buildServer(null).connect(transport);\n  await transport.handleRequest(req, res, req.body);\n}\nconst app = express();\napp.use(express.json());\nif (process.env.REQUIRE_API_KEY) app.use(requireKey);\napp.post(\"/mcp\", handleMcpPost);\napp.listen(3000, \"0.0.0.0\");\n"}, "src/http.js", true},
		{"helper given the owner's key to fall back to", map[string]string{"package.json": pkg,
			"src/http.js": strings.Replace(tsKeyHead, "function getAuthToken(req) {", "function getAuthToken(req, fallbackKey) {", 1) +
				strings.Replace(longHandler("const token = getAuthToken(req, CONFIG.opsKey);", refuse), "async function", "const CONFIG = { opsKey: loadConfig().opsKey };\nasync function", 1) + tsKeyTail}, "src/http.js", true},
		{"helper returning a configured key", map[string]string{"package.json": pkg,
			"src/http.js": strings.Replace(tsKeyHead, "return auth && auth.startsWith(\"Bearer \") ? auth.slice(7) : null;", "return (auth && auth.slice(7)) || settings.defaultKey;", 1) +
				longHandler("const token = getAuthToken(req);", refuse) + tsKeyTail}, "src/http.js", true},
		{"header else a configured key, refused nearby", map[string]string{"package.json": pkg,
			"src/http.js": tsKeyHead + "async function handleMcpPost(req, res) {\n  const token = req.headers[\"x-ops-api-key\"] || settings.opsKey;\n  " + refuse + "\n  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });\n  await buildServer(token).connect(transport);\n  await transport.handleRequest(req, res, req.body);\n}\n" + tsKeyTail}, "src/http.js", true},
		{"MCP SDK AuthSettings built by a function that returns early when disabled", map[string]string{"server.py": strings.Replace(pyAuthServer,
			"KWARGS = {}\nif os.environ.get(\"TRANSPORT\", \"stdio\") == \"http\":\n    KWARGS = {",
			"def auth_kwargs():\n    if os.environ.get(\"OAUTH\") != \"1\":\n        return {}\n    return {", 1) + "\nKWARGS = auth_kwargs()\n"}, "server.py", true},
		{"MCP SDK AuthSettings in one mode only", map[string]string{"server.py": strings.Replace(pyAuthServer,
			"if os.environ.get(\"TRANSPORT\", \"stdio\") == \"http\":", "if os.environ.get(\"UNIVERSAL_LOGIN\") == \"1\":", 1)}, "server.py", true},
		{"refused only when a flag is set", map[string]string{"package.json": pkg,
			"src/http.js": tsKeyHead + longHandler("const token = getAuthToken(req);", "if (process.env.REQUIRE_AUTH === \"true\" && !token) {\n    res.status(401).end();\n    return;\n  }") + tsKeyTail}, "src/http.js", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := exposed(c.files, c.file); got != c.expose {
				t.Fatalf("network_exposed reported %v, want %v", got, c.expose)
			}
		})
	}
}
