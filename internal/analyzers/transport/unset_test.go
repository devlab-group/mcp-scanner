package transport

import (
	"strings"
	"testing"

	"github.com/devlab-group/mcp-scanner/pkg/model"
)

// guardCase is a server open to the network with one way of checking a token. open is set when
// the check lets every request in until a token is configured.
type guardCase struct {
	name, code string
	open       bool
	more       map[string]string
}

func checkGuards(t *testing.T, cases []guardCase, server func(code string) map[string]string) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			files := server(c.code)
			for k, v := range c.more {
				files[k] = v
			}
			res := run(t, files)
			if !c.open {
				none(t, res)
				return
			}
			f := only(t, res, RuleNetworkExposed)
			if f.Triage != model.TriageNeedsReview || f.Severity != model.SeverityMedium {
				t.Errorf("got %s %s, want MEDIUM needs_review: %s", f.Severity, f.Triage, f.TriageReason)
			}
			if !strings.Contains(f.TriageReason, "lets every request in") || !strings.Contains(f.Description, "off until it is configured") {
				t.Errorf("the finding does not say that the check is off: %s | %s", f.TriageReason, f.Description)
			}
		})
	}
}

func TestTokenCheckThatIsOffWithoutATokenTS(t *testing.T) {
	const route = "app.all(\"/mcp\", (req, res) => transport.handleRequest(req, res, req.body));\napp.listen(3000, \"0.0.0.0\");\n"
	server := func(code string) map[string]string { return tsServer(code + route) }
	checkGuards(t, []guardCase{
		{name: "early next", open: true, code: `const token = process.env.MCP_AUTH_TOKEN ?? "";
app.use((req, res, next) => {
  if (!token) return next();
  if (req.headers.authorization === "Bearer " + token) return next();
  res.status(401).end();
});
`},
		{name: "early next in a factory", open: true, code: `/** Answers 401 when the token is wrong. */
function guard(token?: string) {
  if (!token) return (req, res, next) => next();
  return (req, res, next) => {
    if (req.headers.authorization !== "Bearer " + token) return res.status(401).end();
    next();
  };
}
app.use(guard(process.env.MCP_AUTH_TOKEN));
`},
		{name: "returns true", open: true, code: `function allowed(req, res) {
  // unauthorized callers get a 401
  if (!config.apiKey && config.basicUsers.length === 0 && !oauth) return true;
  if (req.headers["x-api-key"] === config.apiKey) return true;
  res.status(401).end();
  return false;
}
app.use((req, res, next) => { if (allowed(req, res)) next(); });
`},
		{name: "warns and lets in", open: true, code: `app.use((req, res, next) => {
  if (!process.env.API_KEY) {
    console.warn("API_KEY is not set, unauthorized callers are let in");
    next();
    return;
  }
  if (req.headers["x-api-key"] !== process.env.API_KEY) return res.status(401).end();
  next();
});
`},
		{name: "only compares a set token", open: true, code: `const API_KEY = process.env.API_KEY;
app.use((req, res, next) => {
  if (API_KEY && req.headers["x-api-key"] !== API_KEY) return res.status(401).end();
  next();
});
`},
		{name: "checks inside an if", open: true, code: `app.use((req, res, next) => {
  if (options.token) {
    if (req.headers.authorization !== "Bearer " + options.token) return res.status(403).end();
  }
  next();
});
`},
		{name: "no token from the caller", open: true, code: `app.use((req, res, next) => {
  const token = req.headers.authorization;
  if (!token) return next();
  if (token !== "Bearer " + process.env.MCP_TOKEN) return res.status(401).end();
  next();
});
`},
		{name: "always on", code: `app.use((req, res, next) => {
  if (req.headers.authorization !== "Bearer " + process.env.MCP_AUTH_TOKEN) return res.status(401).end();
  next();
});
`},
		{name: "refuses while unset", code: `const token = process.env.MCP_AUTH_TOKEN;
app.use((req, res, next) => {
  if (!token) return res.status(500).json({ error: "MCP_AUTH_TOKEN is not set" });
  if (req.headers.authorization !== "Bearer " + token) return res.status(401).end();
  next();
});
`},
		{name: "refuses a missing header first", code: `const token = process.env.MCP_AUTH_TOKEN;
app.use((req, res, next) => {
  const given = req.headers.authorization;
  if (!given) return res.status(401).end();
  if (token && given !== token) return res.status(403).end();
  next();
});
`},
		{name: "wrong host is refused first", open: true, code: `const token = process.env.MCP_AUTH_TOKEN;
app.use((req, res, next) => {
  if (!allowedHosts.has(req.headers.host)) return res.status(403).json({ error: "forbidden" });
  if (!token) return next();
  if (req.headers.authorization !== "Bearer " + token) return res.status(401).end();
  next();
});
`},
		{name: "another mode has its own check", open: true, code: `app.use((req, res, next) => {
  if (options.passthrough) {
    if (!req.headers["x-api-key"]) return res.status(401).end();
    next();
    return;
  }
  if (options.tokens.length === 0) {
    next();
    return;
  }
  if (!options.tokens.includes(req.headers.authorization)) return res.status(401).end();
  next();
});
`},
		{name: "helper lets in", open: true, code: `function authorized(header: string | undefined, token: string | undefined): boolean {
  if (!token) return true;
  return header === "Bearer " + token;
}
app.use((req, res, next) => {
  if (!authorized(req.headers.authorization, process.env.MCP_AUTH_TOKEN)) return res.status(401).end();
  next();
});
`},
		{name: "helper refuses", code: `function authorized(header: string | undefined, token: string | undefined): boolean {
  if (!token) return false;
  return header === "Bearer " + token;
}
app.use((req, res, next) => {
  if (!authorized(req.headers.authorization, process.env.MCP_AUTH_TOKEN)) return res.status(401).end();
  next();
});
`},
		{name: "the dashboard has a login of its own", open: true, more: map[string]string{"src/dashboard.ts": `export function login(req, res) {
  if (!check(req.headers.authorization)) { res.status(401).end(); return false; }
  return true;
}
`}, code: `app.use((req, res, next) => {
  if (!process.env.MCP_API_KEY) return next();
  if (req.headers["x-api-key"] !== process.env.MCP_API_KEY) return res.status(401).end();
  next();
});
`},
		{name: "a random value elsewhere is not the token", open: true, more: map[string]string{"src/cache.ts": "export function put(v) {\n  const key = randomUUID();\n  store.set(key, v);\n}\n"}, code: `app.use((req, res, next) => {
  if (!process.env.MCP_API_KEY) return next();
  if (req.headers["x-api-key"] !== process.env.MCP_API_KEY) return res.status(401).end();
  next();
});
`},
		{name: "long log lines before", open: true, code: `app.use((req, res, next) => {
  console.log("a request to the documentation server was received from this address and will be checked now", req.ip);
  console.log("a request to the documentation server was received from this address and will be checked now", req.ip);
  if (!process.env.MCP_API_KEY) return next();
  if (req.headers["x-api-key"] !== process.env.MCP_API_KEY) return res.status(401).end();
});
`},
		{name: "local callers only", code: `const token = process.env.MCP_AUTH_TOKEN;
app.use((req, res, next) => {
  if (!token && isLocal(req)) return next();
  if (req.headers.authorization !== "Bearer " + token) return res.status(401).end();
  next();
});
`},
		{name: "a failed check is no setting", code: `app.use((req, res, next) => {
  const authError = verify(req.headers.authorization);
  if (!authError) return next();
  if (authError) return res.status(401).end();
});
`},
		{name: "switch that is on by default", code: `const requireAuth = process.env.REQUIRE_AUTH !== "false";
app.use((req, res, next) => {
  if (!requireAuth) return next();
  if (req.headers.authorization !== "Bearer " + process.env.MCP_AUTH_TOKEN) return res.status(401).end();
  next();
});
`},
		{name: "switch that is off by default", open: true, code: `const requireAuth = process.env.REQUIRE_AUTH === "true";
app.use((req, res, next) => {
  if (!requireAuth) return next();
  if (req.headers.authorization !== "Bearer " + process.env.MCP_AUTH_TOKEN) return res.status(401).end();
  next();
});
`},
		{name: "does not start without a token", code: `const token = process.env.MCP_AUTH_TOKEN;
if (!token && !isLoopback(process.env.HOST)) {
  console.error("MCP_AUTH_TOKEN is required");
  process.exit(1);
}
app.use((req, res, next) => {
  if (!token) return next();
  if (req.headers.authorization !== "Bearer " + token) return res.status(401).end();
  next();
});
`},
		{name: "does not start without a token, on one line", code: `const token = process.env.MCP_AUTH_TOKEN;
if (!token) { console.error("MCP_AUTH_TOKEN is required"); process.exit(1); }
app.use((req, res, next) => {
  if (!token) return next();
  if (req.headers.authorization !== "Bearer " + token) return res.status(401).end();
  next();
});
`},
		{name: "warns and lets in, on one line", open: true, code: `const token = process.env.MCP_AUTH_TOKEN;
app.use((req, res, next) => {
  if (!token) { console.warn("401 is never sent: no token"); return next(); }
  if (req.headers.authorization !== "Bearer " + token) return res.status(401).end();
  next();
});
`},
		{name: "another file does not start without it", more: map[string]string{"src/config.ts": `export function load(host: string) {
  const authToken = process.env.MCP_AUTH_TOKEN;
  if (!authToken && host !== "127.0.0.1") throw new Error("set MCP_AUTH_TOKEN");
  return { authToken };
}
`}, code: `import { load } from "./config.js";
app.use((req, res, next) => {
  if (!config.authToken) return next();
  if (req.headers.authorization !== "Bearer " + config.authToken) return res.status(401).end();
  next();
});
`},
		{name: "a switch decides whether it starts", code: `const tokens = loadTokens(process.env.MCP_AUTH_TOKENS);
const authEnabled = passthrough || tokens.length > 0;
if (!authEnabled && !LOOPBACK.has(host)) throw new Error("refusing to listen without authentication");
app.use((req, res, next) => {
  if (tokens.length === 0) return next();
  if (!tokens.includes(req.headers.authorization)) return res.status(401).end();
  next();
});
`},
		{name: "returns early on localhost", more: map[string]string{"src/config.ts": `export function check(host: string, authToken?: string) {
  if (LOOPBACK.has(host)) return;
  if (!authToken) throw new Error("set MCP_AUTH_TOKEN");
}
`}, code: `app.use((req, res, next) => {
  if (!config.authToken) return next();
  if (req.headers.authorization !== "Bearer " + config.authToken) return res.status(401).end();
  next();
});
`},
		{name: "required in one mode only", open: true, more: map[string]string{"src/config.ts": `export function signIn(env: Env, basicUsers: string[]) {
  if (!parseFlag(env.SIGN_IN_PAGE)) return { enabled: false };
  if (basicUsers.length === 0) throw new Error("the sign-in page needs a user");
  return { enabled: true };
}
`}, code: `app.use((req, res, next) => {
  if (!config.apiKey && config.basicUsers.length === 0) return next();
  if (req.headers["x-api-key"] !== config.apiKey) return res.status(401).end();
  next();
});
`},
		{name: "another credential is required to start", open: true, code: `const token = process.env.MCP_AUTH_TOKEN;
if (!process.env.GITHUB_TOKEN) throw new Error("GITHUB_TOKEN is required");
app.use((req, res, next) => {
  if (!token) return next();
  if (req.headers.authorization !== "Bearer " + token) return res.status(401).end();
  next();
});
`},
		{name: "makes a token up", code: `const token = process.env.MCP_AUTH_TOKEN || randomBytes(32).toString("hex");
app.use((req, res, next) => {
  if (!token) return next();
  if (req.headers.authorization !== "Bearer " + token) return res.status(401).end();
  next();
});
`},
	}, server)
}

func TestTokenCheckThatIsOffWithoutATokenPython(t *testing.T) {
	server := func(code string) map[string]string {
		return map[string]string{
			"pyproject.toml": "[project]\nname = \"docs-mcp\"\n",
			"server.py": "import os\nimport hmac\nimport subprocess\nfrom fastmcp import FastMCP\nfrom starlette.middleware.base import BaseHTTPMiddleware\n\nmcp = FastMCP(\"t\")\n\n" +
				"@mcp.tool()\ndef rebuild(target: str) -> str:\n    return subprocess.run([\"make\", target], capture_output=True, text=True).stdout\n\n" + code +
				"\nif __name__ == \"__main__\":\n    mcp.run(transport=\"http\", host=\"0.0.0.0\", port=8000)\n",
		}
	}
	guard := func(body string) string {
		return "TOKEN = os.environ.get(\"MCP_AUTH_TOKEN\", \"\")\n\nclass Guard(BaseHTTPMiddleware):\n    async def dispatch(self, request, call_next):\n        \"\"\"Answers 401 when the token is wrong.\"\"\"\n" + body
	}
	checkGuards(t, []guardCase{
		{name: "early call_next", open: true, code: guard(`        if not TOKEN:
            return await call_next(request)
        if request.headers.get("authorization") != f"Bearer {TOKEN}":
            return JSONResponse({"error": "Unauthorized"}, status_code=401)
        return await call_next(request)
`)},
		{name: "compared when set", open: true, code: guard(`        given = request.headers.get("authorization", "")
        if TOKEN and not hmac.compare_digest(given, TOKEN):
            return JSONResponse({"error": "Unauthorized"}, status_code=401)
        return await call_next(request)
`)},
		{name: "asgi", open: true, code: `class Guard:
    async def __call__(self, scope, receive, send):
        if self.token is None:
            await self.app(scope, receive, send)
            return
        headers = dict(scope["headers"])
        if headers.get(b"authorization") != self.token:
            await send_unauthorized(send, 401)
            return
        await self.app(scope, receive, send)
`},
		{name: "per tenant, off by default", open: true, code: guard(`        tenant = await load_tenant(request)
        require_key = tenant.get("require_api_key", False)
        if require_key:
            key = request.headers.get("x-api-key")
            if key != tenant.get("api_key"):
                return JSONResponse({"error": "Invalid API key"}, status_code=403)
        return await call_next(request)
`)},
		{name: "always on", code: guard(`        if request.headers.get("authorization") != f"Bearer {TOKEN}":
            return JSONResponse({"error": "Unauthorized"}, status_code=401)
        return await call_next(request)
`)},
		{name: "every value of the header", code: `class Guard:
    async def __call__(self, scope, receive, send):
        values = Headers(scope=scope).getlist("authorization")
        if not values or not values[0].lower().startswith("bearer "):
            await JSONResponse({"error": "unauthorized"}, status_code=401)(scope, receive, send)
            return
        await self.app(scope, receive, send)
`},
		{name: "a dependency that refuses", code: `def check(request):
    token = request.headers.get("authorization")
    if not token:
        raise HTTPException(status_code=401)
    if token != os.environ["MCP_AUTH_TOKEN"]:
        raise HTTPException(status_code=403)
`},
		{name: "does not start without a token", code: guard(`        if not TOKEN:
            return await call_next(request)
        if request.headers.get("authorization") != f"Bearer {TOKEN}":
            return JSONResponse({"error": "Unauthorized"}, status_code=401)
        return await call_next(request)
`) + "\nif not TOKEN:\n    raise SystemExit(\"MCP_AUTH_TOKEN is required\")\n"},
		{name: "makes a token up", code: guard(`        if not self.token:
            return await call_next(request)
        if request.headers.get("authorization") != self.token:
            return JSONResponse({"error": "Unauthorized"}, status_code=401)
        return await call_next(request)
`) + "\ntoken = os.environ.get(\"MCP_AUTH_TOKEN\") or secrets.token_urlsafe(32)\n"},
	}, server)
}

func TestTokenCheckThatIsOffWithoutATokenGo(t *testing.T) {
	server := func(code string) map[string]string {
		return map[string]string{
			"go.mod": "module example.com/docs\n",
			"main.go": `package main

import (
	"net/http"
	"os"
	"os/exec"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func main() {
	s := server.NewMCPServer("docs", "1")
	s.AddTool(mcp.NewTool("rebuild"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return nil, exec.Command("make", req.GetString("target", "")).Run()
	})
	h := server.NewStreamableHTTPServer(s)
	http.ListenAndServe(":8080", guard(os.Getenv("MCP_AUTH_TOKEN"), h))
}

` + code,
		}
	}
	checkGuards(t, []guardCase{
		{name: "returns the handler", open: true, code: `func guard(token string, next http.Handler) http.Handler {
	if token == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
`},
		{name: "compared when set", open: true, code: `func guard(token string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token != "" && r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
`},
		{name: "always on", code: `func guard(token string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token == "" || r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
`},
		{name: "does not start without a token", code: `func guard(token string, next http.Handler) http.Handler {
	if token == "" {
		log.Fatal("MCP_AUTH_TOKEN is required")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token != "" && r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
`},
		{name: "configuration refuses another host than localhost", code: `func guard(token string, next http.Handler) http.Handler {
	if token == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
`, more: map[string]string{"config/config.go": `package config

import "fmt"

func Validate(cfg *Config) error {
	if err := checkPath(cfg.Path); err != nil {
		return err
	}
	if !isLoopback(cfg.Bind) {
		if cfg.MCPToken == "" {
			return fmt.Errorf("bind %q is not localhost: a token is required", cfg.Bind)
		}
	}
	return nil
}
`}},
	}, server)
}

func TestSameCredential(t *testing.T) {
	for _, c := range []struct {
		a, b     []string
		sameFile bool
		want     bool
	}{
		{[]string{"token", "MCP_AUTH_TOKEN"}, []string{"authToken"}, false, true},
		{[]string{"token", "MCP_AUTH_TOKEN"}, []string{"GITHUB_TOKEN"}, true, false},
		{[]string{"token"}, []string{"token"}, true, true},
		{[]string{"token"}, []string{"token"}, false, false},
		{[]string{"token"}, []string{"token", "HTTP_TOKEN"}, false, true},
		{[]string{"token"}, []string{"token", "NOTION_KEY"}, false, false},
		{[]string{"token", "MCP_AUTH_TOKEN"}, []string{"key"}, false, false},
	} {
		if got := sameCredential(c.a, c.b, c.sameFile); got != c.want {
			t.Errorf("sameCredential(%v, %v, %v) = %v", c.a, c.b, c.sameFile, got)
		}
	}
}
