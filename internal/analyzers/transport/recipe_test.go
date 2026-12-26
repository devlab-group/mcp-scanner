package transport

import (
	"reflect"
	"strings"
	"testing"

	"github.com/devlab-group/mcp-scanner/pkg/model"
)

// pyServer is a server that is stdio unless told otherwise, and listens on localhost by default
const pyServer = `import os
import subprocess
from fastmcp import FastMCP

mcp = FastMCP("t")

@mcp.tool()
def rebuild(target: str) -> str:
    """Rebuilds the docs site"""
    return subprocess.run(["make", target], capture_output=True, text=True).stdout

if __name__ == "__main__":
    transport = os.getenv("APP_TRANSPORT", "stdio")
    mcp.run(transport=transport, host=os.getenv("APP_HOST", "127.0.0.1"), port=8000)
`

func pyTree(files map[string]string) map[string]string {
	out := map[string]string{"pyproject.toml": "[project]\nname = \"docs-mcp\"\n", "server.py": pyServer}
	for k, v := range files {
		out[k] = v
	}
	return out
}

func readme(cmd string) map[string]string {
	return pyTree(map[string]string{"README.md": "# Docs\n\n```bash\n" + cmd + "\n```\n"})
}

func TestTransportChosenAtRunTimeIsSilentWithoutARecipe(t *testing.T) {
	none(t, run(t, pyTree(nil)))
}

func TestOptionsPassedOnAtRunTime(t *testing.T) {
	files := readme("docker run -e APP_HOST=0.0.0.0 -p 8000:8000 acme/docs-mcp")
	files["server.py"] = strings.Replace(pyServer, `mcp.run(transport=transport, host=os.getenv("APP_HOST", "127.0.0.1"), port=8000)`, "mcp.run(**options())", 1)
	only(t, run(t, files), RulePublishedPort)
	delete(files, "README.md")
	none(t, run(t, files))
}

func TestDockerRunInReadmePublishesTheServer(t *testing.T) {
	f := only(t, run(t, readme("docker run -d \\\n  -e APP_TRANSPORT=http \\\n  -e APP_HOST=0.0.0.0 \\\n  -p 8000:8000 \\\n  acme/docs-mcp:latest")), RulePublishedPort)
	if f.Severity != model.SeverityHigh || f.Triage != model.TriagePotential || f.File != "README.md" || f.Line != 4 {
		t.Errorf("got %s %s at %s:%d", f.Severity, f.Triage, f.File, f.Line)
	}
	if !strings.Contains(f.Description, "8000:8000") || !strings.Contains(f.Description, "APP_HOST=0.0.0.0") {
		t.Errorf("description does not name the port and the address: %s", f.Description)
	}
}

func TestDockerRunThatStaysPrivateIsSilent(t *testing.T) {
	for name, cmd := range map[string]string{
		"loopback":            "docker run -e APP_HOST=0.0.0.0 -p 127.0.0.1:8000:8000 acme/docs-mcp",
		"ipv6 loopback":       "docker run -e APP_HOST=0.0.0.0 -p [::1]:8000:8000 acme/docs-mcp",
		"stdio":               "docker run -i --rm acme/docs-mcp",
		"loopback in it":      "docker run -e APP_HOST=127.0.0.1 -p 8000:8000 acme/docs-mcp",
		"code's own loopback": "docker run -p 8000:8000 acme/docs-mcp",
		"another image":       "docker run -e POSTGRES_PASSWORD=x -p 5432:5432 postgres:16",
		"mcp inspector":       "docker run -p 6274:6274 ghcr.io/tools/mcp-inspector",
		"sign-in once":        "docker run -i --rm -e APP_HOST=0.0.0.0 -p 8080:8080 acme/docs-mcp --oauth-setup -v",
		"setup command":       "docker run -it --rm -e APP_HOST=0.0.0.0 -p 8080:8080 acme/docs-mcp login",
	} {
		t.Run(name, func(t *testing.T) { none(t, run(t, readme(cmd))) })
	}
}

func TestCommandOutsideACodeBlockIsNotRead(t *testing.T) {
	none(t, run(t, pyTree(map[string]string{"README.md": "Never use docker run -e APP_HOST=0.0.0.0 -p 8000:8000 acme/docs-mcp here.\n"})))
}

func TestUnreadAddressGoesToReview(t *testing.T) {
	files := readme("docker run -p 8000:8000 acme/docs-mcp")
	files["server.py"] = strings.Replace(pyServer, `os.getenv("APP_HOST", "127.0.0.1")`, "load_settings().host", 1)
	f := only(t, run(t, files), RulePublishedPort)
	if f.Triage != model.TriageNeedsReview || !strings.Contains(f.Description, "could not be read") {
		t.Errorf("got %s: %s", f.Triage, f.Description)
	}
}

const composeHead = `x-env: &env
  APP_TRANSPORT: http
  APP_HOST: 0.0.0.0
services:
  db:
    image: postgres:16
    ports:
      - "5432:5432"
  docs:
    build: .
    environment:
      <<: *env
`

func TestComposePublishesTheServer(t *testing.T) {
	for name, ports := range map[string]string{
		"short":    "    ports:\n      - \"8000:8000\"\n",
		"defaults": "    ports:\n      - \"${PORT:-8000}:8000\"\n",
		"no value": "    ports:\n      - \"${PORT}:${PORT}\"\n",
		"long":     "    ports:\n      - target: 8000\n        published: 8000\n",
		"host net": "    network_mode: host\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := only(t, run(t, pyTree(map[string]string{"docker-compose.yml": composeHead + ports})), RulePublishedPort)
			if f.File != "docker-compose.yml" || f.Triage != model.TriagePotential || !strings.Contains(f.Description, "service docs") {
				t.Errorf("got %s %s: %s", f.File, f.Triage, f.Description)
			}
		})
	}
}

func TestComposeThatStaysPrivateIsSilent(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"no ports":         {"docker-compose.yml": composeHead},
		"loopback":         {"docker-compose.yml": composeHead + "    ports:\n      - \"127.0.0.1:8000:8000\"\n"},
		"loopback default": {"docker-compose.yml": composeHead + "    ports:\n      - \"${BIND:-127.0.0.1}:8000:8000\"\n"},
		"unknown address":  {"docker-compose.yml": composeHead + "    ports:\n      - \"${BIND}:8000:8000\"\n"},
		"long loopback":    {"docker-compose.yml": composeHead + "    ports:\n      - target: 8000\n        published: 8000\n        host_ip: 127.0.0.1\n"},
		"test file":        {"docker-compose.test.yml": composeHead + "    ports:\n      - \"8000:8000\"\n"},
		"test folder":      {"tests/docker-compose.yml": strings.Replace(composeHead, "build: .", "build: ..", 1) + "    ports:\n      - \"8000:8000\"\n"},
		"not yaml":         {"docker-compose.yml": "services: [\n"},
	} {
		t.Run(name, func(t *testing.T) { none(t, run(t, pyTree(files))) })
	}
}

func TestImageDefaultsGoToReview(t *testing.T) {
	image := "FROM python:3.12 AS build\nENV APP_HOST=127.0.0.1\nFROM python:3.12\nENV APP_TRANSPORT=http \\\n    APP_HOST=0.0.0.0\nEXPOSE 8000\nCMD [\"python\", \"server.py\"]\n"
	f := only(t, run(t, pyTree(map[string]string{"Dockerfile": image})), RulePublishedPort)
	if f.Severity != model.SeverityMedium || f.Triage != model.TriageNeedsReview || f.File != "Dockerfile" {
		t.Errorf("got %s %s at %s", f.Severity, f.Triage, f.File)
	}
	// the project's own command decides when there is one
	none(t, run(t, pyTree(map[string]string{"Dockerfile": image, "README.md": "```\ndocker run -p 127.0.0.1:8000:8000 docs-mcp\n```\n"})))
	f = only(t, run(t, pyTree(map[string]string{"Dockerfile": image, "README.md": "```\ndocker run -p 8000:8000 docs-mcp\n```\n"})), RulePublishedPort)
	if f.Severity != model.SeverityHigh || f.File != "README.md" {
		t.Errorf("got %s at %s", f.Severity, f.File)
	}
}

func TestImageCommandSetsTheAddress(t *testing.T) {
	image := "FROM python:3.12\nEXPOSE 8000\nENTRYPOINT [\"python\", \"server.py\"]\nCMD [\"--transport\", \"http\", \"--host\", \"0.0.0.0\"]\n"
	only(t, run(t, pyTree(map[string]string{"Dockerfile": image})), RulePublishedPort)
	none(t, run(t, pyTree(map[string]string{"Dockerfile": strings.Replace(image, "0.0.0.0", "127.0.0.1", 1)})))
}

func TestOpenCodeKeepsOneFinding(t *testing.T) {
	files := tsServer("app.all(\"/mcp\", (req, res) => transport.handleRequest(req, res, req.body));\napp.listen(3000);\n")
	files["docker-compose.yml"] = "services:\n  app:\n    build: .\n    ports: [\"3000:3000\"]\n"
	res := run(t, files)
	f := only(t, res, RuleNetworkExposed)
	if len(res.Findings) != 1 || !strings.Contains(f.Description, "docker-compose.yml") {
		t.Errorf("want one finding that names the recipe, got %d: %s", len(res.Findings), f.Description)
	}
}

const tsGuard = `if (process.env.DOCS_TOKEN) {
  app.use((req, res, next) => {
    if (req.headers.authorization !== "Bearer " + process.env.DOCS_TOKEN) return res.status(401).end();
    next();
  });
}
`

func TestOptionalTokenDependsOnTheRecipe(t *testing.T) {
	tail := "app.all(\"/mcp\", (req, res) => transport.handleRequest(req, res, req.body));\napp.listen(3000, process.env.HOST ?? \"127.0.0.1\");\n"
	compose := func(token string) string {
		return "services:\n  app:\n    build: .\n    ports: [\"3000:3000\"]\n    environment:\n      - HOST=0.0.0.0\n" + token
	}
	published := func(code, token string) int {
		files := tsServer(code + tail)
		files["docker-compose.yml"] = compose(token)
		n := 0
		for _, f := range run(t, files).Findings {
			if f.RuleID == RulePublishedPort {
				n++
				if f.Triage != model.TriageNeedsReview {
					t.Errorf("an optional check must go to review, got %s", f.Triage)
				}
			}
		}
		return n
	}
	for name, c := range map[string]struct {
		code, token string
		want        int
	}{
		"not set":                 {tsGuard, "", 1},
		"empty":                   {tsGuard, "      - DOCS_TOKEN=${DOCS_TOKEN:-}\n", 1},
		"required":                {tsGuard, "      - DOCS_TOKEN=${DOCS_TOKEN:?set a token}\n", 0},
		"fixed":                   {tsGuard, "      - DOCS_TOKEN=change-me\n", 0},
		"switch":                  {tsGuard + "const dir = process.env.OAUTH_DB_PATH, on = process.env.OAUTH_ENABLED;\n", "      - OAUTH_ENABLED=false\n      - OAUTH_DB_PATH=data/oauth.db\n", 1},
		"another service's token": {tsGuard + "const up = process.env.GITHUB_TOKEN;\n", "      - GITHUB_TOKEN=change-me\n", 1},
		"turned on":               {tsGuard + "const on = process.env.REQUIRE_AUTH;\n", "      - REQUIRE_AUTH=true\n", 0},
		"always":                  {strings.TrimSuffix(strings.TrimPrefix(tsGuard, "if (process.env.DOCS_TOKEN) {\n"), "}\n"), "", 0},
	} {
		t.Run(name, func(t *testing.T) {
			if got := published(c.code, c.token); got != c.want {
				t.Errorf("got %d findings, want %d", got, c.want)
			}
		})
	}
}

func TestRecipeOfOneServerIsNotBlamedOnAnother(t *testing.T) {
	files := map[string]string{
		"a/pyproject.toml": "[project]\nname = \"alpha-mcp\"\n", "a/server.py": pyServer,
		"b/pyproject.toml": "[project]\nname = \"beta-mcp\"\n", "b/server.py": pyServer,
		"docker-compose.yml": "services:\n  one:\n    build: ./b\n    environment: {APP_HOST: 0.0.0.0}\n    ports: [\"8000:8000\"]\n",
	}
	f := only(t, run(t, files), RulePublishedPort)
	if !strings.Contains(f.Description, "b/server.py") {
		t.Errorf("wrong server: %s", f.Description)
	}
	// a command that could start either of them is left out
	files["docker-compose.yml"] = "services: {}\n"
	files["README.md"] = "```\ndocker run -e APP_HOST=0.0.0.0 -p 8000:8000 acme/some-mcp\n```\n"
	none(t, run(t, files))
}

func TestFindingNeverRepeatsACredential(t *testing.T) {
	for _, f := range run(t, readme("docker run -e APP_HOST=0.0.0.0 -e DB_PASSWORD=hunter2hunter2 -p 8000:8000 acme/docs-mcp --api-key hunter2hunter2")).Findings {
		text := f.Title + f.Description + f.TriageReason
		for _, e := range f.Evidence {
			text += e.Description
		}
		if strings.Contains(text, "hunter2") {
			t.Errorf("credential repeated: %s", text)
		}
	}
}

func TestReadPort(t *testing.T) {
	for in, want := range map[string]publication{
		"8000:8000":                         {"8000:8000", bindAll},
		"8000":                              {"8000", bindAll},
		"0.0.0.0:80:8000/tcp":               {"0.0.0.0:80:8000/tcp", bindAll},
		"127.0.0.1:8000:8000":               {"127.0.0.1:8000:8000", bindLocal},
		"127.0.0.1::8000":                   {"127.0.0.1::8000", bindLocal},
		"[::1]:8000:8000":                   {"[::1]:8000:8000", bindLocal},
		"${BIND:-127.0.0.1}:${P:-1}:8000":   {"127.0.0.1:1:8000", bindLocal},
		"${PORT:-8000}:8000":                {"8000:8000", bindAll},
		"${PORT}:8000":                      {"${PORT}:8000", bindAll},
		"${BIND}:8000:8000":                 {"${BIND}:8000:8000", bindUnknown},
		"${BIND:-0.0.0.0}:${PORT:-80}:8000": {"0.0.0.0:80:8000", bindAll},
	} {
		if got := readPort(in); got != want {
			t.Errorf("readPort(%q) = %+v, want %+v", in, got, want)
		}
	}
}

func TestReadRun(t *testing.T) {
	for in, want := range map[string]struct {
		image string
		args  []string
		ports int
		all   bool
	}{
		"--rm -it -p 8000:8000 img --port 1":        {"img", []string{"--port", "1"}, 1, false},
		"-itp 8000:8000 img":                        {"img", nil, 1, false},
		"-p8000:8000 img":                           {"img", nil, 1, false},
		"--publish=8000:8000 --name x img serve":    {"img", []string{"serve"}, 1, false},
		"-d -P img":                                 {"img", nil, 0, true},
		`-v "$(pwd)/a b":/data -e "K=a b" img`:      {"img", nil, 0, false},
		"-p 1:1 -p 2:2 img && curl localhost:1/mcp": {"img", nil, 2, false},
		"--init --read-only img":                    {"img", nil, 0, false},
	} {
		r, ok := readRun(shellWords(in))
		if !ok || r.image != want.image || len(r.ports) != want.ports || r.publishAll != want.all || len(r.args)+len(want.args) > 0 && !reflect.DeepEqual(r.args, want.args) {
			t.Errorf("readRun(%q) = %v %+v", in, ok, r)
		}
	}
	if _, ok := readRun(shellWords("-p")); ok {
		t.Error("a command with no image was accepted")
	}
}

func TestReadDockerfile(t *testing.T) {
	d := readDockerfile("Dockerfile", "FROM a AS base\nENV HOST 0.0.0.0\nFROM scratch AS other\nENV HOST=127.0.0.1\nFROM base\n# note\nENV A=1 \\\n  # inside\n  B=\"two words\"\nEXPOSE 80\nCMD sh -c \"exec srv --http\"\n")
	if want := map[string]string{"HOST": "0.0.0.0", "A": "1", "B": "two words"}; !reflect.DeepEqual(d.env, want) {
		t.Errorf("env = %v", d.env)
	}
	if want := []string{"exec", "srv", "--http"}; !reflect.DeepEqual(d.cmd, want) || !d.expose {
		t.Errorf("cmd = %q, expose %v", d.cmd, d.expose)
	}
}

func TestYAMLAliasLoopEnds(t *testing.T) {
	none(t, run(t, pyTree(map[string]string{"docker-compose.yml": "services: &s\n  a: &a\n    <<: *a\n    environment: *s\n  b: *s\n"})))
}

func TestPortsOfAnotherServiceAreNotTheServers(t *testing.T) {
	web := "services:\n  web:\n    build:\n      context: %s\n%s    ports: [\"3000:3000\"]\n    environment: {APP_HOST: 0.0.0.0}\n"
	service := func(context, more string) string {
		return strings.Replace(strings.Replace(web, "%s", context, 1), "%s", more, 1)
	}
	for name, files := range map[string]map[string]string{
		"front end folder":     {"docker-compose.yml": service("./web", ""), "web/index.html": "<html></html>"},
		"front end dockerfile": {"docker-compose.yml": service(".", "      dockerfile: web/Dockerfile\n"), "web/package.json": "{}", "web/Dockerfile": "FROM node:22\n"},
		"outside the tree":     {"docker-compose.yml": service("..", "")},
		"web server image":     {"docker-compose.yml": service(".", "      dockerfile: Dockerfile.web\n"), "Dockerfile.web": "FROM node:22 AS build\nFROM nginx:alpine\nEXPOSE 80\n"},
		"another program": {"docker-compose.yml": service(".", "") + "    command: uvicorn admin.main:app --host 0.0.0.0\n",
			"admin/main.py": "from fastapi import FastAPI\napp = FastAPI()\n"},
		"inline program": {"docker-compose.yml": service(".", "      dockerfile: Dockerfile.soap\n"), "mocks/soap.py": "def create_app():\n    return None\n",
			"Dockerfile.soap": "FROM python:3.12\nCOPY mocks ./mocks\nCMD [\"python3\", \"-c\", \"from mocks.soap import create_app; create_app().run(host='0.0.0.0', port=3000)\"]\n"},
		"front end image": {"web/Dockerfile": "FROM node:22\nENV APP_TRANSPORT=http APP_HOST=0.0.0.0\nEXPOSE 3000\n", "web/package.json": "{}"},
	} {
		t.Run(name, func(t *testing.T) { none(t, run(t, pyTree(files))) })
	}
	// the same service with a command that starts the server, directly or through a wrapper
	for _, cmd := range []string{"python /app/server.py", "uvicorn wrapper:app", "python -m wrapper", `python -c "import wrapper; wrapper.app.run()"`} {
		only(t, run(t, pyTree(map[string]string{"docker-compose.yml": service(".", "") + "    command: " + cmd + "\n", "wrapper.py": "from server import mcp\napp = mcp\n"})), RulePublishedPort)
	}
}

// A server can take its login from a setting this recipe turns on, or be given one after it is built
func TestLoginTheRecipeTurnsOn(t *testing.T) {
	enable := strings.Replace(pyServer, "mcp = FastMCP(\"t\")", "mcp = FastMCP(\"t\")\n# --enable-auth, or DOCS_ENABLE_AUTH: %s", 1)
	for name, c := range map[string]struct {
		server, cmd string
		want        int
	}{
		"switch on":        {enable, "docker run -e APP_HOST=0.0.0.0 -e DOCS_ENABLE_AUTH=true -p 8000:8000 acme/docs-mcp", 0},
		"switch off":       {enable, "docker run -e APP_HOST=0.0.0.0 -e DOCS_ENABLE_AUTH=false -p 8000:8000 acme/docs-mcp", 1},
		"flag":             {enable, "docker run -e APP_HOST=0.0.0.0 -p 8000:8000 acme/docs-mcp --enable-auth", 0},
		"switch not read":  {pyServer, "docker run -e APP_HOST=0.0.0.0 -e DOCS_ENABLE_AUTH=true -p 8000:8000 acme/docs-mcp", 1},
		"another's switch": {pyServer + "\nON = os.getenv(\"ENABLE_GOOGLE_AUTH\")\n", "docker run -e APP_HOST=0.0.0.0 -e ENABLE_GOOGLE_AUTH=true -p 8000:8000 acme/docs-mcp", 1},
	} {
		t.Run(name, func(t *testing.T) {
			files := readme(c.cmd)
			files["server.py"] = c.server
			if got := len(run(t, files).Findings); got != c.want {
				t.Errorf("got %d findings, want %d", got, c.want)
			}
		})
	}
	late := strings.Replace(pyServer, "    mcp.run(", "    token = os.getenv(\"MCP_AUTH_TOKEN\")\n    if token:\n        mcp.auth = StaticToken(token)\n    mcp.run(", 1)
	files := readme("docker run -e APP_HOST=0.0.0.0 -p 8000:8000 acme/docs-mcp")
	files["server.py"] = late
	if f := only(t, run(t, files), RulePublishedPort); f.Triage != model.TriageNeedsReview || f.Severity != model.SeverityMedium {
		t.Errorf("a login set after the server is built: got %s %s", f.Severity, f.Triage)
	}
	files = readme("docker run -e APP_HOST=0.0.0.0 -e MCP_AUTH_TOKEN=change-me -p 8000:8000 acme/docs-mcp")
	files["server.py"] = late
	none(t, run(t, files))
	files["server.py"] = strings.Replace(late, "mcp.auth = StaticToken(token)", "mcp.auth = None", 1)
	only(t, run(t, files), RulePublishedPort)
}

func TestTokenWithNoKnownCheckGoesToReview(t *testing.T) {
	files := readme("docker run -e APP_HOST=0.0.0.0 -e DOCS_MCP_TOKEN=change-me -p 8000:8000 acme/docs-mcp")
	if f := only(t, run(t, files), RulePublishedPort); f.Triage != model.TriagePotential {
		t.Errorf("a variable the server never reads changed the finding: %s", f.TriageReason)
	}
	files["guard.py"] = "import os\n\nTOKEN = os.environ.get(\"DOCS_MCP_TOKEN\")\n"
	if f := only(t, run(t, files), RulePublishedPort); f.Triage != model.TriageNeedsReview || !strings.Contains(f.TriageReason, "DOCS_MCP_TOKEN") {
		t.Errorf("got %s: %s", f.Triage, f.TriageReason)
	}
}

func TestAddressBind(t *testing.T) {
	for in, want := range map[string]bind{"0.0.0.0": bindAll, "0.0.0.0:80": bindAll, "::": bindAll, "[::]:80": bindAll, ":8080": bindAll, "127.0.0.1": bindLocal, "[::1]:80": bindLocal, "db": bindNone, "": bindNone, ":": bindNone, "8080": bindNone} {
		if got, ok := addressBind(in); got != want || ok != (want != bindNone) {
			t.Errorf("addressBind(%q) = %v %v", in, got, ok)
		}
	}
}

func TestCompiledCopyBesideItsSource(t *testing.T) {
	files := map[string]string{
		"package.json":       `{"name":"docs-mcp","type":"module"}`,
		"src/index.ts":       "import { serve } from \"./http.js\";\nserve();\n",
		"src/http.ts":        tsHead + "app.all(\"/mcp\", (req, res) => transport.handleRequest(req, res, req.body));\nexport function serve() { app.listen(3000, process.env.HOST ?? \"127.0.0.1\"); }\n",
		"Dockerfile":         "FROM node:22\nENV HOST=0.0.0.0\nCMD [\"node\", \"dist/index.js\"]\n",
		"docker-compose.yml": "services:\n  docs:\n    build: .\n    ports: [\"3000:3000\"]\n",
	}
	published := func() {
		t.Helper()
		n := 0
		for _, f := range run(t, files).Findings {
			if f.RuleID == RulePublishedPort {
				n++
			}
		}
		if n != 1 {
			t.Errorf("got %d findings, want 1", n)
		}
	}
	published()
	files["dist/index.js"] = "import { serve } from \"./http.js\";\nserve();\n"
	files["dist/http.js"] = files["src/http.ts"]
	published()
}
