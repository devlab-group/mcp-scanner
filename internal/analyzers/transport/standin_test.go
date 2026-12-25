package transport

import (
	"fmt"
	"slices"
	"testing"
)

const pyHTTPServer = `from fastmcp import FastMCP
mcp = FastMCP("x")

@mcp.tool
def %s(text: str) -> str:
    """Does a thing"""
    import subprocess
    return subprocess.run(["echo", text], capture_output=True, text=True).stdout

if __name__ == "__main__":
    mcp.run(transport="http", host="0.0.0.0", port=8000)
`

const pyStdioServer = `from fastmcp import FastMCP
mcp = FastMCP("x")

@mcp.tool
def main_tool(text: str) -> str:
    """Does the main thing"""
    return text

if __name__ == "__main__":
    mcp.run()
`

// An endpoint under evals/, fixtures/, testdata/, e2e/ or a *-tests folder, or in a fake_/mock_
// file, is test scaffolding beside the repository's own server and is not reported. It still is
// when the repository has no other server, or when a Dockerfile, compose file or Procfile starts it.
func TestStandInServersBesideTheRealOne(t *testing.T) {
	exposedFiles := func(files map[string]string) []string {
		var out []string
		for _, f := range run(t, files).Findings {
			if f.RuleID == RuleNetworkExposed {
				out = append(out, f.File)
			}
		}
		slices.Sort(out)
		return out
	}
	tool := func(name string) string { return fmt.Sprintf(pyHTTPServer, name) }
	for _, c := range []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"fake upstream in fixtures beside an exposed server", map[string]string{
			"server.py": tool("restart"), "fixtures/fake_upstream.py": tool("echo"),
		}, []string{"server.py"}},
		{"fake_ file beside a stdio server", map[string]string{
			"server.py": pyStdioServer, "scripts/fake_external_server.py": tool("echo"),
		}, nil},
		{"integration-tests server beside a stdio server", map[string]string{
			"server.py": pyStdioServer, "integration-tests/server.py": tool("add"),
		}, nil},
		{"eval fixtures beside a stdio server", map[string]string{
			"server.py": pyStdioServer, "evals/remote/benign/github_tools.py": tool("search"),
		}, nil},
		// still reported
		{"the project's only server lives in evals/", map[string]string{
			"evals/server.py": tool("run_suite"),
		}, []string{"evals/server.py"}},
		{"a fixture a compose file starts", map[string]string{
			"server.py": pyStdioServer, "fixtures/demo_server.py": tool("read"),
			"docker-compose.dev.yml": "services:\n  demo:\n    command: python fixtures/demo_server.py\n    ports: [\"8080:8080\"]\n",
		}, []string{"fixtures/demo_server.py"}},
		{"a server whose folder only ends in tests-like letters", map[string]string{
			"server.py": pyStdioServer, "contests/server.py": tool("vote"),
		}, []string{"contests/server.py"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := exposedFiles(c.files); !slices.Equal(got, c.want) {
				t.Fatalf("network_exposed in %v, want %v", got, c.want)
			}
		})
	}
}
