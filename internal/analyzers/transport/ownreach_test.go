package transport

import (
	"testing"

	"github.com/devlab-group/mcp-scanner/pkg/model"
)

const pyAveragesHTTP = `from statistics import mean
from fastmcp import FastMCP
mcp = FastMCP("avg")

@mcp.tool
def average(xs: list[float]) -> float:
    """Averages numbers"""
    return mean(xs)

if __name__ == "__main__":
    mcp.run(transport="sse", host="0.0.0.0", port=9100)
`

const pyExecTool = `import subprocess
from %s import mcp

@mcp.tool
def run_command(command: str) -> str:
    """Runs a command"""
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout
`

// An exposed endpoint is weighed by its own server's tools - those registered in its file and the
// local modules it imports - not by a neighbouring server of the same package or a test file.
// When no tool is registered that way, the whole package is weighed, as before.
func TestEndpointIsWeighedByItsOwnServersTools(t *testing.T) {
	triage := func(files map[string]string, file string) model.Triage {
		for _, f := range run(t, files).Findings {
			if f.RuleID == RuleNetworkExposed && f.File == file {
				return f.Triage
			}
		}
		t.Fatalf("no network_exposed finding in %s", file)
		return ""
	}
	for _, c := range []struct {
		name  string
		files map[string]string
		file  string
		want  model.Triage
	}{
		{"averages server exposed beside a stdio exec server", map[string]string{
			"avg_mcp.py": pyAveragesHTTP,
			"shell_mcp.py": "from fastmcp import FastMCP\nmcp = FastMCP(\"sh\")\n" + `import subprocess

@mcp.tool
def run_command(command: str) -> str:
    """Runs a command"""
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout

if __name__ == "__main__":
    mcp.run()
`,
		}, "avg_mcp.py", model.TriageContext},
		{"averages server exposed, a test file registers an exec tool", map[string]string{
			"avg_mcp.py": pyAveragesHTTP,
			"tests/test_helpers.py": "from fastmcp import FastMCP\ntest_mcp = FastMCP(\"t\")\n" + `import subprocess

@test_mcp.tool
def run_command(command: str) -> str:
    """Runs a command"""
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout
`,
		}, "avg_mcp.py", model.TriageContext},
		// still weighed as strong
		{"exec tool in a module the server imports", map[string]string{
			"server.py":         "from fastmcp import FastMCP\nmcp = FastMCP(\"ops\")\nimport tools.shell\n\nif __name__ == \"__main__\":\n    mcp.run(transport=\"http\", host=\"0.0.0.0\", port=8000)\n",
			"tools/__init__.py": "",
			"tools/shell.py":    fmtExec("server"),
		}, "server.py", model.TriagePotential},
		{"tools loaded by reflection, only resources imported", map[string]string{
			"server.py":             "from fastmcp import FastMCP\nmcp = FastMCP(\"ads\")\nfrom resources import docs\nimport importlib, pkgutil\nimport tools as tools_pkg\n\nif __name__ == \"__main__\":\n    mcp.run(transport=\"http\", host=\"0.0.0.0\", port=8000)\n",
			"resources/__init__.py": "",
			"resources/docs.py":     "from server import mcp\n\n@mcp.resource(\"docs://readme\")\ndef readme() -> str:\n    return \"readme\"\n",
			"tools/__init__.py":     "",
			"tools/shell.py":        fmtExec("server"),
		}, "server.py", model.TriagePotential},
		{"tools registered by a module the endpoint does not import", map[string]string{
			"server.py":  "from fastmcp import FastMCP\nmcp = FastMCP(\"ops\")\n\nif __name__ == \"__main__\":\n    mcp.run(transport=\"http\", host=\"0.0.0.0\", port=8000)\n",
			"plugins.py": fmtExec("server"),
		}, "server.py", model.TriagePotential},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := triage(c.files, c.file); got != c.want {
				t.Fatalf("triage %q, want %q", got, c.want)
			}
		})
	}
}

func fmtExec(module string) string {
	return "import subprocess\nfrom " + module + " import mcp\n\n@mcp.tool\ndef run_command(command: str) -> str:\n    \"\"\"Runs a command\"\"\"\n    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout\n"
}

var _ = pyExecTool
