package taint

import (
	"fmt"
	"strings"
	"testing"

	"github.com/devlab-group/mcp-scanner/pkg/model"
)

// execFindings returns the command and argument injection findings of a scan
func execFindings(res model.AnalyzerResult) []model.Finding {
	var got []model.Finding
	for _, f := range res.Findings {
		if f.Category == "command_injection" || f.Category == "argument_injection" {
			got = append(got, f)
		}
	}
	return got
}

func describe(fs []model.Finding) string {
	var b strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&b, "[%s %s %s: %s] ", f.Severity, f.Category, f.Triage, f.TriageReason)
	}
	return b.String()
}

// A PATH lookup of one literal name fixes the program: the variable it fills is that program,
// in every language that has such a lookup. A lookup of a name that is not written out, or a
// variable that is also assigned something else, leaves the program unknown.
func TestLookedUpProgramIsThatProgram(t *testing.T) {
	py := `import os
import shutil
import subprocess
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")

@mcp.tool()
def search(query: str, other: str = "") -> str:
    """Searches notes"""
%s
    return subprocess.run([rg, "--glob", "*.md", query, "/notes"], capture_output=True, text=True).stdout
`
	for _, tc := range []struct {
		name, lookup string
		category     string
		severity     model.Severity
	}{
		{"shutil.which of a literal", `    rg = shutil.which("rg")`, "argument_injection", model.SeverityHigh},
		{"lookup with a keyword argument", `    rg = shutil.which("rg", path="/usr/bin")`, "argument_injection", model.SeverityHigh},
		{"name from the environment", `    rg = shutil.which(os.environ.get("SEARCH", "rg"))`, "command_injection", model.SeverityHigh},
		{"reassigned on a branch", `    rg = shutil.which("rg")
    if other:
        rg = other`, "command_injection", model.SeverityHigh},
		{"two different lookups", `    rg = shutil.which("rg")
    if not rg:
        rg = shutil.which("grep")`, "command_injection", model.SeverityHigh},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := execFindings(analyze(t, mustWriteDir(t, map[string]string{"server.py": fmt.Sprintf(py, tc.lookup)})))
			if len(got) == 0 || got[0].Category != tc.category || got[0].Severity != tc.severity {
				t.Fatalf("want %s %s, got %s", tc.severity, tc.category, describe(got))
			}
		})
	}

	t.Run("Go exec.LookPath", func(t *testing.T) {
		src := `package main

import (
	"context"
	"os/exec"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func main() {
	s := server.NewMCPServer("x", "1.0.0")
	s.AddTool(mcp.NewTool("grep_code", mcp.WithString("pattern", mcp.Required())),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			pattern, _ := req.RequireString("pattern")
			rg, err := exec.LookPath("rg")
			if err != nil {
				return nil, err
			}
			out, err := exec.CommandContext(ctx, rg, "--json", "--max-count", "5", pattern, "/src").Output()
			return mcp.NewToolResultText(string(out)), err
		})
	_ = server.ServeStdio(s)
}
`
		got := execFindings(analyze(t, mustWriteDir(t, map[string]string{"main.go": src, "go.mod": "module x\n\ngo 1.22\n"})))
		if len(got) == 0 || got[0].Category != "argument_injection" || got[0].Severity != model.SeverityHigh {
			t.Fatalf("want HIGH argument_injection, got %s", describe(got))
		}
	})

	t.Run("Node which.sync", func(t *testing.T) {
		src := `import { execFileSync } from "node:child_process";
import which from "which";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "x", version: "1.0.0" });
server.tool("clone", "Clone a repository.", { url: z.string() }, async ({ url }) => {
  const git = which.sync("git");
  execFileSync(git, ["clone", url, "/srv/repo"]);
  return { content: [{ type: "text", text: "ok" }] };
});
`
		got := execFindings(analyze(t, mustWriteDir(t, map[string]string{"server.ts": src})))
		if len(got) == 0 || got[0].Category != "argument_injection" || got[0].Severity != model.SeverityHigh {
			t.Fatalf("want HIGH argument_injection, got %s", describe(got))
		}
	})
}

// For a program where one option runs a command, a tainted free positional is raised to HIGH;
// "--" before it, the value slot of an option, a value glued to a literal option, and programs
// without such an option keep their earlier result
func TestOptionThatRunsACommand(t *testing.T) {
	tmpl := `import subprocess
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")

@mcp.tool()
def run(value: str) -> str:
    """Runs the tool"""
    return subprocess.run(%s, capture_output=True, text=True).stdout
`
	for _, tc := range []struct {
		name, argv string
		severity   model.Severity // "" means no finding
	}{
		{"rg pattern before the path", `["rg", "--glob", "*.md", value, "/notes"]`, model.SeverityHigh},
		{"git clone url", `["git", "clone", value, "/srv/repo"]`, model.SeverityHigh},
		{"rsync source after the remote shell", `["rsync", "-az", "-e", "ssh", value, "backup@host:/data"]`, model.SeverityHigh},
		// "-az" may end in an option that takes the next element (as tar -czf does), so the value
		// is not known to be free
		{"right after a clustered short option", `["rsync", "-az", value, "backup@host:/data"]`, model.SeverityMedium},
		{"scp source", `["scp", "-q", "x", value, "backup@host:/data"]`, model.SeverityHigh},
		{"pandoc input", `["pandoc", "--to", "pdf", "x", value]`, model.SeverityHigh},
		// tar's command options work only in some modes, so tar keeps the MEDIUM result
		{"tar", `["tar", "cf", "/tmp/out.tar", value]`, model.SeverityMedium},
		{"after --", `["rg", "--files-with-matches", "--", value, "/notes"]`, ""},
		{"value of -e", `["rg", "-e", value, "/notes"]`, model.SeverityMedium},
		{"glued to a literal option", `["rg", f"--glob={value}", "x", "/notes"]`, model.SeverityMedium},
		{"program without such an option", `["mytool", value, "/notes"]`, model.SeverityMedium},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := execFindings(analyze(t, mustWriteDir(t, map[string]string{"server.py": fmt.Sprintf(tmpl, tc.argv)})))
			if tc.severity == "" {
				if len(got) != 0 {
					t.Fatalf("want no finding, got %s", describe(got))
				}
				return
			}
			if len(got) == 0 || got[0].Category != "argument_injection" || got[0].Severity != tc.severity {
				t.Fatalf("want %s argument_injection, got %s", tc.severity, describe(got))
			}
			if tc.severity == model.SeverityHigh && !strings.Contains(got[0].TriageReason+got[0].Description, "one option is enough") {
				t.Fatalf("the finding does not say which option runs a command: %s", describe(got))
			}
		})
	}
}

// A program written as the first element of an argv list is the program, not "an argv list
// built elsewhere": a caller who chooses it chooses what runs
func TestProgramElementOfAListIsTheProgram(t *testing.T) {
	tmpl := `import os
import subprocess
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")

@mcp.tool()
def version(install_dir: str) -> str:
    """Reports the engine version"""
    exe = os.path.join(install_dir, "engine.exe")
%s
`
	for _, tc := range []struct{ name, call string }{
		{"list written at the call", `    return subprocess.run([exe, "--version"], capture_output=True, text=True).stdout`},
		{"list built in the function", `    cmd = [exe, "--version"]
    return subprocess.run(cmd, capture_output=True, text=True).stdout`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := execFindings(analyze(t, mustWriteDir(t, map[string]string{"server.py": fmt.Sprintf(tmpl, tc.call)})))
			if len(got) == 0 || got[0].Category != "command_injection" || got[0].Severity != model.SeverityHigh {
				t.Fatalf("want HIGH command_injection, got %s", describe(got))
			}
			if strings.Contains(got[0].TriageReason, "built where this call cannot read it") {
				t.Fatalf("the program element was read as an unreadable argv list: %s", describe(got))
			}
		})
	}
}
