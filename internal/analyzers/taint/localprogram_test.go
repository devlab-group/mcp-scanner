package taint

import (
	"fmt"
	"testing"

	"github.com/devlab-group/mcp-scanner/pkg/model"
)

// worst returns the most certain finding of the categories: its category and triage
func worst(t *testing.T, files map[string]string, categories ...string) (string, string) {
	t.Helper()
	res := analyze(t, mustWriteDir(t, files))
	rank := map[string]int{"": 0, "context": 1, "needs_review": 2, "potential": 3, "confirmed": 4}
	cat, best := "", ""
	for _, c := range categories {
		for _, f := range categoryFindings(res, c) {
			if tr := triageOf(f); rank[tr] > rank[best] {
				cat, best = c, tr
			}
		}
	}
	return cat, best
}

// A program written as a local constant of the function is that program: const git = "git" in
// JavaScript and TypeScript (a binding that cannot change), git := "git" in Go, or one assignment
// in Python that is not a parameter, a loop or with target. A variable assigned again, a let/var
// binding, or a program from the caller stays a choice the scanner cannot see.
func TestLocalProgramConstant(t *testing.T) {
	for _, c := range []struct {
		name, imports, top, body string
		wantCat, want            string
	}{
		{"const program, free positional", `import { execFileSync } from "node:child_process";`, "",
			"  const command = \"kubectl\";\n  const args = [\"get\", value];\n  execFileSync(command, args);", "argument_injection", "potential"},
		{"const git, value after --", `import { execFileSync } from "node:child_process";`, "",
			"  const git = \"git\";\n  const args = [\"log\", \"--\", value];\n  execFileSync(git, args);", "", ""},
		{"let program replaced by the caller", `import { execFileSync } from "node:child_process";`, "",
			"  let program = \"convert\";\n  if (value.length > 3) { program = value; }\n  execFileSync(program, [\"a.png\"]);", "command_injection", "potential"},
		{"let program, constant on every path", `import { execFileSync } from "node:child_process";`, "",
			"  let program = \"convert\";\n  execFileSync(program, [value]);", "command_injection", "needs_review"},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{"server.ts": tool(c.imports, c.top, c.body)}
			cat, got := worst(t, files, "command_injection", "argument_injection")
			if cat != c.wantCat || got != c.want {
				t.Fatalf("got %s %q, want %s %q", cat, got, c.wantCat, c.want)
			}
		})
	}
}

func TestPythonLocalProgramConstant(t *testing.T) {
	tmpl := `import subprocess
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")

@mcp.tool()
def run(value: str, program: str = "") -> str:
    """Runs the tool"""
%s
    return subprocess.run([prog, "log", value], capture_output=True, text=True).stdout
`
	for _, c := range []struct {
		name, body    string
		wantCat, want string
		severity      model.Severity
	}{
		{"one assignment", "    prog = \"git\"", "argument_injection", "potential", model.SeverityHigh},
		// the caller's program parameter reaches prog: the program itself is the caller's
		{"assigned again", "    prog = \"git\"\n    if value:\n        prog = program", "command_injection", "potential", model.SeverityHigh},
		{"loop target", "    prog = \"git\"\n    for prog in [program]:\n        pass", "command_injection", "potential", model.SeverityHigh},
		// two programs the scanner cannot choose between: as before, the program is not known
		{"another literal on one branch", "    prog = \"git\"\n    if value == \"x\":\n        prog = \"hg\"", "command_injection", "needs_review", model.SeverityHigh},
		{"loop over literals", "    prog = \"git\"\n    for prog in [\"git\", \"hg\"]:\n        pass", "command_injection", "needs_review", model.SeverityHigh},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{"server.py": fmt.Sprintf(tmpl, c.body)}
			cat, got := worst(t, files, "command_injection", "argument_injection")
			if cat != c.wantCat || got != c.want {
				t.Fatalf("got %s %q, want %s %q", cat, got, c.wantCat, c.want)
			}
		})
	}
}

// Built-in string methods that keep the value's content (trim, split, toLowerCase, strip, lower,
// String(x), str(x)) are known steps: a finding through them is not sent to review for an
// unfollowed call. replace and a numeric parse are not among them: parseInt stays as it was.
func TestContentKeepingStringMethods(t *testing.T) {
	for _, c := range []struct {
		name, imports, top, body string
		want                     string
	}{
		{"trim then shell", `import { execSync } from "node:child_process";`, "",
			"  const v = value.trim();\n  execSync(`ls /srv/${v}`);", "potential"},
		{"lower-cased then shell", `import { execSync } from "node:child_process";`, "",
			"  const v = value.toLowerCase();\n  execSync(`ls /srv/${v}`);", "potential"},
		{"String() then shell", `import { execSync } from "node:child_process";`, "",
			"  const v = String(value);\n  execSync(`ls /srv/${v}`);", "potential"},
		{"split line spawned", `import { spawn } from "node:child_process";`, "",
			"  const parts = `kubectl ${value}`.trim().split(\" \");\n  spawn(parts[0], parts.slice(1));", "potential"},
		{"parsed number then shell", `import { execSync } from "node:child_process";`, "",
			"  const n = parseInt(value.trim(), 10);\n  execSync(`tail -n ${n} /var/log/a.log`);", "needs_review"},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{"server.ts": tool(c.imports, c.top, c.body)}
			_, got := worst(t, files, "command_injection", "argument_injection")
			if got != c.want {
				t.Fatalf("triage %q, want %q", got, c.want)
			}
		})
	}
}

func TestPythonContentKeepingStringMethods(t *testing.T) {
	tmpl := `import subprocess
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")

@mcp.tool()
def run(value: str) -> str:
    """Runs the tool"""
    v = %s
    return subprocess.run(f"ls /srv/{v}", shell=True, capture_output=True, text=True).stdout
`
	for _, rhs := range []string{"value.strip()", "value.strip().lower()", "str(value)"} {
		t.Run(rhs, func(t *testing.T) {
			if got := bestTriage(t, map[string]string{"server.py": fmt.Sprintf(tmpl, rhs)}, "command_injection"); got != "potential" {
				t.Fatalf("triage %q, want potential", got)
			}
		})
	}
}

// An argv array handed to execFile/spawn as a variable is read from its one declaration and the
// push statements after it. A "--" pushed only on one branch, or a change the scanner cannot read
// in order (a push sharing its line with an if, a reassignment), does not end option parsing.
func TestJSArgvArrayVariable(t *testing.T) {
	imp := `import { execFileSync } from "node:child_process";`
	for _, c := range []struct {
		name, body    string
		wantCat, want string
	}{
		{"-- pushed before the value", "  const args = [\"log\"];\n  args.push(\"--\", value);\n  execFileSync(\"git\", args);", "", ""},
		{"-- pushed on one branch", "  const args = [\"log\"];\n  if (value.length > 2) {\n    args.push(\"--\");\n  }\n  args.push(value);\n  execFileSync(\"git\", args);", "argument_injection", "potential"},
		{"push on the line of an if", "  const args = [\"log\"];\n  if (value) args.push(\"--\");\n  args.push(value);\n  execFileSync(\"git\", args);", "argument_injection", "potential"},
		{"array reassigned", "  let args = [\"log\", \"--\"];\n  args = [\"log\"];\n  args.push(value);\n  execFileSync(\"git\", args);", "argument_injection", "potential"},
		{"value in the declaration", "  const args: string[] = [\"clone\", value, \"/srv/r\"];\n  execFileSync(\"git\", args);", "argument_injection", "potential"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cat, got := worst(t, map[string]string{"server.ts": tool(imp, "", c.body)}, "command_injection", "argument_injection")
			if cat != c.wantCat || got != c.want {
				t.Fatalf("got %s %q, want %s %q", cat, got, c.wantCat, c.want)
			}
		})
	}
}
