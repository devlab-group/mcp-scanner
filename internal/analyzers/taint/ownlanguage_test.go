package taint

import (
	"strings"
	"testing"
)

const goStoreServer = `package main

import (
	"context"
	"os"
	"path/filepath"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

type store struct{ dir string }

func (s *store) save(name string) error {
	return os.WriteFile(filepath.Join(s.dir, name), []byte("x"), 0o644)
}

func main() {
	st := &store{dir: "/srv"}
	s := server.NewMCPServer("x", "1.0.0")
	s.AddTool(mcp.NewTool("save", mcp.WithString("name", mcp.Required())),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			name, _ := req.Params.Arguments["name"].(string)
			return mcp.NewToolResultText(""), st.save(name)
		})
	_ = server.ServeStdio(s)
}
`

const goTouchServer = `package main

import (
	"context"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

type recent struct{ order []string }

func (r *recent) touch(key string) {
	r.order = append(r.order, key)
}

func main() {
	seen := &recent{}
	s := server.NewMCPServer("x", "1.0.0")
	s.AddTool(mcp.NewTool("pin", mcp.WithString("name", mcp.Required())),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			name, _ := req.Params.Arguments["name"].(string)
			seen.touch(name)
			return mcp.NewToolResultText("ok"), nil
		})
	_ = server.ServeStdio(s)
}
`

const pyOpenServer = `import os
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")

@mcp.tool()
def read_note(name: str) -> str:
    """Returns a note"""
    with open(os.path.join("/srv/notes", name)) as f:
        return f.read()
`

const pyPathTouchServer = `from pathlib import Path
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")

@mcp.tool()
def mark(name: str) -> str:
    """Creates a marker file"""
    p = Path("/srv/marks") / name
    p.touch()
    return "ok"
`

const tsTouchClass = "export class ContactLog {\n  private seen = new Map<string, number>();\n  touch(id: string, agent: string) { this.seen.set(id + agent, Date.now()); }\n}\n"

// A call can only reach code in its own language: JavaScript and TypeScript call each other,
// nothing else crosses. A same-named definition in another language of the repository neither
// makes the call ambiguous nor stands for it, so a library sink of that name is still a sink.
func TestCallsReachOnlyTheirOwnLanguage(t *testing.T) {
	for _, c := range []struct {
		name     string
		files    map[string]string
		category string
		want     string
	}{
		{"Python builtin open next to a JavaScript open method", map[string]string{
			"server.py":  pyOpenServer,
			"web/app.js": "class Dialog {\n  open(title) { this.title = title; }\n}\n",
		}, "path_traversal", "potential"},
		{"pathlib touch next to a Go touch method", map[string]string{
			"server.py":       pyPathTouchServer,
			"sdk/go/touch.go": "package sdk\n\ntype L struct{ order []string }\n\nfunc (l *L) touch(k string) { l.order = append(l.order, k) }\n",
		}, "path_traversal", "potential"},
		{"Go store method next to a TypeScript method of the same name", map[string]string{
			"main.go":          goStoreServer,
			"go.mod":           "module x\n\ngo 1.22\n",
			"web/src/draft.ts": "export class Drafts {\n  private m = new Map<string, string>();\n  save(name: string) { this.m.set(name, \"\"); }\n}\n",
		}, "path_traversal", "potential"},
		{"Go in-memory touch next to a TypeScript touch", map[string]string{
			"main.go":             goTouchServer,
			"go.mod":              "module x\n\ngo 1.22\n",
			"web/src/contacts.ts": tsTouchClass,
		}, "path_traversal", ""},
		// controls: unchanged by the rule
		{"TypeScript handler calling a helper defined in a JavaScript file", map[string]string{
			"server.ts": tool(`import { readNote } from "./notes.js";`, "", "  readNote(value);"),
			"notes.js":  "import { readFileSync } from \"node:fs\";\nexport function readNote(n) { return readFileSync(\"/srv/\" + n, \"utf8\"); }\n",
		}, "path_traversal", "potential"},
		{"Python builtin open with no other open anywhere", map[string]string{
			"server.py": pyOpenServer,
		}, "path_traversal", "potential"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := bestTriage(t, c.files, c.category); got != c.want {
				t.Fatalf("triage %q, want %q", got, c.want)
			}
		})
	}
}

// A Rust function exported to Python with PyO3 is called from Python by its own name, so a Python
// call still reaches it; the same Rust file without PyO3 is out of the call's reach
func TestPythonCallReachesRustBoundWithPyO3(t *testing.T) {
	server := `import fastops
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")

@mcp.tool()
def peek(name: str) -> str:
    """Returns the start of a file"""
    return fastops.read_any(name)
`
	rust := func(use string) string {
		return use + "\n#[pyfunction]\nfn read_any(p: String) -> String {\n    std::fs::read_to_string(p).unwrap_or_default()\n}\n"
	}
	unbound := bestTriage(t, map[string]string{"server.py": server, "src/lib.rs": rust("use std::fs;")}, "path_traversal")
	bound := bestTriage(t, map[string]string{"server.py": server, "src/lib.rs": rust("use pyo3::prelude::*;")}, "path_traversal")
	if bound == "" || unbound != "" {
		t.Fatalf("triage with PyO3 %q, without %q; want a finding with it and none without", bound, unbound)
	}
}

// The ambiguity limit counts definitions the call could reach: a same-named method in another
// language is not one of them, while two in the call's own language still are
func TestAmbiguityLimitCountsOwnLanguageDefinitions(t *testing.T) {
	limited := func(files map[string]string) bool {
		for _, l := range run(t, mustWriteDir(t, files)).Coverage.LimitsHit {
			if strings.Contains(l, "more than one definition") {
				return true
			}
		}
		return false
	}
	// save is no sink by name, so an unresolved call to it is a limit rather than a finding
	t.Run("Go method and a TypeScript method of the same name", func(t *testing.T) {
		if limited(map[string]string{
			"main.go":          goStoreServer,
			"go.mod":           "module x\n\ngo 1.22\n",
			"web/src/draft.ts": "export class Drafts {\n  private m = new Map<string, string>();\n  save(name: string) { this.m.set(name, \"\"); }\n}\n",
		}) {
			t.Fatal("limit recorded for a name defined once in Go")
		}
	})
	t.Run("two Go methods of the same name", func(t *testing.T) {
		if !limited(map[string]string{
			"main.go":        goStoreServer,
			"go.mod":         "module x\n\ngo 1.22\n",
			"other/cache.go": "package other\n\ntype Cache struct{ keys []string }\n\nfunc (c *Cache) save(k string) error { c.keys = append(c.keys, k); return nil }\n",
		}) {
			t.Fatal("no limit for a name defined twice in Go")
		}
	})
}
