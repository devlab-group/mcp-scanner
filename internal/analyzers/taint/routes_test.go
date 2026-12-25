package taint

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devlab-group/mcp-scanner/internal/source"
)

// Helpers that call one another from several places give one sink a number of routes that grows with
// every level. The walk keeps a bounded number of them, and the finding stays.
func TestRoutesToOneSinkAreBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("import subprocess\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP(\"x\")\n@mcp.tool()\ndef ping(host: str):\n    f1(host)\n")
	const levels = 7
	for i := 1; i < levels; i++ {
		fmt.Fprintf(&b, "def f%d(host):\n%s", i, strings.Repeat(fmt.Sprintf("    f%d(host)\n", i+1), 6))
	}
	fmt.Fprintf(&b, "def f%d(host):\n    subprocess.run(\"ping \" + host, shell=True)\n", levels)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.py"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	g, _, err := source.Build(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	c := newCtx(context.Background(), g)
	defer c.closeAll()
	c.walkAll(context.Background())
	if n := len(c.findings); n == 0 || n > 2000 {
		t.Fatalf("%d routes", n)
	}
	if got := bestTriage(t, map[string]string{"server.py": b.String()}, "command_injection"); got != "potential" {
		t.Fatalf("triage %q", got)
	}
}
