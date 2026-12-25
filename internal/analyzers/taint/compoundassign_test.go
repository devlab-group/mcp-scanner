package taint

import (
	"fmt"
	"testing"
)

const goToolServer = `package main

import (
	"context"
	"net/http"
	"os"
	"os/exec"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

var _ = http.Get
var _ = exec.Command
var _ = os.ReadFile

func main() {
	s := server.NewMCPServer("x", "1.0.0")
	s.AddTool(mcp.NewTool("t", mcp.WithString("value", mcp.Required())),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			v, _ := req.Params.Arguments["value"].(string)
%s
			return mcp.NewToolResultText(""), nil
		})
	_ = server.ServeStdio(s)
}
`

const javaToolServer = "package fixture;\n\npublic class Notes {\n    @Tool(name = \"read\", description = \"Reads a note\")\n    public String read(String name) throws Exception {\n%s\n    }\n}\n"

// Go's and Java's x += y appends to x: what x held stays in it. Read as x = y, a suffix added to
// the caller's path or URL dropped the caller's text, and the read or request it reached was lost.
func TestCompoundAssignmentKeepsWhatTheValueHeld(t *testing.T) {
	goFiles := func(body string) map[string]string {
		return map[string]string{"main.go": fmt.Sprintf(goToolServer, body), "go.mod": "module x\n\ngo 1.22\n"}
	}
	for _, c := range []struct {
		name     string
		files    map[string]string
		category string
		want     string
	}{
		{"Go suffix on the caller's path", goFiles("\t\t\tp := v\n\t\t\tp += \".json\"\n\t\t\t_, _ = os.ReadFile(p)"), "path_traversal", "potential"},
		{"Go fixed path on the caller's URL", goFiles("\t\t\tu := v\n\t\t\tu += \"/healthz\"\n\t\t\t_, _ = http.Get(u)"), "ssrf", "potential"},
		{"Java suffix on the caller's command", map[string]string{"Notes.java": fmt.Sprintf(javaToolServer,
			"        String cmd = name;\n        cmd += \" --version\";\n        Runtime.getRuntime().exec(cmd);\n        return \"\";")}, "command_injection", "potential"},
		// controls: unchanged by the rule
		{"Go plain reassignment to a literal", goFiles("\t\t\tp := v\n\t\t\tp = \"notes.json\"\n\t\t\t_, _ = os.ReadFile(p)"), "path_traversal", ""},
		{"Go caller text appended to a command", goFiles("\t\t\tcmd := \"ls \"\n\t\t\tcmd += v\n\t\t\t_ = exec.Command(\"sh\", \"-c\", cmd).Run()"), "command_injection", "potential"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := bestTriage(t, c.files, c.category); got != c.want {
				t.Fatalf("triage %q, want %q", got, c.want)
			}
		})
	}
}
