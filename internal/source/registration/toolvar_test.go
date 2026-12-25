package registration

import (
	"slices"
	"testing"

	"github.com/devlab-group/mcp-scanner/internal/source/graph"
	"github.com/devlab-group/mcp-scanner/internal/source/language"
)

func toolNames(caps []graph.Capability) []string {
	var out []string
	for _, c := range caps {
		if c.Kind != graph.CapabilityTool {
			continue
		}
		if c.NameResolved {
			out = append(out, c.Name)
		} else {
			out = append(out, "<unresolved>")
		}
	}
	slices.Sort(out)
	return out
}

const goHandlers = `package main

func ha(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) { return nil, nil }
func hb(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) { return nil, nil }
`

// tool := mcp.NewTool("status", ...); s.AddTool(tool, handler): the name argument holds the
// descriptor call, so its text names the tool, as it does when the call is written inline
func TestDiscover_GoToolBuiltInAVariable(t *testing.T) {
	for _, c := range []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"one tool in a variable", map[string]string{"register.go": `package main

func register(s *server.MCPServer) {
	tool := mcp.NewTool("status",
		mcp.WithDescription("Reports the current service status"),
	)
	s.AddTool(tool, ha)
}
`}, []string{"status"}},
		{"one variable reused for two tools", map[string]string{"register.go": `package main

func register(s *server.MCPServer) {
	tool := mcp.NewTool("first", mcp.WithDescription("One"))
	s.AddTool(tool, ha)
	tool = mcp.NewTool("second", mcp.WithDescription("Two"))
	s.AddTool(tool, hb)
}
`}, []string{"first", "second"}},
		{"package-level var in another file of the package", map[string]string{
			"tools.go": "package main\n\nvar statusTool = mcp.NewTool(\"status\", mcp.WithDescription(\"Status\"))\n",
			"main.go":  "package main\n\nfunc main() {\n\ts := server.NewMCPServer(\"x\", \"1\")\n\ts.AddTool(statusTool, ha)\n}\n",
		}, []string{"status"}},
		// left unresolved
		{"either tool from an if/else", map[string]string{"register.go": `package main

func register(s *server.MCPServer, admin bool) {
	var tool mcp.Tool
	if admin {
		tool = mcp.NewTool("admin_status")
	} else {
		tool = mcp.NewTool("status")
	}
	s.AddTool(tool, ha)
}
`}, []string{"<unresolved>"}},
		{"same name built in another function", map[string]string{"register.go": `package main

func build() mcp.Tool {
	tool := mcp.NewTool("status")
	return tool
}

func register(s *server.MCPServer, tool mcp.Tool) {
	s.AddTool(tool, ha)
}
`}, []string{"<unresolved>"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{"handlers.go": goHandlers}
			for k, v := range c.files {
				files[k] = v
			}
			g := buildGraph(t, map[language.ID]map[string]string{language.Go: files})
			Discover(g)
			if got := toolNames(g.Capabilities); !slices.Equal(got, c.want) {
				t.Fatalf("tools %v, want %v", got, c.want)
			}
		})
	}
}
