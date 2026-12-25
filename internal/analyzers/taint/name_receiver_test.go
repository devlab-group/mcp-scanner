package taint

import (
	"strings"
	"testing"
)

const jsHead = "import { McpServer } from \"@modelcontextprotocol/sdk/server/mcp.js\";\nimport { z } from \"zod\";\n"

// tool wraps one handler body in a registered tool that takes a string argument named value
func tool(imports, top, body string) string {
	return jsHead + imports + "\n" + top + "\nconst server = new McpServer({ name: \"t\", version: \"1\" });\n" +
		"server.tool(\"t\", \"A tool\", { value: z.string() }, async ({ value }) => {\n" + body + "\n  return { content: [] };\n});\n"
}

// Writing a property of a regular expression (re.lastIndex = pos, as sticky and global patterns
// need before exec) does not make the name anything else, so re.exec stays RegExp.prototype.exec;
// child_process.exec in the same handler is still a command injection.
func TestRegExpPropertyWriteKeepsItARegExp(t *testing.T) {
	for _, c := range []struct {
		name, top, body string
		want            string
	}{
		{"sticky literal after lastIndex", "const TAG = /<(\\w+)/y;", "  TAG.lastIndex = 0;\n  const m = TAG.exec(value);", ""},
		{"constructed pattern after lastIndex", "", "  const re = new RegExp(\"<(\\\\w+)\", \"g\");\n  re.lastIndex = 2;\n  re.exec(value);", ""},
		{"child_process exec next to it", "import { exec } from \"node:child_process\";\nconst TAG = /<(\\w+)/y;", "  TAG.lastIndex = 0;\n  TAG.exec(value);\n  exec(`ls /srv/${value}`);", "potential"},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{"server.ts": tool("", c.top, c.body)}
			if got := bestTriage(t, files, "command_injection"); got != c.want {
				t.Fatalf("triage %q, want %q", got, c.want)
			}
		})
	}
}

// A fetch method of a discord.js manager or an IMAP client reads one record from that library's
// own service by id or range: the finding stays, as context. Another module's fetch in the same
// file, a manager-shaped call in a project without discord.js, or an unknown SDK keep review.
func TestFetchOfAChatOrMailLibrary(t *testing.T) {
	discordMain := tool("import { Client } from \"discord.js\";", "const client = new Client({ intents: [] });", "  await client.channels.fetch(value);")
	for _, c := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"discord.js manager in the importing file", map[string]string{"server.ts": discordMain}, "context"},
		{"discord.js manager in a file of a discord.js project", map[string]string{
			"server.ts": discordMain,
			"pins.ts":   tool("", "const context = { client: null as any };", "  await context.client.guilds.fetch(value);"),
		}, "context"},
		{"manager-shaped call without discord.js", map[string]string{"server.ts": tool("", "const client = makeClient();\nfunction makeClient(): any { return null; }", "  await client.channels.fetch(value);")}, "needs_review"},
		{"IMAP client", map[string]string{"server.ts": tool("import { ImapFlow } from \"imapflow\";", "const client = new ImapFlow({ host: \"h\", port: 993 });", "  for await (const m of client.fetch(value, { envelope: true })) { void m; }")}, "context"},
		{"HTTP library next to an IMAP client", map[string]string{"server.ts": tool("import { ImapFlow } from \"imapflow\";\nimport * as undici from \"undici\";", "const mail = new ImapFlow({ host: \"h\", port: 993 });", "  const r = await undici.fetch(value);\n  void r;")}, "needs_review"},
		{"unknown SDK", map[string]string{"server.ts": tool("import { Workspace } from \"@acme/workspace-sdk\";", "const ws = new Workspace();", "  await ws.fetch(value);")}, "needs_review"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := bestTriage(t, c.files, "ssrf"); got != c.want {
				t.Fatalf("triage %q, want %q", got, c.want)
			}
			if c.want != "context" {
				return
			}
			for _, f := range categoryFindings(analyze(t, mustWriteDir(t, c.files)), "ssrf") {
				if f.Severity != "LOW" || !strings.Contains(f.TriageReason, "not a URL") {
					t.Errorf("context finding: severity %s, reason %q", f.Severity, f.TriageReason)
				}
			}
		})
	}
}
