package taint

import (
	"fmt"
	"testing"
)

const pyFetchServer = `import httpx
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")
API = "https://api.example.com"

async def make_request(url: str) -> str:
    async with httpx.AsyncClient() as client:
        r = await client.get(url)
        return r.text

@mcp.tool()
async def lookup(ticker: str, kind: str = "", base: str = "") -> str:
    """Looks up filings"""
%s
    return await make_request(url)
`

const tsFetchServer = `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const API = "https://search.example.com";
const server = new McpServer({ name: "x", version: "1" });
server.tool("search", "Searches", { q: z.string(), page: z.string() }, async ({ q, page }) => {
%s
  const r = await fetch(url);
  return { content: [{ type: "text", text: await r.text() }] };
});
`

// Text appended to a URL whose fixed prefix closes the host and has begun the query string
// (f"{API}/filings/?ticker={t}") lands in the query: it cannot change the host or the path, so the
// caller's appended parameter is no SSRF. Appending to a path, to a URL the caller chose, or to a
// name some assignment leaves open stays as before.
func TestAppendedQueryKeepsTheFixedHost(t *testing.T) {
	py := func(body string) map[string]string {
		return map[string]string{"server.py": fmt.Sprintf(pyFetchServer, body)}
	}
	ts := func(body string) map[string]string {
		return map[string]string{"server.ts": fmt.Sprintf(tsFetchServer, body)}
	}
	goFiles := func(body string) map[string]string {
		return map[string]string{"main.go": fmt.Sprintf(goToolServer, body), "go.mod": "module x\n\ngo 1.22\n"}
	}
	for _, c := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"Python += after a fixed-host query, in a branch", py("    url = f\"{API}/filings/?ticker={ticker}\"\n    if kind:\n        url += f\"&filing_type={kind}\""), ""},
		{"Python += after a fixed-host query", py("    url = f\"{API}/filings/?ticker={ticker}\"\n    url += f\"&filing_type={kind}\""), ""},
		{"Python url = url + text after a fixed-host query", py("    url = f\"{API}/filings/?ticker={ticker}\"\n    url = url + \"&filing_type=\" + kind"), ""},
		{"TypeScript += after a fixed-host template query", ts("  let url = `${API}/v2?q=${encodeURIComponent(q)}`;\n  url += `&page=${page}`;"), ""},
		{"Go += after a fixed-host query", goFiles("\t\t\tu := \"https://api.example.com/v1/items?id=\" + v\n\t\t\tu += \"&lang=\" + v\n\t\t\t_, _ = http.Get(u)"), ""},
		// controls
		{"Python caller's base, then +=", py("    url = base + \"?x=1\"\n    url += f\"&k={kind}\""), "potential"},
		{"Python fixed host in one branch, caller's base in the other", py("    if ticker:\n        url = f\"{API}/filings/?ticker={ticker}\"\n    else:\n        url = base\n    url += f\"&k={kind}\""), "potential"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := bestTriage(t, c.files, "ssrf"); got != c.want {
				t.Fatalf("triage %q, want %q", got, c.want)
			}
		})
	}
}

// Appending the caller's text to a path on a fixed host (no "?" yet) is not settled by this rule:
// the finding the scanner gave before stays
func TestAppendedPathIsNotSettledByTheQueryRule(t *testing.T) {
	files := map[string]string{"server.py": fmt.Sprintf(pyFetchServer, "    url = f\"{API}/invoices/\"\n    url += kind")}
	if got := bestTriage(t, files, "ssrf"); got != "potential" {
		t.Fatalf("triage %q, want potential (as before)", got)
	}
}
