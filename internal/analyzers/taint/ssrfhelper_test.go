package taint

import (
	"strings"
	"testing"

	"github.com/devlab-group/mcp-scanner/internal/testutil"
)

// A helper that returns a URL on a host it writes itself hands back a fixed-host URL, and text
// appended after a literal "?" to a URL whose host is settled is its query; neither is SSRF. A
// helper that puts the caller's value in the host, and a query appended to the caller's own URL,
// still are.
func TestSSRFHostFixedThroughHelpers(t *testing.T) {
	for _, c := range []struct {
		name, file, src string
		want            bool
	}{
		{"a helper returns a docs URL on a fixed host", "server.py", pyServer("def doc_url(name):\n    return f\"https://docs.python.org/3/library/{name}.html\"", "requests.get(doc_url(target)).text"), false},
		{"the helper's result is assigned first", "server.py", pyServer("def doc_url(name):\n    return f\"https://docs.python.org/3/library/{name}.html\"\n\ndef page(name):\n    u = doc_url(name)\n    return requests.get(u).text", "page(target)"), false},
		{"a query appended to a configured base and a fixed path", "server.ts", tsServer("async function req(path: string, q: string) { let u = process.env.BASE + path; u += \"?\" + new URLSearchParams({ q }).toString(); return (await fetch(u)).text(); }", `req("/api/search", args.url)`), false},
		// controls
		{"a helper returns a URL on the caller's host", "server.py", pyServer("def status_url(host):\n    return f\"http://{host}/status\"", "requests.get(status_url(target)).text"), true},
		{"a query appended to the caller's own URL", "server.ts", tsServer("async function req(base: string, q: string) { let u = base; u += \"?\" + new URLSearchParams({ q }).toString(); return (await fetch(u)).text(); }", `req(args.url, args.label)`), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := analyze(t, testutil.WriteTree(t, map[string]string{c.file: c.src}))
			got := false
			for _, f := range res.Findings {
				if f.Category == "ssrf" && f.File == c.file && !strings.HasPrefix(string(f.Triage), "context") {
					got = true
				}
			}
			if got != c.want {
				t.Fatalf("ssrf finding = %v, want %v: %+v", got, c.want, res.Findings)
			}
		})
	}
}
