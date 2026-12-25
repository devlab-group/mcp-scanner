package taint

import "testing"

// A regex literal in the callee is the pattern's text, not a call: /timeout|fetch failed/.test(msg)
// is RegExp.prototype.test, and the words fetch, eval or exec inside the pattern name nothing. A
// real sink next to such a test, or a regex handed to a sink as an argument, is still a sink.
func TestRegexLiteralDoesNotNameTheCall(t *testing.T) {
	for _, c := range []struct {
		name, top, body string
		category        string
		want            string
	}{
		{"pattern naming fetch tested on the caller's text", "", "  const failed = /aborted|timeout|fetch failed/.test(value.toLowerCase());", "ssrf", ""},
		{"pattern naming eval tested on the caller's code", "", "  const risky = /\\b(eval|Function)\\s*\\(/.test(value);", "eval", ""},
		{"pattern naming exec tested on the caller's code", "", "  const risky = /\\b(exec|execSync|spawn)\\s*\\(/i.test(value);", "command_injection", ""},
		{"parenthesized pattern naming fetch", "", "  const failed = (/fetch failed/).test(value);", "ssrf", ""},
		// controls: unchanged by the rule
		{"fetch of the caller's URL next to a regex test", "", "  const html = /\\.html?$/.test(value);\n  await fetch(value);", "ssrf", "potential"},
		{"regex as an argument of the sink's input", "", "  await fetch(value.replace(/^\\s+/, \"\"));", "ssrf", "potential"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := bestTriage(t, map[string]string{"server.ts": tool("", c.top, c.body)}, c.category); got != c.want {
				t.Fatalf("triage %q, want %q", got, c.want)
			}
		})
	}
}
