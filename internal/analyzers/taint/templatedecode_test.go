package taint

import (
	"testing"

	"github.com/devlab-group/mcp-scanner/internal/testutil"
	"github.com/devlab-group/mcp-scanner/pkg/model"
)

// A Python template engine's source is code: the caller's text as a jinja2, Mako, Tornado,
// Django or Cheetah template is template injection; the caller's values passed to render() over
// the server's own template, and string.Template, are not.
func TestPythonTemplateEngineSinks(t *testing.T) {
	for _, c := range []struct {
		name, imp, call string
		want            bool
	}{
		{"jinja2 Template from the caller", "from jinja2 import Template", "Template(target).render()", true},
		{"jinja2 module-qualified", "import jinja2", "jinja2.Template(\"Hi \" + target).render()", true},
		{"mako Template from the caller", "from mako.template import Template", "Template(text=target).render()", true},
		{"tornado Template from the caller", "import tornado.template", "tornado.template.Template(target).generate()", true},
		{"django Template from the caller", "from django.template import Template, Context", "Template(target).render(Context({}))", true},
		// controls
		{"jinja2 server template, caller value as context", "from jinja2 import Template", "Template(\"Hi {{ name }}\").render(name=target)", false},
		{"string.Template only substitutes names", "from string import Template", "Template(target).substitute(x=1)", false},
		{"an enum's from_string is not a template", "from modes import Mode", "Mode.from_string(target)", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			src := c.imp + "\n" + pyServer("", c.call)
			res := analyze(t, testutil.WriteTree(t, map[string]string{"server.py": src}))
			got := false
			for _, f := range res.Findings {
				if f.Category == "template_injection" {
					got = true
				}
			}
			if got != c.want {
				t.Fatalf("template_injection = %v, want %v: %+v", got, c.want, res.Findings)
			}
		})
	}
}

// A content decoder hands back the caller's text in another encoding: a chain on it carries the
// value on as a known step, not a call the scanner could not follow, in Python and in JavaScript;
// an unknown library call stays an unfollowed step (and goes to review on a HIGH path).
func TestDecodersCarryContent(t *testing.T) {
	py := func(imp, expr, sink string) string {
		return imp + "\n" + pyServer("def run(s):\n    v = "+expr+"\n    "+sink, "run(target)")
	}
	ts := func(expr, sink string) string {
		return tsServer("function run(s: string) { const v = "+expr+"; return "+sink+"; }", "run(args.url)")
	}
	for _, c := range []struct {
		name, file, src, category string
		unfollowed                bool
	}{
		{"b64decode then decode into a shell", "server.py", py("import base64", "base64.b64decode(s).decode()", "subprocess.run(v, shell=True)"), "command_injection", false},
		{"urlsafe_b64decode then decode into exec", "server.py", py("import base64", "base64.urlsafe_b64decode(s).decode(\"utf-8\")", "exec(v)"), "eval", false},
		{"fromhex then decode into exec", "server.py", py("", "bytes.fromhex(s).decode()", "exec(v)"), "eval", false},
		{"unquote into a shell", "server.py", py("from urllib.parse import unquote", "unquote(s)", "subprocess.run(v, shell=True)"), "command_injection", false},
		{"Buffer.from base64 toString into eval", "server.ts", ts("Buffer.from(s, \"base64\").toString(\"utf8\")", "eval(v)"), "eval", false},
		{"atob into eval", "server.ts", ts("atob(s)", "eval(v)"), "eval", false},
		// control: an unknown library call stays unfollowed
		{"an unknown library call", "server.py", py("import mylib", "mylib.wrap(s)", "subprocess.run(v, shell=True)"), "command_injection", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := analyze(t, testutil.WriteTree(t, map[string]string{c.file: c.src}))
			var found *model.Finding
			for i, f := range res.Findings {
				if f.Category == c.category {
					found = &res.Findings[i]
				}
			}
			if found == nil {
				t.Fatalf("no %s finding: %+v", c.category, res.Findings)
			}
			if _, unfollowed := unresolvedStep(found.Evidence[0].Path); unfollowed != c.unfollowed {
				t.Fatalf("unfollowed step = %v, want %v: %+v", unfollowed, c.unfollowed, found.Evidence[0].Path)
			}
		})
	}
}
