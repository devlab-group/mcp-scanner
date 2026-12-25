package transport

import (
	"regexp"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"
)

// mcpHandling is what a function that serves the MCP endpoint itself does: it hands the request
// to the SDK transport or connects a server to one
var mcpHandling = regexp.MustCompile(`\.handleRequest\(|\.handlePostMessage\(|\.connect\(\s*transport\b`)

// envRead is a read of the process environment in any of the languages
var envRead = regexp.MustCompile(`process\.env|\bos\.environ|\bgetenv\(|\bos\.Getenv\(|Deno\.env|Bun\.env`)

// headerRead is a read of a request header by name: headers["x-key"], headers.get("x-key"),
// headers.authorization, header("x-key")
var headerRead = regexp.MustCompile(`(?i)headers\s*(?:\[\s*["'` + "`" + `]([\w-]+)["'` + "`" + `]\s*\]|\.get\(\s*["'` + "`" + `]([\w-]+)["'` + "`" + `]|\.([a-z][\w]*))|\.header\(\s*["'` + "`" + `]([\w-]+)["'` + "`" + `]`)

func readsAuthHeader(text string) (string, bool) {
	for _, m := range headerRead.FindAllStringSubmatch(text, -1) {
		if name := m[1] + m[2] + m[3] + m[4]; authHeader(name) {
			return name, true
		}
	}
	return "", false
}

// callerValue is a value that also comes from the request (another header, the query, the path)
var callerValue = regexp.MustCompile(`(?i)\b(req|request|ctx|c)\s*\.|\bheaders\b|\bquery\b|\bparams\b|searchParams|cookies`)

// noValue is a literal that stands for "no key": null, undefined, None, "" and the like
var noValue = regexp.MustCompile(`^\s*(null|undefined|None|false|""|''|` + "``" + `|0)\s*$`)

// fallbackOf reports whether the alternatives after the first in a || / ?? / or chain bring a value
// that is not the caller's: the owner's key from the environment, a configured key, a parameter.
// "No key" literals and other parts of the request are not fallbacks.
func fallbackOf(alternatives []string) bool {
	for _, alt := range alternatives[1:] {
		if noValue.MatchString(alt) || noValueChoice(alt) || callerValue.MatchString(alt) && !envRead.MatchString(alt) {
			continue
		}
		return true
	}
	return false
}

// noValueChoice is a choice between two "no key" literals (isDiscovery(req) ? "" : undefined):
// whatever the condition, it brings no key
func noValueChoice(alt string) bool {
	s := strings.TrimSpace(alt)
	for strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	q := strings.LastIndex(s, "?")
	if q < 0 {
		return false
	}
	branches := strings.SplitN(s[q+1:], ":", 2)
	return len(branches) == 2 && noValue.MatchString(branches[0]) && noValue.MatchString(branches[1])
}

var orSplit = regexp.MustCompile(`\|\||\?\?|\bor\b`)

// fallsBackToEnv reports whether a header read is the left side of a fallback (header ||
// process.env.KEY, header ?? this.defaultKey, header or settings.api_key): then a check for
// "missing" only fires when the owner's key is not configured either. Comparing the header with a
// configured key (header === process.env.KEY) is a check, not a fallback.
func (f *file) fallsBackToEnv(n *sitter.Node) bool {
	child := n
	for p := n.Parent(); p != nil; child, p = p, p.Parent() {
		switch p.Kind() {
		case "binary_expression", "boolean_operator":
			op := strings.TrimSpace(f.text(p.ChildByFieldName("operator")))
			if op == "||" || op == "??" || op == "or" {
				l, r := p.ChildByFieldName("left"), p.ChildByFieldName("right")
				if l != nil && r != nil && l.StartByte() <= child.StartByte() && child.EndByte() <= l.EndByte() && fallbackOf([]string{"", f.text(r)}) {
					return true
				}
				continue
			}
			return false
		case "parenthesized_expression", "as_expression", "type_assertion", "non_null_expression", "await_expression",
			"member_expression", "subscript_expression", "call_expression", "attribute", "call", "subscript":
			continue
		default:
			return false
		}
	}
	return false
}

// missingCheck reads the condition of if (!x), if (!x || ...), if (x == null) and if (x === undefined):
// the name x whose absence the branch handles
func (f *file) missingCheck(cond *sitter.Node) string {
	for cond != nil && cond.Kind() == "parenthesized_expression" && cond.NamedChildCount() == 1 {
		cond = cond.NamedChild(0)
	}
	if cond == nil {
		return ""
	}
	switch cond.Kind() {
	case "unary_expression":
		if op := cond.ChildByFieldName("operator"); op != nil && f.text(op) == "!" {
			if a := cond.ChildByFieldName("argument"); a != nil && a.Kind() == "identifier" {
				return f.text(a)
			}
		}
	case "binary_expression":
		op := f.text(cond.ChildByFieldName("operator"))
		l, r := cond.ChildByFieldName("left"), cond.ChildByFieldName("right")
		switch op {
		case "||":
			// the branch also runs when x is missing
			return f.missingCheck(l)
		case "==", "===":
			if l != nil && r != nil && l.Kind() == "identifier" && (f.text(r) == "null" || f.text(r) == "undefined") {
				return f.text(l)
			}
		}
	}
	return ""
}

// jsKeyCheck reads the request handler of the MCP endpoint refusing a request whose caller key is
// missing: x holds a credential header (read directly, or returned by a helper of the file that
// reads one), the handler tests if (!x) and the branch answers 401 or 403. Distance does not matter
// inside one handler, but a helper or middleware that is installed elsewhere is not read this way
// (it may be installed only under a flag), and a key that falls back to the environment is not one.
func (s *scan) jsKeyCheck(f *file, fx *facts, n *sitter.Node) {
	x := f.missingCheck(n.ChildByFieldName("condition"))
	if x == "" {
		return
	}
	body := n.ChildByFieldName("consequence")
	if body == nil || !rejection.MatchString(f.text(body)) {
		return
	}
	var fn *sitter.Node
	for p := n.Parent(); p != nil; p = p.Parent() {
		if jsFunctionKinds[p.Kind()] {
			fn = p
			break
		}
	}
	if fn == nil || !mcpHandling.MatchString(f.text(fn)) {
		return
	}
	text := f.text(fn)
	decl := regexp.MustCompile(`(?:const|let|var)\s+` + regexp.QuoteMeta(x) + `\b\s*(?::[^=;\n]+)?=\s*([^;\n]+)`).FindStringSubmatch(text)
	if decl == nil {
		return
	}
	init := decl[1]
	if fallbackOf(orSplit.Split(init, -1)) || envRead.MatchString(init) ||
		regexp.MustCompile(`\b`+regexp.QuoteMeta(x)+`\s*(?:\|\|=|\?\?=)`).MatchString(text) ||
		regexp.MustCompile(`\b`+regexp.QuoteMeta(x)+`\s*=[^=][^;\n]*`+envRead.String()).MatchString(text) {
		return
	}
	// the key is the first alternative; the others were checked above to be the caller's or "no key"
	first := orSplit.Split(init, -1)[0]
	header, ok := readsAuthHeader(first)
	if !ok {
		// a helper given the request alone: a second argument is a value to fall back to
		helper := regexp.MustCompile(`^\s*(?:await\s+)?([A-Za-z_$][\w$]*)\s*\(\s*[A-Za-z_$][\w$.]*\s*\)\s*$`).FindStringSubmatch(first)
		if helper == nil {
			return
		}
		if header, ok = f.helperReadsAuthHeader(helper[1]); !ok {
			return
		}
	}
	fx.auth = append(fx.auth, authSite{f.site(n, "refuses the request when the caller's "+header+" key ("+x+") is missing"), f.conditional(n)})
}

// helperReadsAuthHeader reports whether a function of this file named name reads a credential
// header and does not fall back to the environment
func (f *file) helperReadsAuthHeader(name string) (string, bool) {
	found, header := false, ""
	walkNodes(f.root, func(n *sitter.Node) {
		if found {
			return
		}
		var id, fn *sitter.Node
		switch n.Kind() {
		case "function_declaration", "method_definition":
			id, fn = n.ChildByFieldName("name"), n
		case "variable_declarator":
			if v := n.ChildByFieldName("value"); v != nil && jsFunctionKinds[v.Kind()] {
				id, fn = n.ChildByFieldName("name"), v
			}
		}
		if id == nil || f.text(id) != name {
			return
		}
		body := f.text(fn)
		h, ok := readsAuthHeader(body)
		if !ok || envRead.MatchString(body) {
			return
		}
		// every value it returns is the caller's or "no key"
		for _, m := range regexp.MustCompile(`\breturn\s+([^;\n]+)`).FindAllStringSubmatch(body, -1) {
			if fallbackOf(orSplit.Split(m[1], -1)) {
				return
			}
		}
		found, header = true, h
	})
	return header, found
}

// transportMode is a condition about how the server is served, not about whether to authenticate
var transportMode = regexp.MustCompile(`(?i)http|transport|\bsse\b|stream|__name__|__main__|network|remote|serve`)

// underNonTransportCondition reports whether n runs only under an if whose condition is about
// something other than the transport mode (a mode flag, a setting): then it may not run at all
func (f *file) underNonTransportCondition(n *sitter.Node) bool {
	for p := n.Parent(); p != nil; p = p.Parent() {
		switch p.Kind() {
		case "if_statement", "elif_clause", "conditional_expression":
			cond := f.text(p.ChildByFieldName("condition"))
			if cond == "" {
				cond = f.text(p)
			}
			if !transportMode.MatchString(cond) {
				return true
			}
		case "else_clause":
			// the else of a transport test (if stdio: ... else: AuthSettings) still serves HTTP
			if q := p.Parent(); q != nil && !transportMode.MatchString(f.text(q.ChildByFieldName("condition"))) {
				return true
			}
		}
	}
	return false
}
