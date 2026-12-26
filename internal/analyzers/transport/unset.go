package transport

import (
	"context"
	"regexp"
	"slices"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/devlab-group/mcp-scanner/internal/analyzers/behavioral"
)

// A check can be in front of every request and still be off: if (!token) return next() lets
// everyone in until an operator sets the token. This file finds that way out next to a check, and
// the servers that close it again by refusing to start without the token or by making one up.

// closedCredential is a credential the server does not run without: it refuses to start when the
// credential is not set, or generates a value
type closedCredential struct{ names []string }

var (
	nameChain = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:(?:\?|!)?\.[A-Za-z_$][\w$]*|\[\s*["'][\w-]+["']\s*\])*!?$`)
	trimCall  = regexp.MustCompile(`(?:\?|!)?\.(?:trim|strip|length|size)(?:\(\))?$`)
	lenCall   = regexp.MustCompile(`^len\((.*)\)$`)
	compared  = regexp.MustCompile(`(?s)^(.*?)\s*(===|!==|==|!=|\bis\s+not\b|\bis\b)\s*(\S.*)$`)
	wordChars = regexp.MustCompile(`[A-Za-z_$][\w$]*`)

	// outcomeName is a name for the result of a check (authError, tokenExpired), not a credential
	outcomeName = regexp.MustCompile(`(?i)err|fail|invalid|expired|missing|denied|reject|unauth|authori[sz]ed|authenticated|revoked|status|result|response|valid|count|limit`)
	// switchName is a setting that turns the check on; its default decides
	switchName  = regexp.MustCompile(`(?i)enabl|requir|enforce|need`)
	bypassName  = regexp.MustCompile(`(?i)skip|disabl|bypass|allow|insecure|optional`)
	offDefault  = regexp.MustCompile(`(?i)^\s*false\s*$|(?:,|\|\||\?\?|\bor\b)\s*["']?(?:false|0|no|off)["']?\s*(?:[),;]|$)|={2,3}\s*["'](?:true|1|yes|on)["']`)
	settingRead = regexp.MustCompile(`(?i)\b(?:config|settings|options|opts|cfg|conf|args|argv|flags?|params|props|deps)\b|\bthis\.|\bself\.`)
	callerCall  = regexp.MustCompile(`\(\s*(?:req|request|ctx|c|r|w|scope)\b|\br\.Header\b`)

	letsThrough = regexp.MustCompile(`\bnext\(\s*\)|\bcall_next\(|\(\s*scope\s*,\s*receive\s*,\s*send\s*\)|\.ServeHTTP\(|\b(?:next|handler|h)\(w,\s*r\)|\breturn\s+(?:true|True)\b|\breturn\s+(?:next|handler|h)\s*(?:;|\}|\n|$)`)
	returnsErr  = regexp.MustCompile(`\breturn\s+(?:[\w.]+,\s*)*(?:err|error)\b`)
	returnWord  = regexp.MustCompile(`\breturn\b`)
	returnsTrue = regexp.MustCompile(`\breturn\s+(?:true|True)\b`)
	negatedCall = regexp.MustCompile(`^\s*\(?\s*(?:!|not\s+)\s*(?:await\s+)?([A-Za-z_$][\w$.]*)\(`)
	// refusesCaller is a refusal for want of a credential. A 403 also answers a wrong Host or Origin.
	refusesCaller = regexp.MustCompile(`(?i)\b401\b|unauthori[sz]ed|(?:invalid|missing|wrong) (?:api[ _-]?)?(?:key|token|credentials)`)
	bareReturn    = regexp.MustCompile(`\breturn(?:\s+(?:null|undefined|None))?\s*(?:;|\}|\n|$)`)
	refuses       = regexp.MustCompile(`\bthrow\b|\braise\b|\bpanic\(|\bexit\(|\bExit\(|\blog\.Fatal|\bhttp\.Error\(|\.status\(\s*[45]|writeHead\(\s*[45]|\breturn\s+(?:nil,\s*)?(?:fmt\.Errorf|errors\.New)\(`)
	logCall       = regexp.MustCompile(`(?i)\b(?:console|log|logger|logging|slog|_logger|_log)\.(?:print|info|warn|error|debug|log|exception|critical|trace|notice)\w*$`)
	requestArgs   = regexp.MustCompile(`(?i)\b(?:req|request|ctx|context|c|scope|credentials|_req)\b|http\.Request`)

	generated = regexp.MustCompile(`(?im)([\w.]*(?:token|key|secret|passw(?:or)?d)\w*)["']?\s*(?::=|=|:)[^=\n;][^\n;]*(?:random|generate|uuid|token_(?:urlsafe|hex)|secrets\.)`)
	inbound   = regexp.MustCompile(`(?i)(?:mcp|http|server|auth|bearer|access)_?\w*(?:token|key|secret|passw)|bearer`)
)

// genericNames say nothing about which credential they hold
var genericNames = map[string]bool{"token": true, "key": true, "apikey": true, "secret": true, "password": true, "auth": true, "credentials": true, "credential": true, "expected": true, "accesstoken": true}

// operand reads one side of a condition: the setting or variable it names, "" for anything else
func operand(text string) string {
	s := strings.TrimSpace(text)
	for {
		t := strings.TrimSpace(s)
		if strings.HasPrefix(t, "(") && strings.HasSuffix(t, ")") {
			t = t[1 : len(t)-1]
		}
		t = strings.TrimPrefix(t, "!!")
		if m := lenCall.FindStringSubmatch(t); m != nil {
			t = m[1]
		}
		t = trimCall.ReplaceAllString(t, "")
		if t == s {
			break
		}
		s = t
	}
	if nameChain.MatchString(s) || envRead.MatchString(s) && !strings.ContainsAny(s, "\n{") {
		return s
	}
	return ""
}

// lastName is the name a chain ends with: config.authToken -> authToken, os.getenv("KEY") -> KEY
func lastName(chain string) string {
	if envRead.MatchString(chain) {
		for _, w := range wordChars.FindAllString(chain, -1) {
			if behavioral.CredentialLikeName(w) || switchName.MatchString(w) {
				return w
			}
		}
	}
	ws := wordChars.FindAllString(chain, -1)
	if len(ws) == 0 {
		return ""
	}
	return ws[len(ws)-1]
}

// credentialOperand reports whether an operand is a credential that may be unset, or a switch that
// turns the check on and is off by default
func (f *file) credentialOperand(op string) bool {
	name := lastName(op)
	switch {
	case op == "" || bypassName.MatchString(name):
		return false
	case switchName.MatchString(name):
		return f.offByDefault(name)
	case outcomeName.MatchString(name):
		return false
	}
	return behavioral.CredentialLikeName(name) || strings.HasSuffix(strings.ToLower(name), "users")
}

func (f *file) offByDefault(name string) bool {
	f.declValue(name)
	vs := f.decls[name]
	for _, v := range vs {
		if !offDefault.MatchString(f.text(v)) {
			return false
		}
	}
	return len(vs) > 0
}

// configuredOperand reports whether an operand comes from the server's settings (the environment, a
// config object, a parameter), not from the request
func (f *file) configuredOperand(op string) bool {
	switch {
	case envRead.MatchString(op):
		return true
	case callerValue.MatchString(op) || callerCall.MatchString(op):
		return false
	case strings.ContainsAny(op, ".["):
		return true
	}
	f.declValue(op)
	vs := f.decls[op]
	for _, v := range vs {
		t := f.text(v)
		if envRead.MatchString(t) {
			return true
		}
		if callerValue.MatchString(t) || callerCall.MatchString(t) {
			return false
		}
		if !settingRead.MatchString(t) && !offDefault.MatchString(t) {
			return false
		}
	}
	// no value in this file: a parameter or an import
	return true
}

func isNoValue(s string) bool { return noValue.MatchString(s) || strings.TrimSpace(s) == "nil" }

// condition walks the && and || of a condition down to its operands
func (f *file) condition(n *sitter.Node, leaf func(*sitter.Node) []string, and func(l, r []string) []string, or func(l, r []string) []string) []string {
	for n != nil && n.Kind() == "parenthesized_expression" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	if n == nil {
		return nil
	}
	if k := n.Kind(); k == "binary_expression" || k == "boolean_operator" {
		l, r := n.ChildByFieldName("left"), n.ChildByFieldName("right")
		switch strings.TrimSpace(f.text(n.ChildByFieldName("operator"))) {
		case "&&", "and":
			return and(f.condition(l, leaf, and, or), f.condition(r, leaf, and, or))
		case "||", "or":
			return or(f.condition(l, leaf, and, or), f.condition(r, leaf, and, or))
		}
	}
	return leaf(n)
}

func either(l, r []string) []string { return append(slices.Clone(l), r...) }

func bothOf(l, r []string) []string {
	if len(l) == 0 || len(r) == 0 {
		return nil
	}
	return either(l, r)
}

// absentLeaf is the credential a condition finds missing
func (f *file) absentLeaf(n *sitter.Node) []string {
	if op := f.absentOperand(n); f.credentialOperand(op) {
		return []string{op}
	}
	return nil
}

// absentOperand reads !token, token == "", token is None and users.length === 0
func (f *file) absentOperand(n *sitter.Node) string {
	switch n.Kind() {
	case "unary_expression", "not_operator":
		text := strings.TrimSpace(f.text(n))
		rest, ok := strings.CutPrefix(text, "!")
		if !ok {
			if rest, ok = strings.CutPrefix(text, "not "); !ok {
				return ""
			}
		}
		return operand(rest)
	case "binary_expression", "comparison_operator":
		if m := compared.FindStringSubmatch(f.text(n)); m != nil && (m[2] == "==" || m[2] == "===" || m[2] == "is") && isNoValue(m[3]) {
			return operand(m[1])
		}
	}
	return ""
}

// presentLeaf reads token, token != "" and token is not None
func (f *file) presentLeaf(n *sitter.Node) []string {
	op := ""
	switch n.Kind() {
	case "binary_expression", "comparison_operator":
		if m := compared.FindStringSubmatch(f.text(n)); m != nil && (strings.HasPrefix(m[2], "!=") || strings.HasPrefix(m[2], "is ")) && isNoValue(m[3]) {
			op = operand(m[1])
		}
	default:
		op = operand(f.text(n))
	}
	if f.credentialOperand(op) && (f.configuredOperand(op) || switchName.MatchString(lastName(op))) {
		return []string{op}
	}
	return nil
}

// code is a node's text with comments, docstrings and log calls left out, and the given nodes too
func (f *file) code(n *sitter.Node, without ...*sitter.Node) string {
	if n == nil {
		return ""
	}
	text := []byte(f.text(n))
	start := n.StartByte()
	blank := func(m *sitter.Node) {
		for i := m.StartByte(); i < m.EndByte(); i++ {
			if c := &text[i-start]; *c != '\n' {
				*c = ' '
			}
		}
	}
	walkNodes(n, func(m *sitter.Node) {
		switch m.Kind() {
		case "comment":
			blank(m)
		case "expression_statement":
			if m.NamedChildCount() == 1 && m.NamedChild(0).Kind() == "string" {
				blank(m)
			}
		case "call_expression", "call":
			if logCall.MatchString(f.text(m.ChildByFieldName("function"))) {
				blank(m)
			}
		}
	})
	for _, m := range without {
		if m != nil {
			blank(m)
		}
	}
	// blanks keep every offset in place
	return string(text)
}

// maxGuardLines bounds the functions read as a guard; a longer one holds the whole server
const maxGuardLines = 250

// letsInUnset reports the credentials without which the check at n lets every request in: the
// function that holds it leaves early when they are not configured (if (!token) return next()), or
// refuses a request only when they are (if (token && given !== token) return 401). nil when every
// request is checked.
func (f *file) letsInUnset(n *sitter.Node) []string {
	funcs := functionKinds[f.lang]
	level := 0
	for p := n.Parent(); p != nil && level < 2; p = p.Parent() {
		if !funcs[p.Kind()] {
			continue
		}
		if p.EndPosition().Row-p.StartPosition().Row <= maxGuardLines {
			if names := f.wayOut(p, funcs, level == 0); names != nil {
				return names
			}
		}
		level++
	}
	return nil
}

// wayOut looks for the two forms in one function, nested functions left out. A function around the
// one that checks (a factory) only counts when it hands the request on itself.
func (f *file) wayOut(fn *sitter.Node, funcs map[string]bool, checks bool) []string {
	var switched, others []*sitter.Node
	var names []string
	for _, n := range ownNodes(fn, funcs) {
		if k := n.Kind(); k != "if_statement" && k != "elif_clause" {
			continue
		}
		cond, body := n.ChildByFieldName("condition"), n.ChildByFieldName("consequence")
		if cond == nil || body == nil {
			continue
		}
		text := f.code(body)
		if absent := f.earlyOut(cond, text); absent != nil && !refusesCaller.MatchString(f.code(fn, others...)[:n.StartByte()-fn.StartByte()]) {
			return absent
		}
		if letsThrough.MatchString(text) {
			// another way in, with its own check: it says nothing about the requests that go on
			others = append(others, body)
		}
		if !checks || !rejection.MatchString(text) {
			continue
		}
		present := f.condition(cond, f.presentLeaf, either, bothOf)
		if len(present) > 0 {
			present = f.credentialNames(present)
		} else {
			present = f.helperLetsIn(cond, funcs)
		}
		if len(present) > 0 {
			switched = append(switched, cond, body)
			names = append(names, present...)
		}
	}
	if len(switched) > 0 && !refusesCaller.MatchString(f.code(fn, append(others, switched...)...)) {
		return uniqStrings(names)
	}
	return nil
}

// earlyOut reads an if that lets the request in when a credential is absent
func (f *file) earlyOut(cond *sitter.Node, body string) []string {
	absent := f.condition(cond, f.absentLeaf, bothOf, either)
	if len(absent) == 0 || rejection.MatchString(body) || refuses.MatchString(body) {
		return nil
	}
	configured := !slices.ContainsFunc(absent, func(op string) bool { return !f.configuredOperand(op) })
	if letsThrough.MatchString(body) || configured && bareReturn.MatchString(body) {
		return f.credentialNames(absent)
	}
	return nil
}

// helperLetsIn reads if (!authorized(header, token)) return 401, where authorized is a function of
// this file that answers true while the token is not configured
func (f *file) helperLetsIn(cond *sitter.Node, funcs map[string]bool) []string {
	m := negatedCall.FindStringSubmatch(f.text(cond))
	if m == nil {
		return nil
	}
	var out []string
	walkNodes(f.root, func(n *sitter.Node) {
		if out != nil {
			return
		}
		id, fn := n.ChildByFieldName("name"), n
		if n.Kind() == "variable_declarator" {
			fn = n.ChildByFieldName("value")
		}
		if id == nil || fn == nil || !funcs[fn.Kind()] || f.text(id) != lastName(m[1]) {
			return
		}
		for _, q := range ownNodes(fn, funcs) {
			if q.Kind() != "if_statement" {
				continue
			}
			if c, body := q.ChildByFieldName("condition"), q.ChildByFieldName("consequence"); c != nil && body != nil && returnsTrue.MatchString(f.code(body)) {
				if out = f.earlyOut(c, f.code(body)); out != nil {
					return
				}
			}
		}
	})
	return out
}

// ownNodes are the nodes of a function without those of the functions inside it
func ownNodes(fn *sitter.Node, funcs map[string]bool) []*sitter.Node {
	var out []*sitter.Node
	stack := []*sitter.Node{fn}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		out = append(out, n)
		for i := int(n.NamedChildCount()) - 1; i >= 0; i-- {
			if ch := n.NamedChild(uint(i)); ch != nil && !funcs[ch.Kind()] {
				stack = append(stack, ch)
			}
		}
	}
	return out
}

// credentialNames are the names a credential goes by: its own, and those its value is read from
// (const token = process.env.MCP_AUTH_TOKEN)
func (f *file) credentialNames(ops []string) []string {
	var out []string
	for _, op := range ops {
		out = append(out, lastName(op))
		f.declValue(op)
		for _, v := range f.decls[op] {
			for _, w := range wordChars.FindAllString(f.text(v), -1) {
				if behavioral.CredentialLikeName(w) {
					out = append(out, w)
				}
			}
		}
	}
	return uniqStrings(out)
}

// servingCondition is a test of how or where the server is served, which a refusal to start may
// depend on: only another host than localhost needs a token
var servingCondition = regexp.MustCompile(`(?i)host|loopback|local|bind|listen|addr|interface|public|transport|stdio|http|\bsse\b|insecure|allow|unauth|no_?auth|__name__`)

// closedWhenUnset records an if that stops the program, outside any request, when a credential is
// not set: if (!token && !isLoopback(host)) throw ... A refusal that only one mode of the server
// reaches (after if (!oauthEnabled) return) is not one.
func (f *file) closedWhenUnset(fx *facts, n *sitter.Node) {
	if k := n.Kind(); k != "if_statement" && k != "elif_clause" {
		return
	}
	cond, body := n.ChildByFieldName("condition"), n.ChildByFieldName("consequence")
	if cond == nil || body == nil {
		return
	}
	absent := f.condition(cond, func(n *sitter.Node) []string {
		op := f.absentOperand(n)
		if name := lastName(op); f.credentialOperand(op) || switchName.MatchString(name) && behavioral.CredentialLikeName(name) {
			return []string{op}
		}
		return nil
	}, either, either)
	if len(absent) == 0 || !refuses.MatchString(f.code(body)) {
		return
	}
	always := func(cond *sitter.Node) bool {
		return cond == nil || servingCondition.MatchString(f.text(cond)) || len(f.condition(cond, f.presentLeaf, either, either)) > 0 || len(f.condition(cond, f.absentLeaf, either, either)) > 0
	}
	funcs := functionKinds[f.lang]
	for p := n.Parent(); p != nil; p = p.Parent() {
		switch k := p.Kind(); {
		case funcs[k]:
			if requestArgs.MatchString(f.text(p.ChildByFieldName("parameters")) + " " + f.text(p.ChildByFieldName("parameter"))) {
				return
			}
			for _, q := range ownNodes(p, funcs) {
				if q.Kind() != "if_statement" || q.EndByte() > n.StartByte() {
					continue
				}
				// a return with an error stops the start as well; any other leaves the check out
				leaves := f.code(q.ChildByFieldName("consequence"))
				if !always(q.ChildByFieldName("condition")) && returnWord.MatchString(leaves) && !refuses.MatchString(leaves) && !returnsErr.MatchString(leaves) {
					return
				}
			}
			fx.closed = append(fx.closed, closedCredential{f.credentialNames(absent)})
			return
		case k == "if_statement" || k == "elif_clause":
			if !always(p.ChildByFieldName("condition")) {
				return
			}
		}
	}
	fx.closed = append(fx.closed, closedCredential{f.credentialNames(absent)})
}

// generatedCredentials records the credentials a file makes up when none is given
func (f *file) generatedCredentials(fx *facts) {
	for _, m := range generated.FindAllSubmatch(f.src, -1) {
		fx.closed = append(fx.closed, closedCredential{[]string{lastName(string(m[1]))}})
	}
}

// authOf are the authentication checks of a file, each marked optional when it lets every request
// in without a credential that the server also runs without
func (a *analysis) authOf(p, scope string) []authSite {
	fx := a.facts[p]
	out := slices.Clone(fx.auth)
	for i, s := range out {
		names := fx.unset[s.site]
		if len(names) == 0 || s.Conditional || a.neverUnset(p, scope, names) {
			continue
		}
		out[i].Conditional = true
		out[i].names = names
		out[i].Detail += "; while no credential is configured it lets every request in"
	}
	return out
}

// otherPart is a file that serves another part of the server than its MCP endpoint
var otherPart = regexp.MustCompile(`(?i)(?:^|[/._-])(?:dashboard|admin|webhooks?|metrics|web-?ui)(?:[/._-]|$)`)

// guardsOf leaves out the login of another part of the server, such as its dashboard, when a check
// elsewhere is known to let requests in: that login does not stand in front of the MCP endpoint
func guardsOf(endpoint string, sites []authSite) []authSite {
	if !slices.ContainsFunc(sites, func(s authSite) bool { return s.Conditional && !otherPart.MatchString(s.File) }) {
		return sites
	}
	return slices.DeleteFunc(sites, func(s authSite) bool { return s.File != endpoint && otherPart.MatchString(s.File) })
}

// neverUnset reports whether the server of a check refuses to start without the credential, or
// generates it
func (a *analysis) neverUnset(p, scope string, names []string) bool {
	for q := range a.g.Files {
		if !inScope(q, scope) || testPath.MatchString(q) {
			continue
		}
		for _, c := range a.closedIn(q) {
			if sameCredential(names, c.names, q == p) {
				return true
			}
		}
	}
	return false
}

// closedIn are the credentials a file does not let the server run without. A settings module says
// nothing about HTTP, so it was not parsed with the server files; it is read here, once, when an
// optional check asks for it.
func (a *analysis) closedIn(p string) []closedCredential {
	if fx, ok := a.facts[p]; ok {
		return fx.closed
	}
	if c, ok := a.closed[p]; ok {
		return c
	}
	var out []closedCredential
	if src := a.source(p); behavioral.CredentialLikeName(src) && (refuses.MatchString(src) || generated.MatchString(src)) {
		if f, tree, err := a.r.parse(context.Background(), p, a.g.Files[p], []byte(src)); err == nil && f != nil {
			fx := &facts{}
			f.generatedCredentials(fx)
			walkNodes(f.root, func(n *sitter.Node) { f.closedWhenUnset(fx, n) })
			tree.Close()
			out = fx.closed
		}
	}
	if a.closed == nil {
		a.closed = map[string][]closedCredential{}
	}
	a.closed[p] = out
	return out
}

// sameCredential compares the names of a check's credential (a) with those of a credential the
// server does not run without (b). A check that only says "token" matches within its file, or a
// name that says it is the server's own (MCP_AUTH_TOKEN).
func sameCredential(a, b []string, sameFile bool) bool {
	split := func(names []string) (specific, all []string) {
		for _, n := range names {
			n = comparableName(n)
			all = append(all, n)
			if !genericNames[n] {
				specific = append(specific, n)
			}
		}
		return specific, all
	}
	sa, aa := split(a)
	sb, ab := split(b)
	if len(sa) > 0 && len(sb) > 0 {
		for _, x := range sa {
			for _, y := range sb {
				if x == y || len(x) >= 8 && strings.HasSuffix(y, x) || len(y) >= 8 && strings.HasSuffix(x, y) {
					return true
				}
			}
		}
		return false
	}
	if sameFile {
		return slices.ContainsFunc(aa, func(x string) bool { return slices.Contains(ab, x) })
	}
	return len(sa) == 0 && slices.ContainsFunc(b, inbound.MatchString)
}
