package taint

import (
	"regexp"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/devlab-group/mcp-scanner/internal/source/language"
	"github.com/devlab-group/mcp-scanner/internal/source/parser"
)

// Local program constants: const git = "git" in a JavaScript or TypeScript function (a binding
// that cannot change), git := "git" in Go, git = "git" in Python - a name the function binds to one
// string literal before the call, and to nothing else.
var (
	jsConstLiteral = regexp.MustCompile(`\bconst[ \t]+([A-Za-z_$][\w$]*)[ \t]*(?::[ \t]*string[ \t]*)?=[ \t]*(?:"([^"\\\n]*)"|'([^'\\\n]*)')[ \t]*;?[ \t]*(?:\n|$)`)
	goShortLiteral = regexp.MustCompile(`(?m)^[ \t]*([A-Za-z_]\w*)[ \t]*:=[ \t]*"([^"\\\n]*)"[ \t]*$`)
	pyLiteral      = regexp.MustCompile(`(?m)^[ \t]*([A-Za-z_]\w*)[ \t]*=[ \t]*(?:"([^"\\\n]*)"|'([^'\\\n]*)')[ \t]*$`)
)

// localProgramConstants maps each name the function around call binds to exactly one string
// literal before the call - a literal that reads as a program (no spaces) - to that literal.
// JavaScript and TypeScript take only const; Go and Python names must have no other assignment
// anywhere in the function (augmented, tuple, walrus, loop or with target, global) and must not be
// a parameter.
func localProgramConstants(pf *parsedFile, call *sitter.Node) map[string]string {
	fn := enclosingFunctionNode(call)
	if fn == nil || call.StartByte() <= fn.StartByte() {
		return nil
	}
	before := string(pf.src[fn.StartByte():call.StartByte()])
	whole := fn.Utf8Text(pf.src)
	params := ""
	if p := fn.ChildByFieldName("parameters"); p != nil {
		params = p.Utf8Text(pf.src)
	} else if p := fn.ChildByFieldName("parameter"); p != nil {
		params = p.Utf8Text(pf.src)
	}
	out := map[string]string{}
	add := func(name, value string) {
		if value == "" || strings.ContainsAny(value, " \t") || mentionsIdent(params, name) {
			return
		}
		if prev, ok := out[name]; ok && prev != value {
			out[name] = "\x00" // two literals: not one program
			return
		}
		out[name] = value
	}
	switch pf.adapter.ID {
	case language.JavaScript, language.TypeScript:
		for _, m := range jsConstLiteral.FindAllStringSubmatch(before, -1) {
			if declarations(whole, m[1]) == 1 {
				add(m[1], m[2]+m[3])
			}
		}
	case language.Go:
		for _, m := range goShortLiteral.FindAllStringSubmatch(before, -1) {
			if assignments(whole, m[1], language.Go) == 1 {
				add(m[1], m[2])
			}
		}
	case language.Python:
		for _, m := range pyLiteral.FindAllStringSubmatch(before, -1) {
			if assignments(whole, m[1], language.Python) == 1 && !pyRebinds(whole, m[1]) {
				add(m[1], m[2]+m[3])
			}
		}
	}
	for k, v := range out {
		if v == "\x00" {
			delete(out, k)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// declarations counts the const/let/var declarations of name in a JavaScript function's text
func declarations(text, name string) int {
	re := regexp.MustCompile(`\b(?:const|let|var)[ \t]+` + regexp.QuoteMeta(name) + `\b`)
	return len(re.FindAllStringIndex(text, -1))
}

// assignments counts the assignments of name in a function's text: plain, augmented, Go's := and
// a tuple target (a, name = ... with at least one comma); a comparison (==) or an arrow (=>) is
// not one
func assignments(text, name string, id language.ID) int {
	q := regexp.QuoteMeta(name)
	re := regexp.MustCompile(`(?:^|[^\w.$])` + q + `[ \t]*(?::|[-+*/%|&^]|//|\*\*|>>|<<)?=(?:[^=>]|$)`)
	n := len(re.FindAllStringIndex(text, -1))
	// a, name = ... or name, b = ... at the start of a statement; a call's keyword argument after
	// the name (run([name, x], check=True)) is not one
	tuple := regexp.MustCompile(`(?m)^[ \t]*\(?(?:(?:[\w.*]+[ \t]*,[ \t]*)+` + q + `(?:[ \t]*,[ \t]*[\w.*]+)*|` + q + `(?:[ \t]*,[ \t]*[\w.*]+)+)[ \t]*\)?[ \t]*=(?:[^=]|$)`)
	n += len(tuple.FindAllStringIndex(text, -1))
	return n
}

// pyRebinds reports whether a Python function rebinds name other than by assignment: a for or
// comprehension target, a with ... as name, an except ... as name, global/nonlocal, or :=
func pyRebinds(text, name string) bool {
	q := regexp.QuoteMeta(name)
	for _, p := range []string{
		`\bfor\b[^\n:]*\b` + q + `\b[^\n:]*\bin\b`,
		`\bas[ \t]+` + q + `\b`,
		`\b(?:global|nonlocal)\b[^\n]*\b` + q + `\b`,
		`\b` + q + `[ \t]*:=`,
	} {
		if regexp.MustCompile(p).MatchString(text) {
			return true
		}
	}
	return false
}

// contentKeepingDetail explains a built-in string or array method on the path
const contentKeepingDetail = "a built-in string or array method that keeps the value's content (trims, splits, changes case or converts to text)"

var (
	jsKeepers = map[string]bool{
		"trim": true, "trimStart": true, "trimEnd": true, "trimLeft": true, "trimRight": true,
		"toLowerCase": true, "toUpperCase": true, "toLocaleLowerCase": true, "toLocaleUpperCase": true,
		"split": true, "slice": true, "substring": true, "concat": true, "toString": true,
	}
	pyKeepers = map[string]bool{
		"strip": true, "lstrip": true, "rstrip": true, "lower": true, "upper": true, "casefold": true,
		"split": true, "rsplit": true, "splitlines": true,
	}
	goKeepers = map[string]bool{
		"strings.TrimSpace": true, "strings.ToLower": true, "strings.ToUpper": true,
		"strings.Split": true, "strings.SplitN": true, "strings.Fields": true,
	}
)

// keepsContent reports whether a call not resolved to the project is a built-in string or array
// method whose result holds the same text as its receiver or argument: x.trim(), x.split(" "),
// x.toLowerCase(), String(x) in JavaScript; x.strip(), x.lower(), str(x) in Python;
// strings.TrimSpace(x) in Go; and content decoders (decodesContent) in Python and JavaScript.
// replace, match, a numeric parse and encoders are not among them.
func keepsContent(id language.ID, calleeText string) bool {
	text := strings.Join(strings.Fields(calleeText), "")
	if (id == language.Python || id == language.JavaScript || id == language.TypeScript) && decodesContent(text) {
		return true
	}
	dotted := strings.Contains(text, ".")
	last := parser.LastSegment(text)
	switch id {
	case language.JavaScript, language.TypeScript:
		return text == "String" || dotted && jsKeepers[last]
	case language.Python:
		return text == "str" || dotted && pyKeepers[last]
	case language.Go:
		return goKeepers[text]
	}
	return false
}
