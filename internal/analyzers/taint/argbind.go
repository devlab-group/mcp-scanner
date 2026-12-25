package taint

import (
	"regexp"
	"slices"
	"strings"

	"github.com/devlab-group/mcp-scanner/internal/source/graph"
	"github.com/devlab-group/mcp-scanner/internal/source/language"
	"github.com/devlab-group/mcp-scanner/internal/source/parser"
	"github.com/devlab-group/mcp-scanner/pkg/model"
)

// An argument binds a parameter by its position, except where the language says otherwise:
// Python's keyword argument binds the parameter of that name, wherever it is written, and a
// JavaScript/TypeScript parameter that destructures an object binds each of its names from the
// field of that key - convert({ url: args.url, root }) into function convert({ url, root = ... })
// taints url only. An argument that is tainted as a whole (a tainted object, a ...spread of one)
// taints every name the pattern binds.

// paramPattern is what one destructured parameter binds: names by the key they come from, the
// name a ...rest collects the other keys into, and every name it binds
type paramPattern struct {
	byKey map[string][]string
	rest  string
	all   []string
}

// paramPatterns are the destructuring patterns of sym's parameters, by position; nil where a
// parameter is a plain name, or the definition is not JavaScript/TypeScript
func (c *ctx) paramPatterns(sym *graph.Symbol) []*paramPattern {
	f := c.g.Files[sym.File]
	if f == nil || (f.Language != string(language.TypeScript) && f.Language != string(language.JavaScript)) {
		return nil
	}
	pf, node := c.defNodeFor(sym)
	if pf == nil || node == nil {
		return nil
	}
	list := parser.ParamList(node)
	if list == nil {
		return nil
	}
	var out []*paramPattern
	any := false
	for i := range list.NamedChildCount() {
		p := list.NamedChild(i)
		if p == nil || strings.Contains(p.Kind(), "comment") {
			continue
		}
		pattern := parser.DestructuringPattern(p)
		if pattern == nil {
			out = append(out, nil)
			continue
		}
		pp := &paramPattern{byKey: map[string][]string{}, all: parser.ParamBindings(pf.adapter.ID, pattern, pf.src)}
		if pattern.Kind() == "object_pattern" {
			for j := range pattern.NamedChildCount() {
				ch := pattern.NamedChild(j)
				if ch == nil {
					continue
				}
				switch ch.Kind() {
				case "shorthand_property_identifier_pattern":
					k := ch.Utf8Text(pf.src)
					pp.byKey[k] = append(pp.byKey[k], k)
				case "object_assignment_pattern":
					if l := ch.ChildByFieldName("left"); l != nil {
						k := l.Utf8Text(pf.src)
						pp.byKey[k] = append(pp.byKey[k], parser.ParamBindings(pf.adapter.ID, l, pf.src)...)
					}
				case "pair_pattern":
					if k, v := ch.ChildByFieldName("key"), ch.ChildByFieldName("value"); k != nil && v != nil {
						key := strings.Trim(k.Utf8Text(pf.src), "\"'`")
						pp.byKey[key] = append(pp.byKey[key], parser.ParamBindings(pf.adapter.ID, v, pf.src)...)
					}
				case "rest_pattern":
					if names := parser.ParamBindings(pf.adapter.ID, ch, pf.src); len(names) == 1 {
						pp.rest = names[0]
					}
				}
			}
		}
		out = append(out, pp)
		any = true
	}
	if !any {
		return nil
	}
	return out
}

var objectKeyText = regexp.MustCompile(`^\s*(?:["'` + "`" + `]([^"'` + "`" + `]+)["'` + "`" + `]|([A-Za-z_$][\w$]*))\s*:\s*`)

// objectLiteralParts splits an object literal's text into its fields: key -> value text (a
// shorthand field is its own value), and the texts it spreads. ok is false for anything that is
// not one plain object literal, or has a field this cannot read (a computed key, a method).
func objectLiteralParts(text string) (fields map[string]string, spreads []string, ok bool) {
	t := strings.TrimSpace(text)
	if !strings.HasPrefix(t, "{") || !strings.HasSuffix(t, "}") {
		return nil, nil, false
	}
	fields = map[string]string{}
	for _, part := range parser.SplitTopLevel(t[1 : len(t)-1]) {
		part = strings.TrimSpace(part)
		switch {
		case part == "":
		case strings.HasPrefix(part, "..."):
			spreads = append(spreads, strings.TrimSpace(part[3:]))
		case identPattern.MatchString(part):
			fields[part] = part
		default:
			m := objectKeyText.FindStringSubmatch(part)
			if m == nil {
				return nil, nil, false
			}
			fields[m[1]+m[2]] = strings.TrimSpace(part[len(m[0]):])
		}
	}
	return fields, spreads, true
}

var identPattern = regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)

// kwargsIndex is the position in sym.Params of a Python function's **kwargs parameter, -1 when
// it has none
func (c *ctx) kwargsIndex(sym *graph.Symbol) int {
	pf, node := c.defNodeFor(sym)
	if pf == nil || node == nil {
		return -1
	}
	list := parser.ParamList(node)
	if list == nil {
		return -1
	}
	for i := range list.NamedChildCount() {
		p := list.NamedChild(i)
		if p == nil || p.Kind() != "dictionary_splat_pattern" {
			continue
		}
		if names := parser.ParamBindings(pf.adapter.ID, p, pf.src); len(names) == 1 {
			return slices.Index(sym.Params, names[0])
		}
	}
	return -1
}

// boundParams is, for each argument, the position in sym.Params of the parameter it binds, -1
// for none: by position, except a Python keyword, which binds the parameter of its name, and
// one no parameter is named for, which **kwargs collects. A keyword neither settles (no such
// parameter, no **kwargs: the definition read may not be the one called) keeps its position.
func (c *ctx) boundParams(sym *graph.Symbol, args []graph.Arg) []int {
	f := c.g.Files[sym.File]
	python := f != nil && f.Language == string(language.Python)
	out := make([]int, len(args))
	pos, kw := 0, -2
	for i, a := range args {
		idx := pos
		if python && a.Keyword != "" {
			if idx = slices.Index(sym.Params, a.Keyword); idx < 0 {
				if kw == -2 {
					kw = c.kwargsIndex(sym)
				}
				if idx = kw; idx < 0 {
					idx = i
				}
			}
		} else {
			pos++
		}
		if idx >= len(sym.Params) {
			idx = -1
		}
		out[i] = idx
	}
	return out
}

// seedFromArgsBound is seedFromArgs with each argument bound as its language binds it: Python
// keywords by name, a destructuring JavaScript/TypeScript parameter field by field
func (c *ctx) seedFromArgsBound(sym *graph.Symbol, args []graph.Arg, tainted map[string]taintInfo, step model.FlowStep, mult float64) map[string]taintInfo {
	if sym == nil {
		return nil
	}
	bound := c.boundParams(sym, args)
	patterns := c.paramPatterns(sym)
	seed := map[string]taintInfo{}
	set := func(name string, info taintInfo, text string) {
		info = info.extend(step, mult)
		if compositionText.MatchString(strings.TrimSpace(text)) {
			// _ci_read(GITHUB_DIR / filename): the composition happens in the call itself
			info = info.extend(model.FlowStep{
				Kind: "transform", Symbol: titleCallee(text), File: step.File, Line: step.Line, Detail: compositionDetail, Resolved: true,
			}, 1)
		}
		seed[name] = info
	}
	for i, a := range args {
		idx := bound[i]
		if idx < 0 {
			continue
		}
		var pp *paramPattern
		if idx < len(patterns) {
			pp = patterns[idx]
		}
		if pp != nil {
			if fields, spreads, ok := objectLiteralParts(a.Text); ok && len(pp.byKey) > 0 {
				// { url: args.url, root }: each field binds the names its key does
				for k, v := range fields {
					info, tainted := mentionsAny(v, tainted, "")
					if !tainted {
						continue
					}
					names, named := pp.byKey[k]
					if !named && pp.rest != "" {
						names = []string{pp.rest}
					}
					for _, n := range names {
						set(n, info, v)
					}
				}
				for _, sp := range spreads {
					if info, ok := mentionsAny(sp, tainted, ""); ok {
						for _, n := range pp.all {
							set(n, info, sp)
						}
					}
				}
				continue
			}
		}
		info, ok := mentionsAny(a.Text, tainted, "")
		if !ok {
			continue
		}
		if pp != nil {
			// a tainted object as a whole: every name the pattern binds
			for _, n := range pp.all {
				set(n, info, a.Text)
			}
			continue
		}
		set(sym.Params[idx], info, a.Text)
	}
	return seed
}
