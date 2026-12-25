package parser

import (
	"slices"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/devlab-group/mcp-scanner/internal/source/language"
)

// returnInfo reads where def's first `return <value>` value starts and, when that value is a
// bare name, the one expression def's own body binds the name to: `const fn = build(ctx);
// return fn` gives "build(ctx)". A name bound more than once, or not at all in def's own body
// (a parameter, a nested function of that name), has no binding. It is how a function that
// returns a function made elsewhere is followed without a type checker.
func returnInfo(id language.ID, def *sitter.Node, src []byte) (line int, binding string) {
	val := returnValueNode(id, def, src)
	if val == nil {
		return 0, ""
	}
	line = int(val.StartPosition().Row) + 1
	if val.Kind() != "identifier" {
		return line, ""
	}
	body := def.ChildByFieldName("body")
	if body == nil {
		return line, ""
	}
	name := nodeText(val, src)
	var found []string
	walkOwnBody(body, func(n *sitter.Node) {
		if lhs, rhs, ok := bindingOf(id, n); ok && lhs != nil && rhs != nil && nodeText(lhs, src) == name {
			found = append(found, strings.Clone(nodeText(rhs, src)))
		}
	})
	if len(found) != 1 {
		return line, ""
	}
	return line, found[0]
}

// bindingOf returns the name and value of a single-name binding node of id's grammar
func bindingOf(id language.ID, n *sitter.Node) (lhs, rhs *sitter.Node, ok bool) {
	switch id {
	case language.JavaScript, language.TypeScript:
		switch n.Kind() {
		case "variable_declarator":
			return n.ChildByFieldName("name"), n.ChildByFieldName("value"), true
		case "assignment_expression", "augmented_assignment_expression":
			return n.ChildByFieldName("left"), n.ChildByFieldName("right"), true
		}
	case language.Python:
		switch n.Kind() {
		case "assignment", "augmented_assignment":
			return n.ChildByFieldName("left"), n.ChildByFieldName("right"), true
		}
	case language.Go:
		switch n.Kind() {
		case "short_var_declaration", "assignment_statement", "var_spec":
			left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
			if n.Kind() == "var_spec" {
				left, right = n.ChildByFieldName("name"), n.ChildByFieldName("value")
			}
			return single(left), single(right), true
		}
	}
	return nil, nil, false
}

// single is the one element of a Go expression_list, or the node itself when it is not a list
func single(n *sitter.Node) *sitter.Node {
	if n == nil {
		return nil
	}
	if n.Kind() == "expression_list" {
		if n.NamedChildCount() != 1 {
			return nil
		}
		return n.NamedChild(0)
	}
	return n
}

// walkOwnBody visits every node of a function body except those inside a nested function
func walkOwnBody(n *sitter.Node, visit func(*sitter.Node)) {
	for i := uint(0); i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		if ch == nil {
			continue
		}
		visit(ch)
		if slices.Contains(functionLikeKinds, ch.Kind()) {
			continue
		}
		walkOwnBody(ch, visit)
	}
}
