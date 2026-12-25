package parser

import (
	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/devlab-group/mcp-scanner/internal/source/graph"
)

// maxDescriptorText bounds the call text kept per descriptor; a longer call is left out
const maxDescriptorText = 8192

// goToolDescriptors lists the assignments of mcp-go's NewTool or NewToolWithRawSchema call to a
// single name: tool := mcp.NewTool(...), tool = mcp.NewTool(...) and var tool = mcp.NewTool(...),
// the last also at package level. Several names or several values on one line are left out.
func goToolDescriptors(root *sitter.Node, src []byte) []graph.LocalCall {
	var out []graph.LocalCall
	single := func(n *sitter.Node) *sitter.Node {
		if n != nil && n.Kind() == "expression_list" {
			if n.NamedChildCount() != 1 {
				return nil
			}
			return n.NamedChild(0)
		}
		return n
	}
	var walk func(n *sitter.Node, pkg bool)
	walk = func(n *sitter.Node, pkg bool) {
		var left, right *sitter.Node
		switch n.Kind() {
		case "short_var_declaration":
			left, right = single(n.ChildByFieldName("left")), single(n.ChildByFieldName("right"))
		case "assignment_statement":
			if op := n.ChildByFieldName("operator"); op == nil || op.Utf8Text(src) == "=" {
				left, right = single(n.ChildByFieldName("left")), single(n.ChildByFieldName("right"))
			}
		case "var_spec":
			if len(n.ChildrenByFieldName("name", n.Walk())) == 1 {
				left, right = n.ChildByFieldName("name"), single(n.ChildByFieldName("value"))
			}
		}
		if left != nil && right != nil && left.Kind() == "identifier" && right.Kind() == "call_expression" {
			if fn := right.ChildByFieldName("function"); fn != nil {
				switch LastSegment(fn.Utf8Text(src)) {
				case "NewTool", "NewToolWithRawSchema":
					if text := right.Utf8Text(src); len(text) <= maxDescriptorText {
						out = append(out, graph.LocalCall{Name: left.Utf8Text(src), Line: int(n.StartPosition().Row) + 1, Text: text, Package: pkg && n.Kind() == "var_spec"})
					}
				}
			}
		}
		for i := range n.NamedChildCount() {
			if ch := n.NamedChild(i); ch != nil {
				// a declaration is package level while no function or method body encloses it
				walk(ch, pkg && n.Kind() != "function_declaration" && n.Kind() != "method_declaration" && n.Kind() != "func_literal")
			}
		}
	}
	walk(root, true)
	return out
}
