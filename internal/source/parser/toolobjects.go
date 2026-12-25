package parser

import (
	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/devlab-group/mcp-scanner/internal/source/graph"
)

// The keys a tool object puts its parts under. A schema key is required: { name, description,
// execute } is as often a chat bot's slash command or a job as a tool, and { command, describe,
// handler } is a CLI command; a tool object declares what arguments it takes.
var (
	toolSchemaKeys  = map[string]bool{"inputSchema": true, "input_schema": true, "parameters": true, "schema": true, "argsSchema": true, "paramsSchema": true}
	toolHandlerKeys = map[string]bool{"handler": true, "execute": true, "run": true, "call": true, "callback": true, "fn": true, "func": true, "invoke": true, "handle": true}
)

// jsToolObjects lists the object literals of a JavaScript/TypeScript file that read as an MCP tool:
// a name, a schema key and a function, or the name of one, under a handler key. A name or a
// description that is an identifier is kept as written, for the caller to resolve.
func jsToolObjects(root *sitter.Node, src []byte) []graph.ToolObject {
	var out []graph.ToolObject
	var walk func(n *sitter.Node)
	walk = func(n *sitter.Node) {
		if n.Kind() == "object" {
			if t, ok := toolObject(n, src); ok {
				out = append(out, t)
			}
		}
		for i := range n.NamedChildCount() {
			if ch := n.NamedChild(i); ch != nil {
				walk(ch)
			}
		}
	}
	walk(root)
	return out
}

func toolObject(obj *sitter.Node, src []byte) (graph.ToolObject, bool) {
	t := graph.ToolObject{Line: int(obj.StartPosition().Row) + 1, EndLine: int(obj.EndPosition().Row) + 1}
	schema, named := false, false
	keyOf := func(k *sitter.Node) string {
		if k == nil {
			return ""
		}
		if k.Kind() == "property_identifier" {
			return k.Utf8Text(src)
		}
		if v, ok := LiteralValue(k, src); ok {
			return v
		}
		return ""
	}
	for _, ch := range nonCommentChildren(obj) {
		switch ch.Kind() {
		case "pair":
			key, value := keyOf(ch.ChildByFieldName("key")), ch.ChildByFieldName("value")
			if value == nil {
				continue
			}
			for value.Kind() == "as_expression" || value.Kind() == "satisfies_expression" || value.Kind() == "parenthesized_expression" {
				inner := value.NamedChild(0)
				if inner == nil {
					break
				}
				value = inner
			}
			switch {
			case key == "name":
				if v, ok := LiteralValue(value, src); ok {
					t.Name, t.NameLiteral, named = v, true, true
				} else if value.Kind() == "identifier" || value.Kind() == "member_expression" {
					t.Name, named = value.Utf8Text(src), true
				}
			case key == "description":
				t.DescKey = true
				// "a" + "b": the joined literals are the description the client lists; a value
				// read neither as one nor as a name (a template with a substitution, a call) is a
				// description the scanner does not know, never an empty one
				if v, ok := javaConstantString(value, src); ok {
					t.Desc, t.DescLiteral = v, true
				} else if value.Kind() == "identifier" || value.Kind() == "member_expression" {
					t.Desc = value.Utf8Text(src)
				}
			case toolSchemaKeys[key]:
				schema = true
			case toolHandlerKeys[key]:
				switch value.Kind() {
				case "arrow_function", "function_expression", "function":
					t.HandlerLine = int(value.StartPosition().Row) + 1
				case "identifier", "member_expression":
					t.HandlerName = value.Utf8Text(src)
				}
			}
		case "shorthand_property_identifier":
			// { name, inputSchema, handler }: the value is the variable of that name
			switch key := ch.Utf8Text(src); {
			case key == "name":
				t.Name, named = key, true
			case key == "description":
				t.Desc, t.DescKey = key, true
			case toolSchemaKeys[key]:
				schema = true
			case toolHandlerKeys[key]:
				t.HandlerName = key
			}
		case "method_definition":
			// { name: "x", inputSchema: ..., async execute(args) { ... } }
			if toolHandlerKeys[keyOf(ch.ChildByFieldName("name"))] {
				t.HandlerLine = int(ch.StartPosition().Row) + 1
			}
		}
	}
	if !named || !schema || (t.HandlerLine == 0 && t.HandlerName == "") {
		return graph.ToolObject{}, false
	}
	return t, true
}
