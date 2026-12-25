package parser

import (
	"strconv"
	"strings"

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
		switch n.Kind() {
		case "object":
			if t, ok := toolObject(n, src); ok {
				out = append(out, t)
			}
		case "class_declaration", "class", "abstract_class_declaration":
			if t, ok := jsToolClass(n, src); ok {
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

// jsToolClass reads a class declared as a tool - class DropTableTool { name = "drop_table";
// description = "..."; inputSchema = {...}; async run(params) {...} } - whose instances a server
// lists and dispatches by name (tools.find(t => t.name === name).run(args)): a name field, a schema
// field and a method under a handler key. The handler is the method.
func jsToolClass(cls *sitter.Node, src []byte) (graph.ToolObject, bool) {
	body := cls.ChildByFieldName("body")
	if body == nil {
		return graph.ToolObject{}, false
	}
	t := graph.ToolObject{Line: int(cls.StartPosition().Row) + 1, EndLine: int(cls.EndPosition().Row) + 1}
	named, schema := false, false
	for _, ch := range nonCommentChildren(body) {
		var keyNode, value *sitter.Node
		switch ch.Kind() {
		case "public_field_definition":
			keyNode, value = ch.ChildByFieldName("name"), ch.ChildByFieldName("value")
		case "field_definition":
			keyNode, value = ch.ChildByFieldName("property"), ch.ChildByFieldName("value")
		case "method_definition":
			if k := ch.ChildByFieldName("name"); k != nil && toolHandlerKeys[k.Utf8Text(src)] {
				t.HandlerLine = int(ch.StartPosition().Row) + 1
			}
			continue
		default:
			continue
		}
		if keyNode == nil || value == nil {
			continue
		}
		for value.Kind() == "as_expression" || value.Kind() == "satisfies_expression" || value.Kind() == "parenthesized_expression" {
			inner := value.NamedChild(0)
			if inner == nil {
				break
			}
			value = inner
		}
		switch key := keyNode.Utf8Text(src); {
		case key == "name":
			if v, ok := LiteralValue(value, src); ok && v != "" {
				t.Name, t.NameLiteral, named = v, true, true
			} else if value.Kind() == "identifier" || value.Kind() == "member_expression" {
				t.Name, named = value.Utf8Text(src), true
			}
		case key == "description":
			t.DescKey = true
			if v, ok := javaConstantString(value, src); ok {
				t.Desc, t.DescLiteral = v, true
			} else if value.Kind() == "identifier" || value.Kind() == "member_expression" {
				t.Desc = value.Utf8Text(src)
			}
		case toolSchemaKeys[key]:
			schema = true
		}
	}
	if !named || !schema || t.HandlerLine == 0 {
		return graph.ToolObject{}, false
	}
	return t, true
}

// jsObjectMembers lists, for each top-level const object of a JavaScript/TypeScript file that
// jsModuleConstants kept (one binding, never reassigned), the functions its keys hold:
// { handler: getFigmaData } is "getFigmaData", { extract: async (x) => ... } and
// { async run(x) { ... } } are "@<line>" of the inline function, { handler } is "handler". A call
// tool.handler(params) can then be resolved to the function the key names.
func jsObjectMembers(root *sitter.Node, src []byte, objConsts map[string]string) map[string]map[string]string {
	if len(objConsts) == 0 {
		return nil
	}
	out := map[string]map[string]string{}
	for _, stmt := range nonCommentChildren(root) {
		decl := stmt
		if decl.Kind() == "export_statement" {
			if decl = decl.ChildByFieldName("declaration"); decl == nil {
				continue
			}
		}
		if decl.Kind() != "lexical_declaration" {
			continue
		}
		for _, d := range nonCommentChildren(decl) {
			name, value := d.ChildByFieldName("name"), d.ChildByFieldName("value")
			if d.Kind() != "variable_declarator" || name == nil || value == nil || name.Kind() != "identifier" {
				continue
			}
			if _, ok := objConsts[name.Utf8Text(src)]; !ok {
				continue
			}
			for value.Kind() == "as_expression" || value.Kind() == "satisfies_expression" || value.Kind() == "parenthesized_expression" {
				inner := value.NamedChild(0)
				if inner == nil {
					break
				}
				value = inner
			}
			if value.Kind() != "object" {
				continue
			}
			members := map[string]string{}
			for _, ch := range nonCommentChildren(value) {
				switch ch.Kind() {
				case "pair":
					k, v := ch.ChildByFieldName("key"), ch.ChildByFieldName("value")
					if k == nil || v == nil || k.Kind() != "property_identifier" {
						continue
					}
					switch v.Kind() {
					case "identifier":
						members[k.Utf8Text(src)] = v.Utf8Text(src)
					case "arrow_function", "function_expression", "function":
						members[k.Utf8Text(src)] = "@" + strconv.Itoa(int(v.StartPosition().Row)+1)
					}
				case "method_definition":
					if k := ch.ChildByFieldName("name"); k != nil && k.Kind() == "property_identifier" {
						members[k.Utf8Text(src)] = "@" + strconv.Itoa(int(ch.StartPosition().Row)+1)
					}
				case "shorthand_property_identifier":
					members[ch.Utf8Text(src)] = ch.Utf8Text(src)
				}
			}
			if len(members) > 0 {
				out[name.Utf8Text(src)] = members
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// jsReExports lists a JavaScript/TypeScript file's re-exports from relative paths -
// export { getFigmaDataTool } from "./get-figma-data-tool.js", export { a as b } from "./x.js" -
// as exported name -> "path#name in that file": a barrel file (tools/index.ts) that a server
// imports its tool objects through
func jsReExports(root *sitter.Node, src []byte) map[string]string {
	out := map[string]string{}
	for _, stmt := range nonCommentChildren(root) {
		if stmt.Kind() != "export_statement" {
			continue
		}
		srcNode := stmt.ChildByFieldName("source")
		if srcNode == nil {
			continue
		}
		modPath, ok := UnquoteString(srcNode.Utf8Text(src))
		if !ok || !(strings.HasPrefix(modPath, "./") || strings.HasPrefix(modPath, "../")) {
			continue
		}
		for _, ch := range nonCommentChildren(stmt) {
			if ch.Kind() != "export_clause" {
				continue
			}
			for _, spec := range nonCommentChildren(ch) {
				if spec.Kind() != "export_specifier" {
					continue
				}
				name, alias := spec.ChildByFieldName("name"), spec.ChildByFieldName("alias")
				if name == nil {
					continue
				}
				exported := name.Utf8Text(src)
				if alias != nil {
					exported = alias.Utf8Text(src)
				}
				out[exported] = modPath + "#" + name.Utf8Text(src)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
