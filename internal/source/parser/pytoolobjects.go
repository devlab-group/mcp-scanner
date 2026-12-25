package parser

import (
	"bytes"
	"regexp"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/devlab-group/mcp-scanner/internal/source/graph"
)

// A Python server can keep its tools as records built by a constructor - ToolSpec(name="read",
// input_schema=..., handler=self.read_file), ToolDefinition(..., json_schema=..., handler=fn) - that
// its own tools/list returns and its tools/call dispatches by name (spec.handler(ctx, **arguments)).
// No registration call names the handler, so it was never seeded.
//
// pyToolObjectKeys are the keywords such a record puts its parts under. Beside the name and the
// handler it must carry a schema or a description: a record of a name and a function alone is as
// often a job, a route or a command as a tool. The constructor must be named for a tool; whether a
// record is the MCP server's tool, not an agent framework's (LangChain's Tool(name, func,
// description)), is decided by registration from where the file sits in the import graph.
var (
	pyToolSchemaKeys  = map[string]bool{"input_schema": true, "inputSchema": true, "parameters": true, "schema": true, "json_schema": true, "args_schema": true, "properties": true, "param_types": true, "required_params": true, "input_model": true, "arguments": true}
	pyToolHandlerKeys = map[string]bool{"handler": true, "fn": true, "func": true, "function": true, "callback": true, "run": true, "execute": true, "call": true, "invoke": true, "handle": true, "impl": true, "coroutine": true}
)

// pyToolObjects lists the calls of a Python file that build a tool record: a constructor whose name
// says tool (ToolSpec, ToolDefinition, Tool, tool_spec), with a name keyword, a handler keyword that
// names a function (an identifier, self.method, module.function), and a schema or description
// keyword. A name or description that is an identifier is kept as written, for the caller to
// resolve; a lambda handler is not kept, as Python lambdas are not symbols of the graph.
func pyToolObjects(root *sitter.Node, src []byte) []graph.ToolObject {
	var out []graph.ToolObject
	var walk func(n *sitter.Node)
	walk = func(n *sitter.Node) {
		switch n.Kind() {
		case "call":
			if t, ok := pyToolObject(n, src); ok {
				out = append(out, t)
			}
		case "class_definition":
			if t, ok := pyToolClass(n, src); ok {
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

func pyToolObject(call *sitter.Node, src []byte) (graph.ToolObject, bool) {
	fn, args := call.ChildByFieldName("function"), call.ChildByFieldName("arguments")
	if fn == nil || args == nil || args.Kind() != "argument_list" {
		return graph.ToolObject{}, false
	}
	ctor := fn.Utf8Text(src)
	if fn.Kind() == "attribute" {
		if attr := fn.ChildByFieldName("attribute"); attr != nil {
			ctor = attr.Utf8Text(src)
		}
	} else if fn.Kind() != "identifier" {
		return graph.ToolObject{}, false
	}
	if !strings.Contains(strings.ToLower(ctor), "tool") {
		return graph.ToolObject{}, false
	}
	t := graph.ToolObject{Line: int(call.StartPosition().Row) + 1, EndLine: int(call.EndPosition().Row) + 1, Ctor: ctor}
	named, schema := false, false
	for _, ch := range nonCommentChildren(args) {
		if ch.Kind() != "keyword_argument" {
			continue
		}
		k, value := ch.ChildByFieldName("name"), ch.ChildByFieldName("value")
		if k == nil || value == nil {
			continue
		}
		switch key := k.Utf8Text(src); {
		case key == "name":
			if v, ok := pyConstantString(value, src); ok {
				t.Name, t.NameLiteral, named = v, true, true
			} else if value.Kind() == "identifier" || value.Kind() == "attribute" {
				t.Name, named = value.Utf8Text(src), true
			}
		case key == "description":
			t.DescKey = true
			if v, ok := pyConstantString(value, src); ok {
				t.Desc, t.DescLiteral = v, true
			} else if value.Kind() == "identifier" || value.Kind() == "attribute" {
				t.Desc = value.Utf8Text(src)
			}
		case pyToolSchemaKeys[key]:
			schema = true
		case pyToolHandlerKeys[key]:
			if value.Kind() == "identifier" || value.Kind() == "attribute" {
				t.HandlerName = value.Utf8Text(src)
			}
		}
	}
	if !named || t.HandlerName == "" || (!schema && !t.DescKey) {
		return graph.ToolObject{}, false
	}
	return t, true
}

// pyConstantString reads a string literal, an implicit concatenation ("a" "b"), a + of literals,
// with optional parentheses
func pyConstantString(n *sitter.Node, src []byte) (string, bool) {
	switch n.Kind() {
	case "binary_operator":
		left, op, right := n.ChildByFieldName("left"), n.ChildByFieldName("operator"), n.ChildByFieldName("right")
		if left == nil || op == nil || right == nil || op.Utf8Text(src) != "+" {
			return "", false
		}
		l, ok := pyConstantString(left, src)
		if !ok {
			return "", false
		}
		r, ok := pyConstantString(right, src)
		return l + r, ok
	case "parenthesized_expression":
		if inner := nonCommentChildren(n); len(inner) == 1 {
			return pyConstantString(inner[0], src)
		}
		return "", false
	}
	return LiteralValue(n, src)
}

var dottedModule = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$`)

// pyDynamicImports lists the string literals of a Python file that spell a dotted module name
// (pkg.tools.notes), when the file loads modules by name: it calls import_module or __import__. A
// server that keeps its tool modules in a tuple of names and imports each with importlib reaches
// them without an import statement.
func pyDynamicImports(root *sitter.Node, src []byte) []string {
	if !bytes.Contains(src, []byte("import_module(")) && !bytes.Contains(src, []byte("__import__(")) {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	var walk func(n *sitter.Node)
	walk = func(n *sitter.Node) {
		if n.Kind() == "string" {
			if v, ok := LiteralValue(n, src); ok && dottedModule.MatchString(v) && !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
			return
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

// pyClassHandlerMethods are the methods a Python tool class is called through
var pyClassHandlerMethods = map[string]bool{"run": true, "execute": true, "handler": true, "handle": true, "call": true, "invoke": true, "__call__": true}

// pyToolClass reads a class declared as a tool - class NoteAddTool(ToolBase): name = "note_add";
// input_schema = {...}; async def execute(self, arguments): ... - whose instances a server lists
// and dispatches by name: a name class attribute that is a non-empty string or a name, a schema
// attribute and a method a dispatcher calls. Ctor is the first base class, for registration to
// tell an agent framework's tool class (smolagents, LangChain) from the server's own.
func pyToolClass(cls *sitter.Node, src []byte) (graph.ToolObject, bool) {
	body := cls.ChildByFieldName("body")
	if body == nil {
		return graph.ToolObject{}, false
	}
	t := graph.ToolObject{Line: int(cls.StartPosition().Row) + 1, EndLine: int(cls.EndPosition().Row) + 1}
	if sup := cls.ChildByFieldName("superclasses"); sup != nil {
		for _, b := range nonCommentChildren(sup) {
			switch b.Kind() {
			case "identifier":
				t.Ctor = b.Utf8Text(src)
			case "attribute":
				if a := b.ChildByFieldName("attribute"); a != nil {
					t.Ctor = a.Utf8Text(src)
				}
			}
			if t.Ctor != "" {
				break
			}
		}
	}
	named, schema := false, false
	for _, st := range nonCommentChildren(body) {
		fn := st
		if st.Kind() == "decorated_definition" {
			fn = st.ChildByFieldName("definition")
		}
		if fn != nil && fn.Kind() == "function_definition" {
			if k := fn.ChildByFieldName("name"); k != nil && pyClassHandlerMethods[k.Utf8Text(src)] {
				t.HandlerLine = int(fn.StartPosition().Row) + 1
			}
			continue
		}
		if st.Kind() != "expression_statement" || st.NamedChildCount() != 1 || st.NamedChild(0).Kind() != "assignment" {
			continue
		}
		asg := st.NamedChild(0)
		left, value := asg.ChildByFieldName("left"), asg.ChildByFieldName("right")
		if left == nil || value == nil || left.Kind() != "identifier" {
			continue
		}
		switch key := left.Utf8Text(src); {
		case key == "name":
			if v, ok := pyConstantString(value, src); ok && v != "" {
				t.Name, t.NameLiteral, named = v, true, true
			} else if value.Kind() == "identifier" || value.Kind() == "attribute" {
				t.Name, named = value.Utf8Text(src), true
			}
		case key == "description":
			t.DescKey = true
			if v, ok := pyConstantString(value, src); ok {
				t.Desc, t.DescLiteral = v, true
			} else if value.Kind() == "identifier" || value.Kind() == "attribute" {
				t.Desc = value.Utf8Text(src)
			}
		case pyToolSchemaKeys[key]:
			schema = true
		}
	}
	if !named || !schema || t.HandlerLine == 0 {
		return graph.ToolObject{}, false
	}
	return t, true
}
