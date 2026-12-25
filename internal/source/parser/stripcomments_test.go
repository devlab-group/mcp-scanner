package parser

import "testing"

// Comments go, literals that only look like comments stay: a URL in a string, a template, a
// regular expression with escaped slashes or a slash in a class, and division.
func TestStripJSComments(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"no comment", `a: z.string(), b: z.number()`, `a: z.string(), b: z.number()`},
		{"line comment with comma and quotes", "a: z.string(),  // e.g. \"x\", \"y\"\n b: z.number()", "a: z.string(),   \n b: z.number()"},
		{"apostrophe in a comment", "a: z.string(), // don't\n b: z.number()", "a: z.string(),  \n b: z.number()"},
		{"block comment", "a /* x, y */ b", "a   b"},
		{"URL in a string", `d: z.string().describe("see https://x.org/a"), // note`, `d: z.string().describe("see https://x.org/a"),  `},
		{"URL in a template", "u = `http://${h}/x` // go", "u = `http://${h}/x`  "},
		{"escaped slashes in a regex", `p: z.string().regex(/^a\/\/b$/), // c`, `p: z.string().regex(/^a\/\/b$/),  `},
		{"slash in a class", `p: z.string().regex(/^[a-z/]+$/i) /* c */`, `p: z.string().regex(/^[a-z/]+$/i)  `},
		{"division", "x = a / b // half", "x = a / b  "},
		{"unclosed block comment", "a /* rest", "a  "},
		{"comment at the end without newline", "a // end", "a  "},
		{"escaped quote in a string", `s = "a \" // b" // c`, `s = "a \" // b"  `},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := StripJSComments(c.in); got != c.want {
				t.Fatalf("\n in: %q\nwant: %q\n got: %q", c.in, c.want, got)
			}
		})
	}
}
