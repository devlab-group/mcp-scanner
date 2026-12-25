package taint

import "testing"

func TestMentionsTaintedVarEmptyName(t *testing.T) {
	for _, text := range []string{"", "a.b(c)", "result"} {
		if mentionsTaintedVar(text, "") {
			t.Errorf("empty name matched %q", text)
		}
	}
	if !mentionsTaintedVar("f(path)", "path") || mentionsTaintedVar("os.path", "path") {
		t.Error("plain names must match as whole words, not as attributes")
	}
}
