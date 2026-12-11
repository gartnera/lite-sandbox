package shellword

import (
	"slices"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

func TestCommandQuoting(t *testing.T) {
	for _, tc := range []struct {
		command  string
		exe      string
		configOK bool
	}{
		{`'a b'"c" hook`, "a bc", true},
		{`"a*b" hook`, "a*b", true},
		{`"a\$b" hook`, "a$b", false},
		{`"a\qb" hook`, `a\qb`, false},
		{`a*b hook`, "a*b", false},
		{`{} hook`, "{}", false},
		{`a hook "$arg"`, "a", false},
		{`a hook > out`, "a", false},
		{`a\ b hook`, "", false},
		{`"$exe" hook`, "", false},
		{`a hook; b hook`, "", false},
		{`A=b a hook`, "", false},
	} {
		exe, sub, ok := HookPrefix(tc.command)
		if ok != (tc.exe != "") || exe != tc.exe || (ok && sub != "hook") {
			t.Errorf("HookPrefix(%q) = %q %q, %v", tc.command, exe, sub, ok)
		}
		words, ok := ParseConfig(tc.command)
		if ok != tc.configOK || (ok && !slices.Equal(words, []string{tc.exe, "hook"})) {
			t.Errorf("ParseConfig(%q) = %q, %v", tc.command, words, ok)
		}
	}
}

func TestBashWords(t *testing.T) {
	f, err := syntax.NewParser().Parse(strings.NewReader(`echo a\ b \* * {} {a,b} "\$x" "$x" $"x"`), "")
	if err != nil {
		t.Fatal(err)
	}
	args := f.Stmts[0].Cmd.(*syntax.CallExpr).Args[1:]
	for i, want := range []string{"a b", "*", "*", "{}", "{a,b}", "$x", "", ""} {
		value, glob, bad := Decode(args[i], Bash)
		if value != want || glob != (i == 2 || i == 4) || (bad != nil) != (i >= 6) {
			t.Errorf("word %d = %q, glob %v, unsupported %T", i, value, glob, bad)
		}
	}
}
