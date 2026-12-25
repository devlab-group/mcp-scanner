package behavioral

import (
	"path"
	"regexp"
	"strings"

	"github.com/devlab-group/mcp-scanner/internal/source/graph"
	"github.com/devlab-group/mcp-scanner/internal/source/targetfs"
)

// A handler that runs a process its description does not mention is a question only when the
// process could do something on the caller's behalf. A fixed program started with an argument list
// and no shell, with nothing from the caller in its arguments - sw_vers for a User-Agent, tmux
// list-sessions, hdiutil unpacking a bundled browser - runs the same whatever the caller sends.
// A command line handed to a shell is not read this way even when it is fixed: curl ... | sh is a
// fixed string too, and what it runs is whatever the download serves.

var (
	// the head of a literal argument list: ["git", ...], ("git", ...), List.of("git", ...),
	// Arrays.asList("git", ...), new String[]{"git", ...}, vec!["git", ...]
	argvHead = regexp.MustCompile(`^\s*(?:\[|\(|List\.of\s*\(|Arrays\.asList\s*\(|new\s+String\s*\[\s*\]\s*\{|vec!\s*\[)\s*[rRbBuU]?["'` + "`" + `]([^"'` + "`" + `]+)["'` + "`" + `]`)
	// a JavaScript options object that turns the shell on
	shellOption = regexp.MustCompile(`\bshell\s*:\s*(?:true|['"` + "`" + `])`)
	falsy       = map[string]bool{"False": true, "false": true, "0": true, "None": true, "nil": true}
	// programs that run a command line or code handed to them as an argument
	shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true, "csh": true, "tcsh": true,
		"cmd": true, "cmd.exe": true, "powershell": true, "powershell.exe": true, "pwsh": true, "env": true, "xargs": true, "sudo": true, "nohup": true}
	interpreters = regexp.MustCompile(`^(?:python[\d.]*|pypy[\d.]*|node|nodejs|deno|bun|perl|ruby|php|lua|osascript|rscript|tclsh|wish|java|dotnet|npx|uvx|uv|pnpm|yarn|npm)(?:\.exe)?$`)
)

// processStart matches calls that start a process which the analyzer's catalogue does not list
// (or files under another category: subprocess.Popen contains "open"). They do not make a finding of
// their own; they only keep a handler's processes from being called fixed when they are not.
var processStart = regexp.MustCompile(`subprocess\.(?:Popen|check_output|check_call|getoutput|getstatusoutput)\b|create_subprocess_(?:exec|shell)\b|\b(?:spawn|spawnSync|execFile|execFileSync|execSync|execAsync|execa|execaSync|execCommand)\b|pexpect\.(?:spawn|run)\b|\bos\.(?:exec\w*|spawn\w*|posix_spawn\w*)\b|\bProcess\.Start\b|Deno\.Command\b|Bun\.spawn\b|\bshell\.exec\b|child_process\.\w+`)

// shellStarts are the names of calls that hand their command line to a shell
var shellStarts = map[string]bool{"exec": true, "execSync": true, "execAsync": true, "execCommand": true, "system": true, "popen": true,
	"getoutput": true, "getstatusoutput": true, "create_subprocess_shell": true}

// startsProcess reports whether a call starts a process, by the catalogue or by processStart
func startsProcess(calleeText string) bool {
	if cat, ok := categoryOf(calleeText); ok && cat == catProcess {
		return true
	}
	return processStart.MatchString(calleeText)
}

// fixedProgram returns the program a process call runs when it is a literal started with an
// argument list and no shell, and is not a shell, an interpreter or a launcher of other programs;
// ok is false otherwise, and whenever the call does not settle it
func fixedProgram(c graph.Call, known func(string) bool) (program string, ok bool) {
	t := c.CalleeText
	switch {
	case strings.Contains(t, "os.system"), strings.Contains(t, "os.popen"):
		return "", false
	case strings.Contains(t, "child_process.exec") && !strings.Contains(t, "execFile"):
		// exec and execSync hand their command line to a shell
		return "", false
	}
	if m := lastName.FindStringSubmatch(t); m != nil && shellStarts[m[1]] {
		return "", false
	}
	args := c.Args
	if strings.Contains(t, "CommandContext") && len(args) > 0 {
		// exec.CommandContext(ctx, "git", ...): the program follows the context
		args = args[1:]
	}
	if len(args) == 0 {
		return "", false
	}
	for _, a := range c.Args {
		if a.Keyword == "shell" && !falsy[strings.TrimSpace(a.Text)] {
			return "", false
		}
		if shellOption.MatchString(a.Text) {
			return "", false
		}
	}
	first := args[0]
	if first.Keyword != "" && first.Keyword != "args" {
		return "", false
	}
	switch {
	case first.Literal:
		program = first.Value
	default:
		if m := argvHead.FindStringSubmatch(first.Text); m != nil {
			program = m[1]
		}
	}
	if f := strings.Fields(program); len(f) > 0 {
		// Runtime.exec("uname -a") splits its string on spaces, without a shell
		program = f[0]
	}
	if program == "" {
		return "", false
	}
	base := strings.ToLower(path.Base(strings.ReplaceAll(program, "\\", "/")))
	if shells[base] || interpreters.MatchString(base) {
		return "", false
	}
	for i, a := range args {
		if a.Keyword != "" && !procValueKeywords[a.Keyword] {
			continue
		}
		if i == 0 && first.Literal {
			continue
		}
		if valueNames(a.Text, known) {
			// ["checkout", branch], cwd=repo: a local value the walk did not trace may hold the
			// caller's data (a callback's parameter, a name destructured from the arguments)
			return "", false
		}
	}
	return program, true
}

// procValueKeywords are the keyword arguments of a process call that carry what it runs on
var procValueKeywords = map[string]bool{"args": true, "cwd": true, "env": true, "input": true, "stdin": true, "executable": true}

// valueNames reports whether an argument's text uses a local value by a bare lower-case name, outside
// its string literals: not a constant (DATA_DIR, or a name the file binds once to a literal, known),
// a field (this.repo, self.cwd), a function or a module (path.join, str(...) - their own arguments
// count), an object key ({ cwd: ... }), a literal word (true, None) or __dirname
func valueNames(text string, known func(string) bool) bool {
	t := stripStringLiterals(text)
	for _, m := range valueName.FindAllStringIndex(t, -1) {
		name := t[m[0]:m[1]]
		if m[0] > 0 && t[m[0]-1] == '.' {
			continue
		}
		rest := strings.TrimLeft(t[m[1]:], " \t")
		if strings.HasPrefix(rest, "(") || strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, ":") && !strings.HasPrefix(rest, "::") {
			continue
		}
		if strings.ToUpper(name) == name || literalWords[name] || known != nil && known(name) {
			continue
		}
		return true
	}
	return false
}

var (
	valueName    = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
	literalWords = map[string]bool{"true": true, "false": true, "null": true, "undefined": true, "nil": true, "None": true, "True": true,
		"False": true, "__dirname": true, "__filename": true, "this": true, "self": true, "new": true, "await": true, "as": true, "const": true,
		"str": true, "int": true, "string": true, "number": true}
)

// stripStringLiterals blanks the text of string literals, keeping what a template's ${...}
// substitutes: "-C" and 'x' go, `${dir}/x` keeps dir
func stripStringLiterals(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		q := s[i]
		if q != '"' && q != '\'' && q != '`' {
			b.WriteByte(q)
			continue
		}
		b.WriteByte(' ')
		for i++; i < len(s) && s[i] != q; i++ {
			switch {
			case s[i] == '\\':
				i++
			case q == '`' && s[i] == '$' && i+1 < len(s) && s[i+1] == '{':
				depth := 0
				for i++; i < len(s); i++ {
					if s[i] == '{' {
						depth++
					} else if s[i] == '}' {
						if depth--; depth == 0 {
							break
						}
					}
					b.WriteByte(s[i])
				}
				b.WriteByte(' ')
			}
		}
		b.WriteByte(' ')
	}
	return b.String()
}

// fixedProcesses returns the programs of the handler's process calls when every one of them is a
// fixed program and none is handed the caller's data; ok is false when there is none, when one is
// not fixed or takes the caller's data, when the caller's data goes into a function of the project
// the graph did not link to (what it runs is unseen), and when the walk did not read every reached
// function
func (fl *flow) fixedProcesses(g *graph.Graph) (programs []string, ok bool) {
	if fl.truncated || fl.procCaller || fl.unlinkedCaller || len(fl.proc) == 0 {
		return nil, false
	}
	seen := map[string]bool{}
	for _, pc := range fl.proc {
		if pc.chained {
			continue
		}
		p, fixed := fixedProgram(pc.call, tracedName(g, pc.sym))
		if !fixed {
			return nil, false
		}
		if !seen[p] {
			seen[p] = true
			programs = append(programs, p)
		}
	}
	return programs, len(programs) > 0
}

// fileConstant reports whether a name is one the file binds once to a string literal at its top
// level and assigns nowhere else: const REPO = "/srv/data", var appDir = "/Applications/Browser.app"
func fileConstant(g *graph.Graph, file string) func(string) bool {
	var ls []string
	read := false
	return func(name string) bool {
		if g == nil || g.Files[file] == nil {
			return false
		}
		if _, ok := g.Files[file].Constants[name]; ok {
			return true
		}
		if !read {
			read = true
			if b, err := targetfs.ReadGraphFile(g, file); err == nil {
				ls = strings.Split(string(b), "\n")
			}
		}
		q := regexp.QuoteMeta(name)
		top := regexp.MustCompile(`^(?:var\s+|const\s+|let\s+)?` + q + `(?:\s*:\s*[\w.\[\]]+|\s+[\w.\[\]*]+)?\s*=\s*["'` + "`" + `]`)
		any := regexp.MustCompile(`(?:^|[^\w$.])` + q + `\s*(?::?=|\+=)[^=]`)
		literal, assigned := 0, 0
		for _, l := range ls {
			if top.MatchString(l) {
				literal++
			}
			if any.MatchString(l) {
				assigned++
			}
		}
		return literal == 1 && assigned == 1
	}
}

// tracedName reports whether the walk knows where a name in function id comes from: a constant of
// its file, a parameter of the function (the walk binds what each caller hands it), or a name the
// function assigns on one line (the walk reads that assignment). A name it binds no such way - a
// field destructured from the arguments in the body (const { branch } = args), a value assigned
// over several lines, a loop variable - is not traced.
func tracedName(g *graph.Graph, id graph.SymbolID) func(string) bool {
	sym := g.Symbols[id]
	if sym == nil {
		return func(string) bool { return false }
	}
	constant := fileConstant(g, sym.File)
	var assigned map[string]bool
	return func(name string) bool {
		if constant(name) {
			return true
		}
		for _, n := range paramNames(declaredParams(sym)) {
			if n == name {
				return true
			}
		}
		if assigned == nil {
			assigned = map[string]bool{}
			if b, err := targetfs.ReadGraphFile(g, sym.File); err == nil {
				ls := strings.Split(string(b), "\n")
				for i := sym.Line; i < sym.EndLine && i < len(ls); i++ {
					m := assignLine.FindStringSubmatch(ls[i])
					if m == nil || multiLineOpen(m[2]) {
						continue
					}
					for _, n := range strings.Split(m[1], ",") {
						assigned[strings.TrimSpace(n)] = true
					}
				}
			}
		}
		return assigned[name]
	}
}

// multiLineOpen reports whether an assignment's value only opens a bracket the next lines close:
// url = (  - the value is not on this line
func multiLineOpen(rhs string) bool {
	t := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rhs), ";"))
	return t == "(" || t == "[" || t == "{" || t == "\\" || t == ""
}
