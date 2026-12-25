package behavioral

import (
	"path"
	"regexp"
	"strings"

	"github.com/devlab-group/mcp-scanner/internal/source/graph"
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
func fixedProgram(c graph.Call) (program string, ok bool) {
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
	return program, true
}

// fixedProcesses returns the programs of the handler's process calls when every one of them is a
// fixed program and none is handed the caller's data; ok is false when there is none, when one is
// not fixed or takes the caller's data, when the caller's data goes into a function of the project
// the graph did not link to (what it runs is unseen), and when the walk did not read every reached
// function
func (fl *flow) fixedProcesses() (programs []string, ok bool) {
	if fl.truncated || fl.procCaller || fl.unlinkedCaller || len(fl.proc) == 0 {
		return nil, false
	}
	seen := map[string]bool{}
	for _, pc := range fl.proc {
		if pc.chained {
			continue
		}
		p, fixed := fixedProgram(pc.call)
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
