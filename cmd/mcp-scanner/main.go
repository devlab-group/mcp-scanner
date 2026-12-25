// Command mcp-scanner is the MCP security scanner CLI
package main

import (
	"fmt"
	"io"
	"os"
	"runtime/debug"

	"github.com/devlab-group/mcp-scanner/internal/policy"
	"github.com/devlab-group/mcp-scanner/internal/report"
)

func main() {
	os.Exit(run(func() error { return newRootCmd().Execute() }))
}

// run maps panics outside analyzers to ExitInternal instead of the policy-failure code. Without
// this recovery, Go exits with status 2, which the CLI documents as a normal policy failure.
func run(execute func() error) int {
	return runTo(os.Stderr, execute)
}

// runTo is run with the error stream given. It is the only place a top-level error is printed
// (the root command silences cobra's own copy), and an error can quote the scanned server: a
// JSON-RPC error message, a tool name. Both the error and a panic value are sanitized so that
// text cannot reach the terminal as escape sequences; the stack holds only code locations.
func runTo(stderr io.Writer, execute func() error) (code int) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(stderr, "internal error: %s\n\n%s", report.Sanitize(fmt.Sprint(r)), debug.Stack())
			code = policy.ExitInternal
		}
	}()
	if err := execute(); err != nil {
		if exitCode == policy.ExitOK {
			exitCode = policy.ExitUsage
		}
		fmt.Fprintln(stderr, "error:", report.Sanitize(err.Error()))
	}
	return exitCode
}
