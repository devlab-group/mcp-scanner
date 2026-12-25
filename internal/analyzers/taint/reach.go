package taint

import (
	"fmt"
	"regexp"
	"slices"
	"sort"

	"github.com/devlab-group/mcp-scanner/internal/source/graph"
	"github.com/devlab-group/mcp-scanner/internal/source/parser"
	"github.com/devlab-group/mcp-scanner/pkg/model"
)

// Source classes: who controls the value a traced path starts from. The MCP threat model's
// attacker is the client side - a model steered by prompt injection fills tool arguments - so
// only mcp_input is attacker input by construction.
const (
	sourceMCPInput        = "mcp_input"        // tool, prompt or resource handler argument
	sourceExternalContent = "external_content" // HTTP response body or file contents
	sourceEnvironment     = "environment"      // environment variable, set by the operator
)

// Reachability of the function a path starts in, from any MCP handler
const (
	reachYes      = "yes"      // through resolved calls
	reachPossible = "possible" // only if an unresolved call is taken to mean any function of that name
	reachNo       = "no"       // not even then
	reachUnknown  = "unknown"  // no handler resolved in this tree, so nothing can be ruled out
)

const maxReachableFrom = 3

func sourceClass(detail string) string {
	switch detail {
	case "tool handler argument", "prompt argument", "resource handler argument":
		return sourceMCPInput
	case "environment variable":
		return sourceEnvironment
	default:
		return sourceExternalContent
	}
}

// reachIndex answers, for any symbol, which MCP handlers reach it
type reachIndex struct {
	g        *graph.Graph
	byFile   map[string][]*graph.Symbol
	resolved map[graph.SymbolID][]string
	possible map[graph.SymbolID][]string
	handlers int
}

func newReachIndex(g *graph.Graph) *reachIndex {
	r := &reachIndex{g: g, byFile: map[string][]*graph.Symbol{}, resolved: map[graph.SymbolID][]string{}, possible: map[graph.SymbolID][]string{}}
	for _, s := range orderedSymbols(g) {
		r.byFile[s.File] = append(r.byFile[s.File], s)
	}
	seeds := map[graph.SymbolID][]string{}
	for _, c := range g.Capabilities {
		if c.Handler == "" {
			continue
		}
		name := c.Name
		if !c.NameResolved || name == "" {
			if s := g.Symbols[c.Handler]; s != nil {
				name = fmt.Sprintf("%s:%d", s.File, s.Line)
			}
		}
		seeds[c.Handler] = addLabel(seeds[c.Handler], string(c.Kind)+" "+name)
		r.handlers++
	}
	if r.handlers == 0 {
		return r
	}
	byName := map[string][]graph.SymbolID{}
	for _, s := range orderedSymbols(g) {
		byName[s.Name] = append(byName[s.Name], s.ID)
	}
	r.resolved = propagate(g, seeds, nil)
	r.possible = propagate(g, seeds, byName)
	return r
}

// propagate spreads handler labels along call edges. With byName set, an unresolved call also
// reaches every symbol whose name is the call's last segment - a deliberate over-approximation,
// so "not reachable" is only claimed when no reading of the call graph reaches the symbol.
func propagate(g *graph.Graph, seeds map[graph.SymbolID][]string, byName map[string][]graph.SymbolID) map[graph.SymbolID][]string {
	labels := map[graph.SymbolID][]string{}
	var queue []graph.SymbolID
	ids := make([]graph.SymbolID, 0, len(seeds))
	for id := range seeds {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		labels[id] = append([]string(nil), seeds[id]...)
		queue = append(queue, id)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, call := range g.CallsFrom(cur) {
			var targets []graph.SymbolID
			if call.Resolved {
				targets = []graph.SymbolID{call.Callee}
			} else if byName != nil {
				targets = byName[parser.LastSegment(call.CalleeText)]
			}
			for _, t := range targets {
				before := len(labels[t])
				for _, l := range labels[cur] {
					labels[t] = addLabel(labels[t], l)
				}
				// Re-visit a symbol only when it gained a label; each can gain at most
				// maxReachableFrom, which bounds the walk
				if len(labels[t]) > before {
					queue = append(queue, t)
				}
			}
		}
	}
	return labels
}

func addLabel(ls []string, l string) []string {
	if len(ls) >= maxReachableFrom || slices.Contains(ls, l) {
		return ls
	}
	return append(ls, l)
}

// enclosing returns the innermost symbol whose body covers file:line
func (r *reachIndex) enclosing(file string, line int) *graph.Symbol {
	var best *graph.Symbol
	for _, s := range r.byFile[file] {
		if s.Line > line || (s.EndLine != 0 && s.EndLine < line) {
			continue
		}
		if best == nil || s.Line > best.Line || (s.Line == best.Line && s.EndLine < best.EndLine) {
			best = s
		}
	}
	return best
}

func (r *reachIndex) of(file string, line int) (string, []string) {
	if r.handlers == 0 {
		return reachUnknown, nil
	}
	s := r.enclosing(file, line)
	if s == nil {
		// Module-level code runs when its file is loaded, which the call graph does not model
		return reachPossible, nil
	}
	if ls := r.resolved[s.ID]; len(ls) > 0 {
		return reachYes, sorted(ls)
	}
	if ls := r.possible[s.ID]; len(ls) > 0 {
		return reachPossible, sorted(ls)
	}
	return reachNo, nil
}

func sorted(ls []string) []string {
	out := append([]string(nil), ls...)
	sort.Strings(out)
	return out
}

// classify sets source class, reachability, severity and triage on taint findings.
//
// Severity says how bad the sink is if the finding is real; triage says how sure the scanner is
// that it is real. The catalogue severity holds for MCP input, the attacker by construction. It
// also stays for content from a URL or a file, which may be attacker-written - a fetched page, a
// cloned repository - or the server's own data: the path alone cannot tell which, so those keep
// their severity and go to needs_review when it is high. Severity is lowered only where the MCP
// threat model's attacker does not control the source: an environment variable the operator
// sets, or code no MCP handler can reach (tests, build scripts, an unrelated CLI).
//
// It also returns how many package manifests a triage rule needed and could not read through the
// scan root; the caller reports them as a coverage limit.
func classify(g *graph.Graph, fs []model.Finding) ([]model.Finding, int) {
	if len(fs) == 0 {
		return fs, 0
	}
	r := newReachIndex(g)
	screen, screenKnown := "", false
	asksModel := map[string]bool{}
	guards := &guardIndex{root: g.Root, files: map[string][]string{}, g: g, callee: map[graph.SymbolID]calleeGuardResult{}}
	for i := range fs {
		f := &fs[i]
		if len(f.Evidence) == 0 || len(f.Evidence[0].Path) == 0 {
			continue
		}
		src := f.Evidence[0].Path[0]
		f.SourceClass = sourceClass(src.Detail)
		f.Reachability, f.ReachableFrom = r.of(src.File, src.Line)
		original := f.Severity

		ship, shipWhy := guards.shippingOfPath(f.Evidence[0].Path)
		if ship == testCode {
			// a test suite, an evaluation harness or a fixture: by its path not part of the released
			// server, nothing starts it, and it is a test or the server lives elsewhere
			f.Severity = capSeverity(f.Severity, model.SeverityLow)
			f.Triage, f.TriageReason = model.TriageContext, fmt.Sprintf(
				"the path runs in test or evaluation code (%s), which no package manifest or deployment file starts, and %s, so a released server does not run it; severity lowered from %s", src.File, shipWhy, original)
			continue
		}

		if f.Triage == model.TriageContext {
			// the walker settled it by what the code builds the sink's receiver from
			continue
		}
		switch {
		case f.SourceClass == sourceMCPInput:
			// Seeded from a handler, so reachable by construction
			f.Reachability = reachYes
			if f.Triage == model.TriageNeedsReview {
				// The walker already sent it to review, with its own reason
				break
			}
			if step, ok := llmStep(g, asksModel, f.Evidence[0].Path); ok && original.AtLeast(model.SeverityHigh) {
				// text-to-SQL: the question goes into a prompt and the model's answer reaches the sink
				f.Triage, f.TriageReason = model.TriageNeedsReview, fmt.Sprintf(
					"the value reaching the sink is a language model's output (%s), written from the argument rather than the argument itself; what the model can be steered into writing, and what the sink may do, decides between a real issue and noise", step)
				break
			}
			if testPath.MatchString(src.File) && original.AtLeast(model.SeverityHigh) {
				// a tool registered inside a test (test/document-processing.test.ts): the path says
				// test code, which a released server does not run, but a path name proves nothing
				f.Triage, f.TriageReason = model.TriageNeedsReview, fmt.Sprintf(
					"the handler is in %s, which by its path is test code; whether the released server registers this tool decides between a real issue and noise", src.File)
				break
			}
			if f.Category == "path_traversal" && src.Detail == "resource handler argument" && original.AtLeast(model.SeverityHigh) {
				if !screenKnown {
					screen, screenKnown = templateScreening(g), true
				}
				if screen != "" {
					f.Triage, f.TriageReason = model.TriageNeedsReview, fmt.Sprintf(
						"the value is a resource-template parameter, and the tree pins %s, whose default ResourceSecurity rejects '..' segments, absolute paths and NUL bytes in decoded parameters before the handler runs; whether anything else (symlinks inside the base, a server that disables it at run time) still reaches outside decides between a real issue and noise", screen)
					break
				}
			}
			// A command line is guarded only by a check that can reject shell syntax
			guards.shell = f.Category == "command_injection"
			if step, ok := validatorStep(f.Evidence[0].Path); ok && original.AtLeast(model.SeverityHigh) && !(guards.shell && guards.validatorShellBlind(step)) {
				f.Triage, f.TriageReason = model.TriageNeedsReview,
					fmt.Sprintf("the argument passes through %s, a validation function (the project's own or a library's); whether it really rejects the dangerous input decides between a real issue and noise, and the scanner does not verify it", step)
				break
			}
			// A check on the path comes first, also in a tool whose purpose is the sink: "fetch a
			// Wikipedia page" that tests the URL against wikipedia.org is limited by that test, and a
			// person decides whether it holds
			// A check whose own pattern closes the path is a fact about the code at any severity: a
			// MEDIUM argument injection behind an anchored name pattern is as closed as a HIGH one.
			// Sending an unproven check to review stays a HIGH-only step.
			if guard, line, ok := guards.before(f.Evidence[0].Path); ok {
				rv := guards.regexVerdict(f.Category)
				if guards.closes(rv, f.Evidence[0].Path) {
					// the check's own pattern closes the path: an anchored allowlist that cannot
					// spell what the sink would act on, tested by a plain if that rejects on every
					// way to the sink, on the value the sink reads
					f.Severity = capSeverity(f.Severity, model.SeverityLow)
					f.Triage, f.TriageReason = model.TriageContext,
						fmt.Sprintf("before the sink the handler rejects every value that does not match %s (%s, line %d); a matching value cannot carry %s; severity lowered from %s", rv.pattern, guard, line, rv.why, original)
					break
				}
			}
			if guard, line, ok := guardIfHigh(guards, original, f.Evidence[0].Path); ok {
				rv := guards.regexVerdict(f.Category)
				if !rv.ineffective {
					f.Triage, f.TriageReason = model.TriageNeedsReview,
						fmt.Sprintf("before the sink the handler checks the value (%s, line %d) and stops when the check fails; whether that check blocks every dangerous value decides between a real issue and noise, and the scanner does not verify it", guard, line)
					break
				}
				// the pattern accepts a dangerous value, so the check does not limit the path; the
				// finding stays as the path says
				f.TriageReason = fmt.Sprintf("the check before the sink (%s, line %d) tests the value against %s, but %s, so it does not stop the path", guard, line, rv.pattern, rv.why)
			}
			_, unresolved := unresolvedStep(f.Evidence[0].Path)
			if !unresolved && asCapability(g, f) {
				break
			}
			if step, ok := unresolvedStep(f.Evidence[0].Path); ok && original.AtLeast(model.SeverityHigh) {
				f.Triage, f.TriageReason = model.TriageNeedsReview,
					fmt.Sprintf("the path assumes the result of %s, a call the scanner could not follow, carries the tool argument on; whether it does decides between a real issue and noise", step)
			}
		case f.Reachability == reachNo:
			f.Severity = model.SeverityInfo
			f.Triage, f.TriageReason = model.TriageContext,
				fmt.Sprintf("the path starts in code no MCP handler reaches (%s in %s); severity lowered from %s", src.Detail, src.File, original)
		case f.SourceClass == sourceEnvironment:
			f.Severity = capSeverity(f.Severity, model.SeverityLow)
			f.Triage, f.TriageReason = model.TriageContext,
				fmt.Sprintf("the value comes from an environment variable the operator sets, not from MCP input; severity lowered from %s", original)
		case f.Reachability == reachUnknown && !guards.mcpSurface(src.File):
			// a command-line tool or a library: no import, dependency or package name says MCP, so
			// no MCP caller reaches the path; the missing registrations are reported once, as a
			// coverage limit, not as a finding per path
			f.Severity = capSeverity(f.Severity, model.SeverityLow)
			f.Triage, f.TriageReason = model.TriageContext, fmt.Sprintf(
				"no MCP handler was resolved in this tree, and nothing in it - an import, a dependency, a package name - says it is an MCP server, so no MCP caller reaches this path; the missing registrations are reported once, as a coverage limit; severity lowered from %s", original)
		case f.Reachability == reachUnknown:
			if original.AtLeast(model.SeverityHigh) {
				f.Triage, f.TriageReason = model.TriageNeedsReview,
					"no MCP handler was resolved in this tree, though it shows signs of an MCP server (an MCP import or dependency), so its registrations may take a form this build does not read; whether this path is reachable from MCP input is unknown"
			}
		default: // external content, reachable or possibly reachable
			if where, ok := guards.constantLocator(src); ok {
				// the server's own file or its own fixed host, by what the code names: not a page or
				// a repository the caller chose
				f.Severity = capSeverity(f.Severity, model.SeverityLow)
				f.Triage, f.TriageReason = model.TriageContext, fmt.Sprintf(
					"%s comes from a location the code fixes (%s, line %d) - a literal path of the server's own files or a literal URL of its fixed host, not an address the caller chooses or a folder the server writes for the caller; severity lowered from %s", src.Detail, where, src.Line, original)
				break
			}
			if original.AtLeast(model.SeverityHigh) {
				f.Triage, f.TriageReason = model.TriageNeedsReview,
					fmt.Sprintf("%s reaches a %s sink; whether an attacker can write that content - a fetched page, a cloned repository - or it is the server's own configuration decides between a real issue and noise", src.Detail, f.Category)
			}
		}
		if ship == unsureShip && original.AtLeast(model.SeverityHigh) && (f.Triage == "" || f.Triage == model.TriagePotential) {
			// test or evaluation code by its folder, but nothing proves the released server does
			// not run it: a person decides, and the severity stays
			f.Triage, f.TriageReason = model.TriageNeedsReview, fmt.Sprintf(
				"the path runs in %s, which by its folder is test or evaluation code, but %s; whether a released server runs it decides between a real issue and noise", src.File, shipWhy)
		}
	}
	return fs, len(guards.refused)
}

// validatorStep returns the project validator a path passed through, if any
func validatorStep(path []model.FlowStep) (string, bool) {
	for _, st := range path {
		if st.Detail == validatorDetail {
			return st.Symbol, true
		}
	}
	return "", false
}

// testPath matches files that by their path are tests: a test/, tests/, __tests__/ or spec/
// directory, or a test file name in the usual conventions of each language
var testPath = regexp.MustCompile(`(^|/)(tests?|__tests__|spec|specs)/|\.(test|spec)\.[cm]?[jt]sx?$|_test\.(go|py)$|(^|/)test_[^/]*\.py$|Test\.java$|Tests?\.kt$`)

// unresolvedStep returns the first step of a path that passed taint through the result of a call
// the analyzer could not follow - a library call, an API response, a parser - which it assumes
// carries its tainted argument on
func unresolvedStep(path []model.FlowStep) (string, bool) {
	for _, st := range path {
		if st.Kind == "unknown" {
			return st.Symbol, true
		}
	}
	return "", false
}

func capSeverity(s, max model.Severity) model.Severity {
	if s.Rank() > max.Rank() {
		return max
	}
	return s
}

// shippingOfPath weighs a path's source and sink files: shipped when either is, test code when
// both are, unsure otherwise
func (gi *guardIndex) shippingOfPath(path []model.FlowStep) (shipState, string) {
	if len(path) == 0 {
		return shipped, ""
	}
	a, whyA := gi.shipping(path[0].File)
	b, whyB := gi.shipping(path[len(path)-1].File)
	switch {
	case a == shipped || b == shipped:
		return shipped, ""
	case a == testCode && b == testCode:
		return testCode, whyA
	case a == unsureShip:
		return unsureShip, whyA
	}
	return unsureShip, whyB
}
