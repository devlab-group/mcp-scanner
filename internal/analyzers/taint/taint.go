// Package taint traces MCP-reachable values to dangerous sinks across files.
// It tracks names within functions and seeds resolved callees. Unresolved calls
// remain in the path at reduced confidence.
package taint

import (
	"context"
	"fmt"
	"maps"
	"sort"
	"strings"
	"time"

	"github.com/devlab-group/mcp-scanner/internal/source"
	"github.com/devlab-group/mcp-scanner/internal/source/graph"
	"github.com/devlab-group/mcp-scanner/internal/source/parser"
	"github.com/devlab-group/mcp-scanner/pkg/analyzer"
	"github.com/devlab-group/mcp-scanner/pkg/model"
)

func init() { analyzer.Register(&Analyzer{}) }

// Analyzer traces tool/prompt/resource handler arguments, environment
// variables, file contents and HTTP response bodies to the sinks listed in
// catalog.go
type Analyzer struct{}

func (*Analyzer) Name() string { return "taint" }

// CPUBound has the scanner count this analyzer's timeout in CPU time
func (*Analyzer) CPUBound() {}

func (*Analyzer) AppliesTo(kind model.TargetKind) bool {
	return kind == model.TargetSource || kind == model.TargetPackage
}

func (*Analyzer) Analyze(ctx context.Context, target model.Target, ac *analyzer.AnalysisContext) model.AnalyzerResult {
	started := time.Now().UTC()
	var acRoot string
	if ac != nil {
		acRoot = ac.Root
	}
	root, err := source.ResolveRoot(target.Path, acRoot)
	if err != nil {
		return model.Errorf("taint", "config", "%v", err)
	}
	if root == "" {
		return model.Errorf("taint", "config", "no source path to scan")
	}

	g, baseCov, walkCoverageMissing, err := source.LoadGraph(ctx, ac, root)
	if err != nil {
		return model.Errorf("taint", "internal", "building source graph: %v", err)
	}
	// baseCov's capability counts are source.Build's own ("every discovered
	// one was inspected for name/handler") - taintCoverage below computes
	// taint's own, stricter count (whether a handler was actually seeded),
	// so baseCov contributes file-level fields only, not these
	baseCov.CapabilitiesDiscovered, baseCov.CapabilitiesAnalyzed, baseCov.CapabilitiesSkipped = 0, 0, 0

	tc := newCtx(ctx, g)
	defer tc.closeAll()

	tc.walkAll(ctx)

	model.SortFindings(tc.findings)

	var warnings []string
	status := model.AnalyzerCompleted
	if ctx.Err() != nil || tc.workLimitHit {
		status = model.AnalyzerPartial
	}
	if walkCoverageMissing {
		// The graph came from ac.Artifacts but nobody published the walk's
		// own Coverage next to it (source.WalkCoverageKey) - taint has no
		// file-level coverage to report and would otherwise claim complete
		// coverage over a tree it never walked itself. See loadGraph.
		status = model.AnalyzerPartial
		warnings = append(warnings, "the published source graph carried no walk coverage; file-level coverage cannot be reported for this scan")
	}

	findings, refusedManifests := classify(g, tc.findings)
	cov := baseCov
	cov.Add(taintCoverage(g, tc))
	if refusedManifests > 0 {
		// a rule that lowers a finding by what a manifest says (test code no manifest starts) met a
		// manifest it could not read, kept the finding as it was, and says so
		cov.LimitsHit = append(cov.LimitsHit, fmt.Sprintf(
			"%d package manifest(s) a triage rule needed could not be read through the scan root (a link out of the tree, not a regular file, or over 1 MiB); the findings they would have decided keep their triage",
			refusedManifests))
	}
	var arts *analyzer.Artifacts
	if ac != nil {
		arts = ac.Artifacts
	}
	cov = source.FoldWalkCoverage(arts, cov)

	res := model.AnalyzerResult{
		Analyzer:  "taint",
		Status:    status,
		Required:  true,
		Coverage:  cov,
		Findings:  dedupeFindings(findings),
		Warnings:  warnings,
		StartedAt: started,
	}
	res.FinishedAt = time.Now().UTC()
	res.Duration = res.FinishedAt.Sub(started)
	return res
}

// dedupeFindings keeps one finding per identity - the fields a finding ID is computed from. Every
// path that reaches a sink is emitted, and two seeds or two routes into the same call produced the
// same finding twice under the same ID. It runs after classification so the kept path is the one
// that matters most (see better); order follows first emission.
func dedupeFindings(fs []model.Finding) []model.Finding {
	index := make(map[findingKey]int, len(fs))
	out := fs[:0:0]
	for _, f := range fs {
		k := keyOf(f)
		i, seen := index[k]
		if !seen {
			index[k] = len(out)
			out = append(out, f)
			continue
		}
		if better(f, out[i]) {
			out[i] = f
		}
	}
	return out
}

// findingKey is what a report keeps one finding for: a sink, however many paths reach it
type findingKey struct {
	rule, category, file, tool, title string
	line                              int
}

func keyOf(f model.Finding) findingKey {
	return findingKey{f.RuleID, f.Category, f.File, f.Tool, f.Title, f.Line}
}

// better picks the path that matters most once paths are classified: the higher severity, then the
// one that is not background context, then the one that is not sent to review, then confidence,
// then the shorter path. Picking by
// confidence alone kept an environment-variable path, classified INFO, over a file-contents path
// to the same sink that needed review.
func better(a, b model.Finding) bool {
	if a.Severity.Rank() != b.Severity.Rank() {
		return a.Severity.Rank() > b.Severity.Rank()
	}
	if ac, bc := a.Triage == model.TriageContext, b.Triage == model.TriageContext; ac != bc {
		return !ac
	}
	// One route with no check is enough for the sink to be reachable unchecked: a route that went
	// to review must not hide it
	if ar, br := a.Triage == model.TriageNeedsReview, b.Triage == model.TriageNeedsReview; ar != br {
		return !ar
	}
	if a.Confidence != b.Confidence {
		return a.Confidence > b.Confidence
	}
	if pathLen(a) != pathLen(b) {
		return pathLen(a) < pathLen(b)
	}
	// Equal on everything that matters: a fixed order, so repeated scans keep the same path
	return pathKey(a) < pathKey(b)
}

func pathKey(f model.Finding) string {
	if len(f.Evidence) == 0 {
		return ""
	}
	var b strings.Builder
	for _, st := range f.Evidence[0].Path {
		fmt.Fprintf(&b, "%s|%s|%s|%d;", st.Kind, st.Symbol, st.File, st.Line)
	}
	return b.String()
}

// orderedSymbols lists the graph's symbols by file, line and id
func orderedSymbols(g *graph.Graph) []*graph.Symbol {
	out := make([]*graph.Symbol, 0, len(g.Symbols))
	for _, s := range g.Symbols {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.ID < b.ID
	})
	return out
}

func pathLen(f model.Finding) int {
	if len(f.Evidence) == 0 {
		return 0
	}
	return len(f.Evidence[0].Path)
}

// maxTitleCallee bounds the callee text a title quotes. The callee is arbitrary source text - a
// chained call can carry a whole template literal - and the full flow stays in the evidence path.
const maxTitleCallee = 120

// titleCallee collapses whitespace so a title stays on one line, and shortens a long callee
func titleCallee(text string) string {
	t := strings.Join(strings.Fields(text), " ")
	if r := []rune(t); len(r) > maxTitleCallee {
		t = string(r[:maxTitleCallee]) + "..."
	}
	return t
}

// emit records one finding. note, when set, is a specific explanation for
// this particular verdict (why an argv-style call was or was not treated
// as a shell command) and is prepended to the traced-path description
// rather than replacing it
func (c *ctx) emit(category string, severity model.Severity, calleeText string, info taintInfo, file string, line int, note string) {
	if c.summaryDepth > 0 {
		if c.sinkHits != nil {
			*c.sinkHits = append(*c.sinkHits, sinkHit{category: category, severity: severity, callee: calleeText, info: info, file: file, line: line})
		}
		return
	}
	desc := describePath(info.chain)
	if note != "" {
		desc = note + ". Path: " + desc
	} else {
		desc = "traced path: " + desc
	}
	c.findings = append(c.findings, model.Finding{
		RuleID:        "taint." + category,
		Category:      category,
		Title:         fmt.Sprintf("tainted data reaches %s (%s)", titleCallee(calleeText), category),
		Severity:      severity,
		Confidence:    max(0, min(info.confidence, 1)),
		EvidenceLevel: model.EvidenceDataflow,
		File:          file,
		Line:          line,
		Description:   desc,
		Evidence: []model.Evidence{{
			Level:       model.EvidenceDataflow,
			Kind:        "taint_path",
			Description: desc,
			File:        file,
			Line:        line,
			Path:        info.chain,
		}},
	})
	if info.review != "" {
		f := &c.findings[len(c.findings)-1]
		f.Triage, f.TriageReason = model.TriageNeedsReview, info.review
	}
}

// emitContext emits a finding the walker itself settled as context: what the code builds the
// sink's receiver from says the call is no sink of its kind. Severity drops to LOW and the
// triage pass keeps the decision.
func (c *ctx) emitContext(category string, severity model.Severity, calleeText string, info taintInfo, file string, line int, reason string) {
	n := len(c.findings)
	c.emit(category, severity, calleeText, info, file, line, "")
	if len(c.findings) == n {
		return
	}
	f := &c.findings[n]
	original := f.Severity
	f.Severity = capSeverity(f.Severity, model.SeverityLow)
	f.Triage, f.TriageReason = model.TriageContext, fmt.Sprintf("%s; severity lowered from %s", reason, original)
}

func describePath(chain []model.FlowStep) string {
	parts := make([]string, len(chain))
	for i, s := range chain {
		d := s.Detail
		if d == "" {
			d = s.Symbol
		}
		parts[i] = d
	}
	return strings.Join(parts, " -> ")
}

// taintCoverage reports how many of the discovered capabilities taint
// actually managed to trace from their handler. One whose handler name
// never resolved, or whose body could not be located, stays unaccounted -
// neither analyzed nor skipped - with a reason recorded, because taint did
// not analyze it and a skip would claim otherwise.
func taintCoverage(g *graph.Graph, tc *ctx) model.Coverage {
	cov := model.Coverage{CapabilitiesDiscovered: len(g.Capabilities)}
	if tc.seedCapHit {
		cov.LimitsHit = append(cov.LimitsHit, fmt.Sprintf(
			"a helper shared by many callers exceeded the taint analyzer's per-symbol seed limit (%d distinct tainted-argument combinations); later combinations were not traced",
			maxSeedsPerSymbol))
	}
	if tc.depthCapHit {
		cov.LimitsHit = append(cov.LimitsHit, fmt.Sprintf(
			"a tainted flow exceeded %d nested helper calls and was not traced further",
			maxDepth))
	}
	// tc.sizeCapped/parseTimedOut are taint's own count of files it reopened and re-parsed for
	// its own walk - not a copy of the source walk's count of every oversized or slow file in
	// the tree, most of which taint may never touch
	if tc.ambiguousCalls > 0 {
		cov.LimitsHit = append(cov.LimitsHit, fmt.Sprintf(
			"%d call(s) carrying tainted input named more than one definition in this tree and could not be followed into any of them",
			tc.ambiguousCalls))
	}
	if tc.sizeCapped > 0 {
		cov.LimitsHit = append(cov.LimitsHit, fmt.Sprintf(
			"%d file(s) reached by the taint walk exceeded the %d byte size limit and were read and parsed only up to it",
			tc.sizeCapped, tc.sizeCap))
	}
	if tc.workLimitHit {
		cov.LimitsHit = append(cov.LimitsHit, fmt.Sprintf(
			"the taint walk visited more than %d syntax nodes and stopped between functions; the functions after that point in the tree's fixed order were not traced (the same on every machine)",
			workLimit))
	}
	if tc.parseTimedOut > 0 {
		cov.LimitsHit = append(cov.LimitsHit, fmt.Sprintf(
			"%d file(s) reached by the taint walk exceeded its own %s per-file parse budget (CPU time) and were not traced",
			tc.parseTimedOut, parser.ParseTimeout))
	}
	// A file the walk reached and could not reopen, could not get a parser for, or could not
	// parse
	if tc.unreadable > 0 {
		cov.LimitsHit = append(cov.LimitsHit, fmt.Sprintf(
			"%d file(s) reached by the taint walk could not be re-read or re-parsed and were not traced",
			tc.unreadable))
	}
	// None of these three branches touches CapabilitiesSkipped: each one is taint saying it
	// could not trace the capability at all, which leaves it unaccounted so Coverage.Gaps()
	// reports it and the scan downgrades. A skip would balance the arithmetic and let one
	// untraceable handler alongside one ordinary one report full coverage.
	for _, c := range g.Capabilities {
		switch {
		case c.Handler == "":
			cov.AddSkipReason("capability handler is not statically known")
		case !tc.visitedSyms[c.Handler]:
			cov.AddSkipReason("handler body could not be located or parsed")
		case !tc.seeded[c.Handler]:
			cov.AddSkipReason("handler parameters could not be resolved to taint sources")
		default:
			cov.CapabilitiesAnalyzed++
		}
	}
	return cov
}

func (*Analyzer) Describe() analyzer.Description {
	return analyzer.Description{
		Name:    "taint",
		Purpose: "Traces MCP-reachable input (tool/prompt/resource arguments, environment variables, files, HTTP responses) to dangerous sinks across the call graph, including across files.",
		Threats: []string{
			"command injection", "path traversal", "SSRF", "SQL injection",
			"eval / dynamic code loading", "insecure deserialization", "server-side template injection",
		},
		Evidence: []model.EvidenceLevel{model.EvidenceDataflow},
		Active:   false,
		Limitations: []string{
			"a capability whose handler cannot be resolved to a symbol - a bound method, a handler chosen at runtime, a value assembled from a table - is not traced at all; it is reported as an unanalyzed capability, which downgrades the scan rather than passing",
			"propagation matches a tainted identifier by name in an expression's source text, not by walking its AST; a same-named variable shadowed in a nested scope is not distinguished",
			"no path-sensitivity: a variable tainted in one branch is treated as tainted after the branch, whichever way it went, and an assignment inside an if, a try, a switch arm or a loop body may add taint but never remove or weaken what is already known - so a default-value guard or a sanitizer that runs on only one branch leaves the flow reported",
			"a sanitizer is recognized by name against a fixed catalogue; a project's own hand-rolled validation function is invisible unless its own body is itself traced",
			fmt.Sprintf("interprocedural tracing uses the call graph's name-based resolution; ambiguous names and flows beyond %d nested helper calls stop the trace and appear in limits_hit, while cycles stop without a gap", maxDepth),
			fmt.Sprintf("a helper shared by more than %d distinct tainted-argument combinations across its callers has the rest left untraced, recorded in the result's limits_hit rather than silently dropped", maxSeedsPerSymbol),
			"a guard clause that tests containment of a normalized path and then returns, raises or throws clears path_traversal for that variable; a guard with an else branch, one whose exit is a continue or break, and one performed inside a helper function are all unrecognized and leave the flow reported",
			"a character-wise prefix check (JavaScript/TypeScript's startsWith, Go's strings.HasPrefix) only counts as containment when the value it compares against ends at a path separator; is_relative_to, Java's Path#startsWith and Rust's Path::starts_with are instead trusted to be anchored by predicate name and language alone, so a path already converted to a plain string before the comparison defeats that trust",
			"a containment guard is only honoured when its predicate decides the exit on its own: a condition joining it to anything other than a disequality on the same path - a feature flag, a trust level, a call - is treated as no guard at all and the flow stays reported",
			"a category cleared by a sanitizer or a containment guard stays cleared through every later transformation, except the decoders that can turn escaped text back into path syntax (decodeURIComponent, unquote, QueryUnescape and their kin), which drop it; a decoder matched only by a generic name, such as Java's URLDecoder.decode, is not among them",
			"a sink matched by method name is missed when an unrelated function of the same name is defined elsewhere in the repository, because the call resolves to that function instead; only the case where the shadowing function is the one containing the call is recognized",
			"a sink reached through a name is recognized only for the forms the alias table covers: a bare rebinding, a from-import, a renaming import, a CommonJS destructuring rename, a module alias, promisify, and a sink handed to asyncio.to_thread, run_in_executor or functools.partial",
			"a sink stored in a structure, chosen at runtime, or reached through an alias bound in another file is not a sink here",
			"a value read out of a collection by a tainted key is treated as untainted, on the reasoning that the values are the author's and only the choice among them is the caller's; a collection whose contents are themselves attacker-controlled is caught only when the collection's own name carries taint",
			"the callback-style sqlite3 API (db.all/get/run/each) is not matched as a SQL sink, because those method names are indistinguishable from ordinary collection, cache and router methods; the pg, mysql2 and better-sqlite3 entry points (query, execute, prepare) are matched",
			"a guard comparing against a bare separator literal (\"/\") constrains nothing and is not read as containment, but only a literal is examined: a root that reaches \"/\" through a constant or a computed value is taken at face value",
			"a value appended to a collection taints the collection only when the receiver is a plain local name: cmd.append(v) and args.push(v) are followed, self.items.append(v) and registry[key].push(v) are not, so a command assembled through a field or a nested element is not traced",
			"an argv array handed to a child process as a variable rather than written out at the call site cannot be read element by element; it is checked as one argument, so the position of the tainted value is unknown - which means a terminator or an option boundary inside such an array does not clear the flow, and a shell given an unreadable argv is reported as command injection rather than the weaker category",
		},
	}
}

// TaintWorkLimit is how many syntax nodes the taint walk visits before it stops between symbols.
// The largest trees in the regression set need about 7.5 million; the limit leaves room above that.
// Counting work, not time, makes the cut point the same on any machine.
const TaintWorkLimit = 25_000_000

// workLimit defaults to TaintWorkLimit; tests lower it
var workLimit uint64 = TaintWorkLimit

// overWorkLimit records and reports that the walk has done its share of work
func (c *ctx) overWorkLimit() bool {
	if c.work > workLimit {
		c.workLimitHit = true
	}
	return c.workLimitHit
}

// walkAll seeds every handler, then walks every function no handler reached
func (c *ctx) walkAll(ctx context.Context) {
	// Seed every handler from its own capability, even if another trace already reached it. That
	// trace carried different arguments; the (symbol, seed) guard still prevents duplicate work,
	// and replay carries what the first walk found to the later callers. Walk in a fixed order: the (symbol, seed) guard lets the first trace into a shared helper
	// stand for every later one, so map order would decide which handler a finding names
	ordered := orderedSymbols(c.g)
	for _, sym := range ordered {
		if ctx.Err() != nil || c.overWorkLimit() {
			break
		}
		if seed := c.seedFor(sym); seed != nil {
			c.analyzeSymbol(sym, seed, 0)
		}
	}
	// A handler that reads what another call stored - run_jobs over the jobs add_job queued - is
	// walked again with the stored taint added to its own arguments
	for _, sym := range ordered {
		if ctx.Err() != nil || c.overWorkLimit() || len(c.stored) == 0 {
			break
		}
		seed := c.seedFor(sym)
		if seed == nil {
			continue
		}
		if stored := c.storedSeed(sym); stored != nil {
			merged := make(map[string]taintInfo, len(seed)+len(stored))
			maps.Copy(merged, seed)
			maps.Copy(merged, stored)
			c.analyzeSymbol(sym, merged, 0)
		}
	}
	// Everything else: a plain function can still introduce taint on its
	// own (an environment variable, a file, an HTTP response) and reach a
	// sink entirely within itself, with no handler involved - and it can
	// read what a handler stored (a scheduler loop over queued commands)
	for _, sym := range ordered {
		if ctx.Err() != nil || c.overWorkLimit() {
			break
		}
		if c.visitedSyms[sym.ID] {
			continue
		}
		c.analyzeSymbol(sym, nil, 0)
		if stored := c.storedSeed(sym); stored != nil {
			c.analyzeSymbol(sym, stored, 0)
		}
	}
}
