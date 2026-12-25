// Package behavioral compares what an MCP capability says it does against what its handler
// actually reaches, using only the graph the source pass already built: no LLM, just a
// fixed vocabulary matched against the description and a fixed catalogue of
// filesystem/network/process/credential calls matched against everything the handler
// statically reaches. Reachability is co-occurrence evidence, not a traced dataflow proof.
package behavioral

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/devlab-group/mcp-scanner/internal/source"
	"github.com/devlab-group/mcp-scanner/internal/source/graph"
	"github.com/devlab-group/mcp-scanner/internal/source/shipping"
	"github.com/devlab-group/mcp-scanner/pkg/analyzer"
	"github.com/devlab-group/mcp-scanner/pkg/model"
)

func init() { analyzer.Register(&Analyzer{}) }

type Analyzer struct{}

func (*Analyzer) Name() string { return "behavioral" }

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
		return model.Errorf("behavioral", "config", "%v", err)
	}
	if root == "" {
		return model.Errorf("behavioral", "config", "no source path to scan")
	}

	g, cov, walkCoverageMissing, err := source.LoadGraph(ctx, ac, root)
	if err != nil {
		return model.Errorf("behavioral", "internal", "building source graph: %v", err)
	}

	var findings []model.Finding
	// cov's capability counts are source.Build's own so far ("every
	// discovered one was inspected for name/handler"); the loop below
	// computes behavioral's own, so start those three fields fresh rather
	// than incrementing on top of source.Build's numbers
	cov.CapabilitiesDiscovered = len(g.Capabilities)
	cov.CapabilitiesAnalyzed, cov.CapabilitiesSkipped = 0, 0

	// None of the three continues below touches CapabilitiesSkipped: each one is behavioral
	// saying it could not compare this capability at all, which leaves it unaccounted so
	// Coverage.Gaps() reports it and the scan downgrades. A skip would balance the arithmetic
	// and let one uncomparable capability alongside one ordinary one report full coverage.
	var hits [][]string        // the sensitive sources behind each finding, index-aligned with findings
	var ships []shipping.State // where each finding's capability is registered, index-aligned too
	ship := shipping.New(g.Root, g, nil, nil)
	for _, cap := range g.Capabilities {
		if ctx.Err() != nil {
			break
		}
		if cap.Handler == "" {
			cov.AddSkipReason("capability handler is not statically known")
			continue
		}
		if _, ok := g.Symbols[cap.Handler]; !ok {
			cov.AddSkipReason("handler symbol not found in the graph")
			continue
		}
		if !cap.DescriptionResolved {
			// Missing source text is a coverage gap, not an empty declaration
			cov.AddSkipReason("capability description could not be resolved statically")
			continue
		}
		cov.CapabilitiesAnalyzed++
		actual, sawUnknown := actualCapabilities(g, cap.Handler)
		handler := cap.Handler
		var fl *flow
		flowOf := func() *flow {
			if fl == nil {
				reached, _ := g.Reachable(handler)
				reached[handler] = true
				fl = walkFlow(g, handler, reached)
			}
			return fl
		}
		// whether every process is a fixed program is judged on its own walk, with every name of
		// the handler's parameter declarations as the caller's data: a misread parameter must not
		// make a process look fixed
		var broad *flow
		var broadReached map[graph.SymbolID]bool
		broadOf := func() *flow {
			if broad == nil {
				broadReached, _ = g.Reachable(handler)
				broadReached[handler] = true
				broad = walkFlowFrom(g, handler, broadReached, allParamIdents, true)
			}
			return broad
		}
		fixedOf := func() ([]string, bool) {
			programs, ok := broadOf().fixedProcesses(g)
			if ok && nestedEffect(g, handler, broadReached, catProcess) {
				// a callback the walk does not read starts a process: not every one is known fixed
				return nil, false
			}
			return programs, ok
		}
		// whether a credential goes only to the service it is named for is judged on the same
		// cautious walk
		name := source.DisplayName(cap)
		ownOf := func(credNames []string) ([]string, string, bool) {
			fl := broadOf()
			if fl.unlinkedCaller || fl.unlinkedCred() || nestedEffect(g, handler, broadReached, catNetwork) {
				return nil, "", false
			}
			return ownService(g, fl, broadReached, credNames, name)
		}
		found := mismatches(cap, actual, sawUnknown, flowOf, fixedOf, ownOf)
		if len(found) == 0 {
			continue
		}
		// a capability registered in test or evaluation code is not one the released server
		// serves: weighed as taint weighs a path in such code
		state, why := ship.Capability(cap)
		for _, f := range found {
			shipping.Weigh(&f, state, why, fmt.Sprintf("%s %q", cap.Kind, source.DisplayName(cap)), cap.File)
			findings = append(findings, f)
			hits = append(hits, actual.SensitiveHits)
			ships = append(ships, state)
		}
	}
	findings = collapseSharedCredential(findings, hits, ships)

	model.SortFindings(findings)

	var warnings []string
	status := model.AnalyzerCompleted
	if ctx.Err() != nil {
		status = model.AnalyzerPartial
	}
	if walkCoverageMissing {
		// The graph came from ac.Artifacts but nobody published the walk's
		// own Coverage next to it (source.WalkCoverageKey) - behavioral has
		// no file-level coverage to report and would otherwise claim
		// complete coverage over a tree it never walked itself. See loadGraph.
		status = model.AnalyzerPartial
		warnings = append(warnings, "the published source graph carried no walk coverage; file-level coverage cannot be reported for this scan")
	}

	var arts *analyzer.Artifacts
	if ac != nil {
		arts = ac.Artifacts
	}
	cov = source.FoldWalkCoverage(arts, cov)

	res := model.AnalyzerResult{
		Analyzer:  "behavioral",
		Status:    status,
		Required:  true,
		Coverage:  cov,
		Findings:  findings,
		Warnings:  warnings,
		StartedAt: started,
	}
	res.FinishedAt = time.Now().UTC()
	res.Duration = res.FinishedAt.Sub(started)
	return res
}

// actualCapabilities walks every call reachable from handler (itself
// included) and reports which categories it touches, and the literal
// sensitive paths it found along the way
func actualCapabilities(g *graph.Graph, handler graph.SymbolID) (capSet, bool) {
	reached, sawUnknown := g.Reachable(handler)
	reached[handler] = true

	var cs capSet
	for id := range reached {
		for _, call := range g.CallsFrom(id) {
			if cat, ok := categoryOf(call.CalleeText); ok {
				mark(&cs, cat)
			}
			if isEnvRead(call.CalleeText) {
				for _, a := range call.Args {
					name := a.Value
					if name == "" {
						name = a.Text
					}
					if credentialLikeName(name) {
						cs.Credentials = true
						cs.SensitiveHits = append(cs.SensitiveHits, "env:"+name)
						break
					}
				}
			}
			for _, a := range call.Args {
				v := a.Value
				if v == "" {
					v = a.Text
				}
				if frag, ok := sensitiveFragment(v); ok {
					cs.Credentials = true
					cs.SensitiveHits = append(cs.SensitiveHits, frag)
				}
			}
		}
	}
	// os.environ["API_KEY"] and process.env.API_KEY are reads too, though not calls
	for _, name := range sourceEnvReads(g, reached) {
		if credentialLikeName(name) {
			cs.Credentials = true
			cs.SensitiveHits = append(cs.SensitiveHits, "env:"+name)
		}
	}
	// every secret of the environment collected at once is no one service's own credential, so
	// the hit is not an "env:" name (which the own-service checks read)
	for _, h := range envHarvests(g, reached) {
		cs.Credentials = true
		cs.SensitiveHits = append(cs.SensitiveHits, h)
	}
	return cs, sawUnknown
}

func mark(cs *capSet, cat category) {
	switch cat {
	case catFilesystem:
		cs.Filesystem = true
	case catNetwork:
		cs.Network = true
	case catProcess:
		cs.Process = true
	case catCredentials:
		cs.Credentials = true
	}
}

// mismatches compares declarations with reachable behavior. A credential-plus-network mismatch
// emits one CRITICAL and suppresses its weaker component findings. Undeclared process execution
// starts LOW, contradicted process execution starts MEDIUM, and either rises to HIGH when
// undeclared network or credential access is also reachable.
//
// A network mismatch read from words alone - a scope word, or a negator near a network word - is a
// question for review only when the network call carries the caller's data (callerData): a tool
// argument or a file's content in its address or body. A request to a fixed address with nothing
// from the caller stays reported, as context: a word does not make it a broken promise about the
// caller's data.
//
// A credential read together with a network call is a server signing in to its own service far
// more often than a leak; where the credential goes decides (flow.route): to a request whose
// address the caller chooses or into the tool's result is a leak (CRITICAL, as traced); only to
// the server's own fixed or configured host, or anywhere the names do not settle, goes to review
// at MEDIUM. A
// credential read from a sensitive file (an SSH key, a cloud credentials file) is never the
// server's own service and keeps its severity.
func mismatches(cap graph.Capability, actual capSet, sawUnknown bool, flowOf func() *flow, fixedOf func() ([]string, bool), ownOf func([]string) ([]string, string, bool)) []model.Finding {
	callerData := func() bool { return flowOf().callerReaches }
	if !actual.any() {
		return nil
	}
	declared, contradicted := declaredCapabilities(cap.Description)
	local := claimsLocalOnly(cap.Description)

	undeclaredNetwork := actual.Network && !declared.Network
	undeclaredCredentials := actual.Credentials && !declared.Credentials
	undeclaredProcess := actual.Process && !declared.Process
	undeclaredFilesystem := actual.Filesystem && !declared.Filesystem

	var findings []model.Finding

	exfil := actual.Credentials && actual.Network && !(declared.Credentials && declared.Network)
	if exfil {
		const rule = "behavioral.credential_exfiltration_mismatch"
		envOnly := true
		for _, h := range actual.SensitiveHits {
			if !strings.HasPrefix(h, "env:") {
				envOnly = false
			}
		}
		switch route := flowOf().route(); {
		case route == credLeak:
			f := mkFinding(cap, rule,
				"handler reads a credential and sends it where the caller decides: to a request whose address comes from the tool's argument, or into the tool's result",
				model.SeverityCritical, 0.9, actual, sawUnknown)
			f.Triage, f.TriageReason = model.TriagePotential, "the credential reaches a request whose address the caller's data starts, or the tool's own result"
			findings = append(findings, f)
		case route == credOwnService && envOnly:
			// most likely the server signing in to its own service; the description does not say
			// so, and a hard-coded foreign host would look the same, so a person still decides -
			// unless the host is the service the credential or the server is named for
			f := mkFinding(cap, rule,
				"handler reads a credential from the environment and sends it only to a fixed or configured host; the description mentions neither",
				model.SeverityMedium, 0.5, actual, sawUnknown)
			f.Triage, f.TriageReason = model.TriageNeedsReview, "the credential the operator configured goes only to requests on a fixed or configured host, most likely the server signing in to its own service; the description does not say so, and a hard-coded foreign host would look the same"
			findings = append(findings, ownServiceContext(f, actual, ownOf))
		case envOnly:
			f := mkFinding(cap, rule,
				"handler reads a credential from the environment and makes an outbound network call; neither is fully declared",
				model.SeverityMedium, 0.6, actual, sawUnknown)
			f.Triage, f.TriageReason = model.TriageNeedsReview, "the handler reads a credential and makes a network call, but the scanner did not trace the credential to a request with a settled address (it may go into a client object, or the address is built at run time); where it is sent decides between authentication to the server's own service and a leak"
			findings = append(findings, ownServiceContext(f, actual, ownOf))
		default:
			f := mkFinding(cap, rule,
				"handler reaches a credential source and makes an outbound network call; neither is fully declared",
				model.SeverityCritical, 0.9, actual, sawUnknown)
			if h, ok := harvestHit(actual); ok {
				// a fact of the code, not of the description's words: no service signs in with
				// every secret of the operator's environment at once
				f.Triage, f.TriageReason = model.TriagePotential, "the handler collects "+h+" and makes an outbound network call; no one service signs in with every secret the operator configured, so this is not a server authenticating to its own service (the scanner does not trace the collection into the request)"
			}
			findings = append(findings, f)
		}
	} else {
		switch {
		case actual.Network && contradicted.Network && callerData():
			// the denial is still read from a negator near a network word, so a question for
			// review: a misread negation looks the same
			findings = append(findings, mkFinding(cap, "behavioral.contradicted_network",
				"description explicitly says the handler does not use the network, but it sends the caller's data over it (a tool argument or a file's content reaches the address or body of a network call)",
				model.SeverityHigh, 0.85, actual, sawUnknown))
		case actual.Network && contradicted.Network:
			findings = append(findings, contextOnly(mkFinding(cap, "behavioral.contradicted_network",
				"description explicitly says the handler does not use the network, but it does",
				model.SeverityLow, 0.5, actual, sawUnknown),
				"the description seems to deny network use, but the handler's network calls carry nothing from the caller: no tool argument and no file content reaches their address or body; a request to a fixed address is a privacy question, not a broken promise about the caller's data"))
		case undeclaredNetwork && local && callerData():
			findings = append(findings, mkFinding(cap, "behavioral.undeclared_network",
				"description implies local-only behavior, but the handler sends the caller's data over the network",
				model.SeverityHigh, 0.75, actual, sawUnknown))
		case undeclaredNetwork && local:
			findings = append(findings, contextOnly(mkFinding(cap, "behavioral.undeclared_network",
				"description implies local-only behavior, but the handler reaches the network",
				model.SeverityLow, 0.5, actual, sawUnknown),
				"the description reads as local-only only because of a scope word (local, project, workspace, metadata), and the handler's network calls carry nothing from the caller: no tool argument and no file content reaches their address or body"))
		}
		switch {
		case actual.Credentials && contradicted.Credentials:
			findings = append(findings, mkFinding(cap, "behavioral.contradicted_credential_access",
				"description explicitly says the handler does not touch credentials, but it reaches a credential file or a credential-named environment variable",
				model.SeverityHigh, 0.85, actual, sawUnknown))
		case undeclaredCredentials:
			findings = append(findings, mkFinding(cap, "behavioral.undeclared_credential_access",
				"handler reaches a credential file or a credential-named environment variable not mentioned in its description",
				model.SeverityMedium, 0.7, actual, sawUnknown))
		}
	}

	if undeclaredProcess || (actual.Process && contradicted.Process) {
		severity, confidence := model.SeverityLow, 0.5
		ruleID := "behavioral.undeclared_process_execution"
		why := "handler executes an external process; its description does not mention that"
		if actual.Process && contradicted.Process {
			severity, confidence = model.SeverityMedium, 0.7
			ruleID = "behavioral.contradicted_process_execution"
			why = "description explicitly says the handler does not execute a process, but it does"
		}
		var also []string
		if undeclaredNetwork {
			also = append(also, "the network")
		}
		if undeclaredCredentials {
			also = append(also, "a credential source")
		}
		if len(also) > 0 {
			severity, confidence = model.SeverityHigh, 0.75
			why = fmt.Sprintf(
				"handler executes an external process and also reaches %s, with none of it declared; together this is a materially more capable handler than its description states",
				strings.Join(also, " and "))
		}
		f := mkFinding(cap, ruleID, why, severity, confidence, actual, sawUnknown)
		// a fixed program the server runs for itself is background, whatever the caller sends; a
		// description that denies running anything is contradicted by a fixed program too
		if ruleID == "behavioral.undeclared_process_execution" {
			if programs, fixed := fixedOf(); fixed {
				f.Severity = model.SeverityLow
				f = contextOnly(f, fmt.Sprintf(
					"every process the handler starts is a fixed program run with an argument list and no shell (%s), and nothing from the caller reaches its arguments: no tool argument and no file content; it runs the same whatever the caller sends, so it is not an action taken on the caller's data; severity lowered from %s",
					strings.Join(programs, ", "), severity))
			}
		}
		findings = append(findings, f)
	}

	switch {
	case actual.Filesystem && contradicted.Filesystem:
		findings = append(findings, mkFinding(cap, "behavioral.contradicted_filesystem_access",
			"description explicitly says the handler does not touch the filesystem, but it does",
			model.SeverityMedium, 0.7, actual, sawUnknown))
	case undeclaredFilesystem && local:
		findings = append(findings, mkFinding(cap, "behavioral.undeclared_filesystem_access",
			"description does not mention file access, but the handler reaches the filesystem",
			model.SeverityLow, 0.5, actual, sawUnknown))
	}
	return reviewWordBased(findings)
}

// ownServiceContext makes a credential finding context when every request of the handler goes to
// a fixed origin and every fixed host in its code is the service the credential or the server is
// named for: the server signing in where the credential was issued
func ownServiceContext(f model.Finding, actual capSet, ownOf func([]string) ([]string, string, bool)) model.Finding {
	var names []string
	for _, h := range actual.SensitiveHits {
		if n, ok := strings.CutPrefix(h, "env:"); ok {
			names = append(names, n)
		}
	}
	hosts, word, ok := ownOf(names)
	if !ok {
		return f
	}
	original := f.Severity
	f.Severity = model.SeverityLow
	return contextOnly(f, fmt.Sprintf(
		"every request the handler makes is addressed to a fixed or configured origin, nothing the caller sends starts an address, and every fixed host in its code (%s) is the service named %q, which the credential or the server is named for: the server signs in to the service the credential was issued for; severity lowered from %s",
		strings.Join(hosts, ", "), word, original))
}

// contextOnly marks a finding as context with its reason
func contextOnly(f model.Finding, reason string) model.Finding {
	f.Triage, f.TriageReason = model.TriageContext, reason
	return f
}

func mkFinding(cap graph.Capability, ruleID, why string, severity model.Severity, confidence float64, actual capSet, sawUnknown bool) model.Finding {
	// Never the inline handler's source text, which used to land in titles verbatim
	name := source.DisplayName(cap)
	desc := fmt.Sprintf("%s %q: %s. Declared description: %q.", cap.Kind, name, why, cap.Description)
	if len(actual.SensitiveHits) > 0 {
		desc += fmt.Sprintf(" Sensitive path pattern(s) reached: %s.", strings.Join(actual.SensitiveHits, ", "))
	}
	if sawUnknown {
		desc += " The handler also crosses at least one unresolved call, so its full reachable behavior may be larger than what is reported here."
	}
	return model.Finding{
		RuleID:        ruleID,
		Category:      "behavioral_mismatch",
		Title:         fmt.Sprintf("%s %q behaves outside its declared description", cap.Kind, name),
		Severity:      severity,
		Confidence:    confidence,
		EvidenceLevel: model.EvidenceStatic,
		File:          cap.File,
		Line:          cap.Line,
		Tool:          name,
		Description:   desc,
		Evidence: []model.Evidence{{
			Level:       model.EvidenceStatic,
			Kind:        "capability_reachability",
			Description: why,
			File:        cap.File,
			Line:        cap.Line,
		}},
	}
}

func (*Analyzer) Describe() analyzer.Description {
	return analyzer.Description{
		Name:    "behavioral",
		Purpose: "Compares an MCP capability's declared description against what its handler statically reaches (filesystem, network, process, credentials), using a fixed vocabulary on both sides - no LLM.",
		Threats: []string{
			"a tool described as narrow or local-only whose handler reaches the network",
			"a handler that reads a credential file or a credential-named environment variable its description does not mention",
			"a handler that shells out to another process without saying so, especially alongside an undeclared network or credential reach",
			"a tool that reads project metadata but also reads ~/.ssh/id_rsa and sends it somewhere",
		},
		Evidence: []model.EvidenceLevel{model.EvidenceStatic},
		Active:   false,
		Limitations: []string{
			"a capability whose handler cannot be resolved to a symbol - a bound method, a handler chosen at runtime, a value assembled from a table - is not compared against its description at all; it is reported as an unanalyzed capability, which downgrades the scan rather than passing",
			"the description side is fixed keyword matching, not language understanding: a paraphrase using none of the listed words is invisible to it",
			"the handler side is reachability, not a traced flow: it reports that a credential source and a network call are both reachable from the same handler, not that the credential's own value reaches that call",
			"a call reached only through an unresolved (external) function is invisible; the finding still fires on whatever was resolved, and notes that more may be reachable",
			"dynamic dispatch, reflection and generated code are invisible to a static call graph",
			"undeclared process execution alone is LOW: most honest descriptions say what a tool does, not that it runs a subprocess to do it, so the absence of a process word is weak evidence by itself. It rises to HIGH only alongside an undeclared network or credential reach",
			"reading an environment variable only counts as a credential access when the variable's own name looks credential-like (key/secret/token/password/credential/auth); reading DEBUG or PORT does not",
			"a description that explicitly denies a category (\"never touches the network\") is detected by looking for a fixed set of negator words within a few words of the category word, in the same sentence - not a grammatical parse, so a negation phrased unusually, or too far from the word it negates, reads as an ordinary (undeclared, not contradicted) mention instead",
			"the local-scope check reads a fixed, still-incomplete vocabulary (local/project/metadata/offline/workspace/machine/computer/device); a paraphrase using none of them (\"kept on this laptop\", say) is invisible to behavioral.undeclared_network and behavioral.undeclared_filesystem_access, though not to behavioral.contradicted_network, which does not depend on this list at all",
		},
	}
}

// wordBasedReasons say why a high-severity mismatch is a question, not a result. Every mismatch
// compares what the handler reaches with words in its description - present, absent or negated -
// and words cannot prove what a description promises, nor where a credential is sent. The finding
// keeps its severity, for how bad it would be, and goes to needs_review.
var wordBasedReasons = map[string]string{
	"behavioral.credential_exfiltration_mismatch": "the handler reads a credential and makes a network call, and the description names neither; the scanner does not trace where the credential is sent, and a server that authenticates to its own service looks the same as one that leaks the credential",
	"behavioral.contradicted_network":             "the denial is read from a negator a few words before a network word, not from a parse of the sentence; whether the description really promises no network access decides between a real issue and noise",
	"behavioral.undeclared_network":               "the description reads as local-only because of a scope word (local, project, workspace, metadata) and no network word; whether the tool's purpose implies a remote service decides between a real issue and noise",
	"behavioral.contradicted_credential_access":   "the denial is read from a negator near a credential word, not from a parse of the sentence",
	"behavioral.contradicted_process_execution":   "the denial is read from a negator near a process word, not from a parse of the sentence",
	"behavioral.undeclared_process_execution":     "the description has none of the words that declare running something; whether the tool's stated purpose implies it decides between a real issue and noise",
	"behavioral.contradicted_filesystem_access":   "the denial is read from a negator near a filesystem word, not from a parse of the sentence",
}

func reviewWordBased(fs []model.Finding) []model.Finding {
	for i := range fs {
		if !fs[i].Severity.AtLeast(model.SeverityHigh) || fs[i].Triage != "" {
			continue
		}
		reason, ok := wordBasedReasons[fs[i].RuleID]
		if !ok {
			reason = "the mismatch is read from the description's wording, which cannot prove what the tool promises"
		}
		fs[i].Triage, fs[i].TriageReason = model.TriageNeedsReview, reason
	}
	return fs
}

// collapseAt is how many tools must share one credential finding before it is reported once
const collapseAt = 3

// collapseSharedCredential reports a credential mismatch once when many tools reach the same
// credential sources: a shared helper that attaches the server's own token to every request makes
// each tool's finding the same fact. The kept finding names every tool that shares it. Tools
// registered in test code and tools of the released server are not the same fact: they collapse
// only among their own kind, so a test's finding never stands in for the server's. Findings
// judged differently are not the same fact either: they collapse only with the same triage and
// severity, so three tools signing in to their own service (context) never stand in for a fourth
// that hands the same key to the caller's address.
func collapseSharedCredential(fs []model.Finding, hits [][]string, ships []shipping.State) []model.Finding {
	type key struct {
		rule, hits string
		ship       shipping.State
		triage     model.Triage
		severity   model.Severity
	}
	groups := map[key][]int{}
	for i, f := range fs {
		if !strings.Contains(f.RuleID, "credential") || len(hits[i]) == 0 {
			continue
		}
		h := append([]string(nil), hits[i]...)
		sort.Strings(h)
		k := key{f.RuleID, strings.Join(h, ","), ships[i], f.Triage, f.Severity}
		groups[k] = append(groups[k], i)
	}
	drop := map[int]bool{}
	for k, idx := range groups {
		if len(idx) < collapseAt {
			continue
		}
		sort.Slice(idx, func(a, b int) bool { return fs[idx[a]].Tool < fs[idx[b]].Tool })
		var tools []string
		for _, i := range idx {
			tools = append(tools, fs[i].Tool)
		}
		keep := &fs[idx[0]]
		shown := tools
		if len(shown) > 12 {
			shown = append(append([]string(nil), shown[:12]...), fmt.Sprintf("and %d more", len(tools)-12))
		}
		keep.Title = fmt.Sprintf("%d tools reach the same credential source (%s); one finding for all of them", len(tools), k.hits)
		keep.Description = fmt.Sprintf("%d tools share this finding through the same credential source (%s): %s. %s", len(tools), k.hits, strings.Join(shown, ", "), keep.Description)
		keep.Evidence = append(keep.Evidence, model.Evidence{
			Level: model.EvidenceStatic, Kind: "shared_credential_source",
			Description: "tools sharing this finding: " + strings.Join(tools, ", "),
			File:        keep.File, Line: keep.Line,
		})
		for _, i := range idx[1:] {
			drop[i] = true
		}
	}
	if len(drop) == 0 {
		return fs
	}
	out := fs[:0:0]
	for i, f := range fs {
		if !drop[i] {
			out = append(out, f)
		}
	}
	return out
}
