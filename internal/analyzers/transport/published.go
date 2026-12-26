package transport

import (
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/devlab-group/mcp-scanner/pkg/model"
)

// exposure is one recipe that puts an endpoint on the network, and how much of that was read
type exposure struct {
	recipe *recipe
	port   publication
	// opens says why the server listens beyond the container's loopback
	opens string
	// assumed is set when the listen address could not be read: a command that publishes a port is
	// taken to work, which needs a server that listens on every interface
	assumed bool
}

// exposures matches the recipes of the tree to its endpoints
func (a *analysis) exposures(groups []endpointGroup) map[int][]exposure {
	out := map[int][]exposure{}
	open := false
	for _, g := range groups {
		open = open || !guarded(g)
	}
	if !open {
		return out
	}
	recipes, files := a.recipes()
	documented := map[string]bool{} // directories whose own command or service was read
	for i := range recipes {
		r := &recipes[i]
		if r.once() {
			continue
		}
		base, cands := a.startedBy(r, groups)
		if len(cands) == 0 {
			continue
		}
		df := dockerfileFor(files, r, base)
		for _, gi := range a.pick(r, df, base, cands, groups) {
			documented[groups[gi].scope] = true
			if e, ok := a.exposes(r, df, &groups[gi]); ok {
				out[gi] = append(out[gi], e)
			}
		}
	}
	for i := range files {
		df := &files[i]
		if !df.expose || examplePath.MatchString(df.file) {
			continue
		}
		r := &recipe{site: site{File: df.file, Line: df.line, Detail: "the image's defaults"}, kind: recipeImage, base: a.scopeOf(df.file), env: map[string]string{}, required: map[string]bool{}, builds: true}
		base, cands := a.startedBy(r, groups)
		for _, gi := range a.pick(r, df, base, cands, groups) {
			if documented[groups[gi].scope] {
				// the project's own command decides whether the image's port is published
				continue
			}
			if e, ok := a.exposes(r, df, &groups[gi]); ok {
				out[gi] = append(out[gi], e)
			}
		}
	}
	for _, es := range out {
		sort.SliceStable(es, func(i, j int) bool {
			if es[i].assumed != es[j].assumed {
				return !es[i].assumed
			}
			return es[i].recipe.kind < es[j].recipe.kind
		})
	}
	return out
}

// once reports a command that signs in or sets something up and ends. Its port is for that step,
// such as the callback of an OAuth sign-in.
func (r *recipe) once() bool {
	return len(r.args) > 0 && onceCommand.MatchString(r.args[0]) || slices.ContainsFunc(r.args, onceFlag.MatchString)
}

// startedBy returns the endpoints of the package a recipe starts. An image holds what its build
// context holds, so a service built from a directory with no endpoint is another service. A command
// in a document is matched to the document's directory, or the nearest one above it. A recipe that
// could start several packages is matched by the image's name, and dropped when that does not
// settle it.
func (a *analysis) startedBy(r *recipe, groups []endpointGroup) (string, []int) {
	if !r.builds && !a.ownImage(r, groups) {
		return "", nil
	}
	base := path.Clean(r.base)
	if base == "." {
		base = ""
	}
	fixed := r.kind != recipeRun && r.builds
	if r.dockerfile != "" {
		if s := a.scopeOf(r.dockerfile); s != "" && inScope(s, base) {
			base = s
		}
	}
	for {
		if base == "." {
			base = ""
		}
		scopes := map[string][]int{}
		for i, g := range groups {
			if base == "" || g.scope == base || strings.HasPrefix(g.scope, base+"/") || strings.HasPrefix(g.file, base+"/") {
				scopes[g.scope] = append(scopes[g.scope], i)
			}
		}
		switch {
		case len(scopes[base]) > 0:
			return base, scopes[base]
		case len(scopes) == 1:
			for _, v := range scopes {
				return base, v
			}
		case len(scopes) > 1:
			image := imageName(r.image)
			for s, v := range scopes {
				if n := comparableName(path.Base(s)); len(n) >= 4 && image == n {
					return s, v
				}
			}
			return "", nil
		}
		if base == "" || fixed {
			return "", nil
		}
		base = path.Dir(base)
	}
}

// ownImage reports whether an image the recipe names is this repository's: named like the
// repository, its package or a program it installs, or an MCP server where no other is known
func (a *analysis) ownImage(r *recipe, groups []endpointGroup) bool {
	image := imageName(r.image)
	if len(image) < 3 || strings.Contains(r.image, "$") && !strings.Contains(r.image, "/") {
		return false
	}
	names := []string{path.Base(a.g.Root)}
	for _, g := range groups {
		names = append(names, path.Base(g.scope), a.packageName(g.scope))
	}
	for _, n := range names {
		if n = comparableName(n); len(n) >= 4 && (image == n || strings.HasSuffix(n, image) && len(image) >= 6 || strings.HasSuffix(image, n) || strings.HasPrefix(image, n)) {
			return true
		}
	}
	return strings.Contains(image, "mcp") && !inspector.MatchString(image)
}

var pyprojectName = regexp.MustCompile(`(?m)^name\s*=\s*["']([\w.-]+)["']`)

func (a *analysis) packageName(scope string) string {
	var pkg struct {
		Name string `json:"name"`
	}
	if json.Unmarshal([]byte(a.rawFile(path.Join(scope, "package.json"))), &pkg) == nil && pkg.Name != "" {
		return path.Base(pkg.Name)
	}
	if m := pyprojectName.FindStringSubmatch(a.rawFile(path.Join(scope, "pyproject.toml"))); m != nil {
		return m[1]
	}
	return ""
}

// dockerfileFor is the Dockerfile a recipe's image comes from: the one it builds, or the plainly
// named one of the directory
func dockerfileFor(files []dockerfile, r *recipe, dir string) *dockerfile {
	var best *dockerfile
	for i := range files {
		f := &files[i]
		if r.dockerfile != "" {
			if f.file == r.dockerfile {
				return f
			}
			continue
		}
		d := path.Dir(f.file)
		if d == "." {
			d = ""
		}
		if d != dir && d != path.Join(dir, "docker") {
			continue
		}
		if best == nil || strings.EqualFold(path.Base(f.file), "Dockerfile") && !strings.EqualFold(path.Base(best.file), "Dockerfile") {
			best = f
		}
	}
	return best
}

// command is everything the container runs: the image's entry point and the recipe's arguments
func command(r *recipe, df *dockerfile) []string {
	if df == nil {
		return r.args
	}
	out := append([]string{}, df.entry...)
	if len(r.args) > 0 {
		return append(out, r.args...)
	}
	return append(out, df.cmd...)
}

// pick chooses which of a package's endpoints the recipe starts. A command that names a source
// file starts that file and what it loads, and no other endpoint. Without one, an authenticated
// endpoint among several leaves the choice open, and nothing is reported; otherwise the first that
// is not example code stands for the server.
func (a *analysis) pick(r *recipe, df *dockerfile, base string, cands []int, groups []endpointGroup) []int {
	if len(cands) == 0 {
		return nil
	}
	cmd := command(r, df)
	if len(cmd) == 0 && df != nil && otherPrograms[imageName(df.from)] || len(cmd) > 0 && otherPrograms[path.Base(cmd[0])] {
		return nil
	}
	if entries := a.entryFiles(cmd, base); len(entries) > 0 {
		files := make([]string, len(cands))
		for i, gi := range cands {
			files[i] = groups[gi].file
		}
		if loaded := a.loadedFiles(groups[cands[0]].scope, entries, files); loaded != nil {
			var started []int
			for i, gi := range cands {
				if loaded[files[i]] {
					started = append(started, gi)
				}
			}
			cands = started
		}
	}
	if len(cands) < 2 {
		return cands
	}
	var first []int
	for _, gi := range cands {
		g := groups[gi]
		if guarded(g) {
			return nil
		}
		if len(first) == 0 && !examplePath.MatchString(g.file) {
			first = []int{gi}
		}
	}
	return first
}

// inlineImport is a module the code of python -c "..." imports
var inlineImport = regexp.MustCompile(`(?:^|[;\n])\s*(?:from|import)\s+([A-Za-z_][\w.]*)`)

// entryFiles are the source files a command names, as a path (python src/server.py, node
// dist/index.js) or as a Python module (python -m pkg.server, uvicorn pkg.app:app). Only paths
// under base are looked up, with the image's own working directory left off.
func (a *analysis) entryFiles(cmd []string, base string) []string {
	var out []string
	has := func(p string) bool {
		if gf := a.g.Files[p]; gf != nil {
			out = append(out, p)
			return true
		}
		return false
	}
	module := func(name string) {
		file := strings.ReplaceAll(name, ".", "/")
		for _, dir := range []string{base, path.Join(base, "src")} {
			if has(path.Join(dir, file)+".py") || has(path.Join(dir, file, "__main__.py")) || has(path.Join(dir, file, "__init__.py")) {
				break
			}
		}
	}
	for i, w := range cmd {
		if ext := path.Ext(w); codeExt[ext] {
			parts := strings.Split(strings.TrimPrefix(path.Clean(w), "/"), "/")
			found := false
			for from := 0; from < len(parts) && !found; from++ {
				// a compiled file and its source can both be here: the endpoint is read in either
				for _, target := range sourceOf(path.Join(parts[from:]...)) {
					stem := path.Join(base, strings.TrimSuffix(target, ext))
					for _, e := range []string{ext, ".ts", ".tsx", ".mts"} {
						if has(stem + e) {
							found = true
							break
						}
					}
				}
			}
			continue
		}
		if i > 0 && cmd[i-1] == "-c" && strings.HasPrefix(path.Base(cmd[0]), "python") {
			// the program is given inline: what it imports is what it starts
			for _, m := range inlineImport.FindAllStringSubmatch(w, -1) {
				module(m[1])
			}
			continue
		}
		name, _, colon := strings.Cut(w, ":")
		if !colon && (i == 0 || cmd[i-1] != "-m") || strings.ContainsAny(name, "/-$ ") || name == "" {
			continue
		}
		module(name)
	}
	return out
}

// guarded reports an endpoint whose authentication is always on
func guarded(g endpointGroup) bool {
	for _, s := range g.auth {
		if !s.Conditional {
			return true
		}
	}
	return false
}

// exposes decides whether a recipe puts the endpoint on the network without a login
func (a *analysis) exposes(r *recipe, df *dockerfile, g *endpointGroup) (exposure, bool) {
	e := exposure{recipe: r}
	if guarded(*g) || a.recipeSetsToken(r, g) || a.recipeTurnsLoginOn(r, df, g.scope) {
		return e, false
	}
	switch r.kind {
	case recipeImage:
		if !servesHTTP(r, df) {
			return e, false
		}
	default:
		pub, ok := r.published()
		if !ok && r.hostNet {
			pub, ok = publication{text: "the host's own network", bind: bindAll}, true
		}
		if !ok || pub.bind != bindAll {
			return e, false
		}
		e.port = pub
	}
	b, why := listenIn(r, df, g)
	switch {
	case b == bindAll:
		e.opens = why
	case b == bindUnknown && r.kind != recipeImage && !r.hostNet:
		e.assumed = true
	default:
		return e, false
	}
	return e, true
}

// listenIn is the address the endpoint listens on inside the container: an argument decides over
// an environment variable, the recipe over the image, and both over the code's own default
func listenIn(r *recipe, df *dockerfile, g *endpointGroup) (bind, string) {
	cmd := command(r, df)
	for i, w := range cmd {
		flag, v, joined := strings.Cut(w, "=")
		if !hostFlagName.MatchString(flag) {
			continue
		}
		if !joined {
			if i+1 >= len(cmd) {
				break
			}
			v = cmd[i+1]
		}
		if b, ok := addressBind(v); ok {
			return b, "the command passes " + flag + " " + v
		}
	}
	envs := []map[string]string{r.env}
	if df != nil {
		envs = append(envs, df.env)
	}
	for i, env := range envs {
		from := "the recipe"
		if i == 1 || r.kind == recipeImage {
			from = "the image"
		}
		keys := make([]string, 0, len(env))
		for k := range env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !hostVarName.MatchString(k) {
				continue
			}
			// only a literal address is the server's own: DB_HOST=postgres names another service
			if b, ok := addressBind(env[k]); ok {
				return b, from + " sets " + k + "=" + env[k]
			}
		}
	}
	l, ok := worstListen(g.listens)
	if !ok {
		return bindUnknown, ""
	}
	return l.Bind, "the code listens on every interface by default (" + l.Detail + ")"
}

// addressBind reads a listen address given as an IP literal, with or without a port
func addressBind(v string) (bind, bool) {
	v = strings.TrimSpace(v)
	switch {
	case v == "0.0.0.0" || strings.HasPrefix(v, "0.0.0.0:") || v == "::" || strings.HasPrefix(v, "[::]"):
		return bindAll, true
	case len(v) > 1 && v[0] == ':' && numeric(v[1:]):
		// Go's ":8080"
		return bindAll, true
	case strings.HasPrefix(v, "127.") || v == "::1" || strings.HasPrefix(v, "[::1]"):
		return bindLocal, true
	}
	return bindNone, false
}

// servesHTTP reports whether the image starts the server's network transport by itself
func servesHTTP(r *recipe, df *dockerfile) bool {
	if df == nil {
		return false
	}
	for k, v := range df.env {
		if strings.Contains(strings.ToUpper(k), "TRANSPORT") && networkMode.MatchString(v) {
			return true
		}
	}
	for _, w := range command(r, df) {
		_, v, ok := strings.Cut(w, "=")
		if !ok {
			v = strings.TrimLeft(w, "-")
		}
		if networkMode.MatchString(v) {
			return true
		}
	}
	return false
}

// recipeSetsToken reports whether the recipe turns the endpoint's optional authentication on: it
// gives a value to, or insists on, a credential variable the checking code reads
func (a *analysis) recipeSetsToken(r *recipe, g *endpointGroup) bool {
	if len(g.auth) == 0 {
		return false
	}
	var text strings.Builder
	for f := range a.g.Files {
		for _, s := range g.auth {
			if path.Dir(f) == path.Dir(s.File) || f == g.file {
				text.WriteString(a.source(f))
				break
			}
		}
	}
	src := text.String()
	for k := range r.env {
		if !tokenVarName.MatchString(k) || !r.gives(k) || switchedOff.MatchString(r.env[k]) || !strings.Contains(src, k) {
			continue
		}
		for _, s := range g.auth {
			// a check known to need MCP_AUTH_TOKEN is not turned on by GITHUB_TOKEN
			if len(s.names) == 0 && inbound.MatchString(k) || sameCredential(s.names, []string{k}, true) || sameCredential(s.names, []string{k}, false) {
				return true
			}
		}
	}
	return false
}

// recipeTurnsLoginOn reports whether the recipe or its image sets the switch of the server's own
// login (ENABLE_AUTH=true, --require-auth), and the server's package knows that switch
func (a *analysis) recipeTurnsLoginOn(r *recipe, df *dockerfile, scope string) bool {
	var on []string
	env := map[string]string{}
	if df != nil {
		maps.Copy(env, df.env)
	}
	maps.Copy(env, r.env)
	for k, v := range env {
		if m := loginSwitch.FindString(k); m != "" && switchedOn.MatchString(v) {
			// a settings library can read DOCS_ENABLE_AUTH as enable-auth or enable_auth
			m = strings.ToLower(strings.TrimLeft(m, "_-"))
			on = append(on, k, m, strings.ReplaceAll(m, "_", "-"))
		}
	}
	cmd := command(r, df)
	for i, w := range cmd {
		flag, v, joined := strings.Cut(w, "=")
		if !joined && i+1 < len(cmd) && !strings.HasPrefix(cmd[i+1], "-") {
			v = cmd[i+1]
		}
		if name := strings.TrimLeft(flag, "-"); name != flag && loginSwitch.MatchString(name) && !switchedOff.MatchString(v) {
			on = append(on, name, strings.ReplaceAll(name, "-", "_"))
		}
	}
	if len(on) == 0 {
		return false
	}
	for f := range a.g.Files {
		if !inScope(f, scope) || testPath.MatchString(f) {
			continue
		}
		if src := a.source(f); slices.ContainsFunc(on, func(name string) bool { return strings.Contains(src, name) }) {
			return true
		}
	}
	return false
}

// gives reports whether the recipe always gives a variable a value. A compose value left to the
// user's environment (${TOKEN} or ${TOKEN:-}) may be empty; a docker run -e TOKEN names a value
// the user is asked for.
func (r *recipe) gives(k string) bool {
	v := r.env[k]
	return r.required[k] || v != "" && (v != unknownValue || r.kind == recipeRun)
}

// ownToken is a variable the recipe sets that by its name is the server's own token, read by the
// server's package. The check that uses it was not recognised, so a person has to look.
func (a *analysis) ownToken(r *recipe, scope string) string {
	var names []string
	for k := range r.env {
		if ownTokenName.MatchString(k) && r.gives(k) {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	for _, k := range names {
		for f := range a.g.Files {
			if inScope(f, scope) && strings.Contains(a.source(f), k) {
				return k
			}
		}
	}
	return ""
}

// publishedFinding reports an endpoint the project's own instructions put on the network
func (a *analysis) publishedFinding(g endpointGroup, es []exposure, pw power, conditional []authSite) model.Finding {
	e := es[0]
	r := e.recipe
	sev, conf, triage, reason := weigh(pw, conditional, r.File, a.launched(g.scope, g.file))
	switch {
	case triage == model.TriageContext:
	case len(conditional) > 0:
		reason = fmt.Sprintf("an authentication check exists but only works under a condition (%s, %s:%d), and this recipe does not set it; the text around the recipe may ask the user to", conditional[0].Detail, conditional[0].File, conditional[0].Line)
	case a.ownToken(r, g.scope) != "":
		triage = model.TriageNeedsReview
		reason = fmt.Sprintf("the recipe sets %s, which may be a token the server asks its callers for; no check that uses it was recognised", a.ownToken(r, g.scope))
	case r.kind == recipeImage:
		if sev == model.SeverityHigh {
			sev = model.SeverityMedium
		}
		triage = model.TriageNeedsReview
		reason = "the image serves HTTP on every interface by itself and no command of the project says how to publish its port; a user who runs it with -p and no address puts it on the network"
	case e.assumed:
		triage = model.TriageNeedsReview
		reason = "the recipe publishes the port, but the address the server listens on inside the container could not be read; a server that listens on localhost there would not be reachable"
	}
	var desc, title string
	if r.kind == recipeImage {
		title = "The container image serves MCP on all network interfaces without authentication"
		desc = fmt.Sprintf("The image built from %s starts the MCP endpoint (%s, %s:%d) over HTTP, and %s.", r.File, g.endpoint.Detail, g.endpoint.File, g.endpoint.Line, e.opens)
	} else {
		title = "The project's own instructions publish the MCP endpoint to the network without authentication"
		desc = fmt.Sprintf("%s (%s:%d) publishes the MCP endpoint (%s, %s:%d) as %s, which is every network interface of the host.", upperFirst(r.Detail), r.File, r.Line, g.endpoint.Detail, g.endpoint.File, g.endpoint.Line, e.port.text)
		if e.opens != "" {
			desc += " Inside the container " + e.opens + "."
		} else {
			desc += " The address the server listens on inside the container could not be read; the command only works if that is every interface."
		}
	}
	desc += " No authentication check that this start turns on was found, so any device that can reach the port can call the tools. Docker's own firewall rules also let a published port past tools such as ufw. " + toolSummary(pw)
	ev := []model.Evidence{{Level: model.EvidenceStatic, Kind: "network_endpoint", Description: g.endpoint.Detail, File: g.endpoint.File, Line: g.endpoint.Line}}
	ev = append(ev, exposureEvidence(es)...)
	ev = append(ev, powerEvidence(pw)...)
	return model.Finding{
		RuleID:        RulePublishedPort,
		Analyzer:      name,
		Category:      "network_exposure",
		Title:         title,
		Severity:      sev,
		Confidence:    conf,
		EvidenceLevel: model.EvidenceStatic,
		File:          r.File,
		Line:          r.Line,
		Description:   desc,
		Remediation:   "Publish on loopback in every documented command: docker run -p 127.0.0.1:8000:8000, or \"127.0.0.1:8000:8000\" under ports in compose. Let the server refuse to listen on every interface unless a token is set, and require that token on every request.",
		Evidence:      ev,
		Triage:        triage,
		TriageReason:  reason,
	}
}

const maxRecipeEvidence = 5

func exposureEvidence(es []exposure) []model.Evidence {
	var out []model.Evidence
	for i, e := range es {
		if i == maxRecipeEvidence {
			break
		}
		d := e.recipe.Detail
		if e.port.text != "" {
			d += " publishes " + e.port.text
		}
		if e.opens != "" {
			d += "; " + e.opens
		}
		out = append(out, model.Evidence{Level: model.EvidenceStatic, Kind: "published_port", Description: d, File: e.recipe.File, Line: e.recipe.Line})
	}
	return out
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
