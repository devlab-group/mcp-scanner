package transport

import (
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// limits bound the search for deployment recipes over a hostile tree
const (
	maxRecipeFiles    = 400
	maxRecipeFileSize = 512 << 10
	maxRecipeDepth    = 8
	maxRecipeEntries  = 200000
	maxYAMLDepth      = 32
)

// recipeKind is the kind of instruction a recipe was read from
type recipeKind int

const (
	recipeRun     recipeKind = iota // a docker run command in the documentation
	recipeCompose                   // a compose service
	recipeImage                     // the image's own defaults, with no command that publishes it
)

// publication is one published container port. Only the address and ports are kept.
type publication struct {
	text string
	bind bind
}

// recipe is one documented way to start a server in a container: what it publishes on the host,
// and the environment and arguments it gives the program. Values are used to decide and are
// never copied into a finding, because a command can hold a credential.
type recipe struct {
	site
	kind recipeKind
	// base is the directory whose server the recipe starts: the build context, or the directory of
	// the document
	base  string
	image string
	env   map[string]string
	// required are variables the recipe refuses to start without (${TOKEN:?message})
	required map[string]bool
	envFile  bool
	args     []string
	ports    []publication
	hostNet  bool
	// publishAll is docker run -P: every exposed port on every interface
	publishAll bool
	builds     bool
	// dockerfile is the one a compose service builds, relative to the scan root
	dockerfile string
}

// dockerfile is what the last stage of a Dockerfile sets
type dockerfile struct {
	file   string
	from   string // the image the last stage starts from
	env    map[string]string
	cmd    []string
	entry  []string
	line   int
	expose bool
}

var (
	dockerfileName = regexp.MustCompile(`(?i)^(?:(?:Dockerfile|Containerfile)(?:[.-].*)?|.*\.dockerfile)$`)
	composeName    = regexp.MustCompile(`(?i)^(?:docker-|podman-)?compose(?:[.-][\w.-]*)?\.ya?ml$`)
	composeForTest = regexp.MustCompile(`(?i)[.-](test|tests|testing|ci|e2e|integration)[.-]`)
	skippedDirs    = map[string]bool{"node_modules": true, ".git": true, "vendor": true, ".venv": true, "venv": true, "site-packages": true, ".devcontainer": true, "third_party": true}

	hostVarName  = regexp.MustCompile(`(?i)(^|_)(HOST|HOSTNAME|BIND|LISTEN|ADDR|ADDRESS|INTERFACE)(_?(HOST|ADDR|ADDRESS|IP))?$`)
	hostFlagName = regexp.MustCompile(`(?i)^--?(?:(?:http|mcp|server|sse)-)?(host|hostname|bind|bind-host|bind-address|listen|listen-address|addr|address|H|b)$`)
	networkMode  = regexp.MustCompile(`(?i)^(http|sse|https|streamable[-_]?http|http[-_]?streamable|http[-_]?stream|streamable|web)$`)
	tokenVarName = regexp.MustCompile(`(?i)(TOKEN|SECRET|PASSWORD|PASSWD|AUTH|API_?KEY|ACCESS_?KEY)S?(_FILE)?$`)
	switchedOn   = regexp.MustCompile(`(?i)^(true|1|yes|on|enabled)$`)
	switchedOff  = regexp.MustCompile(`(?i)^(false|0|no|off|none|disabled)$`)
	// loginSwitch is a setting that turns the server's own login on, as a variable or as a flag
	loginSwitch = regexp.MustCompile(`(?i)(?:^|[_-])(?:(?:ENABLE|REQUIRE|ENFORCE)[_-]?AUTH(?:ENTICATION)?|AUTH(?:ENTICATION)?[_-]?(?:ENABLED|REQUIRED))$`)
	// onceFlag and onceCommand start a sign-in or a setup that ends, not the server
	onceFlag    = regexp.MustCompile(`(?i)^--(?:(?:oauth|auth|google|interactive|run)-)?(?:setup|login|authorize|authenticate|help|version)$`)
	onceCommand = regexp.MustCompile(`(?i)^(?:setup|login|logout|auth|authenticate|authorize|configure|init|version|help)$`)
	// ownTokenName is a variable that by its name holds the server's own token, not a service's
	ownTokenName = regexp.MustCompile(`(?i)(^|_)(MCP|HTTP|SERVER|BEARER)_(\w+_)?(TOKEN|SECRET|KEY|PASSWORD)$|^AUTH_(TOKEN|KEY|SECRET)$|^API_TOKEN$`)
	// otherPrograms are what a container beside the server runs: a web server, a queue, a front end
	otherPrograms = map[string]bool{"nginx": true, "caddy": true, "httpd": true, "celery": true, "streamlit": true, "redis": true, "postgres": true, "traefik": true}
	inspector     = regexp.MustCompile(`(?i)inspector|proxy|gateway`)
	notAlnum      = regexp.MustCompile(`[^a-z0-9]+`)
)

// recipes reads every Dockerfile, compose file and documented docker run command of the tree
func (a *analysis) recipes() ([]recipe, []dockerfile) {
	if a.r.root == nil {
		return nil, nil
	}
	var docker, compose, docs []string
	entries := 0
	_ = fs.WalkDir(a.r.root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		entries++
		if entries > maxRecipeEntries {
			return fs.SkipAll
		}
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if p != "." && (skippedDirs[name] || strings.Count(p, "/") >= maxRecipeDepth || standInPath.MatchString(p+"/") || testPath.MatchString(p+"/")) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		switch {
		case dockerfileName.MatchString(name):
			docker = append(docker, p)
		case composeName.MatchString(name) && !composeForTest.MatchString(name):
			compose = append(compose, p)
		case strings.EqualFold(path.Ext(name), ".md") && !strings.HasPrefix(strings.ToLower(name), "changelog"):
			docs = append(docs, p)
		}
		return nil
	})
	var files []dockerfile
	for _, p := range firstRecipeFiles(docker) {
		if src := a.recipeText(p); src != "" {
			files = append(files, readDockerfile(p, src))
		}
	}
	var out []recipe
	for _, p := range firstRecipeFiles(compose) {
		out = append(out, readCompose(p, a.recipeText(p))...)
	}
	built := map[string]bool{}
	var runs []recipe
	for _, p := range firstRecipeFiles(docs) {
		r, b := readDocument(p, a.recipeText(p))
		runs = append(runs, r...)
		for _, image := range b {
			built[imageName(image)] = true
		}
	}
	for _, r := range runs {
		r.builds = built[imageName(r.image)] || strings.Contains(r.image, "docker build")
		out = append(out, r)
	}
	return out, files
}

// firstRecipeFiles keeps the files nearest to the root when there are too many
func firstRecipeFiles(files []string) []string {
	sort.Slice(files, func(i, j int) bool {
		if a, b := strings.Count(files[i], "/"), strings.Count(files[j], "/"); a != b {
			return a < b
		}
		// the README is what a user reads first
		if a, b := isReadme(files[i]), isReadme(files[j]); a != b {
			return a
		}
		return files[i] < files[j]
	})
	return files[:min(len(files), maxRecipeFiles)]
}

func isReadme(p string) bool { return strings.EqualFold(path.Base(p), "README.md") }

func (a *analysis) recipeText(p string) string {
	fh, err := a.r.open(p)
	if err != nil {
		return ""
	}
	defer fh.Close()
	b, _ := io.ReadAll(io.LimitReader(fh, maxRecipeFileSize))
	return string(b)
}

// ---- Dockerfile

// readDockerfile reads the environment, command and exposed ports of the last build stage; a stage
// built FROM an earlier one inherits what that stage set
func readDockerfile(p, src string) dockerfile {
	stages := map[string]dockerfile{}
	cur, name := dockerfile{file: p, env: map[string]string{}, line: 1}, ""
	for _, l := range logicalLines(src, '\\') {
		word, rest, _ := strings.Cut(strings.TrimSpace(l.text), " ")
		rest = strings.TrimSpace(rest)
		switch strings.ToUpper(word) {
		case "FROM":
			if name != "" {
				stages[name] = cur
			}
			f := strings.Fields(rest)
			for len(f) > 0 && strings.HasPrefix(f[0], "--") {
				f = f[1:]
			}
			name = ""
			next := dockerfile{file: p, env: map[string]string{}, line: l.line}
			if len(f) > 0 {
				next.from = f[0]
				if from, ok := stages[strings.ToLower(f[0])]; ok {
					next = from
					next.env = map[string]string{}
					for k, v := range from.env {
						next.env[k] = v
					}
				}
			}
			if len(f) >= 3 && strings.EqualFold(f[1], "as") {
				name = strings.ToLower(f[2])
			}
			cur = next
		case "ENV":
			words := shellWords(rest)
			if len(words) > 1 && !strings.Contains(words[0], "=") {
				// the older form: ENV KEY some value
				cur.env[words[0]] = strings.Join(words[1:], " ")
				break
			}
			for _, w := range words {
				if k, v, ok := strings.Cut(w, "="); ok {
					cur.env[k] = v
				}
			}
			for _, w := range words {
				if k, _, _ := strings.Cut(w, "="); hostVarName.MatchString(k) {
					cur.line = l.line
				}
			}
		case "EXPOSE":
			cur.expose = true
		case "CMD":
			cur.cmd = commandWords(rest)
		case "ENTRYPOINT":
			cur.entry = commandWords(rest)
			cur.cmd = nil
		}
	}
	return cur
}

// commandWords reads the exec form (["a", "b"]) or the shell form of a command. A command handed
// to a shell (sh -c "exec server --host 0.0.0.0") is read as the command inside.
func commandWords(s string) []string {
	s = strings.TrimSpace(s)
	var words []string
	if strings.HasPrefix(s, "[") {
		if yaml.Unmarshal([]byte(s), &words) != nil {
			return nil
		}
	} else {
		words = shellWords(s)
	}
	return unwrapShell(words)
}

func unwrapShell(words []string) []string {
	if len(words) >= 3 && strings.HasPrefix(words[1], "-") && strings.HasSuffix(words[1], "c") {
		switch path.Base(words[0]) {
		case "sh", "bash", "ash", "dash":
			return shellWords(words[2])
		}
	}
	return words
}

// ---- compose

// readCompose reads the services of a compose file. Aliases and merge keys are followed.
func readCompose(p, src string) []recipe {
	var doc yaml.Node
	if src == "" || yaml.Unmarshal([]byte(src), &doc) != nil || len(doc.Content) == 0 {
		return nil
	}
	services := yamlFields(yamlFields(doc.Content[0], 0)["services"], 0)
	names := make([]string, 0, len(services))
	for n := range services {
		names = append(names, n)
	}
	sort.Strings(names)
	dir := path.Dir(p)
	var out []recipe
	for _, n := range names {
		svc := yamlFields(services[n], 0)
		if len(svc) == 0 {
			continue
		}
		r := recipe{site: site{File: p, Line: services[n].Line}, kind: recipeCompose, base: dir, env: map[string]string{}, required: map[string]bool{}}
		r.Detail = "compose service " + n
		r.image = scalar(svc["image"])
		if b := svc["build"]; b != nil {
			context, file := scalar(b), ""
			if f := yamlFields(b, 0); len(f) > 0 {
				context, file = scalar(f["context"]), scalar(f["dockerfile"])
			}
			context, _ = expand(context)
			if file, _ = expand(file); file == "" {
				file = "Dockerfile"
			}
			joined := path.Join(dir, context)
			if strings.HasPrefix(joined, "..") || strings.Contains(context, "://") {
				continue // built from code that is not here
			}
			r.base, r.builds, r.dockerfile = joined, true, path.Join(joined, file)
		}
		if e := resolveAlias(svc["environment"]); e != nil {
			if e.Kind == yaml.SequenceNode {
				for _, item := range e.Content {
					k, v, ok := strings.Cut(scalar(item), "=")
					if !ok {
						// a bare name passes the host's variable through
						v = "${" + k + "}"
					}
					r.setEnv(k, v)
				}
			} else {
				for k, v := range yamlFields(e, 0) {
					r.setEnv(k, scalar(v))
				}
			}
		}
		r.envFile = svc["env_file"] != nil
		for _, key := range []string{"entrypoint", "command"} {
			c := resolveAlias(svc[key])
			if c == nil {
				continue
			}
			var words []string
			if c.Kind == yaml.SequenceNode {
				for _, item := range c.Content {
					words = append(words, scalar(item))
				}
			} else {
				words = shellWords(scalar(c))
			}
			for _, w := range unwrapShell(words) {
				w, _ = expand(w)
				r.args = append(r.args, w)
			}
		}
		r.hostNet = scalar(svc["network_mode"]) == "host"
		if ports := resolveAlias(svc["ports"]); ports != nil && ports.Kind == yaml.SequenceNode {
			for _, item := range ports.Content {
				item = resolveAlias(item)
				var pub publication
				if f := yamlFields(item, 0); len(f) > 0 {
					ip, known := expand(scalar(f["host_ip"]))
					published, _ := expand(scalar(f["published"]))
					target, _ := expand(scalar(f["target"]))
					pub = publication{text: strings.TrimPrefix(ip+":"+published+":"+target, ":"), bind: hostIPBind(ip, known)}
				} else {
					pub = readPort(scalar(item))
				}
				if len(r.ports) == 0 || pub.bind == bindAll {
					r.Line = item.Line
				}
				r.ports = append(r.ports, pub)
			}
		}
		out = append(out, r)
	}
	return out
}

func (r *recipe) setEnv(k, raw string) {
	v, known := expand(raw)
	if strings.Contains(raw, "?") && strings.Contains(raw, "${") {
		r.required[k] = true
	}
	if !known && v == "" {
		v = unknownValue
	}
	r.env[strings.TrimSpace(k)] = v
}

func resolveAlias(n *yaml.Node) *yaml.Node {
	for i := 0; n != nil && n.Kind == yaml.AliasNode && i < maxYAMLDepth; i++ {
		n = n.Alias
	}
	return n
}

func scalar(n *yaml.Node) string {
	if n = resolveAlias(n); n != nil && n.Kind == yaml.ScalarNode {
		return strings.TrimSpace(n.Value)
	}
	return ""
}

// yamlFields returns the entries of a mapping with its merge keys (<<) applied
func yamlFields(n *yaml.Node, depth int) map[string]*yaml.Node {
	n = resolveAlias(n)
	if n == nil || n.Kind != yaml.MappingNode || depth > maxYAMLDepth {
		return nil
	}
	out := map[string]*yaml.Node{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value != "<<" {
			continue
		}
		merged := []*yaml.Node{resolveAlias(n.Content[i+1])}
		if m := merged[0]; m != nil && m.Kind == yaml.SequenceNode {
			merged = m.Content
		}
		for _, m := range merged {
			for k, v := range yamlFields(m, depth+1) {
				if out[k] == nil {
					out[k] = v
				}
			}
		}
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if k := n.Content[i].Value; k != "<<" {
			out[k] = n.Content[i+1]
		}
	}
	return out
}

// ---- docker run in the documentation

var (
	fence     = regexp.MustCompile("^\\s*(```+|~~~+)")
	runWords  = regexp.MustCompile(`\b(?:docker|podman|nerdctl)\s+(?:container\s+)?run\b`)
	buildWord = regexp.MustCompile(`\b(?:docker|podman|nerdctl)\s+(?:buildx\s+|image\s+)?build\b`)
	// valueFlags are the docker run options that take their value in the next word
	valueFlags = map[string]bool{"-e": true, "--env": true, "-p": true, "--publish": true, "-v": true, "--volume": true, "--name": true, "--network": true, "--net": true,
		"--env-file": true, "-u": true, "--user": true, "-w": true, "--workdir": true, "--entrypoint": true, "-h": true, "--hostname": true, "--restart": true, "-m": true,
		"--memory": true, "--memory-swap": true, "--cpus": true, "--platform": true, "--add-host": true, "-l": true, "--label": true, "--mount": true, "--ip": true, "--pull": true,
		"--gpus": true, "--link": true, "--log-driver": true, "--log-opt": true, "--cap-add": true, "--cap-drop": true, "--security-opt": true, "--device": true, "--tmpfs": true,
		"--shm-size": true, "--ulimit": true, "--expose": true, "--dns": true, "--pid": true, "--ipc": true, "--health-cmd": true, "--health-interval": true, "--health-timeout": true,
		"--health-retries": true, "--stop-timeout": true, "--runtime": true, "--userns": true, "--volumes-from": true, "--network-alias": true, "--cidfile": true, "--group-add": true,
		"--pids-limit": true, "--sysctl": true, "-a": true, "--attach": true, "-c": true, "--cpu-shares": true, "--cpuset-cpus": true}
)

// readDocument reads the docker run commands in a document's code blocks, and the names of the
// images its docker build commands create
func readDocument(p, src string) (runs []recipe, built []string) {
	if !strings.Contains(src, "run") {
		return nil, nil
	}
	var block []numbered
	in, mark := false, ""
	flush := func() {
		for _, l := range joinLines(block, '\\', '`', '^') {
			if m := buildWord.FindStringIndex(l.text); m != nil {
				words := shellWords(l.text[m[1]:])
				for i, w := range words {
					if (w == "-t" || w == "--tag") && i+1 < len(words) {
						built = append(built, words[i+1])
					} else if v, ok := strings.CutPrefix(w, "--tag="); ok {
						built = append(built, v)
					}
				}
			}
			for _, m := range runWords.FindAllStringIndex(l.text, -1) {
				if r, ok := readRun(shellWords(l.text[m[1]:])); ok {
					r.File, r.Line, r.base = p, l.line, path.Dir(p)
					runs = append(runs, r)
				}
			}
		}
		block = nil
	}
	for i, text := range strings.Split(src, "\n") {
		if m := fence.FindStringSubmatch(text); m != nil {
			switch {
			case !in:
				in, mark = true, m[1]
			case strings.HasPrefix(m[1], mark):
				in = false
				flush()
			}
			continue
		}
		if in {
			block = append(block, numbered{text, i + 1})
		}
	}
	if in {
		flush()
	}
	return runs, built
}

// readRun reads the words after "docker run"
func readRun(words []string) (recipe, bool) {
	r := recipe{kind: recipeRun, env: map[string]string{}, required: map[string]bool{}}
	for i := 0; i < len(words); i++ {
		w := words[i]
		if !strings.HasPrefix(w, "-") || w == "-" {
			r.image, r.args = w, append(r.args, words[i+1:]...)
			break
		}
		flag, value, joined := strings.Cut(w, "=")
		if !strings.HasPrefix(w, "--") {
			joined = false
			flag, value = w, ""
			// -itp 80:80 bundles switches in front of an option; -p80:80 joins its value
			if at := strings.IndexAny(w[1:], "epvuwhmlac"); at >= 0 {
				flag = "-" + w[1+at:2+at]
				if value = strings.TrimPrefix(w[2+at:], "="); value != "" {
					joined = true
				}
			}
			if strings.Contains(w, "P") && (flag == w || strings.IndexByte(w, 'P') < strings.Index(w, flag[1:])) {
				r.publishAll = true
			}
		}
		if flag == "--publish-all" {
			r.publishAll = value != "false"
			continue
		}
		if !joined && valueFlags[flag] {
			if i+1 >= len(words) {
				return r, false
			}
			i++
			value = words[i]
		}
		switch flag {
		case "-p", "--publish":
			r.ports = append(r.ports, readPort(value))
		case "-e", "--env":
			k, v, ok := strings.Cut(value, "=")
			if !ok || strings.Contains(v, "$") {
				v = unknownValue
			}
			r.env[k] = v
		case "--env-file":
			r.envFile = true
		case "--network", "--net":
			r.hostNet = value == "host"
		case "--entrypoint":
			r.args = append(r.args, value)
		}
	}
	r.Detail = "docker run"
	return r, r.image != ""
}

// ---- ports and values

// unknownValue stands for a value the recipe takes from the user's environment
const unknownValue = "\x00"

var composeVar = regexp.MustCompile(`\$\{([A-Za-z_]\w*)(?:(:?[-?+])([^}]*))?\}|\$([A-Za-z_]\w*)`)

// expand fills compose and shell variables with the default the recipe gives them. known is
// false when a variable has none.
func expand(s string) (string, bool) {
	known := true
	out := composeVar.ReplaceAllStringFunc(s, func(m string) string {
		sub := composeVar.FindStringSubmatch(m)
		if strings.HasSuffix(sub[2], "-") {
			return sub[3]
		}
		known = false
		return ""
	})
	return out, known
}

// readPort reads the short form [host ip:][host port:]container port[/protocol]
func readPort(s string) publication {
	raw := strings.Trim(s, `"'`)
	parts := splitPort(raw)
	pub := publication{bind: bindAll}
	if len(parts) >= 3 {
		ip, known := expand(strings.Join(parts[:len(parts)-2], ":"))
		pub.bind = hostIPBind(ip, known)
	}
	pub.text, _ = expand(raw)
	if strings.Trim(pub.text, ":") == "" || strings.Contains(raw, "$") && strings.HasPrefix(pub.text, ":") {
		pub.text = raw
	}
	return pub
}

// splitPort splits at the colons outside ${...} and [...]
func splitPort(s string) []string {
	var out []string
	depth, from := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{', '[':
			depth++
		case '}', ']':
			depth--
		case ':':
			if depth == 0 {
				out = append(out, s[from:i])
				from = i + 1
			}
		}
	}
	return append(out, s[from:])
}

func hostIPBind(ip string, known bool) bind {
	if ip == "" && !known {
		return bindUnknown
	}
	return classifyHostName(ip)
}

// published is the worst address the recipe publishes a port on
func (r *recipe) published() (publication, bool) {
	best, ok := publication{}, false
	for _, p := range r.ports {
		if !ok || p.bind > best.bind {
			best, ok = p, true
		}
	}
	if r.publishAll && best.bind < bindAll {
		return publication{text: "every exposed port", bind: bindAll}, true
	}
	return best, ok
}

// ---- words and lines

type numbered struct {
	text string
	line int
}

// logicalLines joins the lines a continuation character ends
func logicalLines(src string, cont ...byte) []numbered {
	var in []numbered
	for i, l := range strings.Split(src, "\n") {
		in = append(in, numbered{l, i + 1})
	}
	return joinLines(in, cont...)
}

func joinLines(in []numbered, cont ...byte) []numbered {
	var out []numbered
	open := false
	for _, l := range in {
		text := strings.TrimRight(l.text, " \t\r")
		if strings.HasPrefix(strings.TrimSpace(text), "#") {
			// a comment line inside a continued command does not end it
			continue
		}
		more := text != "" && strings.IndexByte(string(cont), text[len(text)-1]) >= 0
		if more {
			text = text[:len(text)-1]
		}
		if open {
			out[len(out)-1].text += " " + text
		} else {
			out = append(out, numbered{text, l.line})
		}
		open = more
	}
	return out
}

// shellWords splits a command at blanks, keeping quoted text and $(...) together, and stops where
// the command ends (a pipe, ;, && or a comment)
func shellWords(s string) []string {
	var out []string
	var b strings.Builder
	quote, depth, started := byte(0), 0, false
	flush := func() {
		if started {
			out = append(out, b.String())
		}
		b.Reset()
		started = false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				b.WriteByte(c)
			}
		case depth > 0:
			if c == '(' {
				depth++
			} else if c == ')' {
				depth--
			}
			b.WriteByte(c)
		case c == '"' || c == '\'':
			quote, started = c, true
		case c == '$' && i+1 < len(s) && s[i+1] == '(':
			depth, started = 1, true
			b.WriteString("$(")
			i++
		case c == '\\' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
			started = true
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			flush()
		case c == '|' || c == ';' || c == '&' || c == '#' && !started:
			flush()
			return out
		default:
			b.WriteByte(c)
			started = true
		}
	}
	flush()
	return out
}

// imageName is the last part of an image reference without tag and digest, in comparable form
func imageName(image string) string {
	image, _, _ = strings.Cut(image, "@")
	image = image[strings.LastIndexByte(image, '/')+1:]
	image, _, _ = strings.Cut(image, ":")
	return comparableName(image)
}

func comparableName(s string) string {
	return notAlnum.ReplaceAllString(strings.ToLower(s), "")
}
