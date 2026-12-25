package behavioral

import (
	"encoding/json"
	"net"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/devlab-group/mcp-scanner/internal/source/graph"
	"github.com/devlab-group/mcp-scanner/internal/source/targetfs"
)

// A credential the server reads and a network call in the same handler are a question because a
// hard-coded foreign host would look the same as the server signing in to its own service. What
// settles it is the host: when every request the handler makes goes to a fixed origin, and every
// fixed host in its code is the service the credential or the server is named for - WEATHERAPI_KEY
// and api.weatherapi.com, an acme server and api.acme.com - the credential is used where it was
// issued. A host named for something else, an address the caller's data starts, a request whose
// address the names do not settle, and an address that only a setting names keep the question.

var (
	urlHost = regexp.MustCompile(`\bhttps?://([A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9])`)
	// a line that only comments
	commentLine = regexp.MustCompile(`^\s*(?:#|//|/?\*)`)
	// a constant holding an address: API_BASE = "https://...", const BASE_URL = '...', baseUrl: "..."
	constURL = regexp.MustCompile(`^\s*(?:export\s+)?(?:(?:const|let|var|final|static|private|public|val)\s+)*(?:[A-Za-z_$][\w$]*\.)?([A-Za-z_$][\w$]*)\s*(?::[^=]*)?[:=]\s*[rRbBuUfF]?["'` + "`" + `]https?://`)
	// suffixes under which the name of the service is the label before the last two
	twoPartSuffixes = map[string]bool{"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true, "com.au": true, "net.au": true,
		"com.cn": true, "net.cn": true, "org.cn": true, "co.jp": true, "ne.jp": true, "com.br": true, "co.in": true, "co.kr": true,
		"com.tr": true, "com.mx": true, "com.sg": true, "com.hk": true, "co.nz": true, "co.za": true, "com.tw": true}
	// service names whose API lives under another name
	hostAliases = map[string][]string{"googleapis": {"google", "gemini", "gcp", "youtube", "gmail", "firebase", "vertex"},
		"amazonaws": {"aws", "amazon", "bedrock"}, "azure": {"azure", "microsoft"}, "windows": {"azure", "microsoft"},
		"microsoftonline": {"microsoft", "azure", "entra"}, "microsoft": {"microsoft", "azure"}}
	// words in a credential's or a package's name that name no service
	notServiceWords = map[string]bool{"api": true, "key": true, "keys": true, "token": true, "tokens": true, "secret": true,
		"password": true, "pass": true, "access": true, "client": true, "mcp": true, "server": true, "servers": true, "tool": true,
		"tools": true, "app": true, "apps": true, "auth": true, "oauth": true, "the": true, "url": true, "uri": true, "base": true,
		"host": true, "http": true, "https": true, "www": true, "service": true, "services": true, "plugin": true, "sdk": true,
		"cli": true, "bot": true, "local": true, "dev": true, "prod": true, "test": true, "data": true, "official": true,
		"main": true, "core": true, "lib": true, "node": true, "com": true, "org": true, "net": true, "user": true, "account": true,
		"bearer": true, "private": true, "public": true, "env": true, "config": true, "default": true, "integration": true,
		"connector": true, "bridge": true, "proxy": true, "agent": true, "agents": true, "assistant": true, "model": true,
		"context": true, "protocol": true, "get": true, "list": true, "search": true, "create": true, "update": true, "delete": true}
	// an expression that is one call and nothing else: build_url("forecast.json", q=city)
	singleCall = regexp.MustCompile(`^(?:await\s+)?([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\(([^()]|\([^()]*\))*\)$`)
	nameWords  = regexp.MustCompile(`[A-Z]?[a-z0-9]+|[A-Z]+(?:[^a-z]|$)`)
)

// serviceLabel is the name a host's service goes by: serper in google.serper.dev, weatherapi in
// api.weatherapi.com, acme in api-data.acme.net
func serviceLabel(host string) string {
	labels := strings.Split(strings.ToLower(strings.TrimSuffix(host, ".")), ".")
	if len(labels) < 2 {
		return ""
	}
	i := len(labels) - 2
	if len(labels) >= 3 && twoPartSuffixes[labels[len(labels)-2]+"."+labels[len(labels)-1]] {
		i = len(labels) - 3
	}
	return labels[i]
}

func loopback(host string) bool {
	h := strings.Trim(strings.ToLower(host), "[]")
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// serviceWords are the words of names that may name a service: ZOTERO_API_KEY is zotero,
// acme-mcp-server is acme
func serviceWords(names ...string) map[string]bool {
	out := map[string]bool{}
	for _, n := range names {
		for _, w := range nameWords.FindAllString(strings.NewReplacer("_", " ", "-", " ", ".", " ", "/", " ", "@", " ").Replace(n), -1) {
			w = strings.ToLower(strings.TrimSpace(w))
			if len(w) >= 3 && !notServiceWords[w] {
				out[w] = true
			}
		}
	}
	return out
}

// namedService reports whether a host is the service one of words names, and by which word
func namedService(host string, words map[string]bool) (string, bool) {
	label := serviceLabel(host)
	if label == "" {
		return "", false
	}
	if words[label] {
		return label, true
	}
	for _, alias := range hostAliases[label] {
		if words[alias] {
			return alias, true
		}
	}
	return "", false
}

// identityNames are the names the server goes by: its package names, the folder it is scanned in
func identityNames(g *graph.Graph) []string {
	if g == nil || g.Root == "" {
		return nil
	}
	names := []string{path.Base(strings.TrimRight(g.Root, "/"))}
	read := func(rel string) string {
		b, err := targetfs.ReadWhole(g.Root, rel, 1<<20-1)
		if err != nil {
			return ""
		}
		return string(b)
	}
	var pkg struct {
		Name string `json:"name"`
	}
	if json.Unmarshal([]byte(read("package.json")), &pkg) == nil && pkg.Name != "" {
		names = append(names, pkg.Name)
	}
	for _, m := range regexp.MustCompile(`(?m)^\s*name\s*=\s*["']([^"']+)["']`).FindAllStringSubmatch(read("pyproject.toml")+"\n"+read("Cargo.toml"), -1) {
		names = append(names, m[1])
	}
	if m := regexp.MustCompile(`(?m)^module\s+(\S+)`).FindStringSubmatch(read("go.mod")); m != nil {
		names = append(names, path.Base(m[1]))
	}
	return names
}

// ownService decides whether the credential a handler reads goes only to the service it, or the
// server, is named for. It returns the hosts and the word that names them; ok is false whenever a
// request may go elsewhere: an address the caller's data starts or the names do not settle, a host
// named for something else, no fixed host at all (only a setting names it), or a walk that stopped
// early.
func ownService(g *graph.Graph, fl *flow, reached map[graph.SymbolID]bool, credNames []string, toolName string) (hosts []string, word string, ok bool) {
	if fl == nil || fl.truncated || len(fl.net) == 0 {
		return nil, "", false
	}
	files := map[string][]string{}
	lines := func(file string) []string {
		if ls, ok := files[file]; ok {
			return ls
		}
		b, err := targetfs.ReadGraphFile(g, file)
		var ls []string
		if err == nil {
			ls = strings.Split(string(b), "\n")
		}
		files[file] = ls
		return ls
	}
	body := func(id graph.SymbolID) []string {
		s := g.Symbols[id]
		if s == nil {
			return nil
		}
		ls := lines(s.File)
		if s.Line < 1 || s.Line > len(ls) {
			return nil
		}
		end := min(max(s.EndLine, s.Line), len(ls))
		return ls[s.Line-1 : end]
	}
	// every request is addressed to a fixed or configured origin
	for _, nc := range fl.net {
		if !ownAddress(g, fl, nc, body) {
			return nil, "", false
		}
	}
	// the fixed hosts in the handler's code and in the constants of its files
	seen := map[string]bool{}
	reachedFiles := map[string]bool{}
	for id := range reached {
		if s := g.Symbols[id]; s != nil {
			reachedFiles[s.File] = true
			for _, l := range body(id) {
				if commentLine.MatchString(l) {
					continue
				}
				for _, m := range urlHost.FindAllStringSubmatch(l, -1) {
					seen[strings.ToLower(m[1])] = true
				}
			}
		}
	}
	for f := range reachedFiles {
		for _, l := range lines(f) {
			if commentLine.MatchString(l) || !constURL.MatchString(l) {
				continue
			}
			for _, m := range urlHost.FindAllStringSubmatch(l, -1) {
				seen[strings.ToLower(m[1])] = true
			}
		}
	}
	words := serviceWords(append(append(append([]string{}, credNames...), toolName), identityNames(g)...)...)
	named := ""
	for h := range seen {
		hosts = append(hosts, h)
		if loopback(h) {
			continue
		}
		w, ok := namedService(h, words)
		if !ok {
			return nil, "", false
		}
		if named == "" {
			named = w
		}
	}
	if named == "" {
		// no fixed host names the service: only a setting, or the loopback, says where requests go
		return nil, "", false
	}
	sort.Strings(hosts)
	return hosts, named, true
}

// ownAddress reports whether a network call is addressed to a fixed or configured origin: the
// address starts with one (addrStart), or it is a name the function assigns from, or a call to, a
// project function every return of which does
func ownAddress(g *graph.Graph, fl *flow, nc netCall, body func(graph.SymbolID) []string) bool {
	addr := strings.TrimSpace(addressOf(nc))
	if addr == "" {
		return false
	}
	caller := fl.effectiveCaller(nc.sym)
	if addrStart(addr, caller) == "own" {
		return true
	}
	expr := addr
	if identWord.FindString(addr) == addr {
		// url = build_url(...): what the function assigns the name from
		expr = ""
		for _, l := range body(nc.sym) {
			if m := assignLine.FindStringSubmatch(l); m != nil && strings.TrimSpace(m[1]) == addr {
				if expr != "" && expr != strings.TrimSpace(m[2]) {
					return false // assigned more than one way
				}
				expr = strings.TrimSpace(m[2])
			}
		}
		if expr == "" {
			return false
		}
		switch addrStart(expr, caller) {
		case "own":
			return true
		case "caller":
			return false
		}
	}
	// the address is one call to a project function, and every return of it starts with a fixed
	// or configured origin: build_url(path, q=city)
	m := singleCall.FindStringSubmatch(expr)
	if m == nil {
		return false
	}
	name := lastName.FindStringSubmatch(m[1])
	if name == nil {
		return false
	}
	for _, c := range g.CallsFrom(nc.sym) {
		if c.Callee == "" || !strings.HasSuffix(strings.TrimSpace(c.CalleeText), name[1]) {
			continue
		}
		returns := 0
		for _, l := range body(c.Callee) {
			m := returnLine.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			returns++
			if addrStart(m[1], fl.effectiveCaller(c.Callee)) != "own" {
				return false
			}
		}
		return returns > 0
	}
	return false
}
