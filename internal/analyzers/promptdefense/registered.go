package promptdefense

import (
	"fmt"
	"strings"

	"github.com/devlab-group/mcp-scanner/internal/source"
	"github.com/devlab-group/mcp-scanner/internal/source/graph"
	"github.com/devlab-group/mcp-scanner/internal/source/shipping"
	"github.com/devlab-group/mcp-scanner/pkg/analyzer"
	"github.com/devlab-group/mcp-scanner/pkg/model"
)

// weighRegistrations weighs each finding of a source scan by where the tree registers the
// capability whose text it is about, through the graph the source walk published: the text of a
// tool, prompt or resource registered only in test or evaluation code - a hostile fixture for a
// sanitizer's tests, a malicious sample a detector is tested on - is not text the released server
// hands a model. The server's own text (instructions, name) and a capability the graph does not
// name stay as found; so does every finding when the graph is not there.
func weighRegistrations(fs []model.Finding, arts *analyzer.Artifacts) {
	if len(fs) == 0 {
		return
	}
	g, ok := analyzer.Get[*graph.Graph](arts, source.ArtifactKey)
	if !ok || g == nil {
		return
	}
	// the names Synthesize gives the snapshot: a resource is listed by its URI when it has one
	byName := map[string][]graph.Capability{}
	for _, c := range g.Capabilities {
		name := source.DisplayName(c)
		if c.Kind == graph.CapabilityResource && c.URI != "" {
			name = c.URI
		}
		k := string(c.Kind) + "\x00" + name
		byName[k] = append(byName[k], c)
	}
	ship := shipping.New(g.Root, g, nil, nil)
	for i := range fs {
		kind, _, _ := strings.Cut(fs[i].File, "/")
		cs := byName[kind+"\x00"+fs[i].Tool]
		if len(cs) == 0 {
			continue
		}
		state, why, file := ship.Registrations(cs)
		shipping.Weigh(&fs[i], state, why, fmt.Sprintf("%s %q", kind, fs[i].Tool), file)
	}
}
