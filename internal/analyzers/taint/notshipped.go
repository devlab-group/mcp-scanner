package taint

import "github.com/devlab-group/mcp-scanner/internal/source/shipping"

// The not-shipped rule - whether a released server runs a file of test or evaluation code - lives
// in internal/source/shipping, shared with behavioral and promptdefense; these are taint's names
// for it. It reads files through the guard index's own cache and records its refusals there.
var (
	commandWord = shipping.CommandWord
	sourceExt   = shipping.SourceExt
)

type shipState = shipping.State

const (
	shipped    = shipping.Shipped
	testCode   = shipping.TestCode
	unsureShip = shipping.Unsure
)

func (gi *guardIndex) ship() *shipping.Index {
	if gi.shipIdx == nil {
		gi.shipIdx = shipping.New(gi.root, gi.g, gi.lines, gi.refuse)
	}
	return gi.shipIdx
}

// shipping weighs one file for the not-shipped rule; why says what the state rests on
func (gi *guardIndex) shipping(file string) (shipState, string) { return gi.ship().Of(file) }

func (gi *guardIndex) notShippedPath(file string) bool { return gi.ship().NotShippedPath(file) }

func (gi *guardIndex) launch(file string) (strong, weak string) { return gi.ship().Launch(file) }

func (gi *guardIndex) manifestText(rel string) (string, bool) { return gi.ship().ManifestText(rel) }

func (gi *guardIndex) dirNames(rel string) ([]string, bool) { return gi.ship().DirNames(rel) }
