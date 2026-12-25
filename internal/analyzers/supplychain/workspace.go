package supplychain

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"strings"

	"github.com/devlab-group/mcp-scanner/internal/supplychain"
	"github.com/devlab-group/mcp-scanner/internal/supplychain/osv"
)

// parseWorkspaceMember reads the scan root's own dependencies out of the workspace lockfile the
// preparer found above it. The bytes were read by the preparer; this analyzer reads nothing
// outside the scan root itself.
func parseWorkspaceMember(root *os.Root, wl *supplychain.WorkspaceLock) (parsed, error) {
	var (
		coords  []osv.Coordinate
		devOnly map[osv.Coordinate]bool
		notes   []string
		err     error
	)
	switch wl.Name {
	case "pnpm-lock.yaml":
		coords, devOnly, notes, err = osv.ParsePnpmLock(wl.Data, wl.Member)
	case "yarn.lock":
		read := func(rel string) ([]byte, bool) {
			switch rel {
			case "package.json":
				return wl.RootManifest, wl.RootManifest != nil
			case path.Join(wl.Member, "package.json"):
				data, truncated, err := readLockfileCapped(root, "package.json")
				return data, err == nil && !truncated
			}
			return nil, false
		}
		coords, devOnly, notes, err = osv.ParseYarnLock(wl.Data, read, wl.Member)
	case "package-lock.json", "npm-shrinkwrap.json":
		coords, devOnly, notes, err = osv.ParsePackageLockMember(wl.Data, wl.Member)
	default:
		return parsed{}, fmt.Errorf("%s is not a workspace lockfile this analyzer reads", wl.Name)
	}
	return parsed{coords: coords, devOnly: devOnly, notes: notes}, err
}

// workspaceCover answers whether a package.json without a lockfile beside it is a project of a
// workspace whose lockfile is elsewhere in the scanned tree. That lockfile is parsed whole, so
// the project's versions are already checked and its manifest is not a gap. Only the nearest
// lockfile above the project counts, the one its package manager uses, and only when it lists
// the project.
type workspaceCover struct {
	root   *os.Root
	byDir  map[string][]string // directory -> JS lockfile names found there
	result map[string]bool
}

func newWorkspaceCover(root *os.Root, found []foundLockfile) *workspaceCover {
	c := &workspaceCover{root: root, byDir: map[string][]string{}, result: map[string]bool{}}
	for _, f := range found {
		base := path.Base(f.rel)
		for _, n := range supplychain.JSLockfileNames {
			if base == n {
				c.byDir[path.Dir(f.rel)] = append(c.byDir[path.Dir(f.rel)], n)
			}
		}
	}
	return c
}

func (c *workspaceCover) covers(dir string) bool {
	if dir == "." || len(c.byDir) == 0 {
		return false
	}
	if v, ok := c.result[dir]; ok {
		return v
	}
	v := c.check(dir)
	c.result[dir] = v
	return v
}

func (c *workspaceCover) check(dir string) bool {
	for a := path.Dir(dir); ; a = path.Dir(a) {
		names := c.byDir[a]
		if len(names) > 0 {
			member := dir
			if a != "." {
				member = strings.TrimPrefix(dir, a+"/")
			}
			name := names[0]
			for _, n := range supplychain.JSLockfileNames {
				if contains(names, n) {
					name = n
					break
				}
			}
			return c.lists(path.Join(a, name), name, a, member)
		}
		if a == "." {
			return false
		}
	}
}

// lists reports whether the lockfile at rel names member as one of its workspace projects
func (c *workspaceCover) lists(rel, name, dir, member string) bool {
	data, truncated, err := readLockfileCapped(c.root, rel)
	if err != nil || truncated {
		return false
	}
	switch name {
	case "pnpm-lock.yaml":
		imps, err := osv.PnpmImporters(data)
		return err == nil && contains(imps, member)
	case "yarn.lock":
		_, _, _, err := osv.ParseYarnLock(data, manifestReader(c.root, dir), member)
		return err == nil
	default:
		var doc struct {
			Packages map[string]json.RawMessage `json:"packages"`
		}
		if json.Unmarshal(data, &doc) != nil {
			return false
		}
		_, ok := doc.Packages[member]
		return ok
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
