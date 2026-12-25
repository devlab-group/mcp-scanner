package supplychain

import (
	"path/filepath"

	"github.com/devlab-group/mcp-scanner/internal/source/targetfs"
)

// WorkspaceLockKey publishes the lockfile of the JavaScript workspace a source target belongs
// to, when the target is one project of the workspace and the lockfile sits above it. pnpm, yarn
// and npm workspaces keep one lockfile at the workspace root, so scanning packages/server alone
// would otherwise see only its package.json and no resolved versions.
const WorkspaceLockKey = "supplychain.workspace_lockfile"

// MaxWorkspaceFileBytes bounds each file read from above the scan root
const MaxWorkspaceFileBytes = 8 << 20

// maxWorkspaceLevels bounds how far above the scan root the workspace root may be
const maxWorkspaceLevels = 8

// WorkspaceLock is the workspace lockfile found above a source target
type WorkspaceLock struct {
	// Name is the lockfile's file name: pnpm-lock.yaml, yarn.lock, package-lock.json or npm-shrinkwrap.json
	Name string
	// Label is the lockfile's path relative to the scan root ("../../pnpm-lock.yaml"), for reports
	Label string
	// Member is the scan root's path relative to the workspace root, slash-separated ("packages/server")
	Member string
	Data   []byte
	// RootManifest is the workspace root's package.json, nil when absent: yarn keeps the
	// workspace patterns and resolutions there
	RootManifest []byte
}

// JSLockfileNames are the lockfiles a JavaScript workspace root keeps, in the order a package
// manager's own lockfile is preferred when several are present
var JSLockfileNames = []string{"pnpm-lock.yaml", "yarn.lock", "package-lock.json", "npm-shrinkwrap.json"}

// FindWorkspaceLock looks above a source scan root for the lockfile of the workspace it is a
// project of. It only looks when the root is a JavaScript project (a package.json) with no
// lockfile of its own, never above the git repository that contains it, and never more than a
// few levels up; without a repository boundary it does not look at all. Whether the lockfile
// really lists the root as a workspace project is for the parser to decide. Symlinks and files
// over the size bound are not read.
func FindWorkspaceLock(root string) (*WorkspaceLock, bool) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, false
	}
	here := dirNames(abs)
	if !here["package.json"] || here[".git"] {
		return nil, false // not a JavaScript project, or the repository root with nothing above it to read
	}
	for _, n := range JSLockfileNames {
		if here[n] {
			return nil, false
		}
	}

	// The repository boundary first: without one, a directory above could be anything on the disk
	var chain []string
	boundary := false
	for dir, i := filepath.Dir(abs), 0; i < maxWorkspaceLevels; dir, i = filepath.Dir(dir), i+1 {
		chain = append(chain, dir)
		if dirNames(dir)[".git"] {
			boundary = true
			break
		}
		if filepath.Dir(dir) == dir {
			break
		}
	}
	if !boundary {
		return nil, false
	}

	for _, dir := range chain {
		names := dirNames(dir)
		for _, n := range JSLockfileNames {
			if !names[n] {
				continue
			}
			// targetfs reads only a regular file inside dir: a symlink out of it is refused
			data, truncated, err := targetfs.Read(dir, n, MaxWorkspaceFileBytes)
			if err != nil || truncated {
				return nil, false
			}
			member, err := filepath.Rel(dir, abs)
			if err != nil {
				return nil, false
			}
			label, err := filepath.Rel(abs, filepath.Join(dir, n))
			if err != nil {
				return nil, false
			}
			wl := &WorkspaceLock{Name: n, Label: filepath.ToSlash(label), Member: filepath.ToSlash(member), Data: data}
			if names["package.json"] {
				if m, truncated, err := targetfs.Read(dir, "package.json", MaxWorkspaceFileBytes); err == nil && !truncated {
					wl.RootManifest = m
				}
			}
			return wl, true // the nearest lockfile is the one the package manager uses
		}
	}
	return nil, false
}

// dirNames lists the names in dir, empty when it cannot be listed
func dirNames(dir string) map[string]bool {
	out := map[string]bool{}
	names, err := targetfs.ReadDirNames(dir, ".")
	if err != nil {
		return out
	}
	for _, n := range names {
		out[n] = true
	}
	return out
}
