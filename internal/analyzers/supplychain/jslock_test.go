package supplychain

import (
	"context"
	"strings"
	"testing"

	"github.com/devlab-group/mcp-scanner/internal/supplychain"
	"github.com/devlab-group/mcp-scanner/internal/supplychain/osv"
	"github.com/devlab-group/mcp-scanner/pkg/analyzer"
	"github.com/devlab-group/mcp-scanner/pkg/model"
)

func vulnFor(id, name string) osv.Vuln {
	v := osv.Vuln{ID: id, Summary: "known issue"}
	v.Affected = []osv.Affected{{Ranges: []osv.Range{{Type: "SEMVER", Events: []osv.Event{{Introduced: "0"}}}}}}
	v.Affected[0].Package.Ecosystem, v.Affected[0].Package.Name = "npm", name
	return v
}

const serverPnpm = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      lodash:
        specifier: 4.17.15
        version: 4.17.15
    devDependencies:
      minimist:
        specifier: 1.2.5
        version: 1.2.5

packages:

  lodash@4.17.15:
    resolution: {integrity: sha512-a}

  minimist@1.2.5:
    resolution: {integrity: sha512-b}

snapshots:

  lodash@4.17.15: {}

  minimist@1.2.5: {}
`

func triageByPackage(res model.AnalyzerResult) map[string]model.Triage {
	out := map[string]model.Triage{}
	for _, f := range res.Findings {
		for _, e := range f.Evidence {
			if p, ok := e.Data["package"].(string); ok {
				out[p] = f.Triage
			}
		}
	}
	return out
}

func TestPnpmLockIsChecked(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package.json", `{"dependencies": {"lodash": "4.17.15"}, "devDependencies": {"minimist": "1.2.5"}}`)
	writeFile(t, dir, "pnpm-lock.yaml", serverPnpm)
	q := &fakeQuerier{byCoord: map[osv.Coordinate][]osv.Vuln{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}: {vulnFor("GHSA-p6mc-m468-83gw", "lodash")},
		{Ecosystem: "npm", Name: "minimist", Version: "1.2.5"}: {vulnFor("GHSA-xvch-5gv4-984h", "minimist")},
	}}
	res := (&Analyzer{}).Analyze(context.Background(), model.Target{Kind: model.TargetSource}, acWithQuerier(dir, q))
	if len(res.Coverage.Gaps()) != 0 || len(res.Coverage.LimitsHit) != 0 {
		t.Fatalf("a parsed pnpm-lock.yaml is not a gap: limits %v", res.Coverage.LimitsHit)
	}
	tr := triageByPackage(res)
	if len(res.Findings) != 2 || tr["minimist"] != model.TriageContext || tr["lodash"] == model.TriageContext {
		t.Fatalf("findings %d, triage %v: lodash installed, minimist development-only", len(res.Findings), tr)
	}
}

func TestYarnLockDevelopmentDependencyIsContext(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package.json", `{"dependencies": {"lodash": "^4.17.15"}, "devDependencies": {"minimist": "^1.2.0"}}`)
	writeFile(t, dir, "yarn.lock", `# yarn lockfile v1

lodash@^4.17.15:
  version "4.17.15"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.15.tgz#b447f6670a0455bbfeedd11392eff330ea097548"

minimist@^1.2.0:
  version "1.2.5"
  resolved "https://registry.yarnpkg.com/minimist/-/minimist-1.2.5.tgz#67d66014b66a6a8aaa0c083c5fd58df4e4e97602"
`)
	q := &fakeQuerier{byCoord: map[osv.Coordinate][]osv.Vuln{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}: {vulnFor("GHSA-p6mc-m468-83gw", "lodash")},
		{Ecosystem: "npm", Name: "minimist", Version: "1.2.5"}: {vulnFor("GHSA-xvch-5gv4-984h", "minimist")},
	}}
	res := (&Analyzer{}).Analyze(context.Background(), model.Target{Kind: model.TargetSource}, acWithQuerier(dir, q))
	tr := triageByPackage(res)
	if len(res.Coverage.LimitsHit) != 0 || len(res.Findings) != 2 || tr["minimist"] != model.TriageContext || tr["lodash"] == model.TriageContext {
		t.Fatalf("limits %v, triage %v", res.Coverage.LimitsHit, tr)
	}
}

// A scan of one project of a workspace: the preparer hands over the workspace root's lockfile
func TestWorkspaceMemberUsesTheWorkspaceLockfile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package.json", `{"name": "server", "dependencies": {"lodash": "4.17.15"}}`)
	lock := strings.Replace(serverPnpm, "  .:\n", "  packages/server:\n", 1)
	q := &fakeQuerier{byCoord: map[osv.Coordinate][]osv.Vuln{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}: {vulnFor("GHSA-p6mc-m468-83gw", "lodash")},
	}}
	ac := acWithQuerier(dir, q)
	ac.Artifacts = analyzer.NewArtifacts()
	ac.Artifacts.Set(supplychain.WorkspaceLockKey, &supplychain.WorkspaceLock{Name: "pnpm-lock.yaml", Label: "../../pnpm-lock.yaml", Member: "packages/server", Data: []byte(lock)})
	res := (&Analyzer{}).Analyze(context.Background(), model.Target{Kind: model.TargetSource}, ac)
	if len(res.Coverage.LimitsHit) != 0 || len(res.Coverage.Gaps()) != 0 {
		t.Fatalf("the workspace lockfile resolves the manifest: limits %v", res.Coverage.LimitsHit)
	}
	if len(res.Findings) != 1 || res.Findings[0].File != "../../pnpm-lock.yaml" {
		t.Fatalf("findings %+v, want one against the workspace lockfile", res.Findings)
	}

	// a lockfile that does not list this project leaves the manifest a gap
	ac.Artifacts.Set(supplychain.WorkspaceLockKey, &supplychain.WorkspaceLock{Name: "pnpm-lock.yaml", Label: "../../pnpm-lock.yaml", Member: "packages/other", Data: []byte(lock)})
	res = (&Analyzer{}).Analyze(context.Background(), model.Target{Kind: model.TargetSource}, ac)
	if len(res.Coverage.LimitsHit) != 1 || len(res.Findings) != 0 || len(res.Warnings) == 0 {
		t.Fatalf("limits %v, findings %d, warnings %v", res.Coverage.LimitsHit, len(res.Findings), res.Warnings)
	}
}

// Scanning the whole workspace: the projects' manifests are covered by the root lockfile
func TestWorkspaceProjectsInTheTreeAreCoveredByTheirLockfile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package.json", `{"name": "mono", "private": true, "devDependencies": {"minimist": "1.2.5"}}`)
	writeFile(t, dir, "pnpm-lock.yaml", strings.Replace(serverPnpm, "  .:\n", "  .:\n    devDependencies:\n      minimist:\n        specifier: 1.2.5\n        version: 1.2.5\n\n  packages/server:\n", 1))
	writeFile(t, dir, "packages/server/package.json", `{"name": "server", "dependencies": {"lodash": "4.17.15"}}`)
	writeFile(t, dir, "tools/stray/package.json", `{"name": "stray", "dependencies": {"left-pad": "^1.0.0"}}`)
	// a Python project in a directory the lockfile lists is still a Python manifest without a lockfile
	writeFile(t, dir, "packages/server/pyproject.toml", "[project]\nname = \"server\"\ndependencies = [\"httpx>=0.27\"]\n")
	res := (&Analyzer{}).Analyze(context.Background(), model.Target{Kind: model.TargetSource}, acWithQuerier(dir, &fakeQuerier{}))
	got := strings.Join(res.Coverage.LimitsHit, "\n")
	if len(res.Coverage.LimitsHit) != 2 || !strings.Contains(got, "tools/stray/package.json") || !strings.Contains(got, "packages/server/pyproject.toml") {
		t.Fatalf("limits %v, want the project the lockfile does not list and the Python manifest", res.Coverage.LimitsHit)
	}
}
