package osv

import (
	"errors"
	"strings"
	"testing"
)

func npm(name, version string) Coordinate {
	return Coordinate{Ecosystem: "npm", Name: name, Version: version}
}

func has(cs []Coordinate, c Coordinate) bool {
	for _, x := range cs {
		if x == c {
			return true
		}
	}
	return false
}

// A pnpm 9 workspace: the server project uses express (and through it qs) in production, jest only
// in development, and links the workspace's lib project, whose own production dependency (debug)
// installs with it. The root project has a tool of its own. A git dependency is not a registry
// release.
const pnpm9 = `lockfileVersion: '9.0'

importers:

  .:
    devDependencies:
      prettier:
        specifier: ^3.0.0
        version: 3.3.3

  packages/server:
    dependencies:
      express:
        specifier: ^4.18.0
        version: 4.18.2
      lib:
        specifier: workspace:*
        version: link:../lib
      zod-to-json:
        specifier: github:acme/zod-to-json
        version: https://codeload.github.com/acme/zod-to-json/tar.gz/abc123
    devDependencies:
      jest:
        specifier: ^29.0.0
        version: 29.7.0(@types/node@20.0.0)

  packages/lib:
    dependencies:
      debug:
        specifier: ^4.3.0
        version: 4.3.4
    devDependencies:
      typescript:
        specifier: ^5.0.0
        version: 5.4.5

packages:

  '@types/node@20.0.0':
    resolution: {integrity: sha512-a}

  debug@4.3.4:
    resolution: {integrity: sha512-b}

  express@4.18.2:
    resolution: {integrity: sha512-c}

  jest@29.7.0:
    resolution: {integrity: sha512-d}

  prettier@3.3.3:
    resolution: {integrity: sha512-e}

  qs@6.11.0:
    resolution: {integrity: sha512-f}

  typescript@5.4.5:
    resolution: {integrity: sha512-g}

  zod-to-json@https://codeload.github.com/acme/zod-to-json/tar.gz/abc123:
    resolution: {tarball: https://codeload.github.com/acme/zod-to-json/tar.gz/abc123}
    version: 1.0.0

snapshots:

  '@types/node@20.0.0': {}

  debug@4.3.4: {}

  express@4.18.2:
    dependencies:
      qs: 6.11.0

  jest@29.7.0(@types/node@20.0.0):
    dependencies:
      '@types/node': 20.0.0

  prettier@3.3.3: {}

  qs@6.11.0: {}

  typescript@5.4.5: {}

  zod-to-json@https://codeload.github.com/acme/zod-to-json/tar.gz/abc123: {}
`

func TestPnpm9WholeLockfile(t *testing.T) {
	coords, devOnly, notes, err := ParsePnpmLock([]byte(pnpm9), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []Coordinate{npm("express", "4.18.2"), npm("qs", "6.11.0"), npm("debug", "4.3.4"), npm("jest", "29.7.0"), npm("prettier", "3.3.3"), npm("typescript", "5.4.5")} {
		if !has(coords, c) {
			t.Errorf("missing %s in %v", c, coords)
		}
	}
	if has(coords, npm("zod-to-json", "1.0.0")) {
		t.Error("a git tarball is not a registry release")
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "git reference") {
		t.Errorf("notes = %v, want one git note", notes)
	}
	for c, want := range map[Coordinate]bool{npm("express", "4.18.2"): false, npm("qs", "6.11.0"): false, npm("debug", "4.3.4"): false, npm("jest", "29.7.0"): true, npm("@types/node", "20.0.0"): true, npm("typescript", "5.4.5"): true} {
		if devOnly[c] != want {
			t.Errorf("devOnly[%s] = %v, want %v", c, devOnly[c], want)
		}
	}
}

func TestPnpm9WorkspaceMember(t *testing.T) {
	coords, devOnly, _, err := ParsePnpmLock([]byte(pnpm9), "packages/server")
	if err != nil {
		t.Fatal(err)
	}
	// the linked lib installs debug in production; lib's own typescript and the root's prettier do not
	for c, want := range map[Coordinate]bool{npm("express", "4.18.2"): true, npm("qs", "6.11.0"): true, npm("debug", "4.3.4"): true, npm("jest", "29.7.0"): true, npm("prettier", "3.3.3"): false, npm("typescript", "5.4.5"): false} {
		if has(coords, c) != want {
			t.Errorf("member has %s = %v, want %v", c, has(coords, c), want)
		}
	}
	if !devOnly[npm("jest", "29.7.0")] || devOnly[npm("debug", "4.3.4")] {
		t.Errorf("devOnly = %v", devOnly)
	}
	if _, _, _, err := ParsePnpmLock([]byte(pnpm9), "packages/other"); !errors.Is(err, ErrNotWorkspaceMember) {
		t.Errorf("err = %v, want ErrNotWorkspaceMember", err)
	}
	imps, err := PnpmImporters([]byte(pnpm9))
	if err != nil || strings.Join(imps, ",") != ".,packages/lib,packages/server" {
		t.Errorf("importers = %v, %v", imps, err)
	}
}

// pnpm 6 (lockfile 6.0): keys start with "/" and keep the peer suffix in the key
func TestPnpm6Keys(t *testing.T) {
	data := `lockfileVersion: '6.0'

dependencies:
  react-dom:
    specifier: ^18.0.0
    version: 18.2.0(react@18.2.0)

devDependencies:
  '@scope/tool':
    specifier: ^1.0.0
    version: 1.2.3

packages:

  /@scope/tool@1.2.3:
    resolution: {integrity: sha512-a}
    dev: true

  /react-dom@18.2.0(react@18.2.0):
    resolution: {integrity: sha512-b}
    dependencies:
      react: 18.2.0
      scheduler: 0.23.0
    dev: false

  /react@18.2.0:
    resolution: {integrity: sha512-c}
    dev: false

  /scheduler@0.23.0:
    resolution: {integrity: sha512-d}
    dev: false
`
	coords, devOnly, _, err := ParsePnpmLock([]byte(data), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []Coordinate{npm("react-dom", "18.2.0"), npm("react", "18.2.0"), npm("scheduler", "0.23.0"), npm("@scope/tool", "1.2.3")} {
		if !has(coords, c) {
			t.Errorf("missing %s in %v", c, coords)
		}
	}
	if !devOnly[npm("@scope/tool", "1.2.3")] || devOnly[npm("scheduler", "0.23.0")] {
		t.Errorf("devOnly = %v", devOnly)
	}
}

// pnpm 5 (lockfile 5.4): /name/version_peer keys and plain version strings
func TestPnpm5Keys(t *testing.T) {
	data := `lockfileVersion: 5.4

specifiers:
  ws: ^8.0.0
  mocha: ^10.0.0

dependencies:
  ws: 8.13.0_bufferutil@4.0.7

devDependencies:
  mocha: 10.2.0

packages:

  /bufferutil/4.0.7:
    resolution: {integrity: sha512-a}

  /mocha/10.2.0:
    resolution: {integrity: sha512-b}
    dev: true

  /ws/8.13.0_bufferutil@4.0.7:
    resolution: {integrity: sha512-c}
    dependencies:
      bufferutil: 4.0.7
`
	coords, devOnly, _, err := ParsePnpmLock([]byte(data), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []Coordinate{npm("ws", "8.13.0"), npm("bufferutil", "4.0.7"), npm("mocha", "10.2.0")} {
		if !has(coords, c) {
			t.Errorf("missing %s in %v", c, coords)
		}
	}
	if !devOnly[npm("mocha", "10.2.0")] || devOnly[npm("bufferutil", "4.0.7")] {
		t.Errorf("devOnly = %v", devOnly)
	}
}

func TestPnpmRejectsUnknownVersion(t *testing.T) {
	if _, _, _, err := ParsePnpmLock([]byte("lockfileVersion: '42.0'\n"), ""); err == nil {
		t.Fatal("an unknown lockfile version must fail, not read as empty")
	}
	if _, _, _, err := ParsePnpmLock([]byte("importers: {}\n"), ""); err == nil {
		t.Fatal("a file without lockfileVersion is not a pnpm lockfile")
	}
}

func readerOf(files map[string]string) ManifestReader {
	return func(rel string) ([]byte, bool) {
		s, ok := files[rel]
		return []byte(s), ok
	}
}

const yarnClassic = `# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@babel/code-frame@^7.0.0", "@babel/code-frame@^7.10.4":
  version "7.12.13"
  resolved "https://registry.yarnpkg.com/@babel/code-frame/-/code-frame-7.12.13.tgz#dcfc826beef65e75c50e21d3837d7d95798dd658"
  integrity sha512-a
  dependencies:
    "@babel/highlight" "^7.12.13"

"@babel/highlight@^7.12.13":
  version "7.13.10"
  resolved "https://registry.yarnpkg.com/@babel/highlight/-/highlight-7.13.10.tgz#a8b2a66148f5b27d666b15d81774347a731d52d1"

lodash@^4.17.15:
  version "4.17.15"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.15.tgz#b447f6670a0455bbfeedd11392eff330ea097548"

string-width-cjs@npm:string-width@^4.2.0:
  version "4.2.3"
  resolved "https://registry.yarnpkg.com/string-width/-/string-width-4.2.3.tgz#269c7117d27b05ad2e536830a8ec895ef9c6d010"

tiny-tool@git+https://github.com/acme/tiny-tool.git#v1:
  version "1.0.0"
  resolved "git+https://github.com/acme/tiny-tool.git#0123456789abcdef"
`

func TestYarnClassic(t *testing.T) {
	read := readerOf(map[string]string{"package.json": `{"dependencies": {"lodash": "^4.17.15", "string-width-cjs": "npm:string-width@^4.2.0", "tiny-tool": "git+https://github.com/acme/tiny-tool.git#v1"}, "devDependencies": {"@babel/code-frame": "^7.10.4"}}`})
	coords, devOnly, notes, err := ParseYarnLock([]byte(yarnClassic), read, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []Coordinate{npm("@babel/code-frame", "7.12.13"), npm("@babel/highlight", "7.13.10"), npm("lodash", "4.17.15"), npm("string-width", "4.2.3")} {
		if !has(coords, c) {
			t.Errorf("missing %s in %v", c, coords)
		}
	}
	if has(coords, npm("tiny-tool", "1.0.0")) || len(notes) != 1 {
		t.Errorf("a git dependency must be a note, not a coordinate: notes %v", notes)
	}
	for c, want := range map[Coordinate]bool{npm("@babel/code-frame", "7.12.13"): true, npm("@babel/highlight", "7.13.10"): true, npm("lodash", "4.17.15"): false, npm("string-width", "4.2.3"): false} {
		if devOnly[c] != want {
			t.Errorf("devOnly[%s] = %v, want %v", c, devOnly[c], want)
		}
	}

	// without the manifest nothing can be called development-only
	_, devOnly, _, _ = ParseYarnLock([]byte(yarnClassic), readerOf(nil), "")
	if len(devOnly) != 0 {
		t.Errorf("devOnly without package.json = %v, want none", devOnly)
	}
	// a yarn 1 workspace keeps no entries for its projects: the root alone does not tell
	read = readerOf(map[string]string{"package.json": `{"workspaces": ["packages/*"], "devDependencies": {"@babel/code-frame": "^7.10.4"}}`})
	if _, devOnly, _, _ = ParseYarnLock([]byte(yarnClassic), read, ""); len(devOnly) != 0 {
		t.Errorf("devOnly in an unread workspace = %v, want none", devOnly)
	}
}

func TestYarnClassicWorkspaceMember(t *testing.T) {
	read := readerOf(map[string]string{
		"package.json":              `{"workspaces": ["packages/*"]}`,
		"packages/api/package.json": `{"dependencies": {"lodash": "^4.17.15"}, "devDependencies": {"@babel/code-frame": "^7.0.0"}}`,
	})
	coords, devOnly, _, err := ParseYarnLock([]byte(yarnClassic), read, "packages/api")
	if err != nil {
		t.Fatal(err)
	}
	if !has(coords, npm("lodash", "4.17.15")) || has(coords, npm("string-width", "4.2.3")) {
		t.Errorf("member coords = %v", coords)
	}
	if !devOnly[npm("@babel/highlight", "7.13.10")] || devOnly[npm("lodash", "4.17.15")] {
		t.Errorf("devOnly = %v", devOnly)
	}
	if _, _, _, err := ParseYarnLock([]byte(yarnClassic), read, "tools/cli"); !errors.Is(err, ErrNotWorkspaceMember) {
		t.Errorf("err = %v, want ErrNotWorkspaceMember", err)
	}
}

// yarn 2+: workspace entries list every dependency of a project, development ones included;
// resolutions rewrite the range in the lockfile; builtin compat patches and peer-dependency
// (virtual) instances are the same registry release
const yarnBerry = `# This file is generated by running "yarn install" inside your project.

__metadata:
  version: 8
  cacheKey: 10c0

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    api: "workspace:packages/api"
    typescript: "npm:^5.4.0"
  languageName: unknown
  linkType: soft

"api@workspace:packages/api":
  version: 0.0.0-use.local
  resolution: "api@workspace:packages/api"
  dependencies:
    express: "npm:^4.18.0"
    react-dom: "npm:^18.0.0"
    vitest: "npm:^1.0.0"
  languageName: unknown
  linkType: soft

"express@npm:^4.18.0":
  version: 4.18.2
  resolution: "express@npm:4.18.2"
  dependencies:
    qs: "npm:6.11.0"
  languageName: node
  linkType: hard

"qs@npm:^6.11.2":
  version: 6.11.2
  resolution: "qs@npm:6.11.2"
  languageName: node
  linkType: hard

"react-dom@npm:^18.0.0":
  version: 18.2.0
  resolution: "react-dom@npm:18.2.0"
  languageName: node
  linkType: hard

"typescript@npm:^5.4.0":
  version: 5.4.5
  resolution: "typescript@npm:5.4.5"
  languageName: node
  linkType: hard

"typescript@patch:typescript@npm%3A^5.4.0#optional!builtin<compat/typescript>":
  version: 5.4.5
  resolution: "typescript@patch:typescript@npm%3A5.4.5#optional!builtin<compat/typescript>::version=5.4.5&hash=5adc0c"
  languageName: node
  linkType: hard

"vitest@npm:^1.0.0":
  version: 1.6.0
  resolution: "vitest@npm:1.6.0"
  languageName: node
  linkType: hard

"tool@https://github.com/acme/tool.git#commit=abc":
  version: 0.1.0
  resolution: "tool@https://github.com/acme/tool.git#commit=abc"
  languageName: node
  linkType: hard
`

func TestYarnBerry(t *testing.T) {
	read := readerOf(map[string]string{
		"package.json":              `{"resolutions": {"qs": "^6.11.2"}, "devDependencies": {"typescript": "^5.4.0"}}`,
		"packages/api/package.json": `{"dependencies": {"express": "^4.18.0", "react-dom": "^18.0.0"}, "devDependencies": {"vitest": "^1.0.0"}}`,
	})
	coords, devOnly, notes, err := ParseYarnLock([]byte(yarnBerry), read, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []Coordinate{npm("express", "4.18.2"), npm("qs", "6.11.2"), npm("react-dom", "18.2.0"), npm("typescript", "5.4.5"), npm("vitest", "1.6.0")} {
		if !has(coords, c) {
			t.Errorf("missing %s in %v", c, coords)
		}
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "git") {
		t.Errorf("notes = %v, want the git dependency", notes)
	}
	// qs is reached through the resolution override, so express's subtree is fully known
	for c, want := range map[Coordinate]bool{npm("express", "4.18.2"): false, npm("qs", "6.11.2"): false, npm("vitest", "1.6.0"): true, npm("typescript", "5.4.5"): true} {
		if devOnly[c] != want {
			t.Errorf("devOnly[%s] = %v, want %v", c, devOnly[c], want)
		}
	}

	member, devOnly, _, err := ParseYarnLock([]byte(yarnBerry), read, "packages/api")
	if err != nil {
		t.Fatal(err)
	}
	if !has(member, npm("express", "4.18.2")) || has(member, npm("typescript", "5.4.5")) || !devOnly[npm("vitest", "1.6.0")] {
		t.Errorf("member = %v, devOnly = %v", member, devOnly)
	}
	if _, _, _, err := ParseYarnLock([]byte(yarnBerry), read, "packages/web"); !errors.Is(err, ErrNotWorkspaceMember) {
		t.Errorf("err = %v, want ErrNotWorkspaceMember", err)
	}
}

const npmWorkspace = `{
  "name": "mono",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "mono", "workspaces": ["packages/*"], "devDependencies": {"eslint": "^8.0.0"}},
    "node_modules/eslint": {"version": "8.57.0", "dev": true},
    "node_modules/server": {"resolved": "packages/server", "link": true},
    "node_modules/shared": {"resolved": "packages/shared", "link": true},
    "node_modules/express": {"version": "4.18.2", "dependencies": {"qs": "6.11.0"}},
    "node_modules/qs": {"version": "6.13.0"},
    "node_modules/express/node_modules/qs": {"version": "6.11.0"},
    "node_modules/ms": {"version": "2.1.3"},
    "packages/server": {"name": "server", "version": "1.0.0", "dependencies": {"express": "^4.18.0", "shared": "*"}, "devDependencies": {"vitest": "^1.0.0"}},
    "packages/server/node_modules/vitest": {"version": "1.6.0", "dev": true},
    "packages/shared": {"name": "shared", "version": "1.0.0", "dependencies": {"ms": "^2.1.0"}}
  }
}`

func TestPackageLockWorkspaceMember(t *testing.T) {
	coords, devOnly, _, err := ParsePackageLockMember([]byte(npmWorkspace), "packages/server")
	if err != nil {
		t.Fatal(err)
	}
	// express's own nested qs, not the hoisted one; shared's ms through the workspace link
	for c, want := range map[Coordinate]bool{npm("express", "4.18.2"): true, npm("qs", "6.11.0"): true, npm("qs", "6.13.0"): false, npm("ms", "2.1.3"): true, npm("vitest", "1.6.0"): true, npm("eslint", "8.57.0"): false} {
		if has(coords, c) != want {
			t.Errorf("has %s = %v, want %v (coords %v)", c, has(coords, c), want, coords)
		}
	}
	if !devOnly[npm("vitest", "1.6.0")] || devOnly[npm("ms", "2.1.3")] {
		t.Errorf("devOnly = %v", devOnly)
	}
	if _, _, _, err := ParsePackageLockMember([]byte(npmWorkspace), "packages/web"); !errors.Is(err, ErrNotWorkspaceMember) {
		t.Errorf("err = %v, want ErrNotWorkspaceMember", err)
	}
}
