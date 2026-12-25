package supplychain

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFindWorkspaceLock(t *testing.T) {
	repo := t.TempDir()
	write(t, repo, ".git/HEAD", "ref: refs/heads/main\n")
	write(t, repo, "package.json", `{"private": true}`)
	write(t, repo, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n")
	write(t, repo, "packages/server/package.json", `{"name": "server"}`)

	wl, ok := FindWorkspaceLock(filepath.Join(repo, "packages/server"))
	if !ok {
		t.Fatal("the workspace root's lockfile was not found")
	}
	if wl.Name != "pnpm-lock.yaml" || wl.Member != "packages/server" || wl.Label != "../../pnpm-lock.yaml" || string(wl.RootManifest) != `{"private": true}` {
		t.Fatalf("got %+v", wl)
	}
}

func TestFindWorkspaceLockNearestWins(t *testing.T) {
	repo := t.TempDir()
	write(t, repo, ".git/HEAD", "x")
	write(t, repo, "package-lock.json", "{}")
	write(t, repo, "apps/yarn.lock", "# yarn lockfile v1\n")
	write(t, repo, "apps/web/package.json", "{}")
	wl, ok := FindWorkspaceLock(filepath.Join(repo, "apps/web"))
	if !ok || wl.Name != "yarn.lock" || wl.Member != "web" {
		t.Fatalf("got %+v, %v; want the nearer apps/yarn.lock", wl, ok)
	}
}

func TestFindWorkspaceLockDoesNotLook(t *testing.T) {
	t.Run("no repository boundary", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n")
		write(t, dir, "packages/server/package.json", "{}")
		if wl, ok := FindWorkspaceLock(filepath.Join(dir, "packages/server")); ok {
			t.Fatalf("read %s above a root that no repository contains", wl.Label)
		}
	})
	t.Run("own lockfile", func(t *testing.T) {
		repo := t.TempDir()
		write(t, repo, ".git/HEAD", "x")
		write(t, repo, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n")
		write(t, repo, "packages/server/package.json", "{}")
		write(t, repo, "packages/server/package-lock.json", "{}")
		if _, ok := FindWorkspaceLock(filepath.Join(repo, "packages/server")); ok {
			t.Fatal("a project with its own lockfile uses that one")
		}
	})
	t.Run("not a JavaScript project", func(t *testing.T) {
		repo := t.TempDir()
		write(t, repo, ".git/HEAD", "x")
		write(t, repo, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n")
		write(t, repo, "tools/py/pyproject.toml", "")
		if _, ok := FindWorkspaceLock(filepath.Join(repo, "tools/py")); ok {
			t.Fatal("a directory without package.json is not a workspace project")
		}
	})
	t.Run("repository root", func(t *testing.T) {
		repo := t.TempDir()
		write(t, repo, ".git/HEAD", "x")
		write(t, repo, "package.json", "{}")
		if _, ok := FindWorkspaceLock(repo); ok {
			t.Fatal("nothing above the repository root is read")
		}
	})
	t.Run("lockfile above the repository", func(t *testing.T) {
		outer := t.TempDir()
		write(t, outer, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n")
		write(t, outer, "repo/.git/HEAD", "x")
		write(t, outer, "repo/packages/server/package.json", "{}")
		if _, ok := FindWorkspaceLock(filepath.Join(outer, "repo/packages/server")); ok {
			t.Fatal("a lockfile outside the repository is not this project's")
		}
	})
	t.Run("symlinked lockfile", func(t *testing.T) {
		repo := t.TempDir()
		write(t, repo, ".git/HEAD", "x")
		secret := filepath.Join(t.TempDir(), "elsewhere.yaml")
		if err := os.WriteFile(secret, []byte("lockfileVersion: '9.0'\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secret, filepath.Join(repo, "pnpm-lock.yaml")); err != nil {
			t.Skip(err)
		}
		write(t, repo, "packages/server/package.json", "{}")
		if _, ok := FindWorkspaceLock(filepath.Join(repo, "packages/server")); ok {
			t.Fatal("a symlinked lockfile is not followed")
		}
	})
}
