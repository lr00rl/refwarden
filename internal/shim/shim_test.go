package shim

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lr00rl/refwarden/internal/policy"
	"github.com/lr00rl/refwarden/internal/store"
)

func TestParseCloneArgs(t *testing.T) {
	args := []string{
		"-c", "protocol.version=2",
		"-c", "credential.helper=",
		"-c", "credential.helper=store --file=/tmp/forgejo-clone-credentials-123",
		"clone", "-c", "http.sslVerify=false", "--mirror", "--quiet", "--",
		"https://oauth2@github.com/org/repo.git",
		"/var/lib/forgejo/data/forgejo-repositories/backup-repos/repo.git",
	}
	p := ParseCloneArgs(args)
	if !p.IsMirror {
		t.Fatal("expected IsMirror true")
	}
	if p.From != "https://oauth2@github.com/org/repo.git" {
		t.Errorf("From = %q", p.From)
	}
	if p.To != "/var/lib/forgejo/data/forgejo-repositories/backup-repos/repo.git" {
		t.Errorf("To = %q", p.To)
	}
	if len(p.GlobalArgs) != 6 {
		t.Errorf("GlobalArgs = %v", p.GlobalArgs)
	}
	if len(p.CloneFlags) != 2 {
		t.Errorf("CloneFlags = %v", p.CloneFlags)
	}
}

func TestLeanMirrorCloneViaIntent(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not found")
	}
	ctx := context.Background()
	td := t.TempDir()
	src := filepath.Join(td, "src.git")
	wt := filepath.Join(td, "wt")
	repoRoot := filepath.Join(td, "repos")
	stateDir := filepath.Join(td, "state")

	run := func(dir string, args ...string) string {
		t.Helper()
		c := exec.Command(gitBin, args...)
		c.Dir = dir
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	run(td, "init", "--bare", "-b", "trunk", src)
	run(td, "clone", src, wt)
	run(wt, "config", "user.email", "t@t")
	run(wt, "config", "user.name", "t")
	_ = os.WriteFile(filepath.Join(wt, "f.txt"), []byte("hello\n"), 0o644)
	run(wt, "add", ".")
	run(wt, "commit", "-m", "init")
	run(wt, "push", "origin", "HEAD:refs/heads/trunk")
	run(wt, "tag", "v1.0.0")
	run(wt, "push", "origin", "--tags")
	run(wt, "checkout", "-b", "pr")
	_ = os.WriteFile(filepath.Join(wt, "pr.txt"), []byte("pr only\n"), 0o644)
	run(wt, "add", ".")
	run(wt, "commit", "-m", "pr")
	run(wt, "push", "origin", "HEAD:refs/pull/1/head")

	st, err := store.New(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	preset, _ := policy.PresetByID("code-lean")
	specs, _ := preset.Policy.CompileRefspecs("trunk")
	if err := st.WriteIntent(store.Intent{
		Owner:         "backup-repos",
		Name:          "demo",
		Refspecs:      specs,
		DefaultBranch: "trunk",
		Policy:        preset.Policy,
	}); err != nil {
		t.Fatal(err)
	}

	dst := filepath.Join(repoRoot, "backup-repos", "demo.git")
	if err := Run(ctx, gitBin, repoRoot, stateDir, []string{"clone", "--mirror", "--quiet", "--", src, dst}); err != nil {
		t.Fatalf("shim.Run: %v", err)
	}
	refs := run(dst, "for-each-ref", "--format=%(refname)")
	if strings.Contains(refs, "refs/pull/") {
		t.Fatalf("PR refs leaked into lean clone:\n%s", refs)
	}
	if !strings.Contains(refs, "refs/heads/trunk") || !strings.Contains(refs, "refs/tags/v1.0.0") {
		t.Fatalf("missing expected refs:\n%s", refs)
	}
	head := run(dst, "symbolic-ref", "HEAD")
	if head != "refs/heads/trunk" {
		t.Fatalf("HEAD = %q, want refs/heads/trunk", head)
	}

	// Without intent, shim must pass through to standard git clone --mirror (bringing PR refs).
	dstNoIntent := filepath.Join(repoRoot, "backup-repos", "nointent.git")
	if err := Run(ctx, gitBin, repoRoot, stateDir, []string{"clone", "--mirror", "--quiet", "--", src, dstNoIntent}); err != nil {
		t.Fatalf("shim.Run passthrough: %v", err)
	}
	refs2 := run(dstNoIntent, "for-each-ref", "--format=%(refname)")
	if !strings.Contains(refs2, "refs/pull/1/head") {
		t.Fatalf("expected passthrough clone without intent to keep PR refs, got:\n%s", refs2)
	}
}
