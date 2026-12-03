package gitops

import (
	"context"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/lr00rl/refwarden/internal/policy"
)

func TestPolicyRoundTripAndReclaim(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not found")
	}
	ctx := context.Background()
	td := t.TempDir()
	runner := NewRunner("git", td, "")

	orgDir := filepath.Join(td, "backup-repos")
	if err := os.MkdirAll(orgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	repoDir := filepath.Join(orgDir, "demo.git")
	wt := filepath.Join(td, "wt")
	if _, err := runner.Run(ctx, "", nil, "init", "--bare", "-b", "main", repoDir); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Run(ctx, "", nil, "clone", repoDir, wt); err != nil {
		t.Fatal(err)
	}
	_, _ = runner.Run(ctx, wt, nil, "config", "user.email", "t@t")
	_, _ = runner.Run(ctx, wt, nil, "config", "user.name", "t")
	_ = os.WriteFile(filepath.Join(wt, "main.txt"), []byte("hello\n"), 0o644)
	_, _ = runner.Run(ctx, wt, nil, "add", ".")
	_, _ = runner.Run(ctx, wt, nil, "commit", "-m", "main")
	_, _ = runner.Run(ctx, wt, nil, "push", "origin", "HEAD:refs/heads/main")
	_, _ = runner.Run(ctx, wt, nil, "checkout", "-b", "pr1")
	big := make([]byte, 200000)
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(wt, "big.bin"), big, 0o644)
	_, _ = runner.Run(ctx, wt, nil, "add", ".")
	_, _ = runner.Run(ctx, wt, nil, "commit", "-m", "pr1")
	_, _ = runner.Run(ctx, wt, nil, "push", "origin", "HEAD:refs/pull/1/head")
	_, _ = runner.Run(ctx, repoDir, nil, "repack", "-adq")

	prBytes, err := runner.DiskUsageForRefs(ctx, repoDir, []string{"refs/pull/1/head"}, []string{"refs/heads/main"})
	if err != nil {
		t.Fatalf("DiskUsageForRefs: %v", err)
	}
	if prBytes < 150000 {
		t.Fatalf("expected prBytes >= 150000, got %d", prBytes)
	}

	// Delete PR ref and run cruft gc with prune=now.
	if err := runner.DeleteRefs(ctx, repoDir, []string{"refs/pull/1/head"}); err != nil {
		t.Fatalf("DeleteRefs: %v", err)
	}
	if err := runner.GC(ctx, repoDir, "now"); err != nil {
		t.Fatalf("GC: %v", err)
	}
	refs, err := runner.ListRefs(ctx, repoDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 || refs[0] != "refs/heads/main" {
		t.Fatalf("unexpected refs after delete: %v", refs)
	}

	// Test [refwarden] git config persistence round-trip.
	preset, _ := policy.PresetByID("code-lean")
	p := preset.Policy
	p.Upstream = "github:org/demo"
	p.UpstreamID = "github:12345"
	p.AppliedBy = "lr00rl"
	if err := runner.WritePolicy(ctx, repoDir, p); err != nil {
		t.Fatalf("WritePolicy: %v", err)
	}
	got, err := runner.ReadPolicy(ctx, repoDir)
	if err != nil || got == nil {
		t.Fatalf("ReadPolicy: %v (got=%v)", err, got)
	}
	if got.Preset != "code-lean" || got.UpstreamID != "github:12345" || len(got.BranchesExclude) != 3 {
		t.Fatalf("ReadPolicy mismatch: %+v", got)
	}
}
