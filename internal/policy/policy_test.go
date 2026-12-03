package policy

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

// TestCompileRefspecsAgainstRealGit verifies every built-in preset and custom mode
// using Forgejo's exact fetch command (`git fetch --prune --tags origin`) against a real git repo.
func TestCompileRefspecsAgainstRealGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	td := t.TempDir()
	src := filepath.Join(td, "src.git")
	wt := filepath.Join(td, "wt")
	runGit(t, td, "init", "--bare", "-b", "main", src)
	runGit(t, td, "clone", src, wt)
	runGit(t, wt, "config", "user.email", "t@example.com")
	runGit(t, wt, "config", "user.name", "Tester")

	writeCommit := func(file, msg string) {
		if err := os.WriteFile(filepath.Join(wt, file), []byte(msg+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGit(t, wt, "add", ".")
		runGit(t, wt, "commit", "-m", msg)
	}

	writeCommit("a.txt", "main commit")
	runGit(t, wt, "push", "origin", "HEAD:refs/heads/main")
	runGit(t, wt, "tag", "v1.0.0")
	runGit(t, wt, "tag", "nightly-20261203")
	runGit(t, wt, "push", "origin", "--tags")

	runGit(t, wt, "checkout", "-b", "feature/ui")
	writeCommit("b.txt", "feature commit")
	runGit(t, wt, "push", "origin", "HEAD:refs/heads/feature/ui")
	runGit(t, wt, "push", "origin", "HEAD:refs/heads/dependabot/go_modules/foo")
	runGit(t, wt, "push", "origin", "HEAD:refs/heads/release/v1")
	runGit(t, wt, "push", "origin", "HEAD:refs/pull/42/head")
	runGit(t, wt, "push", "origin", "HEAD:refs/merge-requests/7/head")
	runGit(t, wt, "push", "origin", "HEAD:refs/notes/commits")

	mustPreset := func(id string) Policy {
		p, ok := PresetByID(id)
		if !ok {
			t.Fatalf("missing preset %q", id)
		}
		return p.Policy
	}

	customTagExclude := mustPreset("code-lean")
	customTagExclude.Preset = "custom"
	customTagExclude.Tags = TagExclude
	customTagExclude.TagsExclude = []string{"nightly-*"}

	customBranchPattern := mustPreset("mainline-releases")
	customBranchPattern.Preset = "custom"
	customBranchPattern.Branches = BranchPattern
	customBranchPattern.BranchesInclude = []string{"release/*"}

	cases := []struct {
		name string
		pol  Policy
		want []string
	}{
		{
			name: "code-lean",
			pol:  mustPreset("code-lean"),
			want: []string{
				"refs/heads/feature/ui",
				"refs/heads/main",
				"refs/heads/release/v1",
				"refs/tags/nightly-20261203",
				"refs/tags/v1.0.0",
			},
		},
		{
			name: "mainline-releases",
			pol:  mustPreset("mainline-releases"),
			want: []string{
				"refs/heads/main",
				"refs/tags/nightly-20261203",
				"refs/tags/v1.0.0",
			},
		},
		{
			name: "latest-only",
			pol:  mustPreset("latest-only"),
			want: []string{
				"refs/heads/main",
			},
		},
		{
			name: "own-backup",
			pol:  mustPreset("own-backup"),
			want: []string{
				"refs/heads/dependabot/go_modules/foo",
				"refs/heads/feature/ui",
				"refs/heads/main",
				"refs/heads/release/v1",
				"refs/tags/nightly-20261203",
				"refs/tags/v1.0.0",
			},
		},
		{
			name: "full-fidelity",
			pol:  mustPreset("full-fidelity"),
			want: []string{
				"refs/heads/dependabot/go_modules/foo",
				"refs/heads/feature/ui",
				"refs/heads/main",
				"refs/heads/release/v1",
				"refs/merge-requests/7/head",
				"refs/notes/commits",
				"refs/pull/42/head",
				"refs/tags/nightly-20261203",
				"refs/tags/v1.0.0",
			},
		},
		{
			name: "custom-tag-exclude",
			pol:  customTagExclude,
			want: []string{
				"refs/heads/feature/ui",
				"refs/heads/main",
				"refs/heads/release/v1",
				"refs/tags/v1.0.0",
			},
		},
		{
			name: "custom-branch-pattern",
			pol:  customBranchPattern,
			want: []string{
				"refs/heads/main",
				"refs/heads/release/v1",
				"refs/tags/nightly-20261203",
				"refs/tags/v1.0.0",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			specs, err := tc.pol.CompileRefspecs("main")
			if err != nil {
				t.Fatalf("CompileRefspecs: %v", err)
			}
			dst := filepath.Join(td, "dst-"+tc.name+".git")
			runGit(t, td, "init", "--bare", dst)
			runGit(t, dst, "config", "remote.origin.url", src)
			runGit(t, dst, "config", "remote.origin.mirror", "true")
			for _, s := range specs {
				runGit(t, dst, "config", "--add", "remote.origin.fetch", s)
			}
			// Simulate Forgejo's post-migrate addition of +refs/tags/*:refs/tags/*.
			runGit(t, dst, "config", "--add", "remote.origin.fetch", "+refs/tags/*:refs/tags/*")
			// Simulate Forgejo's mirror_pull sync command.
			runGit(t, dst, "fetch", "--prune", "--tags", "origin")

			gotRaw := runGit(t, dst, "for-each-ref", "--format=%(refname)")
			var got []string
			for _, line := range strings.Split(gotRaw, "\n") {
				if strings.TrimSpace(line) != "" {
					got = append(got, strings.TrimSpace(line))
				}
			}
			slices.Sort(got)
			slices.Sort(tc.want)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("refs after fetch:\n got: %v\nwant: %v\nspecs: %v", got, tc.want, specs)
			}

			// Verify MatchRef agrees with git fetch on every ref in src.
			allSrcRaw := runGit(t, src, "for-each-ref", "--format=%(refname)")
			for _, ref := range strings.Split(allSrcRaw, "\n") {
				ref = strings.TrimSpace(ref)
				if ref == "" {
					continue
				}
				wantKept := slices.Contains(tc.want, ref)
				if gotKept := tc.pol.MatchRef(ref, "main"); gotKept != wantKept {
					t.Errorf("MatchRef(%q) = %v, want %v", ref, gotKept, wantKept)
				}
			}

			// Verify RefspecsEquivalent handles Forgejo's appended +refs/tags/* line.
			actualRaw := runGit(t, dst, "config", "--get-all", "remote.origin.fetch")
			actual := strings.Split(actualRaw, "\n")
			if !RefspecsEquivalent(actual, specs) {
				t.Errorf("RefspecsEquivalent = false for actual=%v expected=%v", actual, specs)
			}
		})
	}
}
