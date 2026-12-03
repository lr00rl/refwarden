package shim

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/lr00rl/refwarden/internal/store"
)

// ParsedClone captures the parsed arguments of Forgejo's `git ... clone --mirror ... -- <from> <to>`.
type ParsedClone struct {
	GlobalArgs  []string // args before "clone" (e.g. -c credential.helper=...)
	CloneFlags  []string // safe flags after "clone" (e.g. -c http.sslVerify=false)
	From        string
	To          string
	IsMirror    bool
}

// ParseCloneArgs parses a git invocation. If it does not match a recognizable `clone --mirror`, IsMirror is false.
func ParseCloneArgs(args []string) ParsedClone {
	var res ParsedClone
	cloneIdx := -1
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "clone" {
			cloneIdx = i
			break
		}
		// Consume option argument for flags that take a value before subcommand.
		if a == "-c" || a == "-C" || a == "--git-dir" || a == "--work-tree" || a == "--namespace" || a == "--config-env" {
			res.GlobalArgs = append(res.GlobalArgs, a)
			if i+1 < len(args) {
				i++
				res.GlobalArgs = append(res.GlobalArgs, args[i])
			}
			continue
		}
		res.GlobalArgs = append(res.GlobalArgs, a)
	}
	if cloneIdx < 0 {
		return res
	}

	var positional []string
	afterDashDash := false
	for i := cloneIdx + 1; i < len(args); i++ {
		a := args[i]
		if afterDashDash {
			positional = append(positional, a)
			continue
		}
		if a == "--" {
			afterDashDash = true
			continue
		}
		if a == "--mirror" {
			res.IsMirror = true
			continue
		}
		if a == "--quiet" || a == "-q" || a == "--bare" || a == "--no-checkout" || a == "-s" {
			continue
		}
		if a == "-c" || a == "--config" {
			if i+1 < len(args) {
				res.CloneFlags = append(res.CloneFlags, "-c", args[i+1])
				i++
			}
			continue
		}
		if a == "-b" || a == "--branch" || a == "--depth" || a == "--filter" || a == "-o" || a == "--origin" {
			// Unexpected for Forgejo mirror clone; refuse to intercept safely.
			return ParsedClone{}
		}
		if strings.HasPrefix(a, "-") {
			// Unknown flag; pass through to real git.
			return ParsedClone{}
		}
		positional = append(positional, a)
	}
	if !res.IsMirror || len(positional) != 2 {
		return ParsedClone{}
	}
	res.From = positional[0]
	res.To = positional[1]
	return res
}

// TargetOwnerRepo extracts (owner, repo) if targetPath is directly `<repoRoot>/<owner>/<repo>.git`
// and is NOT a `.wiki.git` repo.
func TargetOwnerRepo(repoRoot, targetPath string) (owner, repo string, ok bool) {
	if repoRoot == "" || targetPath == "" {
		return "", "", false
	}
	cleanRoot := filepath.Clean(repoRoot)
	cleanTarget := filepath.Clean(targetPath)
	rel, err := filepath.Rel(cleanRoot, cleanTarget)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", "", false
	}
	parts := strings.Split(rel, string(filepath.Separator))
	if len(parts) != 2 {
		return "", "", false
	}
	if !strings.HasSuffix(parts[1], ".git") || strings.HasSuffix(parts[1], ".wiki.git") {
		return "", "", false
	}
	return parts[0], strings.TrimSuffix(parts[1], ".git"), true
}

// Run executes the git-shim logic:
//   - If args match a mirror clone whose target has an active Refwarden intent, initializes a bare repo
//     with the intent's refspecs, fetches with preserved credential helpers, and sets HEAD.
//   - On any mismatch or error, cleans up any partial directory and falls back to real git unmodified.
func Run(ctx context.Context, gitBin, repoRoot, stateDir string, args []string) error {
	if gitBin == "" {
		gitBin = "/usr/bin/git"
	}
	parsed := ParseCloneArgs(args)
	if !parsed.IsMirror {
		return passthrough(ctx, gitBin, args)
	}
	owner, repo, ok := TargetOwnerRepo(repoRoot, parsed.To)
	if !ok {
		return passthrough(ctx, gitBin, args)
	}
	st, err := store.New(stateDir)
	if err != nil {
		return passthrough(ctx, gitBin, args)
	}
	intent, err := st.ReadIntent(owner, repo)
	if err != nil || intent == nil || len(intent.Refspecs) == 0 {
		return passthrough(ctx, gitBin, args)
	}

	if err := leanMirrorClone(ctx, gitBin, parsed, intent); err != nil {
		// Clean up partial directory and fall back transparently so Forgejo never breaks.
		_ = os.RemoveAll(parsed.To)
		fmt.Fprintf(os.Stderr, "refwarden-git: lean clone fallback for %s/%s: %v\n", owner, repo, err)
		return passthrough(ctx, gitBin, args)
	}
	return nil
}

func leanMirrorClone(ctx context.Context, gitBin string, p ParsedClone, intent *store.Intent) error {
	if err := os.MkdirAll(filepath.Dir(p.To), 0o755); err != nil {
		return err
	}
	if err := runGitSimple(ctx, gitBin, nil, "init", "--bare", "--quiet", p.To); err != nil {
		return fmt.Errorf("init bare: %w", err)
	}
	if err := runGitSimple(ctx, gitBin, nil, "-C", p.To, "config", "remote.origin.url", p.From); err != nil {
		return fmt.Errorf("set url: %w", err)
	}
	if err := runGitSimple(ctx, gitBin, nil, "-C", p.To, "config", "remote.origin.mirror", "true"); err != nil {
		return fmt.Errorf("set mirror: %w", err)
	}
	if err := runGitSimple(ctx, gitBin, nil, "-C", p.To, "config", "remote.origin.tagOpt", "--no-tags"); err != nil {
		return fmt.Errorf("set tagOpt: %w", err)
	}
	for _, spec := range intent.Refspecs {
		if err := runGitSimple(ctx, gitBin, nil, "-C", p.To, "config", "--add", "remote.origin.fetch", spec); err != nil {
			return fmt.Errorf("add fetch %q: %w", spec, err)
		}
	}

	// Build fetch command preserving all Forgejo global -c args (credential helpers, etc.) and clone -c flags.
	fetchArgs := make([]string, 0, len(p.GlobalArgs)+len(p.CloneFlags)+6)
	fetchArgs = append(fetchArgs, p.GlobalArgs...)
	fetchArgs = append(fetchArgs, p.CloneFlags...)
	fetchArgs = append(fetchArgs, "-C", p.To, "fetch", "--prune", "--quiet", "origin")
	if err := runGitSimple(ctx, gitBin, nil, fetchArgs...); err != nil {
		return fmt.Errorf("lean fetch: %w", err)
	}

	// Discover and set HEAD symbolic ref to match upstream HEAD.
	headRef := ""
	if intent.DefaultBranch != "" {
		headRef = "refs/heads/" + intent.DefaultBranch
	}
	lsArgs := make([]string, 0, len(p.GlobalArgs)+len(p.CloneFlags)+5)
	lsArgs = append(lsArgs, p.GlobalArgs...)
	lsArgs = append(lsArgs, p.CloneFlags...)
	lsArgs = append(lsArgs, "ls-remote", "--symref", p.From, "HEAD")
	var out bytes.Buffer
	if err := runGitSimple(ctx, gitBin, &out, lsArgs...); err == nil {
		for _, line := range strings.Split(out.String(), "\n") {
			if strings.HasPrefix(line, "ref: ") && strings.Contains(line, "\tHEAD") {
				fields := strings.Fields(line)
				if len(fields) >= 2 && strings.HasPrefix(fields[1], "refs/heads/") {
					headRef = fields[1]
					break
				}
			}
		}
	}
	if headRef != "" {
		_ = runGitSimple(ctx, gitBin, nil, "-C", p.To, "symbolic-ref", "HEAD", headRef)
	}
	return nil
}

func runGitSimple(ctx context.Context, gitBin string, stdout *bytes.Buffer, args ...string) error {
	cmd := exec.CommandContext(ctx, gitBin, args...)
	var stderr bytes.Buffer
	if stdout != nil {
		cmd.Stdout = stdout
	}
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func passthrough(ctx context.Context, gitBin string, args []string) error {
	cmd := exec.CommandContext(ctx, gitBin, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee
		}
		return err
	}
	return nil
}
