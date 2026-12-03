package gitops

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/lr00rl/refwarden/internal/policy"
)

// Runner executes git commands on local bare repositories with controlled env and priority.
type Runner struct {
	GitBin   string
	RepoRoot string
	GitHome  string
}

func NewRunner(gitBin, repoRoot, gitHome string) *Runner {
	if gitBin == "" {
		gitBin = "/usr/bin/git"
	}
	return &Runner{
		GitBin:   gitBin,
		RepoRoot: repoRoot,
		GitHome:  gitHome,
	}
}

// RepoPath returns the bare repository directory for owner/name under RepoRoot.
func (r *Runner) RepoPath(owner, name string) (string, error) {
	o := strings.ToLower(strings.TrimSpace(owner))
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), ".git"))
	if o == "" || n == "" || strings.Contains(o, "/") || strings.Contains(n, "/") ||
		strings.Contains(o, "..") || strings.Contains(n, "..") {
		return "", fmt.Errorf("invalid repo identifier %s/%s", owner, name)
	}
	return filepath.Join(r.RepoRoot, o, n+".git"), nil
}

// WikiPath returns the bare wiki repository path for owner/name.
func (r *Runner) WikiPath(owner, name string) (string, error) {
	p, err := r.RepoPath(owner, name)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(p, ".git") + ".wiki.git", nil
}

func (r *Runner) env() []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+2)
	for _, kv := range env {
		if strings.HasPrefix(kv, "HOME=") && r.GitHome != "" {
			continue
		}
		if strings.HasPrefix(kv, "GIT_TERMINAL_PROMPT=") {
			continue
		}
		out = append(out, kv)
	}
	if r.GitHome != "" {
		out = append(out, "HOME="+r.GitHome)
	}
	out = append(out, "GIT_TERMINAL_PROMPT=0")
	return out
}

// Run executes git with -C repoDir and returns stdout.
func (r *Runner) Run(ctx context.Context, repoDir string, stdin []byte, args ...string) (string, error) {
	fullArgs := make([]string, 0, len(args)+4)
	fullArgs = append(fullArgs, "-c", "safe.directory=*")
	if repoDir != "" {
		fullArgs = append(fullArgs, "-C", repoDir)
	}
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(ctx, r.GitBin, fullArgs...)
	cmd.Env = r.env()
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("git %v: %w: %s", args, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// RunLowPriority runs heavy git commands (gc, rev-list --disk-usage) under nice/ionice when available.
func (r *Runner) RunLowPriority(ctx context.Context, repoDir string, args ...string) (string, error) {
	gitArgs := make([]string, 0, len(args)+4)
	gitArgs = append(gitArgs, "-c", "safe.directory=*")
	if repoDir != "" {
		gitArgs = append(gitArgs, "-C", repoDir)
	}
	gitArgs = append(gitArgs, args...)

	bin := r.GitBin
	cmdArgs := gitArgs
	if nicePath, err := exec.LookPath("nice"); err == nil {
		bin = nicePath
		cmdArgs = append([]string{"-n", "19", r.GitBin}, gitArgs...)
	}
	cmd := exec.CommandContext(ctx, bin, cmdArgs...)
	cmd.Env = r.env()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("git %v: %w: %s", args, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// IsMirror reports whether repoDir has remote.origin.mirror = true.
func (r *Runner) IsMirror(ctx context.Context, repoDir string) bool {
	out, err := r.Run(ctx, repoDir, nil, "config", "--get", "remote.origin.mirror")
	return err == nil && strings.TrimSpace(out) == "true"
}

// FetchRefspecs returns all remote.origin.fetch entries in repoDir.
func (r *Runner) FetchRefspecs(ctx context.Context, repoDir string) ([]string, error) {
	out, err := r.Run(ctx, repoDir, nil, "config", "--get-all", "remote.origin.fetch")
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return nil, nil
		}
		return nil, err
	}
	var specs []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			specs = append(specs, line)
		}
	}
	return specs, nil
}

// RemoteURL returns remote.origin.url from repoDir.
func (r *Runner) RemoteURL(ctx context.Context, repoDir string) (string, error) {
	out, err := r.Run(ctx, repoDir, nil, "config", "--get", "remote.origin.url")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

// DefaultBranch reads HEAD symbolic ref (e.g. "main").
func (r *Runner) DefaultBranch(ctx context.Context, repoDir string) string {
	out, err := r.Run(ctx, repoDir, nil, "symbolic-ref", "--short", "HEAD")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// ListRefs returns every refname in repoDir.
func (r *Runner) ListRefs(ctx context.Context, repoDir string) ([]string, error) {
	out, err := r.Run(ctx, repoDir, nil, "for-each-ref", "--format=%(refname)")
	if err != nil {
		return nil, err
	}
	var refs []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			refs = append(refs, line)
		}
	}
	return refs, nil
}

// PackCount returns the number of .pack files in repoDir/objects/pack.
func (r *Runner) PackCount(repoDir string) int {
	entries, err := os.ReadDir(filepath.Join(repoDir, "objects", "pack"))
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".pack") {
			n++
		}
	}
	return n
}

// DirBytes calculates disk usage of repoDir in bytes.
func DirBytes(dir string) (int64, error) {
	var total int64
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		total += info.Size()
		return nil
	})
	return total, err
}

// DiskUsage returns total and available bytes on the filesystem containing path.
func DiskUsage(path string) (totalBytes, availBytes int64, freePct int, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, 0, fmt.Errorf("statfs %s: %w", path, err)
	}
	bsize := uint64(st.Bsize)
	total := st.Blocks * bsize
	avail := st.Bavail * bsize
	pct := 0
	if total > 0 {
		pct = int((avail * 100) / total)
	}
	return int64(total), int64(avail), pct, nil
}

// DiskUsageForRefs computes on-disk bytes of objects reachable from includeRefs and NOT excludeRefs.
// It uses a bounded timeout so giant commit graphs (e.g. rust-lang/rust on 1 GB RAM) never thrash swap.
func (r *Runner) DiskUsageForRefs(ctx context.Context, repoDir string, includeRefs, excludeRefs []string) (int64, error) {
	if len(includeRefs) == 0 {
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	var stdin bytes.Buffer
	for _, ref := range includeRefs {
		stdin.WriteString(ref)
		stdin.WriteByte('\n')
	}
	for _, ref := range excludeRefs {
		stdin.WriteByte('^')
		stdin.WriteString(ref)
		stdin.WriteByte('\n')
	}
	out, err := r.Run(ctx, repoDir, stdin.Bytes(), "rev-list", "--objects", "--disk-usage", "--stdin")
	if err != nil {
		return 0, err
	}
	s := strings.TrimSpace(out)
	if s == "" {
		return 0, nil
	}
	return strconv.ParseInt(s, 10, 64)
}

// WriteFetchRefspecs atomically replaces remote.origin.fetch entries in repoDir.
func (r *Runner) WriteFetchRefspecs(ctx context.Context, repoDir string, specs []string) error {
	// Unset all existing remote.origin.fetch values (exit code 5 = key doesn't exist, fine).
	if _, err := r.Run(ctx, repoDir, nil, "config", "--unset-all", "remote.origin.fetch"); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 5 {
			return err
		}
	}
	for _, spec := range specs {
		if _, err := r.Run(ctx, repoDir, nil, "config", "--add", "remote.origin.fetch", spec); err != nil {
			return err
		}
	}
	return nil
}

// DeleteRefs deletes the given refs in one transaction via git update-ref --stdin and clears their reflogs.
func (r *Runner) DeleteRefs(ctx context.Context, repoDir string, refs []string) error {
	if len(refs) == 0 {
		return nil
	}
	var buf bytes.Buffer
	for _, ref := range refs {
		buf.WriteString("delete ")
		buf.WriteString(ref)
		buf.WriteByte('\n')
	}
	if _, err := r.Run(ctx, repoDir, buf.Bytes(), "update-ref", "--stdin"); err != nil {
		return err
	}
	// Remove reflog files under logs/<ref> so reflogs do not pin deleted commits.
	for _, ref := range refs {
		logPath := filepath.Join(repoDir, "logs", filepath.FromSlash(ref))
		_ = os.Remove(logPath)
	}
	return nil
}

// GC runs bounded low-memory cruft-pack gc with a grace period (e.g. "1.hour.ago" or "now").
func (r *Runner) GC(ctx context.Context, repoDir, pruneExpire string) error {
	if pruneExpire == "" {
		pruneExpire = "1.hour.ago"
	}
	_, err := r.RunLowPriority(ctx, repoDir,
		"-c", "pack.threads=1",
		"-c", "pack.windowMemory=256m",
		"-c", "gc.cruftPacks=true",
		"-c", "gc.pruneExpire="+pruneExpire,
		"gc", "--quiet",
	)
	return err
}

// RemoteLSRefs queries an upstream repository via git ls-remote and returns refname->oid and HEAD symref.
func (r *Runner) RemoteLSRefs(ctx context.Context, remoteURL string) (refs map[string]string, headBranch string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	out, err := r.Run(ctx, "", nil, "ls-remote", "--symref", remoteURL)
	if err != nil {
		return nil, "", err
	}
	refs = make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "ref: ") {
			parts := strings.Fields(line)
			if len(parts) >= 3 && parts[2] == "HEAD" && strings.HasPrefix(parts[1], "refs/heads/") {
				headBranch = strings.TrimPrefix(parts[1], "refs/heads/")
			}
			continue
		}
		oid, refname, ok := strings.Cut(line, "\t")
		if ok && !strings.HasSuffix(refname, "^{}") {
			refs[refname] = oid
		}
	}
	return refs, headBranch, nil
}

// ReadPolicy loads the [refwarden] section from repoDir's git config.
// Returns (nil, nil) if the repository is unmanaged (no [refwarden] section).
func (r *Runner) ReadPolicy(ctx context.Context, repoDir string) (*policy.Policy, error) {
	out, err := r.Run(ctx, repoDir, nil, "config", "--get-regexp", `^refwarden\.`)
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return nil, nil
		}
		return nil, err
	}
	p := &policy.Policy{
		Schema:           policy.SchemaVersion,
		Branches:         policy.BranchAll,
		Tags:             policy.TagAll,
		PullRefs:         policy.RefExclude,
		OtherRefs:        policy.RefExclude,
		OnUpstreamDelete: policy.UpstreamDeleteMark,
	}
	found := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		found = true
		k = strings.TrimPrefix(strings.ToLower(k), "refwarden.")
		v = strings.TrimSpace(v)
		switch k {
		case "schema":
			if n, err := strconv.Atoi(v); err == nil {
				p.Schema = n
			}
		case "managed":
			p.Managed = v == "true"
		case "preset":
			p.Preset = v
		case "base-preset":
			p.BasePreset = v
		case "branches":
			p.Branches = policy.BranchMode(v)
		case "branches-include":
			p.BranchesInclude = append(p.BranchesInclude, v)
		case "branches-exclude":
			p.BranchesExclude = append(p.BranchesExclude, v)
		case "tags":
			p.Tags = policy.TagMode(v)
		case "tags-exclude":
			p.TagsExclude = append(p.TagsExclude, v)
		case "pull-refs":
			p.PullRefs = policy.RefToggle(v)
		case "other-refs":
			p.OtherRefs = policy.RefToggle(v)
		case "wiki":
			p.Wiki = v == "true"
		case "lfs":
			p.LFS = v == "true"
		case "on-upstream-delete":
			p.OnUpstreamDelete = policy.UpstreamDeleteAction(v)
		case "track-default-branch":
			p.TrackDefaultBr = v == "true"
		case "upstream":
			p.Upstream = v
		case "upstream-id":
			p.UpstreamID = v
		case "subscription":
			p.Subscription = v
		case "applied-at":
			p.AppliedAt = v
		case "applied-by":
			p.AppliedBy = v
		}
	}
	if !found {
		return nil, nil
	}
	return p, nil
}

// WritePolicy writes the [refwarden] section into repoDir's git config cleanly.
func (r *Runner) WritePolicy(ctx context.Context, repoDir string, p policy.Policy) error {
	// Remove old [refwarden] section first (exit code 128 if absent).
	_, _ = r.Run(ctx, repoDir, nil, "config", "--remove-section", "refwarden")

	set := func(key, val string) error {
		if val == "" {
			return nil
		}
		_, err := r.Run(ctx, repoDir, nil, "config", "refwarden."+key, val)
		return err
	}
	add := func(key string, vals []string) error {
		for _, v := range vals {
			v = strings.TrimSpace(v)
			if v == "" {
				continue
			}
			if _, err := r.Run(ctx, repoDir, nil, "config", "--add", "refwarden."+key, v); err != nil {
				return err
			}
		}
		return nil
	}

	if p.Schema == 0 {
		p.Schema = policy.SchemaVersion
	}
	pairs := [][2]string{
		{"schema", strconv.Itoa(p.Schema)},
		{"managed", strconv.FormatBool(p.Managed)},
		{"preset", p.Preset},
		{"base-preset", p.BasePreset},
		{"branches", string(p.Branches)},
		{"tags", string(p.Tags)},
		{"pull-refs", string(p.PullRefs)},
		{"other-refs", string(p.OtherRefs)},
		{"wiki", strconv.FormatBool(p.Wiki)},
		{"lfs", strconv.FormatBool(p.LFS)},
		{"on-upstream-delete", string(p.OnUpstreamDelete)},
		{"track-default-branch", strconv.FormatBool(p.TrackDefaultBr)},
		{"upstream", p.Upstream},
		{"upstream-id", p.UpstreamID},
		{"subscription", p.Subscription},
		{"applied-at", p.AppliedAt},
		{"applied-by", p.AppliedBy},
	}
	for _, kv := range pairs {
		if err := set(kv[0], kv[1]); err != nil {
			return err
		}
	}
	if err := add("branches-include", p.BranchesInclude); err != nil {
		return err
	}
	if err := add("branches-exclude", p.BranchesExclude); err != nil {
		return err
	}
	if err := add("tags-exclude", p.TagsExclude); err != nil {
		return err
	}
	return nil
}

// WaitForNoRepoGitProcess polls /proc on Linux until no git process has cwd or cmdline inside repoDir.
// On non-Linux (e.g. macOS dev/tests), returns immediately.
func WaitForNoRepoGitProcess(ctx context.Context, repoDir string, maxWait time.Duration) error {
	if _, err := os.Stat("/proc"); err != nil {
		return nil
	}
	cleanDir := filepath.Clean(repoDir)
	deadline := time.Now().Add(maxWait)
	for {
		busy, pid := repoHasActiveGit(cleanDir)
		if !busy {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for git process pid %d on %s", pid, cleanDir)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(1 * time.Second):
		}
	}
}

func repoHasActiveGit(cleanDir string) (bool, int) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false, 0
	}
	myPID := os.Getpid()
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == myPID {
			continue
		}
		comm, err := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(comm))
		if name != "git" && !strings.HasPrefix(name, "git-") {
			continue
		}
		if cwd, err := os.Readlink(filepath.Join("/proc", e.Name(), "cwd")); err == nil {
			if filepath.Clean(cwd) == cleanDir || strings.HasPrefix(filepath.Clean(cwd), cleanDir+"/") {
				return true, pid
			}
		}
		if cmdline, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline")); err == nil {
			if strings.Contains(string(cmdline), cleanDir) {
				return true, pid
			}
		}
	}
	return false, 0
}
