package sources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lr00rl/refwarden/internal/netguard"
)

// Kind identifies what a user input string refers to.
type Kind string

const (
	KindGitHubRepo Kind = "github-repo"
	KindGitHubOrg  Kind = "github-org"
	KindGitHubUser Kind = "github-user"
	KindGenericGit Kind = "git"
)

// ParsedSource is the result of parsing a user-supplied URL or shorthand.
type ParsedSource struct {
	Kind      Kind   `json:"kind"`
	Host      string `json:"host"`
	Owner     string `json:"owner"`
	Repo      string `json:"repo,omitempty"`
	CloneURL  string `json:"clone_url,omitempty"`
	Canonical string `json:"canonical"`
}

// ParseInput accepts GitHub repo/org URLs, "owner/repo", "github:owner[/repo]", or generic https git URLs.
func ParseInput(raw string, allowPrivate bool) (*ParsedSource, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty source")
	}
	if strings.HasPrefix(s, "github:") {
		rest := strings.Trim(strings.TrimPrefix(s, "github:"), "/")
		parts := strings.Split(rest, "/")
		if len(parts) == 1 && parts[0] != "" {
			return &ParsedSource{
				Kind:      KindGitHubOrg,
				Host:      "github.com",
				Owner:     parts[0],
				Canonical: "github:" + parts[0],
			}, nil
		}
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
			repo := strings.TrimSuffix(parts[1], ".git")
			return &ParsedSource{
				Kind:      KindGitHubRepo,
				Host:      "github.com",
				Owner:     parts[0],
				Repo:      repo,
				CloneURL:  fmt.Sprintf("https://github.com/%s/%s.git", parts[0], repo),
				Canonical: fmt.Sprintf("github:%s/%s", parts[0], repo),
			}, nil
		}
		return nil, fmt.Errorf("invalid github shorthand %q", raw)
	}

	// Shorthand "owner/repo" without scheme.
	if !strings.Contains(s, "://") && !strings.HasPrefix(s, "github.com/") {
		if strings.Count(s, "/") == 1 {
			o, r, _ := strings.Cut(s, "/")
			r = strings.TrimSuffix(r, ".git")
			if o != "" && r != "" && !strings.ContainsAny(o+r, " \t") {
				return &ParsedSource{
					Kind:      KindGitHubRepo,
					Host:      "github.com",
					Owner:     o,
					Repo:      r,
					CloneURL:  fmt.Sprintf("https://github.com/%s/%s.git", o, r),
					Canonical: fmt.Sprintf("github:%s/%s", o, r),
				}, nil
			}
		}
		if !strings.Contains(s, "/") && !strings.ContainsAny(s, " \t:.") {
			return &ParsedSource{
				Kind:      KindGitHubOrg,
				Host:      "github.com",
				Owner:     s,
				Canonical: "github:" + s,
			}, nil
		}
		return nil, fmt.Errorf("cannot parse source %q; use https://... or owner/repo", raw)
	}

	if strings.HasPrefix(s, "github.com/") {
		s = "https://" + s
	}
	u, err := netguard.ValidateURL(s, allowPrivate)
	if err != nil {
		return nil, err
	}
	host := strings.ToLower(u.Hostname())
	segs := []string{}
	for _, seg := range strings.Split(strings.Trim(u.Path, "/"), "/") {
		if seg != "" {
			segs = append(segs, seg)
		}
	}
	if host == "github.com" {
		if len(segs) == 1 {
			return &ParsedSource{
				Kind:      KindGitHubOrg,
				Host:      host,
				Owner:     segs[0],
				Canonical: "github:" + segs[0],
			}, nil
		}
		if len(segs) >= 2 {
			// Handle https://github.com/orgs/<org> as an org.
			if strings.EqualFold(segs[0], "orgs") {
				return &ParsedSource{
					Kind:      KindGitHubOrg,
					Host:      host,
					Owner:     segs[1],
					Canonical: "github:" + segs[1],
				}, nil
			}
			repo := strings.TrimSuffix(segs[1], ".git")
			return &ParsedSource{
				Kind:      KindGitHubRepo,
				Host:      host,
				Owner:     segs[0],
				Repo:      repo,
				CloneURL:  fmt.Sprintf("https://github.com/%s/%s.git", segs[0], repo),
				Canonical: fmt.Sprintf("github:%s/%s", segs[0], repo),
			}, nil
		}
		return nil, fmt.Errorf("incomplete GitHub URL %q", raw)
	}

	// Generic HTTPS git repository.
	repo := ""
	owner := ""
	if len(segs) >= 1 {
		repo = strings.TrimSuffix(segs[len(segs)-1], ".git")
	}
	if len(segs) >= 2 {
		owner = segs[len(segs)-2]
	}
	cleanURL := netguard.SanitizeURL(u.String())
	return &ParsedSource{
		Kind:      KindGenericGit,
		Host:      host,
		Owner:     owner,
		Repo:      repo,
		CloneURL:  cleanURL,
		Canonical: cleanURL,
	}, nil
}

// GitHubRepo holds metadata retrieved from the GitHub REST API.
type GitHubRepo struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	FullName      string `json:"full_name"`
	Private       bool   `json:"private"`
	Fork          bool   `json:"fork"`
	Archived      bool   `json:"archived"`
	SizeKB        int64  `json:"size"`
	DefaultBranch string `json:"default_branch"`
	Description   string `json:"description"`
	Homepage      string `json:"homepage"`
	CloneURL      string `json:"clone_url"`
	HasWiki       bool   `json:"has_wiki"`
	Owner         struct {
		Login string `json:"login"`
		Type  string `json:"type"`
	} `json:"owner"`
}

// GitHubClient talks to api.github.com through netguard.
type GitHubClient struct {
	http *http.Client
}

func NewGitHubClient(allowPrivate bool) *GitHubClient {
	return &GitHubClient{
		http: netguard.NewHTTPClient(30*time.Second, allowPrivate),
	}
}

func (g *GitHubClient) do(ctx context.Context, token, endpoint string, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "refwarden/1.0")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := g.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 250 {
			msg = msg[:250]
		}
		return resp.StatusCode, fmt.Errorf("github API %s: HTTP %d: %s", endpoint, resp.StatusCode, msg)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

// GetRepo fetches metadata for a single GitHub repository. Returns (nil, 404, err) if deleted/missing.
func (g *GitHubClient) GetRepo(ctx context.Context, token, owner, repo string) (*GitHubRepo, int, error) {
	var r GitHubRepo
	ep := fmt.Sprintf("https://api.github.com/repos/%s/%s", url.PathEscape(owner), url.PathEscape(repo))
	code, err := g.do(ctx, token, ep, &r)
	if err != nil {
		return nil, code, err
	}
	return &r, code, nil
}

// RepoHasCommits checks whether a 0-size GitHub repo actually has at least one branch.
func (g *GitHubClient) RepoHasCommits(ctx context.Context, token, owner, repo string) bool {
	var branches []map[string]any
	ep := fmt.Sprintf("https://api.github.com/repos/%s/%s/branches?per_page=1", url.PathEscape(owner), url.PathEscape(repo))
	code, err := g.do(ctx, token, ep, &branches)
	return err == nil && code == 200 && len(branches) > 0
}

// DetectOwnerKind returns "Organization" or "User" for a GitHub login.
func (g *GitHubClient) DetectOwnerKind(ctx context.Context, token, owner string) (string, error) {
	var acc struct {
		Type string `json:"type"`
	}
	ep := fmt.Sprintf("https://api.github.com/users/%s", url.PathEscape(owner))
	if _, err := g.do(ctx, token, ep, &acc); err != nil {
		return "", err
	}
	if acc.Type == "" {
		return "User", nil
	}
	return acc.Type, nil
}

// ListOwnerRepos lists all repositories for a GitHub org or user (including private ones visible to token).
func (g *GitHubClient) ListOwnerRepos(ctx context.Context, token, owner string) ([]GitHubRepo, string, error) {
	kind, err := g.DetectOwnerKind(ctx, token, owner)
	if err != nil {
		return nil, "", err
	}
	var all []GitHubRepo
	for page := 1; page <= 50; page++ {
		var ep string
		if strings.EqualFold(kind, "Organization") {
			ep = fmt.Sprintf("https://api.github.com/orgs/%s/repos?type=all&per_page=100&page=%d", url.PathEscape(owner), page)
		} else if token != "" {
			// Check if token belongs to this user so private repos are included via /user/repos.
			if me, err := g.AuthenticatedLogin(ctx, token); err == nil && strings.EqualFold(me, owner) {
				ep = fmt.Sprintf("https://api.github.com/user/repos?affiliation=owner&per_page=100&page=%d", page)
			} else {
				ep = fmt.Sprintf("https://api.github.com/users/%s/repos?type=owner&per_page=100&page=%d", url.PathEscape(owner), page)
			}
		} else {
			ep = fmt.Sprintf("https://api.github.com/users/%s/repos?type=owner&per_page=100&page=%d", url.PathEscape(owner), page)
		}
		var batch []GitHubRepo
		if _, err := g.do(ctx, token, ep, &batch); err != nil {
			return nil, kind, err
		}
		all = append(all, batch...)
		if len(batch) < 100 {
			break
		}
	}
	return all, kind, nil
}

// AuthenticatedLogin returns the GitHub login associated with token.
func (g *GitHubClient) AuthenticatedLogin(ctx context.Context, token string) (string, error) {
	if token == "" {
		return "", errors.New("no token")
	}
	var u struct {
		Login string `json:"login"`
	}
	if _, err := g.do(ctx, token, "https://api.github.com/user", &u); err != nil {
		return "", err
	}
	return u.Login, nil
}
