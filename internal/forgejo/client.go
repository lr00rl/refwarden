package forgejo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Client calls Forgejo's local REST API using the dedicated service token.
type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

// NewClient constructs a Forgejo API client.
func NewClient(baseURL, token string) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   strings.TrimSpace(token),
		http: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// NewMigrationClient returns a client with a longer timeout suitable for synchronous /repos/migrate calls.
func (c *Client) withTimeout(d time.Duration) *http.Client {
	cp := *c.http
	cp.Timeout = d
	return &cp
}

type APIError struct {
	Status  int
	Message string
	Path    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("forgejo API %s: HTTP %d: %s", e.Path, e.Status, e.Message)
}

func (c *Client) do(ctx context.Context, client *http.Client, method, path, sudoUser string, body any, out any) (http.Header, error) {
	if client == nil {
		client = c.http
	}
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("marshal request %s: %w", path, err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, rdr)
	if err != nil {
		return nil, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "token "+c.token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "refwarden/1.0")
	if sudoUser != "" {
		req.Header.Set("Sudo", sudoUser)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("forgejo %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return resp.Header, fmt.Errorf("read forgejo response %s: %w", path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		var parsed struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &parsed) == nil && parsed.Message != "" {
			msg = parsed.Message
		}
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return resp.Header, &APIError{Status: resp.StatusCode, Message: msg, Path: path}
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.Header, fmt.Errorf("decode forgejo response %s: %w", path, err)
		}
	}
	return resp.Header, nil
}

type VersionInfo struct {
	Version string `json:"version"`
}

func (c *Client) Version(ctx context.Context) (string, error) {
	var v VersionInfo
	if _, err := c.do(ctx, nil, http.MethodGet, "/api/v1/version", "", nil, &v); err != nil {
		return "", err
	}
	return v.Version, nil
}

type User struct {
	ID            int64  `json:"id"`
	Login         string `json:"login"`
	FullName      string `json:"full_name"`
	Email         string `json:"email"`
	IsAdmin       bool   `json:"is_admin"`
	Active        bool   `json:"active"`
	ProhibitLogin bool   `json:"prohibit_login"`
	Restricted    bool   `json:"restricted"`
}

func (c *Client) GetUser(ctx context.Context, username string) (*User, error) {
	var u User
	if _, err := c.do(ctx, nil, http.MethodGet, "/api/v1/users/"+url.PathEscape(username), "", nil, &u); err != nil {
		return nil, err
	}
	return &u, nil
}

type Organization struct {
	ID          int64  `json:"id"`
	Username    string `json:"username"`
	FullName    string `json:"full_name"`
	Description string `json:"description"`
	Visibility  string `json:"visibility"`
}

func (c *Client) ListOrgs(ctx context.Context) ([]Organization, error) {
	var all []Organization
	for page := 1; page <= 20; page++ {
		var batch []Organization
		path := fmt.Sprintf("/api/v1/user/orgs?limit=50&page=%d", page)
		if _, err := c.do(ctx, nil, http.MethodGet, path, "", nil, &batch); err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if len(batch) < 50 {
			break
		}
	}
	return all, nil
}

func (c *Client) EnsureOrg(ctx context.Context, name, description, sudoUser string) error {
	var org Organization
	_, err := c.do(ctx, nil, http.MethodGet, "/api/v1/orgs/"+url.PathEscape(name), "", nil, &org)
	if err == nil {
		return nil
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound {
		return err
	}
	body := map[string]any{
		"username":    name,
		"full_name":   name,
		"description": description,
		"visibility":  "private",
	}
	_, err = c.do(ctx, nil, http.MethodPost, "/api/v1/orgs", sudoUser, body, &org)
	return err
}

// EnsureOwner succeeds if name already exists as either a personal user or an organization;
// otherwise it creates a new private organization with that name.
func (c *Client) EnsureOwner(ctx context.Context, name, description, sudoUser string) error {
	if _, err := c.GetUser(ctx, name); err == nil {
		return nil
	} else {
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound {
			return err
		}
	}
	return c.EnsureOrg(ctx, name, description, sudoUser)
}

type Repository struct {
	ID              int64     `json:"id"`
	FullName        string    `json:"full_name"`
	Name            string    `json:"name"`
	Owner           User      `json:"owner"`
	Description     string    `json:"description"`
	Website         string    `json:"website"`
	HTMLURL         string    `json:"html_url"`
	OriginalURL     string    `json:"original_url"`
	DefaultBranch   string    `json:"default_branch"`
	Private         bool      `json:"private"`
	Empty           bool      `json:"empty"`
	Archived        bool      `json:"archived"`
	Mirror          bool      `json:"mirror"`
	MirrorInterval  string    `json:"mirror_interval"`
	MirrorUpdated   time.Time `json:"mirror_updated"`
	SizeKB          int64     `json:"size"`
	HasIssues       bool      `json:"has_issues"`
	HasWiki         bool      `json:"has_wiki"`
	HasPullRequests bool      `json:"has_pull_requests"`
	HasProjects     bool      `json:"has_projects"`
	HasReleases     bool      `json:"has_releases"`
	HasPackages     bool      `json:"has_packages"`
	HasActions      bool      `json:"has_actions"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func (c *Client) ListMirrors(ctx context.Context) ([]Repository, error) {
	var all []Repository
	for page := 1; page <= 100; page++ {
		var resp struct {
			Data []Repository `json:"data"`
			OK   bool         `json:"ok"`
		}
		path := fmt.Sprintf("/api/v1/repos/search?mode=mirror&limit=50&page=%d", page)
		hdr, err := c.do(ctx, nil, http.MethodGet, path, "", nil, &resp)
		if err != nil {
			return nil, err
		}
		all = append(all, resp.Data...)
		total, _ := strconv.Atoi(hdr.Get("X-Total-Count"))
		if len(resp.Data) < 50 || (total > 0 && len(all) >= total) {
			break
		}
	}
	return all, nil
}

func (c *Client) ListOrgRepos(ctx context.Context, org string) ([]Repository, error) {
	return c.ListOwnerRepos(ctx, org)
}

// ListOwnerRepos lists all repositories owned by either an organization or a personal user.
func (c *Client) ListOwnerRepos(ctx context.Context, owner string) ([]Repository, error) {
	prefix := fmt.Sprintf("/api/v1/orgs/%s/repos", url.PathEscape(owner))
	var all []Repository
	for page := 1; page <= 100; page++ {
		var batch []Repository
		path := fmt.Sprintf("%s?limit=50&page=%d", prefix, page)
		_, err := c.do(ctx, nil, http.MethodGet, path, "", nil, &batch)
		if err != nil {
			var apiErr *APIError
			if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound {
				if page == 1 && strings.Contains(prefix, "/orgs/") {
					// Owner may be a personal user rather than an org; retry via /users/{owner}/repos.
					prefix = fmt.Sprintf("/api/v1/users/%s/repos", url.PathEscape(owner))
					page = 0
					continue
				}
				return nil, nil
			}
			return nil, err
		}
		all = append(all, batch...)
		if len(batch) < 50 {
			break
		}
	}
	return all, nil
}

func (c *Client) GetRepo(ctx context.Context, owner, name string) (*Repository, error) {
	var r Repository
	path := fmt.Sprintf("/api/v1/repos/%s/%s", url.PathEscape(owner), url.PathEscape(name))
	if _, err := c.do(ctx, nil, http.MethodGet, path, "", nil, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

type MigrateRequest struct {
	CloneAddr      string `json:"clone_addr"`
	RepoOwner      string `json:"repo_owner"`
	RepoName       string `json:"repo_name"`
	Service        string `json:"service"`
	AuthToken      string `json:"auth_token,omitempty"`
	Mirror         bool   `json:"mirror"`
	MirrorInterval string `json:"mirror_interval,omitempty"`
	Private        bool   `json:"private"`
	Description    string `json:"description,omitempty"`
	Wiki           bool   `json:"wiki"`
	LFS            bool   `json:"lfs"`
	Issues         bool   `json:"issues"`
	PullRequests   bool   `json:"pull_requests"`
	Releases       bool   `json:"releases"`
	Labels         bool   `json:"labels"`
	Milestones     bool   `json:"milestones"`
}

func (c *Client) MigrateRepo(ctx context.Context, req MigrateRequest, sudoUser string) (*Repository, error) {
	var r Repository
	// Migrations of large repos can take several minutes.
	mc := c.withTimeout(15 * time.Minute)
	if _, err := c.do(ctx, mc, http.MethodPost, "/api/v1/repos/migrate", sudoUser, req, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

type EditRepoRequest struct {
	Description     *string `json:"description,omitempty"`
	Website         *string `json:"website,omitempty"`
	Private         *bool   `json:"private,omitempty"`
	Archived        *bool   `json:"archived,omitempty"`
	MirrorInterval  *string `json:"mirror_interval,omitempty"`
	EnablePrune     *bool   `json:"enable_prune,omitempty"`
	HasIssues       *bool   `json:"has_issues,omitempty"`
	HasWiki         *bool   `json:"has_wiki,omitempty"`
	HasPullRequests *bool   `json:"has_pull_requests,omitempty"`
	HasProjects     *bool   `json:"has_projects,omitempty"`
	HasReleases     *bool   `json:"has_releases,omitempty"`
	HasPackages     *bool   `json:"has_packages,omitempty"`
	HasActions      *bool   `json:"has_actions,omitempty"`
}

func (c *Client) EditRepo(ctx context.Context, owner, name string, req EditRepoRequest, sudoUser string) (*Repository, error) {
	var r Repository
	path := fmt.Sprintf("/api/v1/repos/%s/%s", url.PathEscape(owner), url.PathEscape(name))
	if _, err := c.do(ctx, nil, http.MethodPatch, path, sudoUser, req, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func (c *Client) MirrorSync(ctx context.Context, owner, name, sudoUser string) error {
	path := fmt.Sprintf("/api/v1/repos/%s/%s/mirror-sync", url.PathEscape(owner), url.PathEscape(name))
	_, err := c.do(ctx, c.withTimeout(2*time.Minute), http.MethodPost, path, sudoUser, nil, nil)
	return err
}

func (c *Client) ConvertMirrorToNormal(ctx context.Context, owner, name, sudoUser string) (*Repository, error) {
	var r Repository
	path := fmt.Sprintf("/api/v1/repos/%s/%s/convert", url.PathEscape(owner), url.PathEscape(name))
	if _, err := c.do(ctx, nil, http.MethodPost, path, sudoUser, nil, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func (c *Client) DeleteRepo(ctx context.Context, owner, name, sudoUser string) error {
	path := fmt.Sprintf("/api/v1/repos/%s/%s", url.PathEscape(owner), url.PathEscape(name))
	_, err := c.do(ctx, nil, http.MethodDelete, path, sudoUser, nil, nil)
	return err
}

type OAuth2App struct {
	ID                 int64    `json:"id"`
	Name               string   `json:"name"`
	ClientID           string   `json:"client_id"`
	ClientSecret       string   `json:"client_secret"`
	ConfidentialClient bool     `json:"confidential_client"`
	RedirectURIs       []string `json:"redirect_uris"`
}

func (c *Client) CreateOAuth2App(ctx context.Context, name string, redirectURIs []string, sudoUser string) (*OAuth2App, error) {
	var app OAuth2App
	body := map[string]any{
		"name":                name,
		"confidential_client": true,
		"redirect_uris":       redirectURIs,
	}
	if _, err := c.do(ctx, nil, http.MethodPost, "/api/v1/user/applications/oauth2", sudoUser, body, &app); err != nil {
		return nil, err
	}
	return &app, nil
}

func (c *Client) ListOAuth2Apps(ctx context.Context) ([]OAuth2App, error) {
	var apps []OAuth2App
	if _, err := c.do(ctx, nil, http.MethodGet, "/api/v1/user/applications/oauth2", "", nil, &apps); err != nil {
		return nil, err
	}
	return apps, nil
}

func BoolPtr(v bool) *bool       { return &v }
func StrPtr(v string) *string    { return &v }
