package config

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"
)

// Config holds the full runtime configuration for Refwarden.
type Config struct {
	Forgejo     ForgejoConfig     `toml:"forgejo"`
	Listen      ListenConfig      `toml:"listen"`
	Auth        AuthConfig        `toml:"auth"`
	Defaults    DefaultsConfig    `toml:"defaults"`
	Maintenance MaintenanceConfig `toml:"maintenance"`
	Notify      NotifyConfig      `toml:"notify"`
	GitHub      []GitHubConfig    `toml:"github"`
}

type ForgejoConfig struct {
	AppINI            string `toml:"app_ini"`
	APIURL            string `toml:"api_url"`
	RootURL           string `toml:"root_url"`
	RepoRoot          string `toml:"repo_root"`
	GitHome           string `toml:"git_home"`
	SessionCookieName string `toml:"session_cookie_name"`
	MinInterval       string `toml:"min_interval"`
	DefaultInterval   string `toml:"default_interval"`
}

type ListenConfig struct {
	Socket   string `toml:"socket"`
	TCP      string `toml:"tcp"`
	BasePath string `toml:"base_path"`
}

type AuthConfig struct {
	AllowedUsers     []string `toml:"allowed_users"`
	RequireSiteAdmin *bool    `toml:"require_site_admin"`
	OIDCClientID     string   `toml:"oidc_client_id"`
	SessionIdle      string   `toml:"session_idle"`
	SessionMax       string   `toml:"session_max"`
	SecureCookie     *bool    `toml:"secure_cookie"`
}

type DefaultsConfig struct {
	Preset         string `toml:"preset"`
	AdoptUnmanaged string `toml:"adopt_unmanaged"` // "ask" or "auto"
	Language       string `toml:"language"`        // "zh" or "en"
}

type MaintenanceConfig struct {
	Nightly             string   `toml:"nightly"`
	SweepInterval       string   `toml:"sweep_interval"`
	Blackout            []string `toml:"blackout"`
	ReclaimGrace        string   `toml:"reclaim_grace"`
	RepackWhenPacksOver int      `toml:"repack_when_packs_over"`
	MinFreeDisk         string   `toml:"min_free_disk"`
	GitBinary           string   `toml:"git_binary"`
	StateDir            string   `toml:"state_dir"`
	CredentialsDir      string   `toml:"credentials_dir"`
	AllowPrivateSources bool     `toml:"allow_private_sources"`
}

type NotifyConfig struct {
	URL string `toml:"url"`
}

type GitHubConfig struct {
	Owner      string `toml:"owner"`
	Credential string `toml:"credential"`
}

// DefaultConfig returns a Config populated with safe open-source defaults.
func DefaultConfig() *Config {
	reqAdmin := true
	return &Config{
		Forgejo: ForgejoConfig{
			AppINI:            "/etc/forgejo/app.ini",
			APIURL:            "http://127.0.0.1:3000",
			SessionCookieName: "session",
			MinInterval:       "10m",
			DefaultInterval:   "8h",
		},
		Listen: ListenConfig{
			Socket:   "/run/refwarden/http.sock",
			BasePath: "/_mirror",
		},
		Auth: AuthConfig{
			RequireSiteAdmin: &reqAdmin,
			SessionIdle:      "30m",
			SessionMax:       "12h",
		},
		Defaults: DefaultsConfig{
			Preset:         "code-lean",
			AdoptUnmanaged: "ask",
			Language:       "zh",
		},
		Maintenance: MaintenanceConfig{
			Nightly:             "03:00 UTC",
			SweepInterval:       "10m",
			ReclaimGrace:        "1h",
			RepackWhenPacksOver: 20,
			MinFreeDisk:         "15%",
			GitBinary:           "/usr/bin/git",
			StateDir:            "/var/lib/refwarden",
			CredentialsDir:      "/etc/refwarden/credentials",
		},
	}
}

// Load reads TOML configuration from path and fills derived values from Forgejo's app.ini when present.
func Load(path string) (*Config, error) {
	cfg := DefaultConfig()
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	if err := toml.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	if cfg.Forgejo.AppINI != "" {
		if err := cfg.loadFromAppINI(cfg.Forgejo.AppINI); err != nil {
			// Only fatal if critical paths were not explicitly set in refwarden.toml.
			if cfg.Forgejo.RepoRoot == "" || cfg.Forgejo.RootURL == "" {
				return nil, fmt.Errorf("read Forgejo app.ini %q: %w", cfg.Forgejo.AppINI, err)
			}
		}
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// loadFromAppINI reads ONLY a strict allowlist of non-secret keys from Forgejo's app.ini.
func (c *Config) loadFromAppINI(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	var (
		section  string
		workPath string
		dataPath string
		rootURL  string
		repoRoot string
		gitHome  string
		cookie   string
		minInt   string
		defInt   string
	)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		// Strip inline comments not inside quotes.
		if idx := strings.IndexAny(val, "#;"); idx >= 0 && !strings.HasPrefix(val, "\"") {
			val = strings.TrimSpace(val[:idx])
		}
		val = strings.Trim(val, "\"'")

		switch section {
		case "":
			if key == "WORK_PATH" {
				workPath = val
			}
		case "server":
			switch key {
			case "ROOT_URL":
				rootURL = val
			case "APP_DATA_PATH":
				dataPath = val
			}
		case "repository":
			if key == "ROOT" {
				repoRoot = val
			}
		case "git":
			if key == "HOME_PATH" {
				gitHome = val
			}
		case "session":
			if key == "COOKIE_NAME" {
				cookie = val
			}
		case "mirror":
			switch key {
			case "MIN_INTERVAL":
				minInt = val
			case "DEFAULT_INTERVAL":
				defInt = val
			}
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if dataPath == "" && workPath != "" {
		dataPath = filepath.Join(workPath, "data")
	}
	expand := func(s string) string {
		if dataPath != "" {
			s = strings.ReplaceAll(s, "%(APP_DATA_PATH)s", dataPath)
		}
		if workPath != "" {
			s = strings.ReplaceAll(s, "%(WORK_PATH)s", workPath)
		}
		return s
	}
	if c.Forgejo.RootURL == "" && rootURL != "" {
		c.Forgejo.RootURL = strings.TrimRight(rootURL, "/")
	}
	if c.Forgejo.RepoRoot == "" && repoRoot != "" {
		c.Forgejo.RepoRoot = expand(repoRoot)
	}
	if c.Forgejo.GitHome == "" {
		if gitHome != "" {
			c.Forgejo.GitHome = expand(gitHome)
		} else if dataPath != "" {
			c.Forgejo.GitHome = filepath.Join(dataPath, "home")
		}
	}
	if cookie != "" {
		c.Forgejo.SessionCookieName = cookie
	}
	if minInt != "" {
		c.Forgejo.MinInterval = minInt
	}
	if defInt != "" {
		c.Forgejo.DefaultInterval = defInt
	}
	return nil
}

func (c *Config) NormalizeAndValidate() error {
	c.Forgejo.APIURL = strings.TrimRight(strings.TrimSpace(c.Forgejo.APIURL), "/")
	c.Forgejo.RootURL = strings.TrimRight(strings.TrimSpace(c.Forgejo.RootURL), "/")
	if c.Forgejo.APIURL == "" {
		return errors.New("forgejo.api_url must not be empty")
	}
	if c.Forgejo.RepoRoot == "" {
		return errors.New("forgejo.repo_root could not be determined; set forgejo.app_ini or forgejo.repo_root")
	}
	if c.Listen.BasePath == "" {
		c.Listen.BasePath = "/_mirror"
	}
	if !strings.HasPrefix(c.Listen.BasePath, "/") {
		c.Listen.BasePath = "/" + c.Listen.BasePath
	}
	c.Listen.BasePath = strings.TrimRight(c.Listen.BasePath, "/")
	if c.Auth.RequireSiteAdmin == nil {
		v := true
		c.Auth.RequireSiteAdmin = &v
	}
	if c.Auth.SecureCookie == nil {
		v := strings.HasPrefix(strings.ToLower(c.Forgejo.RootURL), "https://")
		c.Auth.SecureCookie = &v
	}
	if _, err := time.ParseDuration(c.Auth.SessionIdle); err != nil {
		return fmt.Errorf("invalid auth.session_idle %q: %w", c.Auth.SessionIdle, err)
	}
	if _, err := time.ParseDuration(c.Auth.SessionMax); err != nil {
		return fmt.Errorf("invalid auth.session_max %q: %w", c.Auth.SessionMax, err)
	}
	if _, err := time.ParseDuration(c.Maintenance.SweepInterval); err != nil {
		return fmt.Errorf("invalid maintenance.sweep_interval %q: %w", c.Maintenance.SweepInterval, err)
	}
	if _, err := c.MinFreeDiskPercent(); err != nil {
		return err
	}
	for _, b := range c.Maintenance.Blackout {
		if _, err := parseBlackout(b); err != nil {
			return fmt.Errorf("invalid maintenance.blackout %q: %w", b, err)
		}
	}
	if c.Defaults.AdoptUnmanaged != "ask" && c.Defaults.AdoptUnmanaged != "auto" {
		return fmt.Errorf("invalid defaults.adopt_unmanaged %q: must be \"ask\" or \"auto\"", c.Defaults.AdoptUnmanaged)
	}
	if c.Defaults.Language != "zh" && c.Defaults.Language != "en" {
		c.Defaults.Language = "zh"
	}
	return nil
}

// RequireAdmin returns whether site admin is required.
func (c *Config) RequireAdmin() bool {
	return c.Auth.RequireSiteAdmin == nil || *c.Auth.RequireSiteAdmin
}

// UseSecureCookie returns whether cookies should carry the Secure attribute.
func (c *Config) UseSecureCookie() bool {
	if c.Auth.SecureCookie != nil {
		return *c.Auth.SecureCookie
	}
	return strings.HasPrefix(strings.ToLower(c.Forgejo.RootURL), "https://")
}

// SessionIdleDuration returns the parsed idle timeout.
func (c *Config) SessionIdleDuration() time.Duration {
	d, err := time.ParseDuration(c.Auth.SessionIdle)
	if err != nil || d <= 0 {
		return 30 * time.Minute
	}
	return d
}

// SessionMaxDuration returns the parsed absolute session lifetime.
func (c *Config) SessionMaxDuration() time.Duration {
	d, err := time.ParseDuration(c.Auth.SessionMax)
	if err != nil || d <= 0 {
		return 12 * time.Hour
	}
	return d
}

// MinMirrorInterval returns Forgejo's minimum allowed mirror interval.
func (c *Config) MinMirrorInterval() time.Duration {
	d, err := time.ParseDuration(c.Forgejo.MinInterval)
	if err != nil || d <= 0 {
		return 10 * time.Minute
	}
	return d
}

// MinFreeDiskPercent parses maintenance.min_free_disk (e.g. "15%").
func (c *Config) MinFreeDiskPercent() (int, error) {
	s := strings.TrimSpace(c.Maintenance.MinFreeDisk)
	if s == "" {
		return 15, nil
	}
	s = strings.TrimSuffix(s, "%")
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 95 {
		return 0, fmt.Errorf("invalid maintenance.min_free_disk %q: must be 0%%..95%%", c.Maintenance.MinFreeDisk)
	}
	return n, nil
}

// Credential reads a secret by name from systemd's CREDENTIALS_DIRECTORY or maintenance.credentials_dir.
func (c *Config) Credential(name string) (string, error) {
	if name == "" || strings.Contains(name, "/") || strings.Contains(name, "..") {
		return "", fmt.Errorf("invalid credential name %q", name)
	}
	dirs := []string{}
	if envDir := os.Getenv("CREDENTIALS_DIRECTORY"); envDir != "" {
		dirs = append(dirs, envDir)
	}
	if c.Maintenance.CredentialsDir != "" {
		dirs = append(dirs, c.Maintenance.CredentialsDir)
	}
	var lastErr error
	for _, dir := range dirs {
		p := filepath.Join(dir, name)
		data, err := os.ReadFile(p)
		if err == nil {
			val := strings.TrimSpace(string(data))
			if val == "" {
				return "", fmt.Errorf("credential %q is empty", name)
			}
			return val, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = os.ErrNotExist
	}
	return "", fmt.Errorf("load credential %q: %w", name, lastErr)
}

// HasCredential reports whether a credential file exists and is non-empty without returning its value.
func (c *Config) HasCredential(name string) bool {
	_, err := c.Credential(name)
	return err == nil
}

// GitHubCredentialForOwner returns the credential name and token configured for owner (or "*" fallback).
func (c *Config) GitHubCredentialForOwner(owner string) (credName, token string, ok bool) {
	ownerLower := strings.ToLower(strings.TrimSpace(owner))
	var wildcard string
	for _, g := range c.GitHub {
		o := strings.ToLower(strings.TrimSpace(g.Owner))
		if o == ownerLower && o != "" {
			if tok, err := c.Credential(g.Credential); err == nil {
				return g.Credential, tok, true
			}
			return g.Credential, "", false
		}
		if o == "*" {
			wildcard = g.Credential
		}
	}
	if wildcard != "" {
		if tok, err := c.Credential(wildcard); err == nil {
			return wildcard, tok, true
		}
		return wildcard, "", false
	}
	return "", "", false
}

// UserAllowed checks whether username is permitted by auth.allowed_users (empty list allows any admin).
func (c *Config) UserAllowed(username string) bool {
	if len(c.Auth.AllowedUsers) == 0 {
		return true
	}
	for _, u := range c.Auth.AllowedUsers {
		if strings.EqualFold(strings.TrimSpace(u), username) {
			return true
		}
	}
	return false
}

type blackoutWindow struct {
	dayRule   string // "daily", "odd-days", "even-days"
	startMin  int
	endMin    int
	raw       string
}

func parseBlackout(spec string) (blackoutWindow, error) {
	fields := strings.Fields(strings.TrimSpace(spec))
	if len(fields) < 2 || len(fields) > 3 {
		return blackoutWindow{}, fmt.Errorf("expected '<daily|odd-days|even-days> HH:MM-HH:MM [UTC]'")
	}
	dayRule := strings.ToLower(fields[0])
	if dayRule != "daily" && dayRule != "odd-days" && dayRule != "even-days" {
		return blackoutWindow{}, fmt.Errorf("unsupported day rule %q", fields[0])
	}
	if len(fields) == 3 && strings.ToUpper(fields[2]) != "UTC" {
		return blackoutWindow{}, fmt.Errorf("only UTC timezone supported, got %q", fields[2])
	}
	parts := strings.Split(fields[1], "-")
	if len(parts) != 2 {
		return blackoutWindow{}, fmt.Errorf("expected HH:MM-HH:MM")
	}
	start, err := parseHHMM(parts[0])
	if err != nil {
		return blackoutWindow{}, err
	}
	end, err := parseHHMM(parts[1])
	if err != nil {
		return blackoutWindow{}, err
	}
	return blackoutWindow{dayRule: dayRule, startMin: start, endMin: end, raw: spec}, nil
}

func parseHHMM(s string) (int, error) {
	hStr, mStr, ok := strings.Cut(s, ":")
	if !ok {
		return 0, fmt.Errorf("invalid time %q", s)
	}
	h, err := strconv.Atoi(hStr)
	if err != nil || h < 0 || h > 23 {
		return 0, fmt.Errorf("invalid hour in %q", s)
	}
	m, err := strconv.Atoi(mStr)
	if err != nil || m < 0 || m > 59 {
		return 0, fmt.Errorf("invalid minute in %q", s)
	}
	return h*60 + m, nil
}

// InBlackout reports whether now (in UTC) falls inside any configured maintenance blackout window.
func (c *Config) InBlackout(now time.Time) (bool, string) {
	utc := now.UTC()
	day := utc.Day()
	mins := utc.Hour()*60 + utc.Minute()
	for _, spec := range c.Maintenance.Blackout {
		w, err := parseBlackout(spec)
		if err != nil {
			continue
		}
		if w.dayRule == "odd-days" && day%2 == 0 {
			continue
		}
		if w.dayRule == "even-days" && day%2 != 0 {
			continue
		}
		if w.startMin <= w.endMin {
			if mins >= w.startMin && mins < w.endMin {
				return true, w.raw
			}
		} else {
			// Wraps past midnight.
			if mins >= w.startMin || mins < w.endMin {
				return true, w.raw
			}
		}
	}
	return false, ""
}

// ParseNightlyHourMinute parses maintenance.nightly like "03:00 UTC".
func (c *Config) ParseNightlyHourMinute() (hour, minute int) {
	fields := strings.Fields(strings.TrimSpace(c.Maintenance.Nightly))
	if len(fields) == 0 {
		return 3, 0
	}
	mins, err := parseHHMM(fields[0])
	if err != nil {
		return 3, 0
	}
	return mins / 60, mins % 60
}
