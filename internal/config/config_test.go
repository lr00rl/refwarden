package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadWithAppINIAndCredentials(t *testing.T) {
	td := t.TempDir()
	appINI := filepath.Join(td, "app.ini")
	err := os.WriteFile(appINI, []byte(`
WORK_PATH = /var/lib/forgejo

[server]
ROOT_URL = https://git.roobli.org/

[repository]
ROOT = /var/lib/forgejo/data/forgejo-repositories

[security]
SECRET_KEY = super-secret-should-not-be-read
`), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	credDir := filepath.Join(td, "creds")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(credDir, "github-public"), []byte("ghp_pub\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(credDir, "github-lattice"), []byte("ghp_lat\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(td, "refwarden.toml")
	err = os.WriteFile(cfgPath, []byte(`
[forgejo]
app_ini = "`+appINI+`"
api_url = "http://127.0.0.1:3000"

[auth]
allowed_users = ["lr00rl"]

[maintenance]
credentials_dir = "`+credDir+`"
blackout = ["odd-days 17:45-19:45 UTC"]

[[github]]
owner = "*"
credential = "github-public"

[[github]]
owner = "LatticeNet"
credential = "github-lattice"
`), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Forgejo.RootURL != "https://git.roobli.org" {
		t.Errorf("RootURL = %q", cfg.Forgejo.RootURL)
	}
	if cfg.Forgejo.RepoRoot != "/var/lib/forgejo/data/forgejo-repositories" {
		t.Errorf("RepoRoot = %q", cfg.Forgejo.RepoRoot)
	}
	if cfg.Forgejo.GitHome != "/var/lib/forgejo/data/home" {
		t.Errorf("GitHome = %q", cfg.Forgejo.GitHome)
	}
	if !cfg.UseSecureCookie() {
		t.Error("expected SecureCookie true for https RootURL")
	}
	if !cfg.UserAllowed("LR00RL") || cfg.UserAllowed("other") {
		t.Error("UserAllowed mismatch")
	}

	name, tok, ok := cfg.GitHubCredentialForOwner("latticenet")
	if !ok || name != "github-lattice" || tok != "ghp_lat" {
		t.Errorf("owner credential = (%q, %q, %v)", name, tok, ok)
	}
	name, tok, ok = cfg.GitHubCredentialForOwner("QuantumNous")
	if !ok || name != "github-public" || tok != "ghp_pub" {
		t.Errorf("wildcard credential = (%q, %q, %v)", name, tok, ok)
	}

	oddIn := time.Date(2026, 12, 3, 18, 30, 0, 0, time.UTC)
	if in, _ := cfg.InBlackout(oddIn); !in {
		t.Error("expected odd day 18:30 UTC to be in blackout")
	}
	evenSame := time.Date(2026, 12, 4, 18, 30, 0, 0, time.UTC)
	if in, _ := cfg.InBlackout(evenSame); in {
		t.Error("expected even day 18:30 UTC not to be in blackout")
	}
}
