package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lr00rl/refwarden/internal/auth"
	"github.com/lr00rl/refwarden/internal/config"
	"github.com/lr00rl/refwarden/internal/engine"
	"github.com/lr00rl/refwarden/internal/jobs"
	"github.com/lr00rl/refwarden/internal/store"
)

func TestWebUnauthenticatedRedirectsToOIDC(t *testing.T) {
	// Fake Forgejo API server for version & mirror list.
	fj := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/version":
			_ = json.NewEncoder(w).Encode(map[string]string{"version": "15.0.10"})
		case "/api/v1/repos/search":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": []any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer fj.Close()

	td := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Forgejo.APIURL = fj.URL
	cfg.Forgejo.RootURL = "https://git.roobli.org"
	cfg.Forgejo.RepoRoot = filepath.Join(td, "repos")
	cfg.Maintenance.StateDir = filepath.Join(td, "state")
	cfg.Auth.OIDCClientID = "test-client-id"
	_ = os.MkdirAll(cfg.Forgejo.RepoRoot, 0o755)

	st, err := store.New(cfg.Maintenance.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	eng := engine.New(cfg, st, "tok")
	q := jobs.NewQueue(st)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q.Start(ctx)

	authMgr := auth.NewManager(cfg, eng.FJ, "test-client-id", "test-client-secret")
	srv, err := NewServer(cfg, eng, q, authMgr, "0.1.0-test")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Unauthenticated GET to /_mirror/ must redirect to Forgejo OAuth2 authorize with PKCE S256.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/_mirror/", nil)
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect, got %d", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, "https://git.roobli.org/login/oauth/authorize?") || !strings.Contains(loc, "code_challenge_method=S256") {
		t.Fatalf("unexpected OAuth2 redirect Location: %q", loc)
	}

	// Unauthenticated POST must return 401 and not execute.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/_mirror/adopt", nil)
	srv.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauth POST, got %d", rec2.Code)
	}

	// Unauthenticated static asset request must also redirect to OAuth2 login (zero anonymous paths under /_mirror/).
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodGet, "/_mirror/static/app.css", nil)
	srv.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusFound || rec3.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("unauth static asset response status=%d csp=%q", rec3.Code, rec3.Header().Get("Content-Security-Policy"))
	}
}
