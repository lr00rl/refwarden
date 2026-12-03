package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lr00rl/refwarden/internal/config"
)

func TestSessionFingerprintAndCSRF(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Forgejo.RootURL = "https://git.roobli.org"
	cfg.Forgejo.RepoRoot = t.TempDir()
	mgr := NewManager(cfg, nil, "cid", "csec")

	now := time.Now().UTC()
	reqA := httptest.NewRequest(http.MethodGet, "/_mirror/", nil)
	reqA.AddCookie(&http.Cookie{Name: "session", Value: "forgejo-sess-userA"})
	hashA := mgr.ForgejoCookieHash(reqA)

	mgr.sessions["s1"] = &Session{
		ID:                 "s1",
		Username:           "lr00rl",
		IsAdmin:            true,
		CSRFToken:          "tok123",
		ForgejoSessionHash: hashA,
		CreatedAt:          now,
		LastSeenAt:         now,
	}

	reqA.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "s1"})
	sess, ok := mgr.Authenticate(reqA)
	if !ok || sess.Username != "lr00rl" {
		t.Fatalf("expected valid session for matching Forgejo cookie")
	}

	// Switching Forgejo session cookie must invalidate the Refwarden session immediately.
	reqB := httptest.NewRequest(http.MethodGet, "/_mirror/", nil)
	reqB.AddCookie(&http.Cookie{Name: "session", Value: "forgejo-sess-userB"})
	reqB.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "s1"})
	if _, ok := mgr.Authenticate(reqB); ok {
		t.Fatalf("expected switched Forgejo session cookie to invalidate session")
	}

	// CSRF + Origin checks on POST.
	form := url.Values{"csrf_token": {"tok123"}}
	postOK := httptest.NewRequest(http.MethodPost, "/_mirror/apply", strings.NewReader(form.Encode()))
	postOK.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postOK.Header.Set("Origin", "https://git.roobli.org")
	postOK.Header.Set("Sec-Fetch-Site", "same-origin")
	if err := mgr.ValidateMutation(postOK, sess); err != nil {
		t.Fatalf("expected valid mutation, got %v", err)
	}

	postBadOrigin := httptest.NewRequest(http.MethodPost, "/_mirror/apply", strings.NewReader(form.Encode()))
	postBadOrigin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postBadOrigin.Header.Set("Origin", "https://evil.example")
	if err := mgr.ValidateMutation(postBadOrigin, sess); err == nil {
		t.Fatal("expected bad origin to be rejected")
	}

	postBadCSRF := httptest.NewRequest(http.MethodPost, "/_mirror/apply", strings.NewReader("csrf_token=wrong"))
	postBadCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postBadCSRF.Header.Set("Origin", "https://git.roobli.org")
	if err := mgr.ValidateMutation(postBadCSRF, sess); err == nil {
		t.Fatal("expected bad CSRF token to be rejected")
	}
}
