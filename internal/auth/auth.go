package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/lr00rl/refwarden/internal/config"
	"github.com/lr00rl/refwarden/internal/forgejo"
)

const (
	SessionCookieName = "refwarden_session"
	StateCookieName   = "refwarden_oidc_state"
)

// Session represents an authenticated administrator session in memory.
type Session struct {
	ID                 string
	Username           string
	FullName           string
	IsAdmin            bool
	CSRFToken          string
	ForgejoSessionHash string
	CreatedAt          time.Time
	LastSeenAt         time.Time
}

type oidcState struct {
	State      string    `json:"s"`
	Verifier   string    `json:"v"`
	ReturnPath string    `json:"r"`
	ExpiresAt  time.Time `json:"e"`
}

// Manager implements Forgejo OAuth2/OIDC (confidential client + PKCE S256), in-memory sessions,
// Forgejo session-cookie fingerprint binding, and same-origin + CSRF protection.
type Manager struct {
	cfg          *config.Config
	fj           *forgejo.Client
	clientID     string
	clientSecret string
	http         *http.Client

	mu       sync.RWMutex
	sessions map[string]*Session
	states   map[string]*oidcState
}

func NewManager(cfg *config.Config, fj *forgejo.Client, clientID, clientSecret string) *Manager {
	return &Manager{
		cfg:          cfg,
		fj:           fj,
		clientID:     strings.TrimSpace(clientID),
		clientSecret: strings.TrimSpace(clientSecret),
		http:         &http.Client{Timeout: 15 * time.Second},
		sessions:     make(map[string]*Session),
		states:       make(map[string]*oidcState),
	}
}

// ForgejoCookieHash returns SHA-256 hex of the incoming Forgejo session cookie (empty if absent).
// Raw cookie values are never stored or logged.
func (m *Manager) ForgejoCookieHash(r *http.Request) string {
	name := m.cfg.Forgejo.SessionCookieName
	if name == "" {
		name = "session"
	}
	c, err := r.Cookie(name)
	if err != nil || c.Value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(c.Value))
	return hex.EncodeToString(sum[:])
}

// Authenticate checks the session cookie against expiry and the current Forgejo session fingerprint.
func (m *Manager) Authenticate(r *http.Request) (*Session, bool) {
	c, err := r.Cookie(SessionCookieName)
	if err != nil || c.Value == "" {
		return nil, false
	}
	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[c.Value]
	if !ok {
		return nil, false
	}
	if now.Sub(sess.LastSeenAt) > m.cfg.SessionIdleDuration() || now.Sub(sess.CreatedAt) > m.cfg.SessionMaxDuration() {
		delete(m.sessions, c.Value)
		return nil, false
	}
	// If the browser's Forgejo session cookie changed (e.g. account switch), force re-verification.
	fjHash := m.ForgejoCookieHash(r)
	if sess.ForgejoSessionHash != "" && fjHash != "" && sess.ForgejoSessionHash != fjHash {
		delete(m.sessions, c.Value)
		return nil, false
	}
	sess.LastSeenAt = now
	cp := *sess
	return &cp, true
}

// StartLogin initiates the Forgejo OAuth2 authorization code + PKCE S256 redirect.
func (m *Manager) StartLogin(w http.ResponseWriter, r *http.Request, returnPath string) {
	if m.clientID == "" || m.clientSecret == "" {
		http.Error(w, "Refwarden OIDC client is not configured; run refwarden install or set auth.oidc_client_id", http.StatusServiceUnavailable)
		return
	}
	state := randomToken(24)
	verifier := randomToken(32)
	challengeSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])

	if !strings.HasPrefix(returnPath, m.cfg.Listen.BasePath) {
		returnPath = m.cfg.Listen.BasePath + "/"
	}

	m.mu.Lock()
	m.pruneStatesLocked(time.Now().UTC())
	m.states[state] = &oidcState{
		State:      state,
		Verifier:   verifier,
		ReturnPath: returnPath,
		ExpiresAt:  time.Now().UTC().Add(10 * time.Minute),
	}
	m.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     StateCookieName,
		Value:    state,
		Path:     m.cfg.Listen.BasePath + "/auth/callback",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   m.cfg.UseSecureCookie(),
		SameSite: http.SameSiteLaxMode,
	})

	redirectURI := m.cfg.Forgejo.RootURL + m.cfg.Listen.BasePath + "/auth/callback"
	authURL := fmt.Sprintf("%s/login/oauth/authorize?%s",
		m.cfg.Forgejo.RootURL,
		url.Values{
			"client_id":             {m.clientID},
			"redirect_uri":          {redirectURI},
			"response_type":         {"code"},
			"scope":                 {"openid profile"},
			"state":                 {state},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
		}.Encode(),
	)
	http.Redirect(w, r, authURL, http.StatusFound)
}

// ForbiddenError indicates the user authenticated in Forgejo but failed allowlist or admin checks.
type ForbiddenError struct {
	Username     string
	AllowedUsers []string
	NeedAdmin    bool
	IsAdmin      bool
	Reason       string
}

func (e *ForbiddenError) Error() string { return e.Reason }

// HandleCallback validates OAuth2 state, exchanges code via loopback Forgejo, verifies user/admin,
// and mints an in-memory session cookie.
func (m *Manager) HandleCallback(w http.ResponseWriter, r *http.Request) (string, error) {
	q := r.URL.Query()
	if errStr := q.Get("error"); errStr != "" {
		return "", fmt.Errorf("Forgejo OAuth2 error: %s (%s)", errStr, q.Get("error_description"))
	}
	code := q.Get("code")
	state := q.Get("state")
	if code == "" || state == "" {
		return "", errors.New("missing OAuth2 code or state")
	}

	// Verify state cookie matches query state (CSRF binding for OAuth2 callback).
	sc, err := r.Cookie(StateCookieName)
	if err != nil || subtle.ConstantTimeCompare([]byte(sc.Value), []byte(state)) != 1 {
		return "", errors.New("OAuth2 state cookie mismatch; please retry sign-in")
	}
	// Clear one-time state cookie.
	http.SetCookie(w, &http.Cookie{
		Name:     StateCookieName,
		Value:    "",
		Path:     m.cfg.Listen.BasePath + "/auth/callback",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   m.cfg.UseSecureCookie(),
		SameSite: http.SameSiteLaxMode,
	})

	m.mu.Lock()
	st, ok := m.states[state]
	delete(m.states, state)
	m.mu.Unlock()
	if !ok || time.Now().UTC().After(st.ExpiresAt) {
		return "", errors.New("OAuth2 login expired; please retry")
	}

	redirectURI := m.cfg.Forgejo.RootURL + m.cfg.Listen.BasePath + "/auth/callback"
	accessToken, err := m.exchangeCode(r.Context(), code, redirectURI, st.Verifier)
	if err != nil {
		return "", fmt.Errorf("exchange authorization code: %w", err)
	}
	username, fullName, err := m.fetchUserInfo(r.Context(), accessToken)
	if err != nil {
		return "", fmt.Errorf("fetch userinfo: %w", err)
	}

	// Verify active status & site admin via Forgejo API using service token.
	fjUser, err := m.fj.GetUser(r.Context(), username)
	if err != nil {
		return "", fmt.Errorf("verify Forgejo user %q: %w", username, err)
	}
	if fjUser.ProhibitLogin || !fjUser.Active {
		return "", &ForbiddenError{
			Username:     username,
			AllowedUsers: m.cfg.Auth.AllowedUsers,
			NeedAdmin:    m.cfg.RequireAdmin(),
			IsAdmin:      fjUser.IsAdmin,
			Reason:       "account is inactive or login is prohibited",
		}
	}
	if !m.cfg.UserAllowed(username) {
		return "", &ForbiddenError{
			Username:     username,
			AllowedUsers: m.cfg.Auth.AllowedUsers,
			NeedAdmin:    m.cfg.RequireAdmin(),
			IsAdmin:      fjUser.IsAdmin,
			Reason:       fmt.Sprintf("user %q is not in auth.allowed_users", username),
		}
	}
	if m.cfg.RequireAdmin() && !fjUser.IsAdmin {
		return "", &ForbiddenError{
			Username:     username,
			AllowedUsers: m.cfg.Auth.AllowedUsers,
			NeedAdmin:    true,
			IsAdmin:      false,
			Reason:       fmt.Sprintf("user %q is not a Forgejo site administrator", username),
		}
	}

	now := time.Now().UTC()
	sessID := randomToken(32)
	sess := &Session{
		ID:                 sessID,
		Username:           username,
		FullName:           fullName,
		IsAdmin:            fjUser.IsAdmin,
		CSRFToken:          randomToken(24),
		ForgejoSessionHash: m.ForgejoCookieHash(r),
		CreatedAt:          now,
		LastSeenAt:         now,
	}
	m.mu.Lock()
	m.sessions[sessID] = sess
	m.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    sessID,
		Path:     m.cfg.Listen.BasePath + "/",
		HttpOnly: true,
		Secure:   m.cfg.UseSecureCookie(),
		SameSite: http.SameSiteLaxMode,
	})
	return st.ReturnPath, nil
}

// ValidateMutation enforces same-origin headers and session-bound CSRF token on POST requests.
func (m *Manager) ValidateMutation(r *http.Request, sess *Session) error {
	if r.Method != http.MethodPost {
		return errors.New("mutation requires POST")
	}
	// Check Sec-Fetch-Site when present.
	if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return fmt.Errorf("blocked cross-site request (Sec-Fetch-Site=%s)", sfs)
	}
	// Check Origin matches Forgejo RootURL host when present.
	if orig := r.Header.Get("Origin"); orig != "" && m.cfg.Forgejo.RootURL != "" {
		ou, err1 := url.Parse(orig)
		ru, err2 := url.Parse(m.cfg.Forgejo.RootURL)
		if err1 != nil || err2 != nil || !strings.EqualFold(ou.Host, ru.Host) || !strings.EqualFold(ou.Scheme, ru.Scheme) {
			return fmt.Errorf("origin mismatch: got %q", orig)
		}
	}
	token := r.Header.Get("X-CSRF-Token")
	if token == "" {
		token = r.FormValue("csrf_token")
	}
	if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(sess.CSRFToken)) != 1 {
		return errors.New("invalid or missing CSRF token")
	}
	return nil
}

func (m *Manager) exchangeCode(ctx context.Context, code, redirectURI, verifier string) (string, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {m.clientID},
		"client_secret": {m.clientSecret},
		"code_verifier": {verifier},
	}
	// Exchange directly against local Forgejo APIURL over loopback.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.cfg.Forgejo.APIURL+"/login/oauth/access_token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := m.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if err := json.Unmarshal(raw, &tok); err != nil {
		return "", err
	}
	if tok.AccessToken == "" {
		return "", fmt.Errorf("empty access_token (error=%q)", tok.Error)
	}
	return tok.AccessToken, nil
}

func (m *Manager) fetchUserInfo(ctx context.Context, accessToken string) (username, fullName string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.cfg.Forgejo.APIURL+"/login/oauth/userinfo", nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := m.http.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("userinfo HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var info struct {
		PreferredUsername string `json:"preferred_username"`
		Name              string `json:"name"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return "", "", err
	}
	if info.PreferredUsername == "" {
		return "", "", errors.New("userinfo response missing preferred_username")
	}
	return info.PreferredUsername, info.Name, nil
}

func (m *Manager) pruneStatesLocked(now time.Time) {
	for k, v := range m.states {
		if now.After(v.ExpiresAt) {
			delete(m.states, k)
		}
	}
}

func randomToken(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
