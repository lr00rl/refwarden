package web

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/lr00rl/refwarden/internal/auth"
	"github.com/lr00rl/refwarden/internal/config"
	"github.com/lr00rl/refwarden/internal/engine"
	"github.com/lr00rl/refwarden/internal/forgejo"
	"github.com/lr00rl/refwarden/internal/gitops"
	"github.com/lr00rl/refwarden/internal/jobs"
	"github.com/lr00rl/refwarden/internal/policy"
	"github.com/lr00rl/refwarden/internal/sources"
	"github.com/lr00rl/refwarden/internal/store"
)

//go:embed templates/*.html static/*
var assetsFS embed.FS

// Server serves the /_mirror/ web console and internal unix-socket control endpoints.
type Server struct {
	cfg      *config.Config
	eng      *engine.Engine
	queue    *jobs.Queue
	auth     *auth.Manager
	version  string
	tmpls    map[string]*template.Template
	staticFS http.Handler
	mux      *http.ServeMux
}

func NewServer(cfg *config.Config, eng *engine.Engine, queue *jobs.Queue, authMgr *auth.Manager, version string) (*Server, error) {
	s := &Server{
		cfg:     cfg,
		eng:     eng,
		queue:   queue,
		auth:    authMgr,
		version: version,
		tmpls:   make(map[string]*template.Template),
	}

	funcs := template.FuncMap{
		"bytes": engine.HumanBytes,
		"join":  strings.Join,
		"pct": func(part, total int64) int {
			if total <= 0 || part <= 0 {
				return 0
			}
			v := int((part * 100) / total)
			if v > 100 {
				return 100
			}
			if v == 0 && part > 0 {
				return 1
			}
			return v
		},
		"relTime": func(t time.Time, lang string) string {
			if t.IsZero() {
				if lang == "en" {
					return "never"
				}
				return "从未"
			}
			d := time.Since(t)
			if d < time.Minute {
				if lang == "en" {
					return "just now"
				}
				return "刚刚"
			}
			if d < time.Hour {
				m := int(d.Minutes())
				if lang == "en" {
					return fmt.Sprintf("%dm ago", m)
				}
				return fmt.Sprintf("%d 分钟前", m)
			}
			if d < 48*time.Hour {
				h := int(d.Hours())
				if lang == "en" {
					return fmt.Sprintf("%dh ago", h)
				}
				return fmt.Sprintf("%d 小时前", h)
			}
			days := int(d.Hours() / 24)
			if lang == "en" {
				return fmt.Sprintf("%dd ago", days)
			}
			return fmt.Sprintf("%d 天前", days)
		},
		"tr": func(lang, zh, en string) string {
			if lang == "en" {
				return en
			}
			return zh
		},
		"presetName": func(id, lang string) string {
			if id == "" {
				if lang == "en" {
					return "Unmanaged"
				}
				return "未纳管"
			}
			if id == "custom" {
				if lang == "en" {
					return "Custom"
				}
				return "自定义"
			}
			if p, ok := policy.PresetByID(id); ok {
				if lang == "en" {
					return p.NameEN
				}
				return p.NameZH
			}
			return id
		},
		"toJSON": func(v any) string {
			b, _ := json.MarshalIndent(v, "", "  ")
			return string(b)
		},
		"pathEsc": url.PathEscape,
	}

	pages := []string{"overview.html", "new.html", "repo.html", "subscriptions.html", "jobs.html", "settings.html", "error.html"}
	for _, page := range pages {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(assetsFS, "templates/layout.html", "templates/"+page)
		if err != nil {
			return nil, fmt.Errorf("parse template %s: %w", page, err)
		}
		s.tmpls[page] = t
	}

	subStatic, err := fs.Sub(assetsFS, "static")
	if err != nil {
		return nil, err
	}
	s.staticFS = http.FileServer(http.FS(subStatic))
	s.mux = http.NewServeMux()
	s.registerRoutes()
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Security headers on every response. Keep script-src strictly 'self' (zero inline scripts);
	// style-src-attr 'unsafe-inline' allows dynamic percentage widths on ref-ledger segments without opening style tags.
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "same-origin")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) bp(suffix string) string {
	return s.cfg.Listen.BasePath + suffix
}

func (s *Server) registerRoutes() {
	base := s.cfg.Listen.BasePath

	// Local-only unix socket control endpoints (not reachable via Caddy unless routed; we also guard them).
	s.mux.HandleFunc("/internal/health", s.handleInternalHealth)
	s.mux.HandleFunc("/internal/pause", s.handleInternalPause)
	s.mux.HandleFunc("/internal/resume", s.handleInternalResume)

	// OAuth2 callback (still behind Caddy forward_auth).
	s.mux.HandleFunc(base+"/auth/callback", s.handleAuthCallback)
	s.mux.HandleFunc(base+"/lang", s.withAuth(s.handleLangToggle))

	// Static assets (CSS/JS) require authentication too, matching "nothing anonymous under /_mirror/".
	s.mux.HandleFunc(base+"/static/", s.withAuth(func(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
		http.StripPrefix(base+"/static/", s.staticFS).ServeHTTP(w, r)
	}))

	// Main pages.
	s.mux.HandleFunc(base, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, base+"/", http.StatusMovedPermanently)
	})
	s.mux.HandleFunc(base+"/", s.withAuth(s.handleOverview))
	s.mux.HandleFunc(base+"/new", s.withAuth(s.handleNew))
	s.mux.HandleFunc(base+"/new/inspect", s.withAuth(s.handleNewInspect))
	s.mux.HandleFunc(base+"/new/create", s.withAuth(s.handleNewCreate))
	s.mux.HandleFunc(base+"/repo/", s.withAuth(s.handleRepoRouter))
	s.mux.HandleFunc(base+"/adopt", s.withAuth(s.handleAdopt))
	s.mux.HandleFunc(base+"/subscriptions", s.withAuth(s.handleSubscriptions))
	s.mux.HandleFunc(base+"/subscriptions/create", s.withAuth(s.handleSubCreate))
	s.mux.HandleFunc(base+"/subscriptions/run", s.withAuth(s.handleSubRun))
	s.mux.HandleFunc(base+"/subscriptions/delete", s.withAuth(s.handleSubDelete))
	s.mux.HandleFunc(base+"/jobs", s.withAuth(s.handleJobs))
	s.mux.HandleFunc(base+"/jobs/stream/", s.withAuth(s.handleJobStream))
	s.mux.HandleFunc(base+"/settings", s.withAuth(s.handleSettings))
}

type viewBase struct {
	BasePath   string
	ForgejoURL string
	ActiveNav  string
	Lang       string
	User       *auth.Session
	Version    string
	Flash      string
	FlashKind  string // "ok", "warn", "err"
	Paused     bool
}

func (s *Server) langOf(r *http.Request) string {
	if c, err := r.Cookie("refwarden_lang"); err == nil && (c.Value == "zh" || c.Value == "en") {
		return c.Value
	}
	return s.cfg.Defaults.Language
}

func (s *Server) baseData(r *http.Request, sess *auth.Session, nav string) viewBase {
	return viewBase{
		BasePath:   s.cfg.Listen.BasePath,
		ForgejoURL: s.cfg.Forgejo.RootURL,
		ActiveNav:  nav,
		Lang:       s.langOf(r),
		User:       sess,
		Version:    s.version,
		Flash:      r.URL.Query().Get("msg"),
		FlashKind:  r.URL.Query().Get("kind"),
		Paused:     s.eng.IsPaused(),
	}
}

func (s *Server) withAuth(next func(http.ResponseWriter, *http.Request, *auth.Session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.auth.Authenticate(r)
		if !ok {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.Error(w, "session expired; reload page to sign in", http.StatusUnauthorized)
				return
			}
			s.auth.StartLogin(w, r, r.URL.RequestURI())
			return
		}
		if r.Method == http.MethodPost {
			if err := s.auth.ValidateMutation(r, sess); err != nil {
				s.renderError(w, r, sess, http.StatusForbidden, "CSRF / Origin check failed", err.Error())
				return
			}
		}
		next(w, r, sess)
	}
}

func (s *Server) handleAuthCallback(w http.ResponseWriter, r *http.Request) {
	retPath, err := s.auth.HandleCallback(w, r)
	if err != nil {
		var forb *auth.ForbiddenError
		if errors.As(err, &forb) {
			lang := s.langOf(r)
			detail := fmt.Sprintf("当前登录账号：%s。允许的账号：%s。需要站点管理员：%v（当前：%v）。请先在 Forgejo 退出后切换管理员账号重新登录。",
				forb.Username, strings.Join(forb.AllowedUsers, ", "), forb.NeedAdmin, forb.IsAdmin)
			if lang == "en" {
				detail = fmt.Sprintf("Signed in as %s. Allowed users: %s. Site admin required: %v (current: %v). Sign out of Forgejo and sign in as an allowed administrator.",
					forb.Username, strings.Join(forb.AllowedUsers, ", "), forb.NeedAdmin, forb.IsAdmin)
			}
			s.renderError(w, r, nil, http.StatusForbidden, "无权访问 Refwarden / Access Forbidden", detail)
			return
		}
		s.renderError(w, r, nil, http.StatusBadRequest, "登录校验失败 / Sign-in Error", err.Error())
		return
	}
	http.Redirect(w, r, retPath, http.StatusFound)
}

func (s *Server) handleLangToggle(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	lang := r.URL.Query().Get("set")
	if lang != "zh" && lang != "en" {
		lang = "zh"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "refwarden_lang",
		Value:    lang,
		Path:     s.cfg.Listen.BasePath + "/",
		MaxAge:   365 * 24 * 3600,
		HttpOnly: true,
		Secure:   s.cfg.UseSecureCookie(),
		SameSite: http.SameSiteLaxMode,
	})
	ret := r.URL.Query().Get("next")
	if !strings.HasPrefix(ret, s.cfg.Listen.BasePath) {
		ret = s.bp("/")
	}
	http.Redirect(w, r, ret, http.StatusSeeOther)
}

func (s *Server) render(w http.ResponseWriter, status int, page string, data any) {
	t, ok := s.tmpls[page]
	if !ok {
		http.Error(w, "missing template "+page, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = t.ExecuteTemplate(w, "layout.html", data)
}

func (s *Server) renderError(w http.ResponseWriter, r *http.Request, sess *auth.Session, status int, title, detail string) {
	s.render(w, status, "error.html", struct {
		viewBase
		Title  string
		Detail string
		Status int
	}{
		viewBase: s.baseData(r, sess, ""),
		Title:    title,
		Detail:   detail,
		Status:   status,
	})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	if r.URL.Path != s.bp("/") && r.URL.Path != s.bp("") {
		s.renderError(w, r, sess, http.StatusNotFound, "Not Found", r.URL.Path)
		return
	}
	ctx := r.Context()
	mirrors, err := s.eng.FJ.ListMirrors(ctx)
	if err != nil {
		s.renderError(w, r, sess, http.StatusBadGateway, "无法连接 Forgejo / Cannot reach Forgejo", err.Error())
		return
	}

	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	orgFilter := strings.TrimSpace(r.URL.Query().Get("org"))
	stateFilter := strings.TrimSpace(r.URL.Query().Get("state"))
	sortBy := strings.TrimSpace(r.URL.Query().Get("sort"))
	if sortBy == "" {
		sortBy = "reclaimable"
	}

	var (
		summaries        []*engine.MirrorSummary
		orgsSet          = map[string]bool{}
		managedCount     int
		unmanagedCount   int
		driftedCount     int
		staleCount       int
		pausedCount      int
		totalReclaimable int64
		totalMirrorBytes int64
	)

	for _, m := range mirrors {
		sum, err := s.eng.InspectMirror(ctx, m)
		if err != nil {
			continue
		}
		orgsSet[sum.Owner] = true
		if sum.Managed {
			managedCount++
		} else {
			unmanagedCount++
		}
		if sum.Drifted {
			driftedCount++
		}
		if sum.Stale {
			staleCount++
		}
		if sum.Paused {
			pausedCount++
		}
		totalMirrorBytes += sum.DiskBytes
		if sum.Ledger != nil {
			totalReclaimable += sum.Ledger.ReclaimableBytes
		}

		if q != "" && !strings.Contains(strings.ToLower(sum.FullName), q) {
			continue
		}
		if orgFilter != "" && !strings.EqualFold(sum.Owner, orgFilter) {
			continue
		}
		switch stateFilter {
		case "unmanaged":
			if sum.Managed {
				continue
			}
		case "managed":
			if !sum.Managed {
				continue
			}
		case "drifted":
			if !sum.Drifted {
				continue
			}
		case "stale":
			if !sum.Stale {
				continue
			}
		case "paused":
			if !sum.Paused {
				continue
			}
		}
		summaries = append(summaries, sum)
	}

	slices.SortFunc(summaries, func(a, b *engine.MirrorSummary) int {
		switch sortBy {
		case "size":
			if b.DiskBytes != a.DiskBytes {
				return cmp64(b.DiskBytes, a.DiskBytes)
			}
		case "name":
			return strings.Compare(strings.ToLower(a.FullName), strings.ToLower(b.FullName))
		case "packs":
			if b.PackCount != a.PackCount {
				return b.PackCount - a.PackCount
			}
		default: // reclaimable
			ar, br := int64(0), int64(0)
			if a.Ledger != nil {
				ar = a.Ledger.ReclaimableBytes
			}
			if b.Ledger != nil {
				br = b.Ledger.ReclaimableBytes
			}
			if br != ar {
				return cmp64(br, ar)
			}
			if b.DiskBytes != a.DiskBytes {
				return cmp64(b.DiskBytes, a.DiskBytes)
			}
		}
		return strings.Compare(strings.ToLower(a.FullName), strings.ToLower(b.FullName))
	})

	var orgList []string
	for o := range orgsSet {
		orgList = append(orgList, o)
	}
	slices.Sort(orgList)

	totalDisk, availDisk, freePct, _ := gitops.DiskUsage(s.cfg.Forgejo.RepoRoot)
	usedDisk := totalDisk - availDisk

	s.render(w, http.StatusOK, "overview.html", struct {
		viewBase
		DiskTotal        int64
		DiskUsed         int64
		DiskAvail        int64
		DiskFreePct      int
		TotalMirrors     int
		ManagedCount     int
		UnmanagedCount   int
		DriftedCount     int
		StaleCount       int
		PausedCount      int
		TotalMirrorBytes int64
		TotalReclaimable int64
		Mirrors          []*engine.MirrorSummary
		Orgs             []string
		Query            string
		OrgFilter        string
		StateFilter      string
		SortBy           string
		DefaultPreset    string
		Presets          []policy.PresetInfo
	}{
		viewBase:         s.baseData(r, sess, "overview"),
		DiskTotal:        totalDisk,
		DiskUsed:         usedDisk,
		DiskAvail:        availDisk,
		DiskFreePct:      freePct,
		TotalMirrors:     len(mirrors),
		ManagedCount:     managedCount,
		UnmanagedCount:   unmanagedCount,
		DriftedCount:     driftedCount,
		StaleCount:       staleCount,
		PausedCount:      pausedCount,
		TotalMirrorBytes: totalMirrorBytes,
		TotalReclaimable: totalReclaimable,
		Mirrors:          summaries,
		Orgs:             orgList,
		Query:            r.URL.Query().Get("q"),
		OrgFilter:        orgFilter,
		StateFilter:      stateFilter,
		SortBy:           sortBy,
		DefaultPreset:    s.cfg.Defaults.Preset,
		Presets:          policy.BuiltinPresets(),
	})
}

func (s *Server) handleNew(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	orgs, _ := s.eng.FJ.ListOrgs(r.Context())
	s.render(w, http.StatusOK, "new.html", struct {
		viewBase
		Orgs          []forgejo.Organization
		Presets       []policy.PresetInfo
		DefaultPreset string
		SourceInput   string
	}{
		viewBase:      s.baseData(r, sess, "new"),
		Orgs:          orgs,
		Presets:       policy.BuiltinPresets(),
		DefaultPreset: s.cfg.Defaults.Preset,
		SourceInput:   r.URL.Query().Get("source"),
	})
}

// handleNewInspect returns live JSON metadata for a pasted repo URL or GitHub org so the user
// sees estimated size, PR ref count, and refspec preview before submitting.
func (s *Server) handleNewInspect(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	raw := strings.TrimSpace(r.URL.Query().Get("source"))
	parsed, err := sources.ParseInput(raw, s.cfg.Maintenance.AllowPrivateSources)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	ctx := r.Context()
	out := map[string]any{
		"kind":      parsed.Kind,
		"owner":     parsed.Owner,
		"repo":      parsed.Repo,
		"clone_url": parsed.CloneURL,
		"canonical": parsed.Canonical,
	}

	if parsed.Kind == sources.KindGitHubRepo {
		_, tok, hasCred := s.cfg.GitHubCredentialForOwner(parsed.Owner)
		out["has_credential"] = hasCred
		if repo, code, err := s.eng.GH.GetRepo(ctx, tok, parsed.Owner, parsed.Repo); err == nil && repo != nil {
			out["size_kb"] = repo.SizeKB
			out["default_branch"] = repo.DefaultBranch
			out["private"] = repo.Private
			out["description"] = repo.Description
			out["has_wiki"] = repo.HasWiki
			if !repo.Private {
				if refs, _, err := s.eng.Git.RemoteLSRefs(ctx, repo.CloneURL); err == nil {
					counts := map[string]int{"branches": 0, "tags": 0, "pull": 0, "other": 0}
					for ref := range refs {
						counts[policy.NamespaceOf(ref)]++
					}
					out["ref_counts"] = counts
				}
			}
		} else {
			out["warning"] = fmt.Sprintf("GitHub API HTTP %d: %v", code, err)
		}
	} else if parsed.Kind == sources.KindGitHubOrg {
		_, tok, hasCred := s.cfg.GitHubCredentialForOwner(parsed.Owner)
		out["has_credential"] = hasCred
		repos, kind, err := s.eng.GH.ListOwnerRepos(ctx, tok, parsed.Owner)
		if err != nil {
			out["warning"] = err.Error()
		} else {
			out["owner_type"] = kind
			out["repo_count"] = len(repos)
			var priv, forks, archived int
			var totalKB int64
			for _, rr := range repos {
				if rr.Private {
					priv++
				}
				if rr.Fork {
					forks++
				}
				if rr.Archived {
					archived++
				}
				totalKB += rr.SizeKB
			}
			out["private_count"] = priv
			out["fork_count"] = forks
			out["archived_count"] = archived
			out["total_size_kb"] = totalKB
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleNewCreate(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, sess, http.StatusBadRequest, "Invalid form", err.Error())
		return
	}
	src := strings.TrimSpace(r.FormValue("source"))
	parsed, err := sources.ParseInput(src, s.cfg.Maintenance.AllowPrivateSources)
	if err != nil {
		s.renderError(w, r, sess, http.StatusBadRequest, "无效来源 / Invalid Source", err.Error())
		return
	}
	pol := parsePolicyFromForm(r)
	targetOrg := strings.TrimSpace(r.FormValue("target_org"))
	if customOrg := strings.TrimSpace(r.FormValue("new_org")); customOrg != "" {
		targetOrg = customOrg
	}
	priv := r.FormValue("private") != "false"

	if parsed.Kind == sources.KindGitHubOrg {
		if targetOrg == "" {
			targetOrg = parsed.Owner
		}
		mode := r.FormValue("org_mode")
		if mode != "continuous" {
			mode = "once"
		}
		sub := store.Subscription{
			ID:               strings.ToLower(parsed.Owner),
			SourceType:       "github-org",
			SourceOwner:      parsed.Owner,
			TargetOrg:        targetOrg,
			Mode:             mode,
			Preset:           pol.Preset,
			IncludeForks:     r.FormValue("include_forks") == "on",
			IncludeArchived:  r.FormValue("include_archived") != "off",
			Visibility:       defaultStr(r.FormValue("visibility"), "all"),
			PrivateMirror:    priv,
			NameInclude:      splitCSVLines(r.FormValue("name_include")),
			NameExclude:      splitCSVLines(r.FormValue("name_exclude")),
			OnUpstreamDelete: defaultStr(r.FormValue("on_upstream_delete"), "mark"),
			OnNameConflict:   defaultStr(r.FormValue("on_name_conflict"), "conflict"),
			ScheduleUTC:      "01:30",
			Enabled:          mode == "continuous",
			CreatedBy:        sess.Username,
		}
		if pol.Preset == "custom" {
			cp := pol.Clone()
			sub.CustomPolicy = &cp
		}
		if err := s.eng.Store.SaveSubscription(sub); err != nil {
			s.renderError(w, r, sess, http.StatusInternalServerError, "Save subscription failed", err.Error())
			return
		}
		job, err := s.queue.Enqueue("sub_run", sub.ID, sess.Username, func(ctx context.Context, j *store.Job, logf func(string)) error {
			sum, err := s.eng.RunSubscription(ctx, sub, sess.Username, logf)
			j.Summary = sum
			return err
		})
		if err != nil {
			s.renderError(w, r, sess, http.StatusServiceUnavailable, "Queue error", err.Error())
			return
		}
		http.Redirect(w, r, s.bp("/jobs?id="+job.ID), http.StatusSeeOther)
		return
	}

	repoName := strings.TrimSpace(r.FormValue("repo_name"))
	if repoName == "" {
		repoName = parsed.Repo
	}
	if targetOrg == "" {
		targetOrg = "backup-repos"
	}
	req := engine.CreateMirrorRequest{
		Source:      src,
		TargetOrg:   targetOrg,
		RepoName:    repoName,
		Private:     priv,
		Description: strings.TrimSpace(r.FormValue("description")),
		Policy:      pol,
	}
	job, err := s.queue.Enqueue("create", targetOrg+"/"+repoName, sess.Username, func(ctx context.Context, j *store.Job, logf func(string)) error {
		created, err := s.eng.CreateMirror(ctx, req, sess.Username, logf)
		if err != nil {
			return err
		}
		j.Summary = "created " + created.FullName
		return nil
	})
	if err != nil {
		s.renderError(w, r, sess, http.StatusServiceUnavailable, "Queue error", err.Error())
		return
	}
	http.Redirect(w, r, s.bp("/jobs?id="+job.ID), http.StatusSeeOther)
}

func (s *Server) handleRepoRouter(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	rest := strings.TrimPrefix(r.URL.Path, s.bp("/repo/"))
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) < 2 {
		s.renderError(w, r, sess, http.StatusNotFound, "Invalid repo path", rest)
		return
	}
	owner, name := parts[0], parts[1]
	action := ""
	if len(parts) >= 3 {
		action = parts[2]
	}

	switch action {
	case "":
		s.handleRepoDetail(w, r, sess, owner, name, nil)
	case "plan":
		if err := r.ParseForm(); err != nil {
			s.renderError(w, r, sess, http.StatusBadRequest, "Invalid form", err.Error())
			return
		}
		target := parsePolicyFromForm(r)
		plan, err := s.eng.BuildPlan(r.Context(), owner, name, target)
		if err != nil {
			s.renderError(w, r, sess, http.StatusBadRequest, "生成计划失败 / Plan Failed", err.Error())
			return
		}
		s.handleRepoDetail(w, r, sess, owner, name, plan)
	case "apply":
		if err := r.ParseForm(); err != nil {
			s.renderError(w, r, sess, http.StatusBadRequest, "Invalid form", err.Error())
			return
		}
		target := parsePolicyFromForm(r)
		plan, err := s.eng.BuildPlan(r.Context(), owner, name, target)
		if err != nil {
			s.renderError(w, r, sess, http.StatusBadRequest, "Plan Failed", err.Error())
			return
		}
		if plan.RequireTypeName {
			typed := strings.TrimSpace(r.FormValue("confirm_repo"))
			if !strings.EqualFold(typed, owner+"/"+name) {
				s.renderError(w, r, sess, http.StatusBadRequest,
					"需要输入仓库全名确认 / Confirmation Required",
					fmt.Sprintf("本次包含不可恢复删除，请输入 %s/%s 后再确认。", owner, name))
				return
			}
		}
		job, err := s.queue.Enqueue("apply", owner+"/"+name, sess.Username, func(ctx context.Context, j *store.Job, logf func(string)) error {
			err := s.eng.ApplyPlan(ctx, plan, sess.Username, j, logf)
			if err == nil {
				j.Summary = fmt.Sprintf("applied %s (%s -> %s)", plan.TargetPolicy.Preset, engine.HumanBytes(j.BytesBefore), engine.HumanBytes(j.BytesAfter))
			}
			return err
		})
		if err != nil {
			s.renderError(w, r, sess, http.StatusServiceUnavailable, "Queue error", err.Error())
			return
		}
		http.Redirect(w, r, s.bp("/jobs?id="+job.ID), http.StatusSeeOther)
	case "sync":
		if err := s.eng.FJ.MirrorSync(r.Context(), owner, name, sess.Username); err != nil {
			s.renderError(w, r, sess, http.StatusBadGateway, "Mirror Sync Failed", err.Error())
			return
		}
		http.Redirect(w, r, s.bp(fmt.Sprintf("/repo/%s/%s?msg=%s&kind=ok", url.PathEscape(owner), url.PathEscape(name), url.QueryEscape("已触发同步 / Sync triggered"))), http.StatusSeeOther)
	case "refresh-ledger":
		job, err := s.queue.Enqueue("ledger", owner+"/"+name, sess.Username, func(ctx context.Context, j *store.Job, logf func(string)) error {
			logf("recalculating git object disk usage for " + owner + "/" + name)
			l, err := s.eng.ComputeLedger(ctx, owner, name, nil)
			if err != nil {
				return err
			}
			j.Summary = fmt.Sprintf("kept=%s reclaimable=%s", engine.HumanBytes(l.KeptBytes), engine.HumanBytes(l.ReclaimableBytes))
			return nil
		})
		if err != nil {
			s.renderError(w, r, sess, http.StatusServiceUnavailable, "Queue error", err.Error())
			return
		}
		http.Redirect(w, r, s.bp("/jobs?id="+job.ID), http.StatusSeeOther)
	case "repack":
		job, err := s.queue.Enqueue("repack", owner+"/"+name, sess.Username, func(ctx context.Context, j *store.Job, logf func(string)) error {
			repoDir, err := s.eng.Git.RepoPath(owner, name)
			if err != nil {
				return err
			}
			before, _ := gitops.DirBytes(repoDir)
			j.BytesBefore = before
			logf("running bounded cruft-pack gc on " + owner + "/" + name)
			if err := s.eng.Git.GC(ctx, repoDir, "1.hour.ago"); err != nil {
				return err
			}
			after, _ := gitops.DirBytes(repoDir)
			j.BytesAfter = after
			_, _ = s.eng.ComputeLedger(ctx, owner, name, nil)
			j.Summary = fmt.Sprintf("repacked %s -> %s", engine.HumanBytes(before), engine.HumanBytes(after))
			return nil
		})
		if err != nil {
			s.renderError(w, r, sess, http.StatusServiceUnavailable, "Queue error", err.Error())
			return
		}
		http.Redirect(w, r, s.bp("/jobs?id="+job.ID), http.StatusSeeOther)
	case "unmanage":
		repoDir, err := s.eng.Git.RepoPath(owner, name)
		if err != nil {
			s.renderError(w, r, sess, http.StatusBadRequest, "Invalid repo", err.Error())
			return
		}
		pol, _ := s.eng.Git.ReadPolicy(r.Context(), repoDir)
		if pol != nil {
			pol.Managed = false
			_ = s.eng.Git.WritePolicy(r.Context(), repoDir, *pol)
		}
		http.Redirect(w, r, s.bp(fmt.Sprintf("/repo/%s/%s?msg=%s&kind=ok", url.PathEscape(owner), url.PathEscape(name), url.QueryEscape("已解除纳管 / Unmanaged"))), http.StatusSeeOther)
	case "convert":
		typed := strings.TrimSpace(r.FormValue("confirm_repo"))
		if !strings.EqualFold(typed, owner+"/"+name) {
			s.renderError(w, r, sess, http.StatusBadRequest, "Confirmation Required", "Type "+owner+"/"+name+" to freeze mirror.")
			return
		}
		if _, err := s.eng.FJ.ConvertMirrorToNormal(r.Context(), owner, name, sess.Username); err != nil {
			s.renderError(w, r, sess, http.StatusBadGateway, "Convert Failed", err.Error())
			return
		}
		_ = s.eng.Store.AppendAudit(store.AuditEntry{Actor: sess.Username, Action: "convert_normal", Target: owner + "/" + name, Outcome: "ok"})
		http.Redirect(w, r, s.bp("/?msg="+url.QueryEscape("已冻结为普通仓库 / Converted to regular repo")+"&kind=ok"), http.StatusSeeOther)
	case "delete":
		typed := strings.TrimSpace(r.FormValue("confirm_repo"))
		if !strings.EqualFold(typed, owner+"/"+name) {
			s.renderError(w, r, sess, http.StatusBadRequest, "Confirmation Required", "Type "+owner+"/"+name+" to delete mirror.")
			return
		}
		if err := s.eng.FJ.DeleteRepo(r.Context(), owner, name, sess.Username); err != nil {
			s.renderError(w, r, sess, http.StatusBadGateway, "Delete Failed", err.Error())
			return
		}
		_ = s.eng.Store.DeleteLedger(owner, name)
		_ = s.eng.Store.AppendAudit(store.AuditEntry{Actor: sess.Username, Action: "delete_mirror", Target: owner + "/" + name, Outcome: "ok"})
		http.Redirect(w, r, s.bp("/?msg="+url.QueryEscape("已删除镜像 / Mirror deleted")+"&kind=ok"), http.StatusSeeOther)
	default:
		s.renderError(w, r, sess, http.StatusNotFound, "Unknown action", action)
	}
}

func (s *Server) handleRepoDetail(w http.ResponseWriter, r *http.Request, sess *auth.Session, owner, name string, plan *engine.Plan) {
	fjRepo, err := s.eng.FJ.GetRepo(r.Context(), owner, name)
	if err != nil {
		s.renderError(w, r, sess, http.StatusNotFound, "Repository not found", err.Error())
		return
	}
	sum, err := s.eng.InspectMirror(r.Context(), *fjRepo)
	if err != nil {
		s.renderError(w, r, sess, http.StatusInternalServerError, "Inspect error", err.Error())
		return
	}
	// Populate active policy form defaults from current policy or default preset.
	activePol := s.eng.ResolvePolicy(s.cfg.Defaults.Preset, nil)
	if sum.Policy != nil {
		activePol = sum.Policy.Clone()
	}
	activePol.MirrorInterval = fjRepo.MirrorInterval
	activePol.HasReleases = fjRepo.HasReleases
	activePol.HasWiki = fjRepo.HasWiki
	activePol.HasIssues = fjRepo.HasIssues
	activePol.HasProjects = fjRepo.HasProjects
	activePol.HasPackages = fjRepo.HasPackages
	if plan != nil {
		activePol = plan.TargetPolicy
	}

	s.render(w, http.StatusOK, "repo.html", struct {
		viewBase
		Mirror       *engine.MirrorSummary
		ActivePolicy policy.Policy
		Presets      []policy.PresetInfo
		Plan         *engine.Plan
	}{
		viewBase:     s.baseData(r, sess, "overview"),
		Mirror:       sum,
		ActivePolicy: activePol,
		Presets:      policy.BuiltinPresets(),
		Plan:         plan,
	})
}

func (s *Server) handleAdopt(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, sess, http.StatusBadRequest, "Invalid form", err.Error())
		return
	}
	presetID := defaultStr(r.FormValue("preset"), s.cfg.Defaults.Preset)
	orgFilter := strings.TrimSpace(r.FormValue("org"))
	pol := s.eng.ResolvePolicy(presetID, nil)

	job, err := s.queue.Enqueue("adopt", defaultStr(orgFilter, "all-unmanaged"), sess.Username, func(ctx context.Context, j *store.Job, logf func(string)) error {
		mirrors, err := s.eng.FJ.ListMirrors(ctx)
		if err != nil {
			return err
		}
		var okCnt, skipCnt, failCnt int
		for _, m := range mirrors {
			sum, err := s.eng.InspectMirror(ctx, m)
			if err != nil || sum.Managed {
				continue
			}
			if orgFilter != "" && !strings.EqualFold(sum.Owner, orgFilter) {
				continue
			}
			plan, err := s.eng.BuildPlan(ctx, sum.Owner, sum.Name, pol)
			if err != nil {
				failCnt++
				logf(fmt.Sprintf("plan failed %s: %v", sum.FullName, err))
				continue
			}
			if plan.RequireTypeName {
				skipCnt++
				logf(fmt.Sprintf("skipped %s: contains irrecoverable refs (handle individually)", sum.FullName))
				continue
			}
			if err := s.eng.ApplyPlan(ctx, plan, sess.Username, nil, logf); err != nil {
				failCnt++
				logf(fmt.Sprintf("apply failed %s: %v", sum.FullName, err))
			} else {
				okCnt++
			}
		}
		j.Summary = fmt.Sprintf("adopted=%d skipped=%d failed=%d", okCnt, skipCnt, failCnt)
		if failCnt > 0 {
			return fmt.Errorf("%d mirror(s) failed", failCnt)
		}
		return nil
	})
	if err != nil {
		s.renderError(w, r, sess, http.StatusServiceUnavailable, "Queue error", err.Error())
		return
	}
	http.Redirect(w, r, s.bp("/jobs?id="+job.ID), http.StatusSeeOther)
}

func (s *Server) handleSubscriptions(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	subs, _ := s.eng.Store.ListSubscriptions()
	orgs, _ := s.eng.FJ.ListOrgs(r.Context())
	s.render(w, http.StatusOK, "subscriptions.html", struct {
		viewBase
		Subscriptions []store.Subscription
		Orgs          []forgejo.Organization
		Presets       []policy.PresetInfo
	}{
		viewBase:      s.baseData(r, sess, "subscriptions"),
		Subscriptions: subs,
		Orgs:          orgs,
		Presets:       policy.BuiltinPresets(),
	})
}

func (s *Server) handleSubCreate(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, sess, http.StatusBadRequest, "Invalid form", err.Error())
		return
	}
	owner := strings.TrimSpace(r.FormValue("source_owner"))
	if owner == "" {
		s.renderError(w, r, sess, http.StatusBadRequest, "Missing source_owner", "")
		return
	}
	targetOrg := defaultStr(strings.TrimSpace(r.FormValue("target_org")), owner)
	mode := defaultStr(r.FormValue("mode"), "continuous")
	sub := store.Subscription{
		ID:               strings.ToLower(owner),
		SourceType:       "github-org",
		SourceOwner:      owner,
		TargetOrg:        targetOrg,
		Mode:             mode,
		Preset:           defaultStr(r.FormValue("preset"), "own-backup"),
		IncludeForks:     r.FormValue("include_forks") == "on",
		IncludeArchived:  r.FormValue("include_archived") != "off",
		Visibility:       defaultStr(r.FormValue("visibility"), "all"),
		PrivateMirror:    r.FormValue("private_mirror") != "false",
		NameInclude:      splitCSVLines(r.FormValue("name_include")),
		NameExclude:      splitCSVLines(r.FormValue("name_exclude")),
		OnUpstreamDelete: defaultStr(r.FormValue("on_upstream_delete"), "mark"),
		OnNameConflict:   defaultStr(r.FormValue("on_name_conflict"), "conflict"),
		ScheduleUTC:      defaultStr(r.FormValue("schedule_utc"), "01:30"),
		Enabled:          mode == "continuous",
		CreatedBy:        sess.Username,
	}
	if err := s.eng.Store.SaveSubscription(sub); err != nil {
		s.renderError(w, r, sess, http.StatusInternalServerError, "Save failed", err.Error())
		return
	}
	http.Redirect(w, r, s.bp("/subscriptions?msg="+url.QueryEscape("已保存订阅 / Subscription saved")+"&kind=ok"), http.StatusSeeOther)
}

func (s *Server) handleSubRun(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	id := strings.TrimSpace(r.FormValue("id"))
	sub, err := s.eng.Store.LoadSubscription(id)
	if err != nil {
		s.renderError(w, r, sess, http.StatusNotFound, "Subscription not found", id)
		return
	}
	job, err := s.queue.Enqueue("sub_run", sub.ID, sess.Username, func(ctx context.Context, j *store.Job, logf func(string)) error {
		sum, err := s.eng.RunSubscription(ctx, *sub, sess.Username, logf)
		j.Summary = sum
		return err
	})
	if err != nil {
		s.renderError(w, r, sess, http.StatusServiceUnavailable, "Queue error", err.Error())
		return
	}
	http.Redirect(w, r, s.bp("/jobs?id="+job.ID), http.StatusSeeOther)
}

func (s *Server) handleSubDelete(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	id := strings.TrimSpace(r.FormValue("id"))
	_ = s.eng.Store.DeleteSubscription(id)
	_ = s.eng.Store.AppendAudit(store.AuditEntry{Actor: sess.Username, Action: "delete_subscription", Target: id, Outcome: "ok"})
	http.Redirect(w, r, s.bp("/subscriptions?msg="+url.QueryEscape("已删除订阅（已有镜像不受影响）/ Subscription removed")+"&kind=ok"), http.StatusSeeOther)
}

func (s *Server) handleJobs(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	list, _ := s.eng.Store.ListJobs(50)
	selectedID := r.URL.Query().Get("id")
	var selected *store.Job
	for _, j := range list {
		if j.ID == selectedID {
			selected = j
			break
		}
	}
	if selected == nil && len(list) > 0 {
		selected = list[0]
	}
	audit, _ := s.eng.Store.RecentAudit(25)
	s.render(w, http.StatusOK, "jobs.html", struct {
		viewBase
		Jobs     []*store.Job
		Selected *store.Job
		Audit    []store.AuditEntry
	}{
		viewBase: s.baseData(r, sess, "jobs"),
		Jobs:     list,
		Selected: selected,
		Audit:    audit,
	})
}

func (s *Server) handleJobStream(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	jobID := strings.TrimPrefix(r.URL.Path, s.bp("/jobs/stream/"))
	job, err := s.eng.Store.LoadJob(jobID)
	if err != nil {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	for _, line := range job.Logs {
		fmt.Fprintf(w, "data: %s\n\n", strings.ReplaceAll(line, "\n", " "))
	}
	flusher.Flush()
	if job.State == store.JobDone || job.State == store.JobFailed || job.State == store.JobInterrupted {
		fmt.Fprintf(w, "event: done\ndata: %s\n\n", job.State)
		flusher.Flush()
		return
	}

	ch, unsub := s.queue.Subscribe(jobID)
	defer unsub()
	for {
		select {
		case <-r.Context().Done():
			return
		case line, open := <-ch:
			if !open {
				fmt.Fprintf(w, "event: done\ndata: finished\n\n")
				flusher.Flush()
				return
			}
			fmt.Fprintf(w, "data: %s\n\n", strings.ReplaceAll(line, "\n", " "))
			flusher.Flush()
		}
	}
}

type credStatus struct {
	Name    string
	Owner   string
	Present bool
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	fjVer, fjErr := s.eng.FJ.Version(r.Context())
	creds := []credStatus{
		{Name: "forgejo-token", Owner: "Forgejo API", Present: s.cfg.HasCredential("forgejo-token")},
		{Name: "oidc-client-secret", Owner: "Forgejo OIDC", Present: s.cfg.HasCredential("oidc-client-secret")},
	}
	for _, g := range s.cfg.GitHub {
		creds = append(creds, credStatus{Name: g.Credential, Owner: "GitHub: " + g.Owner, Present: s.cfg.HasCredential(g.Credential)})
	}
	s.render(w, http.StatusOK, "settings.html", struct {
		viewBase
		Cfg            *config.Config
		ForgejoVersion string
		ForgejoError   string
		Creds          []credStatus
		Presets        []policy.PresetInfo
	}{
		viewBase:       s.baseData(r, sess, "settings"),
		Cfg:            s.cfg,
		ForgejoVersion: fjVer,
		ForgejoError:   errStr(fjErr),
		Creds:          creds,
		Presets:        policy.BuiltinPresets(),
	})
}

func (s *Server) handleInternalHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "paused": s.eng.IsPaused(), "version": s.version})
}

func (s *Server) handleInternalPause(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	if err := s.eng.Pause(r.Context()); err != nil {
		http.Error(w, err.Error(), http.StatusRequestTimeout)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"paused": true})
}

func (s *Server) handleInternalResume(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	s.eng.Resume()
	writeJSON(w, http.StatusOK, map[string]any{"paused": false})
}

func parsePolicyFromForm(r *http.Request) policy.Policy {
	presetID := strings.TrimSpace(r.FormValue("preset"))
	if presetID == "" {
		presetID = "code-lean"
	}
	var pol policy.Policy
	if p, ok := policy.PresetByID(presetID); ok {
		pol = p.Policy.Clone()
	} else {
		p, _ := policy.PresetByID("code-lean")
		pol = p.Policy.Clone()
	}

	if r.FormValue("customize") == "1" || presetID == "custom" {
		pol.BasePreset = presetID
		pol.Preset = "custom"
		if v := r.FormValue("branches"); v != "" {
			pol.Branches = policy.BranchMode(v)
		}
		pol.BranchesInclude = splitCSVLines(r.FormValue("branches_include"))
		pol.BranchesExclude = splitCSVLines(r.FormValue("branches_exclude"))
		if v := r.FormValue("tags"); v != "" {
			pol.Tags = policy.TagMode(v)
		}
		pol.TagsExclude = splitCSVLines(r.FormValue("tags_exclude"))
		if v := r.FormValue("pull_refs"); v != "" {
			pol.PullRefs = policy.RefToggle(v)
		}
		if v := r.FormValue("other_refs"); v != "" {
			pol.OtherRefs = policy.RefToggle(v)
		}
		pol.EnablePrune = r.FormValue("enable_prune") == "on"
		pol.Wiki = r.FormValue("wiki") == "on"
		pol.LFS = r.FormValue("lfs") == "on"
		if iv := strings.TrimSpace(r.FormValue("mirror_interval")); iv != "" {
			pol.MirrorInterval = iv
		}
		pol.HasReleases = r.FormValue("has_releases") == "on"
		pol.HasWiki = pol.Wiki || r.FormValue("has_wiki") == "on"
		pol.HasIssues = r.FormValue("has_issues") == "on"
		pol.HasProjects = r.FormValue("has_projects") == "on"
		pol.HasPackages = r.FormValue("has_packages") == "on"
		if v := r.FormValue("on_upstream_delete"); v != "" {
			pol.OnUpstreamDelete = policy.UpstreamDeleteAction(v)
		}
	}
	return pol
}

func splitCSVLines(s string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == ',' }) {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func defaultStr(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func cmp64(a, b int64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
