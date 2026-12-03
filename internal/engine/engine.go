package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lr00rl/refwarden/internal/config"
	"github.com/lr00rl/refwarden/internal/forgejo"
	"github.com/lr00rl/refwarden/internal/gitops"
	"github.com/lr00rl/refwarden/internal/netguard"
	"github.com/lr00rl/refwarden/internal/policy"
	"github.com/lr00rl/refwarden/internal/sources"
	"github.com/lr00rl/refwarden/internal/store"
)

// Engine coordinates Forgejo API, git bare repository operations, policy planning, and job state.
type Engine struct {
	Cfg    *config.Config
	FJ     *forgejo.Client
	Git    *gitops.Runner
	GH     *sources.GitHubClient
	Store  *store.Store
	notify *http.Client

	mu       sync.Mutex
	paused   bool
	activeOp bool
}

// New constructs an Engine from cfg. Forgejo token is read lazily or immediately from cfg credentials.
func New(cfg *config.Config, st *store.Store, fjToken string) *Engine {
	return &Engine{
		Cfg:    cfg,
		FJ:     forgejo.NewClient(cfg.Forgejo.APIURL, fjToken),
		Git:    gitops.NewRunner(cfg.Maintenance.GitBinary, cfg.Forgejo.RepoRoot, cfg.Forgejo.GitHome),
		GH:     sources.NewGitHubClient(cfg.Maintenance.AllowPrivateSources),
		Store:  st,
		notify: netguard.NewHTTPClient(10*time.Second, cfg.Maintenance.AllowPrivateSources),
	}
}

// MirrorSummary combines Forgejo metadata, git policy state, and cached ledger numbers.
type MirrorSummary struct {
	Owner            string             `json:"owner"`
	Name             string             `json:"name"`
	FullName         string             `json:"full_name"`
	OriginalURL      string             `json:"original_url"`
	DefaultBranch    string             `json:"default_branch"`
	Private          bool               `json:"private"`
	Archived         bool               `json:"archived"`
	MirrorInterval   string             `json:"mirror_interval"`
	MirrorUpdated    time.Time          `json:"mirror_updated"`
	HTMLURL          string             `json:"html_url"`
	HasReleases      bool               `json:"has_releases"`
	HasWiki          bool               `json:"has_wiki"`
	HasIssues        bool               `json:"has_issues"`
	HasPullRequests  bool               `json:"has_pull_requests"`
	HasProjects      bool               `json:"has_projects"`
	HasPackages      bool               `json:"has_packages"`
	HasActions       bool               `json:"has_actions"`
	HasWikiDir       bool               `json:"has_wiki_dir"`
	Managed          bool               `json:"managed"`
	Preset           string             `json:"preset"`
	Policy           *policy.Policy     `json:"policy,omitempty"`
	ActualRefspecs   []string           `json:"actual_refspecs,omitempty"`
	Drifted          bool               `json:"drifted"`
	Stale            bool               `json:"stale"`
	Paused           bool               `json:"paused"`
	DiskBytes        int64              `json:"disk_bytes"`
	PackCount        int                `json:"pack_count"`
	Ledger           *store.LedgerCache `json:"ledger,omitempty"`
}

// Recoverability classifies whether deleting a set of refs can be reversed from upstream.
type Recoverability string

const (
	RecovRecoverable   Recoverability = "recoverable"
	RecovIrrecoverable Recoverability = "irrecoverable"
	RecovUnknown       Recoverability = "unknown"
)

// Plan describes every change before anything is mutated on disk or in Forgejo.
type Plan struct {
	Owner               string         `json:"owner"`
	Name                string         `json:"name"`
	FullName            string         `json:"full_name"`
	Direction           string         `json:"direction"` // "shrink", "expand", "neutral", "adopt"
	DefaultBranch       string         `json:"default_branch"`
	CurrentPolicy       *policy.Policy `json:"current_policy,omitempty"`
	TargetPolicy        policy.Policy  `json:"target_policy"`
	CurrentRefspecs     []string       `json:"current_refspecs"`
	TargetRefspecs      []string       `json:"target_refspecs"`
	DeleteRefs          []string       `json:"delete_refs"`
	DeleteCounts        map[string]int `json:"delete_counts"`
	KeepCounts          map[string]int `json:"keep_counts"`
	Recoverability      Recoverability `json:"recoverability"`
	IrrecoverableRefs   []string       `json:"irrecoverable_refs,omitempty"`
	RequireTypeName     bool           `json:"require_type_name"`
	RemoveWikiDir       bool           `json:"remove_wiki_dir"`
	DiskBytes           int64          `json:"disk_bytes"`
	KeptBytes           int64          `json:"kept_bytes"`
	ReclaimableBytes    int64          `json:"reclaimable_bytes"`
	OtherBytes          int64          `json:"other_bytes"`
	ForgejoChanges      []string       `json:"forgejo_changes"`
	UpstreamExpandRefs  int            `json:"upstream_expand_refs,omitempty"`
	PlanHash            string         `json:"plan_hash"`
	Warnings            []string       `json:"warnings,omitempty"`
}

// ComputePolicyHash generates a stable short hash representing a Policy's ref selection.
func ComputePolicyHash(p policy.Policy) string {
	b, _ := json.Marshal(struct {
		Branches        policy.BranchMode
		BranchesInclude []string
		BranchesExclude []string
		Tags            policy.TagMode
		TagsExclude     []string
		PullRefs        policy.RefToggle
		OtherRefs       policy.RefToggle
	}{p.Branches, p.BranchesInclude, p.BranchesExclude, p.Tags, p.TagsExclude, p.PullRefs, p.OtherRefs})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// InspectMirror gathers live Forgejo metadata, bare repo config, and cached ledger for one mirror.
func (e *Engine) InspectMirror(ctx context.Context, r forgejo.Repository) (*MirrorSummary, error) {
	owner := r.Owner.Login
	if owner == "" {
		owner, _, _ = strings.Cut(r.FullName, "/")
	}
	repoDir, err := e.Git.RepoPath(owner, r.Name)
	if err != nil {
		return nil, err
	}
	wikiDir, _ := e.Git.WikiPath(owner, r.Name)
	_, wikiErr := os.Stat(wikiDir)

	pol, err := e.Git.ReadPolicy(ctx, repoDir)
	if err != nil {
		return nil, fmt.Errorf("read policy for %s: %w", r.FullName, err)
	}
	specs, _ := e.Git.FetchRefspecs(ctx, repoDir)
	defBr := r.DefaultBranch
	if defBr == "" {
		defBr = e.Git.DefaultBranch(ctx, repoDir)
	}

	drifted := false
	managed := false
	preset := ""
	if pol != nil && pol.Managed {
		managed = true
		preset = pol.Preset
		if expected, err := pol.CompileRefspecs(defBr); err == nil {
			drifted = !policy.RefspecsEquivalent(specs, expected)
		}
	}

	paused := r.MirrorInterval == "" || r.MirrorInterval == "0" || r.MirrorInterval == "0s" || r.MirrorInterval == "0h0m0s"
	stale := false
	if !paused && !r.MirrorUpdated.IsZero() {
		if iv, err := time.ParseDuration(r.MirrorInterval); err == nil && iv > 0 {
			if time.Since(r.MirrorUpdated) > 3*iv {
				stale = true
			}
		}
	}

	ledger, _ := e.Store.LoadLedger(owner, r.Name)
	diskBytes := r.SizeKB * 1024
	if ledger != nil && ledger.DiskBytes > 0 {
		diskBytes = ledger.DiskBytes
	} else if d, err := gitops.DirBytes(repoDir); err == nil {
		diskBytes = d
	}

	return &MirrorSummary{
		Owner:           owner,
		Name:            r.Name,
		FullName:        owner + "/" + r.Name,
		OriginalURL:     netguard.SanitizeURL(r.OriginalURL),
		DefaultBranch:   defBr,
		Private:         r.Private,
		Archived:        r.Archived,
		MirrorInterval:  r.MirrorInterval,
		MirrorUpdated:   r.MirrorUpdated,
		HTMLURL:         r.HTMLURL,
		HasReleases:     r.HasReleases,
		HasWiki:         r.HasWiki,
		HasIssues:       r.HasIssues,
		HasPullRequests: r.HasPullRequests,
		HasProjects:     r.HasProjects,
		HasPackages:     r.HasPackages,
		HasActions:      r.HasActions,
		HasWikiDir:      wikiErr == nil,
		Managed:         managed,
		Preset:          preset,
		Policy:          pol,
		ActualRefspecs:  specs,
		Drifted:         drifted,
		Stale:           stale,
		Paused:          paused,
		DiskBytes:       diskBytes,
		PackCount:       e.Git.PackCount(repoDir),
		Ledger:          ledger,
	}, nil
}

// ComputeLedger calculates exact kept/reclaimable/other byte counts for a mirror under referencePolicy
// (using the mirror's own policy if managed, otherwise the instance default preset) and saves it to cache.
func (e *Engine) ComputeLedger(ctx context.Context, owner, name string, referencePolicy *policy.Policy) (*store.LedgerCache, error) {
	repoDir, err := e.Git.RepoPath(owner, name)
	if err != nil {
		return nil, err
	}
	defBr := e.Git.DefaultBranch(ctx, repoDir)
	pol := referencePolicy
	if pol == nil {
		existing, _ := e.Git.ReadPolicy(ctx, repoDir)
		if existing != nil && existing.Managed {
			pol = existing
		} else {
			p, ok := policy.PresetByID(e.Cfg.Defaults.Preset)
			if !ok {
				p, _ = policy.PresetByID("code-lean")
			}
			pol = &p.Policy
		}
	}

	refs, err := e.Git.ListRefs(ctx, repoDir)
	if err != nil {
		return nil, err
	}
	counts := map[string]int{"branches": 0, "tags": 0, "pull": 0, "other": 0}
	var keptRefs, dropRefs []string
	for _, ref := range refs {
		counts[policy.NamespaceOf(ref)]++
		if pol.MatchRef(ref, defBr) {
			keptRefs = append(keptRefs, ref)
		} else {
			dropRefs = append(dropRefs, ref)
		}
	}

	diskBytes, err := gitops.DirBytes(repoDir)
	if err != nil {
		return nil, err
	}
	var keptBytes, reclaimBytes int64
	if len(dropRefs) == 0 {
		// Fast path: every ref in the repository is kept, so no need to walk millions of objects with rev-list!
		keptBytes = diskBytes
		reclaimBytes = 0
	} else {
		if len(keptRefs) > 0 {
			if kb, err := e.Git.DiskUsageForRefs(ctx, repoDir, keptRefs, nil); err == nil {
				keptBytes = kb
			} else {
				keptBytes = diskBytes
			}
		}
		if rb, err := e.Git.DiskUsageForRefs(ctx, repoDir, dropRefs, keptRefs); err == nil {
			reclaimBytes = rb
		}
	}
	otherBytes := diskBytes - keptBytes - reclaimBytes
	if otherBytes < 0 {
		otherBytes = 0
	}

	l := store.LedgerCache{
		Owner:            owner,
		Name:             name,
		DiskBytes:        diskBytes,
		KeptBytes:        keptBytes,
		ReclaimableBytes: reclaimBytes,
		OtherBytes:       otherBytes,
		PackCount:        e.Git.PackCount(repoDir),
		RefCounts:        counts,
		OutOfPolicyRefs:  len(dropRefs),
		PolicyHash:       ComputePolicyHash(*pol),
		ComputedAt:       time.Now().UTC(),
	}
	_ = e.Store.SaveLedger(l)
	return &l, nil
}

// BuildPlan computes a complete dry-run plan for applying targetPolicy to owner/name.
func (e *Engine) BuildPlan(ctx context.Context, owner, name string, target policy.Policy) (*Plan, error) {
	fjRepo, err := e.FJ.GetRepo(ctx, owner, name)
	if err != nil {
		return nil, fmt.Errorf("fetch repo %s/%s from Forgejo: %w", owner, name, err)
	}
	if !fjRepo.Mirror {
		return nil, fmt.Errorf("%s/%s is not a pull mirror; refusing", owner, name)
	}
	repoDir, err := e.Git.RepoPath(owner, name)
	if err != nil {
		return nil, err
	}
	if !e.Git.IsMirror(ctx, repoDir) {
		return nil, fmt.Errorf("%s/%s does not have remote.origin.mirror=true on disk; refusing", owner, name)
	}

	defBr := fjRepo.DefaultBranch
	if defBr == "" {
		defBr = e.Git.DefaultBranch(ctx, repoDir)
	}
	targetSpecs, err := target.CompileRefspecs(defBr)
	if err != nil {
		return nil, fmt.Errorf("compile refspecs: %w", err)
	}
	currentSpecs, _ := e.Git.FetchRefspecs(ctx, repoDir)
	currentPol, _ := e.Git.ReadPolicy(ctx, repoDir)

	refs, err := e.Git.ListRefs(ctx, repoDir)
	if err != nil {
		return nil, err
	}
	keepCounts := map[string]int{"branches": 0, "tags": 0, "pull": 0, "other": 0}
	delCounts := map[string]int{"branches": 0, "tags": 0, "pull": 0, "other": 0}
	var keptRefs, delRefs []string
	for _, ref := range refs {
		ns := policy.NamespaceOf(ref)
		if target.MatchRef(ref, defBr) {
			keptRefs = append(keptRefs, ref)
			keepCounts[ns]++
		} else {
			delRefs = append(delRefs, ref)
			delCounts[ns]++
		}
	}

	diskBytes, _ := gitops.DirBytes(repoDir)
	var keptBytes, reclaimBytes int64
	if len(delRefs) == 0 {
		keptBytes = diskBytes
		reclaimBytes = 0
	} else {
		if len(keptRefs) > 0 {
			if kb, err := e.Git.DiskUsageForRefs(ctx, repoDir, keptRefs, nil); err == nil {
				keptBytes = kb
			} else {
				keptBytes = diskBytes
			}
		}
		if rb, err := e.Git.DiskUsageForRefs(ctx, repoDir, delRefs, keptRefs); err == nil {
			reclaimBytes = rb
		}
	}
	otherBytes := diskBytes - keptBytes - reclaimBytes
	if otherBytes < 0 {
		otherBytes = 0
	}

	// Determine Forgejo metadata changes.
	var fjChanges []string
	if target.MirrorInterval != "" && !sameDuration(target.MirrorInterval, fjRepo.MirrorInterval) {
		fjChanges = append(fjChanges, fmt.Sprintf("mirror_interval: %s -> %s", fjRepo.MirrorInterval, target.MirrorInterval))
	}
	if target.HasReleases != fjRepo.HasReleases {
		fjChanges = append(fjChanges, fmt.Sprintf("has_releases: %v -> %v", fjRepo.HasReleases, target.HasReleases))
	}
	if target.HasWiki != fjRepo.HasWiki {
		fjChanges = append(fjChanges, fmt.Sprintf("has_wiki: %v -> %v", fjRepo.HasWiki, target.HasWiki))
	}
	if target.HasIssues != fjRepo.HasIssues {
		fjChanges = append(fjChanges, fmt.Sprintf("has_issues: %v -> %v", fjRepo.HasIssues, target.HasIssues))
	}
	if target.HasProjects != fjRepo.HasProjects {
		fjChanges = append(fjChanges, fmt.Sprintf("has_projects: %v -> %v", fjRepo.HasProjects, target.HasProjects))
	}
	if target.HasPackages != fjRepo.HasPackages {
		fjChanges = append(fjChanges, fmt.Sprintf("has_packages: %v -> %v", fjRepo.HasPackages, target.HasPackages))
	}
	if target.HasActions != fjRepo.HasActions {
		fjChanges = append(fjChanges, fmt.Sprintf("has_actions: %v -> %v", fjRepo.HasActions, target.HasActions))
	}

	wikiDir, _ := e.Git.WikiPath(owner, name)
	_, wikiStatErr := os.Stat(wikiDir)
	removeWiki := !target.Wiki && wikiStatErr == nil

	// Classify recoverability of deleted refs (PR refs are always recoverable on GitHub/GitLab).
	recov := RecovRecoverable
	var irrecov []string
	var warnings []string

	nonPRDeleted := []string{}
	for _, ref := range delRefs {
		if policy.NamespaceOf(ref) != "pull" {
			nonPRDeleted = append(nonPRDeleted, ref)
		}
	}
	if len(nonPRDeleted) > 0 || removeWiki {
		remoteURL := fjRepo.OriginalURL
		if remoteURL == "" {
			remoteURL, _ = e.Git.RemoteURL(ctx, repoDir)
		}
		upRefs, _, err := e.queryUpstreamRefs(ctx, remoteURL)
		if err != nil {
			recov = RecovUnknown
			irrecov = append(irrecov, nonPRDeleted...)
			warnings = append(warnings, fmt.Sprintf("could not inspect upstream refs (%v); treating non-PR deletions as irrecoverable", err))
		} else {
			for _, ref := range nonPRDeleted {
				if _, ok := upRefs[ref]; !ok {
					irrecov = append(irrecov, ref)
				}
			}
			if len(irrecov) > 0 {
				recov = RecovIrrecoverable
			}
		}
	}

	direction := "neutral"
	if len(delRefs) > 0 || removeWiki {
		direction = "shrink"
	} else if currentPol == nil {
		direction = "adopt"
	} else if !policy.RefspecsEquivalent(currentSpecs, targetSpecs) {
		direction = "expand"
	}

	// If expanding, check disk headroom and optionally count upstream refs that will be fetched.
	if direction == "expand" {
		if _, _, freePct, err := gitops.DiskUsage(e.Cfg.Forgejo.RepoRoot); err == nil {
			minPct, _ := e.Cfg.MinFreeDiskPercent()
			if freePct < minPct {
				warnings = append(warnings, fmt.Sprintf("free disk %d%% is below minimum %d%%; expansion blocked", freePct, minPct))
			}
		}
	}

	requireTypeName := recov == RecovIrrecoverable || recov == RecovUnknown || removeWiki
	plan := &Plan{
		Owner:             owner,
		Name:              name,
		FullName:          owner + "/" + name,
		Direction:         direction,
		DefaultBranch:     defBr,
		CurrentPolicy:     currentPol,
		TargetPolicy:      target,
		CurrentRefspecs:   currentSpecs,
		TargetRefspecs:    targetSpecs,
		DeleteRefs:        delRefs,
		DeleteCounts:      delCounts,
		KeepCounts:        keepCounts,
		Recoverability:    recov,
		IrrecoverableRefs: irrecov,
		RequireTypeName:   requireTypeName,
		RemoveWikiDir:     removeWiki,
		DiskBytes:         diskBytes,
		KeptBytes:         keptBytes,
		ReclaimableBytes:  reclaimBytes,
		OtherBytes:        otherBytes,
		ForgejoChanges:    fjChanges,
		Warnings:          warnings,
	}
	plan.PlanHash = hashPlan(plan)
	return plan, nil
}

func (e *Engine) queryUpstreamRefs(ctx context.Context, rawURL string) (map[string]string, string, error) {
	u, err := netguard.ValidateURL(rawURL, e.Cfg.Maintenance.AllowPrivateSources)
	if err != nil {
		return nil, "", err
	}
	if err := netguard.ValidateHost(ctx, u.Hostname(), e.Cfg.Maintenance.AllowPrivateSources); err != nil {
		return nil, "", err
	}
	return e.Git.RemoteLSRefs(ctx, netguard.SanitizeURL(u.String()))
}

func hashPlan(p *Plan) string {
	b, _ := json.Marshal(struct {
		FullName       string
		TargetRefspecs []string
		DeleteRefs     []string
		RemoveWiki     bool
		Changes        []string
	}{p.FullName, p.TargetRefspecs, p.DeleteRefs, p.RemoveWikiDir, p.ForgejoChanges})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

func sameDuration(a, b string) bool {
	if a == b {
		return true
	}
	da, errA := time.ParseDuration(a)
	db, errB := time.ParseDuration(b)
	return errA == nil && errB == nil && da == db
}

// ApplyPlan executes a validated Plan with per-repo quiesce (never stops Forgejo),
// durable crash-recovery state, bounded cruft-pack gc, mirror-sync verification, and audit logging.
func (e *Engine) ApplyPlan(ctx context.Context, plan *Plan, actor string, job *store.Job, logf func(string)) error {
	if logf == nil {
		logf = func(string) {}
	}
	// Only pass Forgejo Sudo header when actor is an actual allowed Forgejo username, never for synthetic
	// identifiers like "cli-adopt" or "refwarden-auto" (Forgejo returns 404 when Sudo names a non-existent user).
	sudoUser := e.sudoUserFor(actor)
	e.mu.Lock()
	if e.paused {
		e.mu.Unlock()
		return errors.New("refwarden is paused for backup; try again after resume")
	}
	e.activeOp = true
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		e.activeOp = false
		e.mu.Unlock()
	}()

	// Enforce disk floor on expansion.
	if plan.Direction == "expand" {
		if _, _, freePct, err := gitops.DiskUsage(e.Cfg.Forgejo.RepoRoot); err == nil {
			minPct, _ := e.Cfg.MinFreeDiskPercent()
			if freePct < minPct {
				return fmt.Errorf("refusing expansion: disk free %d%% < min_free_disk %d%%", freePct, minPct)
			}
		}
	}

	repoDir, err := e.Git.RepoPath(plan.Owner, plan.Name)
	if err != nil {
		return err
	}
	fjRepo, err := e.FJ.GetRepo(ctx, plan.Owner, plan.Name)
	if err != nil {
		return fmt.Errorf("reload repo before apply: %w", err)
	}
	savedInterval := fjRepo.MirrorInterval
	if savedInterval == "" {
		savedInterval = "0s"
	}
	finalInterval := savedInterval
	if plan.TargetPolicy.MirrorInterval != "" {
		finalInterval = plan.TargetPolicy.MirrorInterval
	}

	needsQuiesce := len(plan.DeleteRefs) > 0 || plan.RemoveWikiDir
	if job != nil {
		job.PlanHash = plan.PlanHash
		job.BytesBefore = plan.DiskBytes
		job.StartedAt = time.Now().UTC()
	}

	quiesced := false
	restoreInterval := func() {
		if !quiesced {
			return
		}
		if job != nil {
			job.State = store.JobRestoring
			_ = e.Store.SaveJob(job)
		}
		rctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		restoreVal := finalInterval
		if _, err := e.FJ.EditRepo(rctx, plan.Owner, plan.Name, forgejo.EditRepoRequest{
			MirrorInterval: forgejo.StrPtr(restoreVal),
		}, sudoUser); err != nil {
			// Fallback to savedInterval if target interval was rejected.
			_, _ = e.FJ.EditRepo(rctx, plan.Owner, plan.Name, forgejo.EditRepoRequest{
				MirrorInterval: forgejo.StrPtr(savedInterval),
			}, sudoUser)
		}
		if job != nil {
			job.QuiescedRepo = ""
			_ = e.Store.SaveJob(job)
		}
		quiesced = false
	}
	defer restoreInterval()

	// Step 1: Quiesce only this repository (never stops Forgejo).
	if needsQuiesce {
		if job != nil {
			job.State = store.JobQuiescing
			job.SavedMirrorInterval = savedInterval
			job.QuiescedRepo = plan.FullName
			_ = e.Store.SaveJob(job)
		}
		logf(fmt.Sprintf("quiescing %s (saving interval %s -> 0s)", plan.FullName, savedInterval))
		if _, err := e.FJ.EditRepo(ctx, plan.Owner, plan.Name, forgejo.EditRepoRequest{
			MirrorInterval: forgejo.StrPtr("0s"),
		}, sudoUser); err != nil {
			return fmt.Errorf("quiesce mirror interval: %w", err)
		}
		quiesced = true

		logf("waiting for any active git process on repo to finish...")
		if err := gitops.WaitForNoRepoGitProcess(ctx, repoDir, 330*time.Second); err != nil {
			return fmt.Errorf("wait for quiet repo: %w", err)
		}
	}

	// Step 2: Apply refspecs, delete out-of-policy refs, write [refwarden] section.
	if job != nil {
		job.State = store.JobApplying
		_ = e.Store.SaveJob(job)
	}
	logf(fmt.Sprintf("writing %d fetch refspec(s)", len(plan.TargetRefspecs)))
	if err := e.Git.WriteFetchRefspecs(ctx, repoDir, plan.TargetRefspecs); err != nil {
		return fmt.Errorf("write fetch refspecs: %w", err)
	}
	if len(plan.DeleteRefs) > 0 {
		logf(fmt.Sprintf("deleting %d out-of-policy ref(s)", len(plan.DeleteRefs)))
		if err := e.Git.DeleteRefs(ctx, repoDir, plan.DeleteRefs); err != nil {
			return fmt.Errorf("delete refs: %w", err)
		}
	}
	if plan.RemoveWikiDir {
		wikiDir, _ := e.Git.WikiPath(plan.Owner, plan.Name)
		logf("removing local wiki mirror directory " + filepath.Base(wikiDir))
		if err := os.RemoveAll(wikiDir); err != nil {
			return fmt.Errorf("remove wiki dir: %w", err)
		}
	}

	pol := plan.TargetPolicy.Clone()
	pol.Schema = policy.SchemaVersion
	pol.Managed = true
	pol.AppliedAt = time.Now().UTC().Format(time.RFC3339)
	pol.AppliedBy = actor
	if pol.Upstream == "" && fjRepo.OriginalURL != "" {
		if parsed, err := sources.ParseInput(fjRepo.OriginalURL, true); err == nil {
			pol.Upstream = parsed.Canonical
		}
	}
	if err := e.Git.WritePolicy(ctx, repoDir, pol); err != nil {
		return fmt.Errorf("write [refwarden] config: %w", err)
	}

	// Step 3: Bounded cruft-pack GC to reclaim disk space safely while Forgejo runs.
	if len(plan.DeleteRefs) > 0 || e.Git.PackCount(repoDir) > e.Cfg.Maintenance.RepackWhenPacksOver {
		if job != nil {
			job.State = store.JobRepacking
			_ = e.Store.SaveJob(job)
		}
		grace := normalizeGitExpire(e.Cfg.Maintenance.ReclaimGrace)
		logf(fmt.Sprintf("running bounded cruft-pack gc (prune=%s, pack.threads=1, windowMemory=256m)", grace))
	if err := e.Git.GC(ctx, repoDir, grace); err != nil {
			return fmt.Errorf("gc %s: %w", plan.FullName, err)
		}
	}

	// Step 4: Apply Forgejo settings (units, enable_prune, and restore interval).
	if job != nil {
		job.State = store.JobVerifying
		_ = e.Store.SaveJob(job)
	}
	editReq := forgejo.EditRepoRequest{
		MirrorInterval:  forgejo.StrPtr(finalInterval),
		EnablePrune:     forgejo.BoolPtr(pol.EnablePrune),
		HasReleases:     forgejo.BoolPtr(pol.HasReleases),
		HasWiki:         forgejo.BoolPtr(pol.HasWiki),
		HasIssues:       forgejo.BoolPtr(pol.HasIssues),
		HasPullRequests: forgejo.BoolPtr(pol.HasPullRequests),
		HasProjects:     forgejo.BoolPtr(pol.HasProjects),
		HasPackages:     forgejo.BoolPtr(pol.HasPackages),
		HasActions:      forgejo.BoolPtr(pol.HasActions),
	}
	if _, err := e.FJ.EditRepo(ctx, plan.Owner, plan.Name, editReq, sudoUser); err != nil {
		return fmt.Errorf("update Forgejo repo settings: %w", err)
	}
	quiesced = false
	if job != nil {
		job.QuiescedRepo = ""
		_ = e.Store.SaveJob(job)
	}

	// Step 5: Trigger a real Forgejo mirror-sync so DB branches/tags/size refresh, then verify.
	logf("triggering Forgejo mirror-sync to verify refspecs and refresh DB metadata")
	if err := e.FJ.MirrorSync(ctx, plan.Owner, plan.Name, sudoUser); err != nil {
		logf(fmt.Sprintf("warning: mirror-sync returned error (may still be queued or upstream unreachable): %v", err))
	}

	// Refresh cached ledger.
	ledger, err := e.ComputeLedger(ctx, plan.Owner, plan.Name, &pol)
	bytesAfter := plan.DiskBytes
	if err == nil && ledger != nil {
		bytesAfter = ledger.DiskBytes
		if ledger.OutOfPolicyRefs > 0 {
			logf(fmt.Sprintf("warning: %d out-of-policy refs still present after sync", ledger.OutOfPolicyRefs))
		}
	}
	if job != nil {
		job.BytesAfter = bytesAfter
	}

	saved := plan.DiskBytes - bytesAfter
	logf(fmt.Sprintf("complete: %s -> %s (reclaimed %s)", HumanBytes(plan.DiskBytes), HumanBytes(bytesAfter), HumanBytes(max64(0, saved))))
	_ = e.Store.AppendAudit(store.AuditEntry{
		Actor:    actor,
		Action:   "apply_policy",
		Target:   plan.FullName,
		PlanHash: plan.PlanHash,
		Outcome:  "ok",
		Detail:   fmt.Sprintf("preset=%s deleted=%d before=%d after=%d", pol.Preset, len(plan.DeleteRefs), plan.DiskBytes, bytesAfter),
	})
	return nil
}

// CreateMirror creates a brand-new lean pull mirror via intent + refwarden-git shim + Forgejo migrate API.
type CreateMirrorRequest struct {
	Source      string        `json:"source"`
	TargetOrg   string        `json:"target_org"`
	RepoName    string        `json:"repo_name"`
	Private     bool          `json:"private"`
	Description string        `json:"description"`
	Policy      policy.Policy `json:"policy"`
	Credential  string        `json:"credential"` // optional explicit credential name
	Subscription string       `json:"subscription,omitempty"`
}

func (e *Engine) CreateMirror(ctx context.Context, req CreateMirrorRequest, actor string, logf func(string)) (*forgejo.Repository, error) {
	if logf == nil {
		logf = func(string) {}
	}
	if _, _, freePct, err := gitops.DiskUsage(e.Cfg.Forgejo.RepoRoot); err == nil {
		minPct, _ := e.Cfg.MinFreeDiskPercent()
		if freePct < minPct {
			return nil, fmt.Errorf("refusing create: disk free %d%% < min_free_disk %d%%", freePct, minPct)
		}
	}

	parsed, err := sources.ParseInput(req.Source, e.Cfg.Maintenance.AllowPrivateSources)
	if err != nil {
		return nil, err
	}
	if parsed.Kind == sources.KindGitHubOrg || parsed.Kind == sources.KindGitHubUser {
		return nil, errors.New("source is an organization/user, not a single repository")
	}

	repoName := strings.TrimSpace(req.RepoName)
	if repoName == "" {
		repoName = parsed.Repo
	}
	if repoName == "" {
		return nil, errors.New("repo_name is required")
	}
	targetOrg := strings.TrimSpace(req.TargetOrg)
	if targetOrg == "" {
		return nil, errors.New("target_org is required")
	}

	var (
		cloneAddr     = parsed.CloneURL
		service       = "git"
		authToken     = ""
		defaultBranch = ""
		desc          = strings.TrimSpace(req.Description)
		homepage      = ""
		upstreamID    = ""
		isUpstreamPriv bool
	)

	if parsed.Kind == sources.KindGitHubRepo {
		var ghTok string
		if req.Credential != "" {
			ghTok, _ = e.Cfg.Credential(req.Credential)
		} else {
			_, ghTok, _ = e.Cfg.GitHubCredentialForOwner(parsed.Owner)
		}
		if ghRepo, code, err := e.GH.GetRepo(ctx, ghTok, parsed.Owner, parsed.Repo); err == nil && ghRepo != nil {
			cloneAddr = ghRepo.CloneURL
			defaultBranch = ghRepo.DefaultBranch
			if desc == "" {
				desc = ghRepo.Description
			}
			homepage = ghRepo.Homepage
			upstreamID = fmt.Sprintf("github:%d", ghRepo.ID)
			isUpstreamPriv = ghRepo.Private
			if isUpstreamPriv {
				service = "github"
				authToken = ghTok
			}
		} else if code == 404 {
			return nil, fmt.Errorf("GitHub repository %s/%s not found (or private without configured token)", parsed.Owner, parsed.Repo)
		}
	}

	// Discover default branch via ls-remote if policy needs it and GitHub API didn't supply it.
	if defaultBranch == "" && (req.Policy.Branches == policy.BranchDefault || req.Policy.Branches == policy.BranchPattern) {
		if _, headBr, err := e.queryUpstreamRefs(ctx, cloneAddr); err == nil && headBr != "" {
			defaultBranch = headBr
		}
	}

	refspecs, err := req.Policy.CompileRefspecs(defaultBranch)
	if err != nil {
		return nil, fmt.Errorf("compile policy refspecs: %w", err)
	}

	// Write intent BEFORE calling Forgejo migrate so refwarden-git does a lean initial clone.
	pol := req.Policy.Clone()
	pol.Schema = policy.SchemaVersion
	pol.Managed = true
	pol.Upstream = parsed.Canonical
	pol.UpstreamID = upstreamID
	pol.Subscription = req.Subscription
	pol.AppliedAt = time.Now().UTC().Format(time.RFC3339)
	pol.AppliedBy = actor

	if err := e.Store.WriteIntent(store.Intent{
		Owner:         targetOrg,
		Name:          repoName,
		Refspecs:      refspecs,
		DefaultBranch: defaultBranch,
		Policy:        pol,
	}); err != nil {
		return nil, fmt.Errorf("write lean-clone intent: %w", err)
	}
	defer func() { _ = e.Store.DeleteIntent(targetOrg, repoName) }()

	sudoUser := e.sudoUserFor(actor)
	// Ensure target owner exists (accepts an existing personal user or org; creates a new private org if absent).
	if err := e.FJ.EnsureOwner(ctx, targetOrg, "Mirror organization managed by Refwarden", sudoUser); err != nil {
		return nil, fmt.Errorf("ensure target owner %s: %w", targetOrg, err)
	}

	if len(desc) > 255 {
		desc = desc[:255]
	}
	migReq := forgejo.MigrateRequest{
		CloneAddr:      cloneAddr,
		RepoOwner:      targetOrg,
		RepoName:       repoName,
		Service:        service,
		AuthToken:      authToken,
		Mirror:         true,
		MirrorInterval: pol.MirrorInterval,
		Private:        req.Private,
		Description:    desc,
		Wiki:           pol.Wiki,
		LFS:            pol.LFS,
	}
	logf(fmt.Sprintf("migrating %s -> %s/%s (service=%s, preset=%s)", parsed.Canonical, targetOrg, repoName, service, pol.Preset))
	created, err := e.FJ.MigrateRepo(ctx, migReq, sudoUser)
	if err != nil {
		return nil, err
	}

	// Persist [refwarden] section and ensure refspecs & units match policy even if shim wasn't active.
	repoDir, err := e.Git.RepoPath(targetOrg, repoName)
	if err == nil {
		if err := e.Git.WriteFetchRefspecs(ctx, repoDir, refspecs); err != nil {
			logf(fmt.Sprintf("warn: write refspecs post-migrate: %v", err))
		}
		if err := e.Git.WritePolicy(ctx, repoDir, pol); err != nil {
			logf(fmt.Sprintf("warn: write [refwarden] post-migrate: %v", err))
		}
		// If shim wasn't enabled yet, clean any PR refs immediately while repo is brand new.
		if refs, err := e.Git.ListRefs(ctx, repoDir); err == nil {
			var drop []string
			for _, ref := range refs {
				if !pol.MatchRef(ref, defaultBranch) {
					drop = append(drop, ref)
				}
			}
			if len(drop) > 0 {
				logf(fmt.Sprintf("shim not active: stripping %d out-of-policy refs post-clone", len(drop)))
				_ = e.Git.DeleteRefs(ctx, repoDir, drop)
				_ = e.Git.GC(ctx, repoDir, "now")
			}
		}
	}

	// Apply units, enable_prune, description, website via PATCH.
	edit := forgejo.EditRepoRequest{
		EnablePrune:     forgejo.BoolPtr(pol.EnablePrune),
		HasReleases:     forgejo.BoolPtr(pol.HasReleases),
		HasWiki:         forgejo.BoolPtr(pol.HasWiki),
		HasIssues:       forgejo.BoolPtr(pol.HasIssues),
		HasPullRequests: forgejo.BoolPtr(pol.HasPullRequests),
		HasProjects:     forgejo.BoolPtr(pol.HasProjects),
		HasPackages:     forgejo.BoolPtr(pol.HasPackages),
		HasActions:      forgejo.BoolPtr(pol.HasActions),
	}
	if desc != "" {
		edit.Description = forgejo.StrPtr(desc)
	}
	if homepage != "" {
		edit.Website = forgejo.StrPtr(homepage)
	}
	if _, err := e.FJ.EditRepo(ctx, targetOrg, repoName, edit, sudoUser); err != nil {
		logf(fmt.Sprintf("warn: PATCH repo units: %v", err))
	}

	_, _ = e.ComputeLedger(ctx, targetOrg, repoName, &pol)
	_ = e.Store.AppendAudit(store.AuditEntry{
		Actor:   actor,
		Action:  "create_mirror",
		Target:  targetOrg + "/" + repoName,
		Outcome: "ok",
		Detail:  fmt.Sprintf("source=%s preset=%s", parsed.Canonical, pol.Preset),
	})
	return created, nil
}

// PreviewSubscriptionItem represents one upstream repo in a subscription preview.
type PreviewSubscriptionItem struct {
	RepoName     string `json:"repo_name"`
	TargetName   string `json:"target_name"`
	Action       string `json:"action"` // "create", "exists", "skip_empty", "skip_fork", "skip_archived", "skip_visibility", "skip_filter", "conflict"
	Private      bool   `json:"private"`
	SizeKB       int64  `json:"size_kb"`
	DefaultBr    string `json:"default_branch"`
	UpstreamID   string `json:"upstream_id"`
	Description  string `json:"description"`
	Reason       string `json:"reason,omitempty"`
}

// PreviewSubscription enumerates upstream repos and classifies what importing sub would do.
func (e *Engine) PreviewSubscription(ctx context.Context, sub store.Subscription) ([]PreviewSubscriptionItem, error) {
	_, ghTok, _ := e.Cfg.GitHubCredentialForOwner(sub.SourceOwner)
	ghRepos, _, err := e.GH.ListOwnerRepos(ctx, ghTok, sub.SourceOwner)
	if err != nil {
		return nil, fmt.Errorf("list GitHub repos for %s: %w", sub.SourceOwner, err)
	}
	fjRepos, err := e.FJ.ListOwnerRepos(ctx, sub.TargetOrg)
	if err != nil {
		return nil, fmt.Errorf("list Forgejo owner %s repos: %w", sub.TargetOrg, err)
	}
	existingByName := make(map[string]forgejo.Repository, len(fjRepos))
	existingByUpstreamID := make(map[string]string)
	for _, r := range fjRepos {
		existingByName[strings.ToLower(r.Name)] = r
		if repoDir, err := e.Git.RepoPath(sub.TargetOrg, r.Name); err == nil {
			if pol, err := e.Git.ReadPolicy(ctx, repoDir); err == nil && pol != nil && pol.UpstreamID != "" {
				existingByUpstreamID[pol.UpstreamID] = r.Name
			}
		}
	}

	var items []PreviewSubscriptionItem
	for _, r := range ghRepos {
		upID := fmt.Sprintf("github:%d", r.ID)
		item := PreviewSubscriptionItem{
			RepoName:    r.Name,
			TargetName:  r.Name,
			Private:     r.Private,
			SizeKB:      r.SizeKB,
			DefaultBr:   r.DefaultBranch,
			UpstreamID:  upID,
			Description: r.Description,
		}
		if prevName, ok := existingByUpstreamID[upID]; ok {
			item.TargetName = prevName
			item.Action = "exists"
			item.Reason = "matched by upstream ID"
			items = append(items, item)
			continue
		}
		if !sub.IncludeForks && r.Fork {
			item.Action = "skip_fork"
			items = append(items, item)
			continue
		}
		if !sub.IncludeArchived && r.Archived {
			item.Action = "skip_archived"
			items = append(items, item)
			continue
		}
		if sub.Visibility == "public" && r.Private {
			item.Action = "skip_visibility"
			items = append(items, item)
			continue
		}
		if sub.Visibility == "private" && !r.Private {
			item.Action = "skip_visibility"
			items = append(items, item)
			continue
		}
		if len(sub.NameInclude) > 0 {
			matched := false
			for _, pat := range sub.NameInclude {
				if policy.MatchRepoName(r.Name, pat) {
					matched = true
					break
				}
			}
			if !matched {
				item.Action = "skip_filter"
				items = append(items, item)
				continue
			}
		}
		excluded := false
		for _, pat := range sub.NameExclude {
			if policy.MatchRepoName(r.Name, pat) {
				excluded = true
				break
			}
		}
		if excluded {
			item.Action = "skip_filter"
			items = append(items, item)
			continue
		}

		if ex, ok := existingByName[strings.ToLower(r.Name)]; ok {
			// Check whether existing repo is already a mirror of this same upstream.
			sameSrc := strings.Contains(strings.ToLower(ex.OriginalURL), strings.ToLower(r.FullName))
			if ex.Mirror && sameSrc {
				item.Action = "exists"
				items = append(items, item)
				continue
			}
			if sub.OnNameConflict == "prefix" {
				item.TargetName = sub.SourceOwner + "-" + r.Name
				if _, ok2 := existingByName[strings.ToLower(item.TargetName)]; ok2 {
					item.Action = "exists"
					items = append(items, item)
					continue
				}
			} else {
				item.Action = "conflict"
				item.Reason = "name already exists in target org"
				items = append(items, item)
				continue
			}
		}

		if r.SizeKB == 0 && !e.GH.RepoHasCommits(ctx, ghTok, sub.SourceOwner, r.Name) {
			item.Action = "skip_empty"
			items = append(items, item)
			continue
		}
		item.Action = "create"
		items = append(items, item)
	}
	slices.SortFunc(items, func(a, b PreviewSubscriptionItem) int {
		return strings.Compare(strings.ToLower(a.RepoName), strings.ToLower(b.RepoName))
	})
	return items, nil
}

// RunSubscription executes a subscription: creates missing mirrors, adopts unmanaged mirrors from the org,
// and marks/archives repos whose upstream disappeared (never deletes).
func (e *Engine) RunSubscription(ctx context.Context, sub store.Subscription, actor string, logf func(string)) (string, error) {
	if logf == nil {
		logf = func(string) {}
	}
	if err := e.FJ.EnsureOwner(ctx, sub.TargetOrg, fmt.Sprintf("Pull mirror of GitHub %s (managed by Refwarden)", sub.SourceOwner), e.sudoUserFor(actor)); err != nil {
		return "", fmt.Errorf("ensure owner %s: %w", sub.TargetOrg, err)
	}
	items, err := e.PreviewSubscription(ctx, sub)
	if err != nil {
		return "", err
	}

	pol := e.ResolvePolicy(sub.Preset, sub.CustomPolicy)
	var created, existed, skipped, failed int
	for _, it := range items {
		switch it.Action {
		case "create":
			_, err := e.CreateMirror(ctx, CreateMirrorRequest{
				Source:       fmt.Sprintf("github:%s/%s", sub.SourceOwner, it.RepoName),
				TargetOrg:    sub.TargetOrg,
				RepoName:     it.TargetName,
				Private:      sub.PrivateMirror || it.Private,
				Description:  it.Description,
				Policy:       pol,
				Subscription: sub.ID,
			}, actor, logf)
			if err != nil {
				failed++
				logf(fmt.Sprintf("FAILED %s/%s: %v", sub.TargetOrg, it.TargetName, err))
			} else {
				created++
				logf(fmt.Sprintf("created %s/%s", sub.TargetOrg, it.TargetName))
			}
		case "exists":
			existed++
		default:
			skipped++
		}
	}

	summary := fmt.Sprintf("created=%d existed=%d skipped=%d failed=%d", created, existed, skipped, failed)
	sub.LastRunAt = time.Now().UTC()
	sub.LastSummary = summary
	if failed > 0 {
		sub.LastError = fmt.Sprintf("%d repo(s) failed", failed)
	} else {
		sub.LastError = ""
	}
	_ = e.Store.SaveSubscription(sub)
	if failed > 0 {
		e.Notify(ctx, fmt.Sprintf("Refwarden subscription %s finished with errors: %s", sub.ID, summary))
		return summary, fmt.Errorf("%d repo(s) failed", failed)
	}
	return summary, nil
}

// ResolvePolicy resolves a preset ID (builtin or custom) or explicit custom policy.
func (e *Engine) ResolvePolicy(presetID string, custom *policy.Policy) policy.Policy {
	if custom != nil {
		return custom.Clone()
	}
	if p, ok := policy.PresetByID(presetID); ok {
		return p.Policy
	}
	if customs, err := e.Store.ListCustomPresets(); err == nil {
		for _, p := range customs {
			if p.ID == presetID {
				return p.Policy.Clone()
			}
		}
	}
	p, _ := policy.PresetByID(e.Cfg.Defaults.Preset)
	if p.ID == "" {
		p, _ = policy.PresetByID("code-lean")
	}
	return p.Policy
}

// RecoverInterruptedJobs restores mirror intervals for any job that was interrupted mid-quiesce.
func (e *Engine) RecoverInterruptedJobs(ctx context.Context) int {
	jobs, err := e.Store.ListJobs(200)
	if err != nil {
		return 0
	}
	recovered := 0
	for _, j := range jobs {
		if j.State == store.JobDone || j.State == store.JobFailed || j.State == store.JobInterrupted {
			continue
		}
		if j.QuiescedRepo != "" && j.SavedMirrorInterval != "" {
			owner, name, ok := strings.Cut(j.QuiescedRepo, "/")
			if ok {
				_, _ = e.FJ.EditRepo(ctx, owner, name, forgejo.EditRepoRequest{
					MirrorInterval: forgejo.StrPtr(j.SavedMirrorInterval),
				}, "")
			}
			j.QuiescedRepo = ""
		}
		j.State = store.JobInterrupted
		j.FinishedAt = time.Now().UTC()
		j.Summary = "interrupted by restart; mirror interval restored"
		_ = e.Store.SaveJob(j)
		recovered++
	}
	return recovered
}

// Pause blocks new heavy operations and waits for any in-flight operation to finish.
func (e *Engine) Pause(ctx context.Context) error {
	e.mu.Lock()
	e.paused = true
	e.mu.Unlock()
	for {
		e.mu.Lock()
		busy := e.activeOp
		e.mu.Unlock()
		if !busy {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (e *Engine) Resume() {
	e.mu.Lock()
	e.paused = false
	e.mu.Unlock()
}

func (e *Engine) IsPaused() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.paused
}

// Notify sends a plain-text alert to notify.url when configured.
func (e *Engine) Notify(ctx context.Context, msg string) {
	if strings.TrimSpace(e.Cfg.Notify.URL) == "" {
		return
	}
	if _, err := netguard.ValidateURL(e.Cfg.Notify.URL, e.Cfg.Maintenance.AllowPrivateSources); err != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.Cfg.Notify.URL, strings.NewReader(msg))
	if err != nil {
		return
	}
	req.Header.Set("Title", "Refwarden")
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	resp, err := e.notify.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

func normalizeGitExpire(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "1.hour.ago"
	}
	if s == "now" || strings.Contains(s, ".ago") {
		return s
	}
	if d, err := time.ParseDuration(s); err == nil {
		mins := int(d.Minutes())
		if mins <= 0 {
			return "now"
		}
		return fmt.Sprintf("%d.minutes.ago", mins)
	}
	return "1.hour.ago"
}

func (e *Engine) sudoUserFor(actor string) string {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return ""
	}
	for _, u := range e.Cfg.Auth.AllowedUsers {
		if strings.EqualFold(strings.TrimSpace(u), actor) {
			return strings.TrimSpace(u)
		}
	}
	return ""
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// HumanBytes formats bytes in human-readable units.
func HumanBytes(b int64) string {
	if b < 0 {
		return "-" + HumanBytes(-b)
	}
	const (
		KB = 1000
		MB = 1000 * KB
		GB = 1000 * MB
	)
	switch {
	case b >= GB:
		return fmt.Sprintf("%.2f GB", float64(b)/float64(GB))
	case b >= MB:
		return fmt.Sprintf("%.1f MB", float64(b)/float64(MB))
	case b >= KB:
		return fmt.Sprintf("%.1f KB", float64(b)/float64(KB))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
