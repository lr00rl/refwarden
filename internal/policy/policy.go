package policy

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
)

const SchemaVersion = 1

// BranchMode selects which branch refs a mirror keeps.
type BranchMode string

const (
	BranchAll     BranchMode = "all"
	BranchDefault BranchMode = "default"
	BranchPattern BranchMode = "pattern"
)

// TagMode selects which tag refs a mirror keeps.
type TagMode string

const (
	TagAll     TagMode = "all"
	TagNone    TagMode = "none"
	TagExclude TagMode = "exclude"
)

// RefToggle is "exclude" or "include".
type RefToggle string

const (
	RefExclude RefToggle = "exclude"
	RefInclude RefToggle = "include"
)

// UpstreamDeleteAction decides what Refwarden does if the upstream repository disappears.
type UpstreamDeleteAction string

const (
	UpstreamDeleteMark    UpstreamDeleteAction = "mark"
	UpstreamDeleteArchive UpstreamDeleteAction = "archive"
)

// Policy captures the complete mirror policy for one repository.
type Policy struct {
	Schema           int                  `json:"schema" toml:"schema"`
	Managed          bool                 `json:"managed" toml:"managed"`
	Preset           string               `json:"preset" toml:"preset"`
	BasePreset       string               `json:"base_preset,omitempty" toml:"base_preset,omitempty"`
	Branches         BranchMode           `json:"branches" toml:"branches"`
	BranchesInclude  []string             `json:"branches_include,omitempty" toml:"branches_include,omitempty"`
	BranchesExclude  []string             `json:"branches_exclude,omitempty" toml:"branches_exclude,omitempty"`
	Tags             TagMode              `json:"tags" toml:"tags"`
	TagsExclude      []string             `json:"tags_exclude,omitempty" toml:"tags_exclude,omitempty"`
	PullRefs         RefToggle            `json:"pull_refs" toml:"pull_refs"`
	OtherRefs        RefToggle            `json:"other_refs" toml:"other_refs"`
	EnablePrune      bool                 `json:"enable_prune" toml:"enable_prune"`
	Wiki             bool                 `json:"wiki" toml:"wiki"`
	LFS              bool                 `json:"lfs" toml:"lfs"`
	MirrorInterval   string               `json:"mirror_interval" toml:"mirror_interval"`
	HasReleases      bool                 `json:"has_releases" toml:"has_releases"`
	HasWiki          bool                 `json:"has_wiki" toml:"has_wiki"`
	HasIssues        bool                 `json:"has_issues" toml:"has_issues"`
	HasPullRequests  bool                 `json:"has_pull_requests" toml:"has_pull_requests"`
	HasProjects      bool                 `json:"has_projects" toml:"has_projects"`
	HasPackages      bool                 `json:"has_packages" toml:"has_packages"`
	HasActions       bool                 `json:"has_actions" toml:"has_actions"`
	OnUpstreamDelete UpstreamDeleteAction `json:"on_upstream_delete" toml:"on_upstream_delete"`
	TrackDefaultBr   bool                 `json:"track_default_branch" toml:"track_default_branch"`

	// Metadata persisted in repo git config [refwarden].
	Upstream     string `json:"upstream,omitempty" toml:"upstream,omitempty"`
	UpstreamID   string `json:"upstream_id,omitempty" toml:"upstream_id,omitempty"`
	Subscription string `json:"subscription,omitempty" toml:"subscription,omitempty"`
	AppliedAt    string `json:"applied_at,omitempty" toml:"applied_at,omitempty"`
	AppliedBy    string `json:"applied_by,omitempty" toml:"applied_by,omitempty"`
}

// PresetInfo describes a built-in or custom preset with bilingual labels for UI rendering.
type PresetInfo struct {
	ID         string `json:"id"`
	NameZH     string `json:"name_zh"`
	NameEN     string `json:"name_en"`
	SummaryZH  string `json:"summary_zh"`
	SummaryEN  string `json:"summary_en"`
	BestForZH  string `json:"best_for_zh"`
	BestForEN  string `json:"best_for_en"`
	IsDefault  bool   `json:"is_default"`
	Policy     Policy `json:"policy"`
}

// BuiltinPresets returns the five built-in presets in display order.
func BuiltinPresets() []PresetInfo {
	return []PresetInfo{
		{
			ID:        "code-lean",
			NameZH:    "代码备份·精简",
			NameEN:    "Code backup, lean",
			SummaryZH: "所有分支和标签，不要 PR 历史和机器人分支",
			SummaryEN: "All branches and tags; drops PR history and bot branches",
			BestForZH: "第三方开源项目的代码备份（backup-repos 绝大多数仓库）",
			BestForEN: "Third-party open-source code mirrors",
			IsDefault: true,
			Policy: Policy{
				Schema:           SchemaVersion,
				Managed:          true,
				Preset:           "code-lean",
				Branches:         BranchAll,
				BranchesExclude:  []string{"dependabot/*", "renovate/*", "gh-readonly-queue/*"},
				Tags:             TagAll,
				PullRefs:         RefExclude,
				OtherRefs:        RefExclude,
				EnablePrune:      true,
				Wiki:             false,
				LFS:              false,
				MirrorInterval:   "8h",
				HasReleases:      true,
				HasWiki:          false,
				OnUpstreamDelete: UpstreamDeleteMark,
			},
		},
		{
			ID:        "mainline-releases",
			NameZH:    "主干加发布",
			NameEN:    "Mainline and releases",
			SummaryZH: "只要默认分支和全部标签，去掉其余开发分支与 PR 历史",
			SummaryEN: "Default branch and all tags; drops feature branches and PR history",
			BestForZH: "分支极多但你只关心主干和已发布版本的大项目",
			BestForEN: "Large projects where only mainline and releases matter",
			Policy: Policy{
				Schema:           SchemaVersion,
				Managed:          true,
				Preset:           "mainline-releases",
				Branches:         BranchDefault,
				Tags:             TagAll,
				PullRefs:         RefExclude,
				OtherRefs:        RefExclude,
				EnablePrune:      true,
				Wiki:             false,
				LFS:              false,
				MirrorInterval:   "8h",
				HasReleases:      true,
				HasWiki:          false,
				OnUpstreamDelete: UpstreamDeleteMark,
				TrackDefaultBr:   true,
			},
		},
		{
			ID:        "latest-only",
			NameZH:    "只看最新代码",
			NameEN:    "Default branch only",
			SummaryZH: "只要默认分支，不要标签和 PR 历史",
			SummaryEN: "Default branch only; no tags and no PR history",
			BestForZH: "只想随时翻看当前代码、磁盘最省的参考仓库",
			BestForEN: "Minimal footprint reference mirrors",
			Policy: Policy{
				Schema:           SchemaVersion,
				Managed:          true,
				Preset:           "latest-only",
				Branches:         BranchDefault,
				Tags:             TagNone,
				PullRefs:         RefExclude,
				OtherRefs:        RefExclude,
				EnablePrune:      true,
				Wiki:             false,
				LFS:              false,
				MirrorInterval:   "24h",
				HasReleases:      false,
				HasWiki:          false,
				OnUpstreamDelete: UpstreamDeleteMark,
				TrackDefaultBr:   true,
			},
		},
		{
			ID:        "own-backup",
			NameZH:    "自有仓库备份",
			NameEN:    "Own repository backup",
			SummaryZH: "全部分支、标签、Wiki 和 LFS，上游删分支这里也保留，2 小时同步一次",
			SummaryEN: "All branches, tags, wiki and LFS; keeps upstream-deleted branches; syncs every 2h",
			BestForZH: "你自己的 GitHub 仓库、团队私有组织（如 LatticeNet、curvtrail）",
			BestForEN: "Your own personal or organization repositories",
			Policy: Policy{
				Schema:           SchemaVersion,
				Managed:          true,
				Preset:           "own-backup",
				Branches:         BranchAll,
				Tags:             TagAll,
				PullRefs:         RefExclude,
				OtherRefs:        RefExclude,
				EnablePrune:      false,
				Wiki:             true,
				LFS:              true,
				MirrorInterval:   "2h",
				HasReleases:      true,
				HasWiki:          true,
				OnUpstreamDelete: UpstreamDeleteMark,
			},
		},
		{
			ID:        "full-fidelity",
			NameZH:    "完整镜像",
			NameEN:    "Full mirror",
			SummaryZH: "上游有什么拿什么，包含全部 PR 历史与其他引用，等同 Forgejo 原生行为",
			SummaryEN: "Fetches every ref upstream advertises including PR history (Forgejo native behavior)",
			BestForZH: "需要审计或研究上游未合并 PR 历史的少数仓库",
			BestForEN: "Auditing or researching upstream pull-request history",
			Policy: Policy{
				Schema:           SchemaVersion,
				Managed:          true,
				Preset:           "full-fidelity",
				Branches:         BranchAll,
				Tags:             TagAll,
				PullRefs:         RefInclude,
				OtherRefs:        RefInclude,
				EnablePrune:      true,
				Wiki:             true,
				LFS:              true,
				MirrorInterval:   "8h",
				HasReleases:      true,
				HasWiki:          true,
				OnUpstreamDelete: UpstreamDeleteMark,
			},
		},
	}
}

// PresetByID looks up a built-in preset by ID and returns a fresh copy of its Policy.
func PresetByID(id string) (PresetInfo, bool) {
	for _, p := range BuiltinPresets() {
		if p.ID == id {
			p.Policy = p.Policy.Clone()
			return p, true
		}
	}
	return PresetInfo{}, false
}

// Clone returns a deep copy of Policy.
func (p Policy) Clone() Policy {
	cp := p
	cp.BranchesInclude = slices.Clone(p.BranchesInclude)
	cp.BranchesExclude = slices.Clone(p.BranchesExclude)
	cp.TagsExclude = slices.Clone(p.TagsExclude)
	return cp
}

// ValidatePattern checks that a branch/tag ref pattern is safe to embed in a git refspec.
func ValidatePattern(pat string) error {
	pat = strings.TrimSpace(pat)
	if pat == "" {
		return errors.New("empty pattern")
	}
	if strings.HasPrefix(pat, "/") || strings.HasSuffix(pat, "/") || strings.Contains(pat, "..") ||
		strings.Contains(pat, ":") || strings.Contains(pat, "^") || strings.ContainsAny(pat, " \t\r\n~?\\[]@{}") {
		return fmt.Errorf("invalid ref pattern %q", pat)
	}
	if strings.Count(pat, "*") > 1 {
		// Git refspecs allow at most one '*' wildcard per pattern.
		return fmt.Errorf("git refspec allows at most one '*' wildcard in %q", pat)
	}
	return nil
}

// Validate checks internal consistency of a Policy against the repo's default branch.
func (p Policy) Validate(defaultBranch string) error {
	switch p.Branches {
	case BranchAll, BranchDefault, BranchPattern:
	default:
		return fmt.Errorf("invalid branches mode %q", p.Branches)
	}
	switch p.Tags {
	case TagAll, TagNone, TagExclude:
	default:
		return fmt.Errorf("invalid tags mode %q", p.Tags)
	}
	if p.PullRefs != RefExclude && p.PullRefs != RefInclude {
		return fmt.Errorf("invalid pull_refs %q", p.PullRefs)
	}
	if p.OtherRefs != RefExclude && p.OtherRefs != RefInclude {
		return fmt.Errorf("invalid other_refs %q", p.OtherRefs)
	}
	if p.Branches == BranchPattern && len(p.BranchesInclude) == 0 && defaultBranch == "" {
		return errors.New("branches=pattern requires at least one include pattern or a default branch")
	}
	for _, pat := range p.BranchesInclude {
		if err := ValidatePattern(pat); err != nil {
			return fmt.Errorf("branches_include: %w", err)
		}
	}
	for _, pat := range p.BranchesExclude {
		if err := ValidatePattern(pat); err != nil {
			return fmt.Errorf("branches_exclude: %w", err)
		}
		if defaultBranch != "" && matchRefPattern(defaultBranch, pat) {
			return fmt.Errorf("branches_exclude %q would exclude default branch %q", pat, defaultBranch)
		}
	}
	for _, pat := range p.TagsExclude {
		if err := ValidatePattern(pat); err != nil {
			return fmt.Errorf("tags_exclude: %w", err)
		}
	}
	if p.OnUpstreamDelete != "" && p.OnUpstreamDelete != UpstreamDeleteMark && p.OnUpstreamDelete != UpstreamDeleteArchive {
		return fmt.Errorf("invalid on_upstream_delete %q", p.OnUpstreamDelete)
	}
	return nil
}

// CompileRefspecs produces the exact remote.origin.fetch lines for this policy.
// defaultBranch is required when Branches is BranchDefault or BranchPattern; if empty for BranchDefault,
// callers must discover it first or pass a placeholder error.
func (p Policy) CompileRefspecs(defaultBranch string) ([]string, error) {
	if err := p.Validate(defaultBranch); err != nil {
		return nil, err
	}
	if (p.Branches == BranchDefault || p.Branches == BranchPattern) && strings.TrimSpace(defaultBranch) == "" {
		return nil, errors.New("default branch name is required to compile refspecs")
	}

	// Special case: true full-fidelity with zero exclusions.
	if p.Branches == BranchAll && len(p.BranchesExclude) == 0 &&
		p.Tags == TagAll && len(p.TagsExclude) == 0 &&
		p.PullRefs == RefInclude && p.OtherRefs == RefInclude {
		return []string{"+refs/*:refs/*"}, nil
	}

	var specs []string
	add := func(s string) {
		if !slices.Contains(specs, s) {
			specs = append(specs, s)
		}
	}

	if p.OtherRefs == RefInclude {
		add("+refs/*:refs/*")
		// Note: when other_refs is include, narrow branch/tag choices still apply exclusions below.
		if p.Branches == BranchDefault || p.Branches == BranchPattern {
			// Cannot include refs/* and simultaneously exclude arbitrary non-matching branches via one negative pattern;
			// disallowing other_refs=include with narrowed branches keeps refspec semantics exact.
			return nil, errors.New("other_refs=include requires branches=all")
		}
	} else {
		switch p.Branches {
		case BranchAll:
			add("+refs/heads/*:refs/heads/*")
		case BranchDefault:
			add(fmt.Sprintf("+refs/heads/%s:refs/heads/%s", defaultBranch, defaultBranch))
		case BranchPattern:
			add(fmt.Sprintf("+refs/heads/%s:refs/heads/%s", defaultBranch, defaultBranch))
			for _, pat := range p.BranchesInclude {
				pat = strings.TrimSpace(pat)
				if pat == "" || pat == defaultBranch {
					continue
				}
				add(fmt.Sprintf("+refs/heads/%s:refs/heads/%s", pat, pat))
			}
		}
	}

	for _, pat := range p.BranchesExclude {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		add(fmt.Sprintf("^refs/heads/%s", pat))
	}

	switch p.Tags {
	case TagAll:
		if p.OtherRefs != RefInclude {
			add("+refs/tags/*:refs/tags/*")
		}
	case TagNone:
		add("^refs/tags/*")
	case TagExclude:
		if p.OtherRefs != RefInclude {
			add("+refs/tags/*:refs/tags/*")
		}
		for _, pat := range p.TagsExclude {
			pat = strings.TrimSpace(pat)
			if pat == "" {
				continue
			}
			add(fmt.Sprintf("^refs/tags/%s", pat))
		}
	}

	if p.PullRefs == RefInclude {
		if p.OtherRefs != RefInclude {
			add("+refs/pull/*:refs/pull/*")
			add("+refs/merge-requests/*:refs/merge-requests/*")
		}
	} else {
		add("^refs/pull/*")
		add("^refs/merge-requests/*")
	}

	return specs, nil
}

// MatchRef reports whether a full git ref name (e.g. "refs/heads/main", "refs/pull/12/head")
// is kept by this policy given the repo's defaultBranch.
func (p Policy) MatchRef(refname, defaultBranch string) bool {
	// Pull request namespaces
	if strings.HasPrefix(refname, "refs/pull/") || strings.HasPrefix(refname, "refs/merge-requests/") {
		return p.PullRefs == RefInclude
	}
	// Branches
	if strings.HasPrefix(refname, "refs/heads/") {
		branch := strings.TrimPrefix(refname, "refs/heads/")
		if branch == defaultBranch && defaultBranch != "" {
			return true
		}
		for _, ex := range p.BranchesExclude {
			if matchRefPattern(branch, ex) {
				return false
			}
		}
		switch p.Branches {
		case BranchAll:
			return true
		case BranchDefault:
			return branch == defaultBranch
		case BranchPattern:
			for _, inc := range p.BranchesInclude {
				if matchRefPattern(branch, inc) {
					return true
				}
			}
			return false
		}
		return false
	}
	// Tags
	if strings.HasPrefix(refname, "refs/tags/") {
		tag := strings.TrimPrefix(refname, "refs/tags/")
		switch p.Tags {
		case TagAll:
			return true
		case TagNone:
			return false
		case TagExclude:
			for _, ex := range p.TagsExclude {
				if matchRefPattern(tag, ex) {
					return false
				}
			}
			return true
		}
		return false
	}
	// Everything else (refs/notes/*, refs/changes/*, refs/replace/*, etc.)
	return p.OtherRefs == RefInclude
}

// matchRefPattern implements git's single-wildcard refspec globbing where '*' matches across '/'.
func matchRefPattern(name, pattern string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return false
	}
	idx := strings.IndexByte(pattern, '*')
	if idx < 0 {
		return name == pattern
	}
	prefix := pattern[:idx]
	suffix := pattern[idx+1:]
	if len(name) < len(prefix)+len(suffix) {
		return false
	}
	return strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix)
}

// NamespaceOf classifies a ref into UI ledger buckets: "branches", "tags", "pull", or "other".
func NamespaceOf(refname string) string {
	switch {
	case strings.HasPrefix(refname, "refs/heads/"):
		return "branches"
	case strings.HasPrefix(refname, "refs/tags/"):
		return "tags"
	case strings.HasPrefix(refname, "refs/pull/"), strings.HasPrefix(refname, "refs/merge-requests/"):
		return "pull"
	default:
		return "other"
	}
}

// NormalizeRefspecsCanonical removes Forgejo's redundant auto-appended "+refs/tags/*:refs/tags/*"
// only when comparing actual repo fetch config against compiled refspecs.
func RefspecsEquivalent(actual, expected []string) bool {
	norm := func(in []string) []string {
		var out []string
		for _, s := range in {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
		// Forgejo appends +refs/tags/*:refs/tags/* after migrate.
		// It is redundant when +refs/*:refs/* is present and neutralized when ^refs/tags/* is present.
		if slices.Contains(out, "^refs/tags/*") || slices.Contains(out, "+refs/*:refs/*") {
			out = slices.DeleteFunc(out, func(s string) bool { return s == "+refs/tags/*:refs/tags/*" })
		}
		slices.Sort(out)
		return out
	}
	return slices.Equal(norm(actual), norm(expected))
}

// MatchRepoName checks glob match against a repo name for org subscription filters.
func MatchRepoName(name, pattern string) bool {
	ok, err := path.Match(strings.ToLower(strings.TrimSpace(pattern)), strings.ToLower(name))
	return err == nil && ok
}
