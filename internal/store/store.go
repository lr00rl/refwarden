package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lr00rl/refwarden/internal/policy"
)

// Store manages Refwarden's plain-file state under StateDir.
type Store struct {
	dir string
	mu  sync.Mutex
}

// New creates a Store and ensures subdirectories exist.
func New(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("state dir must not be empty")
	}
	subs := []string{"intents", "jobs", "cache", "subscriptions", "presets", "locks"}
	for _, s := range subs {
		if err := os.MkdirAll(filepath.Join(dir, s), 0o750); err != nil {
			return nil, fmt.Errorf("create state dir %s: %w", s, err)
		}
	}
	return &Store{dir: dir}, nil
}

// Dir returns the root state directory.
func (s *Store) Dir() string { return s.dir }

// WriteJSONAtomic writes v as pretty JSON via temp file + rename.
func WriteJSONAtomic(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}

func readJSON(path string, out any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

func repoKey(owner, name string) string {
	return strings.ToLower(strings.TrimSpace(owner)) + "__" + strings.ToLower(strings.TrimSpace(name))
}

// Intent instructs refwarden-git to initialize a new mirror with compiled refspecs on first clone.
type Intent struct {
	Owner         string        `json:"owner"`
	Name          string        `json:"name"`
	Refspecs      []string      `json:"refspecs"`
	DefaultBranch string        `json:"default_branch,omitempty"`
	Policy        policy.Policy `json:"policy"`
	CreatedAt     time.Time     `json:"created_at"`
	ExpiresAt     time.Time     `json:"expires_at"`
}

func (s *Store) intentPath(owner, name string) string {
	return filepath.Join(s.dir, "intents", repoKey(owner, name)+".json")
}

func (s *Store) WriteIntent(in Intent) error {
	if in.CreatedAt.IsZero() {
		in.CreatedAt = time.Now().UTC()
	}
	if in.ExpiresAt.IsZero() {
		in.ExpiresAt = in.CreatedAt.Add(30 * time.Minute)
	}
	return WriteJSONAtomic(s.intentPath(in.Owner, in.Name), in)
}

func (s *Store) ReadIntent(owner, name string) (*Intent, error) {
	var in Intent
	if err := readJSON(s.intentPath(owner, name), &in); err != nil {
		return nil, err
	}
	if !in.ExpiresAt.IsZero() && time.Now().UTC().After(in.ExpiresAt) {
		_ = os.Remove(s.intentPath(owner, name))
		return nil, os.ErrNotExist
	}
	return &in, nil
}

func (s *Store) DeleteIntent(owner, name string) error {
	err := os.Remove(s.intentPath(owner, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// LedgerCache stores the last computed ref breakdown and reclaimable disk estimate for a mirror.
type LedgerCache struct {
	Owner            string         `json:"owner"`
	Name             string         `json:"name"`
	DiskBytes        int64          `json:"disk_bytes"`
	KeptBytes        int64          `json:"kept_bytes"`
	ReclaimableBytes int64          `json:"reclaimable_bytes"`
	OtherBytes       int64          `json:"other_bytes"`
	PackCount        int            `json:"pack_count"`
	RefCounts        map[string]int `json:"ref_counts"`
	OutOfPolicyRefs  int            `json:"out_of_policy_refs"`
	PolicyHash       string         `json:"policy_hash"`
	ComputedAt       time.Time      `json:"computed_at"`
	UpstreamMissing  bool           `json:"upstream_missing,omitempty"`
	UpstreamDefault  string         `json:"upstream_default,omitempty"`
}

func (s *Store) ledgerPath(owner, name string) string {
	return filepath.Join(s.dir, "cache", repoKey(owner, name)+".json")
}

func (s *Store) SaveLedger(l LedgerCache) error {
	return WriteJSONAtomic(s.ledgerPath(l.Owner, l.Name), l)
}

func (s *Store) LoadLedger(owner, name string) (*LedgerCache, error) {
	var l LedgerCache
	if err := readJSON(s.ledgerPath(owner, name), &l); err != nil {
		return nil, err
	}
	return &l, nil
}

func (s *Store) DeleteLedger(owner, name string) error {
	err := os.Remove(s.ledgerPath(owner, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// JobState tracks a queued/running/completed mutation or maintenance job.
type JobState string

const (
	JobQueued      JobState = "queued"
	JobQuiescing   JobState = "quiescing"
	JobApplying    JobState = "applying"
	JobRepacking   JobState = "repacking"
	JobVerifying   JobState = "verifying"
	JobRestoring   JobState = "restoring"
	JobDone        JobState = "done"
	JobFailed      JobState = "failed"
	JobInterrupted JobState = "interrupted"
)

type Job struct {
	ID                  string    `json:"id"`
	Kind                string    `json:"kind"` // "create", "apply", "adopt", "repack", "sub_run", "sync"
	Target              string    `json:"target"`
	Actor               string    `json:"actor"`
	State               JobState  `json:"state"`
	CreatedAt           time.Time `json:"created_at"`
	StartedAt           time.Time `json:"started_at,omitempty"`
	FinishedAt          time.Time `json:"finished_at,omitempty"`
	Summary             string    `json:"summary,omitempty"`
	Error               string    `json:"error,omitempty"`
	SavedMirrorInterval string    `json:"saved_mirror_interval,omitempty"`
	QuiescedRepo        string    `json:"quiesced_repo,omitempty"`
	PlanHash            string    `json:"plan_hash,omitempty"`
	BytesBefore         int64     `json:"bytes_before,omitempty"`
	BytesAfter          int64     `json:"bytes_after,omitempty"`
	Logs                []string  `json:"logs,omitempty"`
}

func (s *Store) jobPath(id string) string {
	return filepath.Join(s.dir, "jobs", id+".json")
}

func (s *Store) SaveJob(j *Job) error {
	return WriteJSONAtomic(s.jobPath(j.ID), j)
}

func (s *Store) LoadJob(id string) (*Job, error) {
	var j Job
	if err := readJSON(s.jobPath(id), &j); err != nil {
		return nil, err
	}
	return &j, nil
}

func (s *Store) ListJobs(limit int) ([]*Job, error) {
	entries, err := os.ReadDir(filepath.Join(s.dir, "jobs"))
	if err != nil {
		return nil, err
	}
	var out []*Job
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		var j Job
		if err := readJSON(filepath.Join(s.dir, "jobs", e.Name()), &j); err != nil {
			continue
		}
		out = append(out, &j)
	}
	slices.SortFunc(out, func(a, b *Job) int {
		if a.CreatedAt.After(b.CreatedAt) {
			return -1
		}
		if b.CreatedAt.After(a.CreatedAt) {
			return 1
		}
		return strings.Compare(b.ID, a.ID)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// Subscription defines a one-shot or recurring org/user mirror import rule.
type Subscription struct {
	ID               string        `json:"id"`
	SourceType       string        `json:"source_type"` // "github-org", "github-user"
	SourceOwner      string        `json:"source_owner"`
	TargetOrg        string        `json:"target_org"`
	Mode             string        `json:"mode"` // "once" or "continuous"
	Preset           string        `json:"preset"`
	CustomPolicy     *policy.Policy `json:"custom_policy,omitempty"`
	IncludeForks     bool          `json:"include_forks"`
	IncludeArchived  bool          `json:"include_archived"`
	Visibility       string        `json:"visibility"` // "all", "public", "private"
	PrivateMirror    bool          `json:"private_mirror"`
	NameInclude      []string      `json:"name_include,omitempty"`
	NameExclude      []string      `json:"name_exclude,omitempty"`
	OnUpstreamDelete string        `json:"on_upstream_delete"` // "mark", "archive"
	OnNameConflict   string        `json:"on_name_conflict"`   // "conflict", "prefix"
	ScheduleUTC      string        `json:"schedule_utc"`       // e.g. "01:30"
	Enabled          bool          `json:"enabled"`
	CreatedAt        time.Time     `json:"created_at"`
	CreatedBy        string        `json:"created_by"`
	LastRunAt        time.Time     `json:"last_run_at,omitempty"`
	LastSummary      string        `json:"last_summary,omitempty"`
	LastError        string        `json:"last_error,omitempty"`
}

func (s *Store) subPath(id string) string {
	return filepath.Join(s.dir, "subscriptions", strings.ToLower(id)+".json")
}

func (s *Store) SaveSubscription(sub Subscription) error {
	if sub.ID == "" {
		sub.ID = strings.ToLower(sub.SourceOwner)
	}
	if sub.CreatedAt.IsZero() {
		sub.CreatedAt = time.Now().UTC()
	}
	return WriteJSONAtomic(s.subPath(sub.ID), sub)
}

func (s *Store) LoadSubscription(id string) (*Subscription, error) {
	var sub Subscription
	if err := readJSON(s.subPath(id), &sub); err != nil {
		return nil, err
	}
	return &sub, nil
}

func (s *Store) DeleteSubscription(id string) error {
	err := os.Remove(s.subPath(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s *Store) ListSubscriptions() ([]Subscription, error) {
	entries, err := os.ReadDir(filepath.Join(s.dir, "subscriptions"))
	if err != nil {
		return nil, err
	}
	var out []Subscription
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		var sub Subscription
		if err := readJSON(filepath.Join(s.dir, "subscriptions", e.Name()), &sub); err != nil {
			continue
		}
		out = append(out, sub)
	}
	slices.SortFunc(out, func(a, b Subscription) int {
		return strings.Compare(strings.ToLower(a.ID), strings.ToLower(b.ID))
	})
	return out, nil
}

// CustomPreset stores user-defined presets in StateDir/presets/.
func (s *Store) SaveCustomPreset(p policy.PresetInfo) error {
	return WriteJSONAtomic(filepath.Join(s.dir, "presets", strings.ToLower(p.ID)+".json"), p)
}

func (s *Store) ListCustomPresets() ([]policy.PresetInfo, error) {
	entries, err := os.ReadDir(filepath.Join(s.dir, "presets"))
	if err != nil {
		return nil, err
	}
	var out []policy.PresetInfo
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		var p policy.PresetInfo
		if err := readJSON(filepath.Join(s.dir, "presets", e.Name()), &p); err != nil {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

// AuditEntry is appended to StateDir/audit.jsonl on every mutation.
type AuditEntry struct {
	Timestamp time.Time `json:"ts"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	PlanHash  string    `json:"plan_hash,omitempty"`
	Outcome   string    `json:"outcome"`
	Detail    string    `json:"detail,omitempty"`
}

func (s *Store) AppendAudit(e AuditEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(s.dir, "audit.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}

func (s *Store) RecentAudit(limit int) ([]AuditEntry, error) {
	f, err := os.Open(filepath.Join(s.dir, "audit.jsonl"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var all []AuditEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var e AuditEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			all = append(all, e)
		}
	}
	slices.Reverse(all)
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all, nil
}
