package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lr00rl/refwarden/internal/auth"
	"github.com/lr00rl/refwarden/internal/config"
	"github.com/lr00rl/refwarden/internal/engine"
	"github.com/lr00rl/refwarden/internal/gitops"
	"github.com/lr00rl/refwarden/internal/jobs"
	"github.com/lr00rl/refwarden/internal/policy"
	"github.com/lr00rl/refwarden/internal/shim"
	"github.com/lr00rl/refwarden/internal/store"
	"github.com/lr00rl/refwarden/internal/web"
	"github.com/pelletier/go-toml/v2"
)

var version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "version", "--version", "-v":
		fmt.Println("refwarden", version)
		return
	case "help", "--help", "-h":
		usage()
		return
	case "git-shim":
		err = cmdGitShim(args)
	case "serve":
		err = cmdServe(args)
	case "plan":
		err = cmdPlan(args)
	case "apply":
		err = cmdApply(args)
	case "adopt":
		err = cmdAdopt(args)
	case "status":
		err = cmdStatus(args)
	case "repack":
		err = cmdRepack(args)
	case "sub":
		err = cmdSub(args)
	case "import-legacy":
		err = cmdImportLegacy(args)
	case "export":
		err = cmdExport(args)
	case "import":
		err = cmdImport(args)
	case "doctor":
		err = cmdDoctor(args)
	case "install":
		err = cmdInstall(args)
	case "pause":
		err = cmdPauseResume(args, true)
	case "resume":
		err = cmdPauseResume(args, false)
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", sub)
		usage()
		os.Exit(2)
	}

	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.ExitCode())
		}
		fmt.Fprintf(os.Stderr, "refwarden %s: %v\n", sub, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Print(`refwarden - Mirror control for Forgejo

Usage:
  refwarden serve [--config PATH]
  refwarden plan <owner/repo> [--preset ID] [--config PATH]
  refwarden apply <owner/repo> [--preset ID] [--yes] [--confirm owner/repo] [--config PATH]
  refwarden adopt [--unmanaged] [--org ORG] [--preset ID] [--dry-run] [--config PATH]
  refwarden status [owner/repo] [--refresh] [--config PATH]
  refwarden repack <owner/repo> [--prune 1.hour.ago] [--config PATH]
  refwarden sub <list|add|run|remove> ...
  refwarden import-legacy [--env /etc/forgejo-sync/sync.env] [--preset own-backup] [--config PATH]
  refwarden export [--config PATH]
  refwarden import <manifest.toml> [--dry-run] [--config PATH]
  refwarden doctor [--config PATH]
  refwarden install [--print] [--config PATH]
  refwarden pause [--wait] [--config PATH]
  refwarden resume [--config PATH]
  refwarden git-shim <git args...>
`)
}

func defaultConfigPath() string {
	if p := os.Getenv("REFWARDEN_CONFIG"); p != "" {
		return p
	}
	return "/etc/refwarden/refwarden.toml"
}

func loadEngine(cfgPath string) (*config.Config, *store.Store, *engine.Engine, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, nil, nil, err
	}
	st, err := store.New(cfg.Maintenance.StateDir)
	if err != nil {
		return nil, nil, nil, err
	}
	tok, err := cfg.Credential("forgejo-token")
	if err != nil {
		return nil, nil, nil, fmt.Errorf("forgejo-token required: %w", err)
	}
	eng := engine.New(cfg, st, tok)
	return cfg, st, eng, nil
}

func cmdGitShim(args []string) error {
	cfgPath := defaultConfigPath()
	gitBin := "/usr/bin/git"
	repoRoot := "/var/lib/forgejo/data/forgejo-repositories"
	stateDir := "/var/lib/refwarden"
	if cfg, err := config.Load(cfgPath); err == nil {
		gitBin = cfg.Maintenance.GitBinary
		repoRoot = cfg.Forgejo.RepoRoot
		stateDir = cfg.Maintenance.StateDir
	}
	return shim.Run(context.Background(), gitBin, repoRoot, stateDir, args)
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, st, eng, err := loadEngine(*cfgPath)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if n := eng.RecoverInterruptedJobs(ctx); n > 0 {
		log.Printf("recovered %d interrupted job(s) and restored mirror intervals", n)
	}

	queue := jobs.NewQueue(st)
	queue.Start(ctx)

	oidcSecret, _ := cfg.Credential("oidc-client-secret")
	authMgr := auth.NewManager(cfg, eng.FJ, cfg.Auth.OIDCClientID, oidcSecret)
	srv, err := web.NewServer(cfg, eng, queue, authMgr, version)
	if err != nil {
		return err
	}

	// Start background scheduler (10-minute sweep + nightly maintenance + continuous subscriptions).
	go runScheduler(ctx, cfg, eng, queue)

	httpSrv := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 15 * time.Second,
	}

	var ln net.Listener
	if cfg.Listen.TCP != "" {
		ln, err = net.Listen("tcp", cfg.Listen.TCP)
		if err != nil {
			return fmt.Errorf("listen tcp %s: %w", cfg.Listen.TCP, err)
		}
		log.Printf("refwarden %s listening on tcp %s (base_path=%s)", version, cfg.Listen.TCP, cfg.Listen.BasePath)
	} else {
		sock := cfg.Listen.Socket
		if err := os.MkdirAll(filepath.Dir(sock), 0o750); err != nil {
			return fmt.Errorf("create socket dir: %w", err)
		}
		_ = os.Remove(sock)
		ln, err = net.Listen("unix", sock)
		if err != nil {
			return fmt.Errorf("listen unix %s: %w", sock, err)
		}
		if err := os.Chmod(sock, 0o660); err != nil {
			log.Printf("warn: chmod socket %s: %v", sock, err)
		}
		if grp, err := user.LookupGroup("refwarden-web"); err == nil {
			if gid, err := strconv.Atoi(grp.Gid); err == nil {
				_ = os.Chown(sock, -1, gid)
				_ = os.Chown(filepath.Dir(sock), -1, gid)
			}
		}
		log.Printf("refwarden %s listening on unix %s (base_path=%s)", version, sock, cfg.Listen.BasePath)
	}

	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		log.Printf("shutting down refwarden...")
		shutCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		_ = eng.Pause(shutCtx)
		return nil
	case err := <-errCh:
		return err
	}
}

func runScheduler(ctx context.Context, cfg *config.Config, eng *engine.Engine, queue *jobs.Queue) {
	sweepDur, err := time.ParseDuration(cfg.Maintenance.SweepInterval)
	if err != nil || sweepDur < time.Minute {
		sweepDur = 10 * time.Minute
	}
	sweepTick := time.NewTicker(sweepDur)
	minuteTick := time.NewTicker(1 * time.Minute)
	defer sweepTick.Stop()
	defer minuteTick.Stop()

	lastNightlyDay := ""
	lastSubRun := map[string]string{}
	var skippedMu sync.Mutex
	skippedAuto := map[string]time.Time{}

	for {
		select {
		case <-ctx.Done():
			return
		case <-sweepTick.C:
			if eng.IsPaused() {
				continue
			}
			if in, _ := cfg.InBlackout(time.Now()); in {
				continue
			}
			if cfg.Defaults.AdoptUnmanaged != "auto" {
				continue
			}
			mirrors, err := eng.FJ.ListMirrors(ctx)
			if err != nil {
				continue
			}
			pol := eng.ResolvePolicy(cfg.Defaults.Preset, nil)
			for _, m := range mirrors {
				sum, err := eng.InspectMirror(ctx, m)
				if err != nil || sum.Managed {
					continue
				}
				key := sum.Owner + "/" + sum.Name
				skippedMu.Lock()
				t, ok := skippedAuto[key]
				skippedMu.Unlock()
				if ok && time.Since(t) < 24*time.Hour {
					continue
				}
				owner, name := sum.Owner, sum.Name
				_, _ = queue.Enqueue("adopt", key, "refwarden-auto", func(jctx context.Context, j *store.Job, logf func(string)) error {
					if repoDir, err := eng.Git.RepoPath(owner, name); err == nil {
						if p, _ := eng.Git.ReadPolicy(jctx, repoDir); p != nil && p.Managed {
							j.Summary = "already managed"
							return nil
						}
					}
					plan, err := eng.BuildPlan(jctx, owner, name, pol)
					if err != nil {
						return err
					}
					if plan.RequireTypeName {
						skippedMu.Lock()
						skippedAuto[key] = time.Now()
						skippedMu.Unlock()
						j.Summary = "skipped auto-adopt (irrecoverable refs or wiki present)"
						return nil
					}
					return eng.ApplyPlan(jctx, plan, "refwarden-auto", j, logf)
				})
			}
		case now := <-minuteTick.C:
			if eng.IsPaused() {
				continue
			}
			utc := now.UTC()
			if in, _ := cfg.InBlackout(utc); in {
				continue
			}
			dayKey := utc.Format("2006-01-02")
			hhmm := utc.Format("15:04")

			// Check continuous subscriptions scheduled for this UTC minute.
			if subs, err := eng.Store.ListSubscriptions(); err == nil {
				for _, sub := range subs {
					if !sub.Enabled || sub.Mode != "continuous" {
						continue
					}
					sched := sub.ScheduleUTC
					if sched == "" {
						sched = "01:30"
					}
					if sched == hhmm && lastSubRun[sub.ID] != dayKey {
						lastSubRun[sub.ID] = dayKey
						subCopy := sub
						_, _ = queue.Enqueue("sub_run", subCopy.ID, "refwarden-cron", func(jctx context.Context, j *store.Job, logf func(string)) error {
							sum, err := eng.RunSubscription(jctx, subCopy, "refwarden-cron", logf)
							j.Summary = sum
							return err
						})
					}
				}
			}

			// Nightly maintenance: refresh ledgers, repack repos over pack threshold, check drift.
			nh, nm := cfg.ParseNightlyHourMinute()
			if utc.Hour() == nh && utc.Minute() == nm && lastNightlyDay != dayKey {
				lastNightlyDay = dayKey
				_, _ = queue.Enqueue("nightly", "all-mirrors", "refwarden-cron", func(jctx context.Context, j *store.Job, logf func(string)) error {
					mirrors, err := eng.FJ.ListMirrors(jctx)
					if err != nil {
						return err
					}
					var repacked, stale int
					for _, m := range mirrors {
						if in, _ := cfg.InBlackout(time.Now()); in {
							logf("entering blackout window; pausing nightly sweep")
							break
						}
						sum, err := eng.InspectMirror(jctx, m)
						if err != nil {
							continue
						}
						if sum.Stale {
							stale++
						}
						if sum.PackCount > cfg.Maintenance.RepackWhenPacksOver {
							if repoDir, err := eng.Git.RepoPath(sum.Owner, sum.Name); err == nil {
								logf(fmt.Sprintf("repacking %s (%d packs)", sum.FullName, sum.PackCount))
								if err := eng.Git.GC(jctx, repoDir, "1.hour.ago"); err == nil {
									repacked++
								}
							}
						}
						_, _ = eng.ComputeLedger(jctx, sum.Owner, sum.Name, nil)
					}
					j.Summary = fmt.Sprintf("scanned=%d repacked=%d stale=%d", len(mirrors), repacked, stale)
					if stale > 0 {
						eng.Notify(jctx, fmt.Sprintf("Refwarden nightly: %d stale mirror(s) detected", stale))
					}
					return nil
				})
			}
		}
	}
}

func splitOwnerRepo(s string) (string, string, error) {
	s = strings.TrimSuffix(strings.Trim(strings.TrimSpace(s), "/"), ".git")
	o, n, ok := strings.Cut(s, "/")
	if !ok || o == "" || n == "" || strings.Contains(n, "/") {
		return "", "", fmt.Errorf("expected owner/repo, got %q", s)
	}
	return o, n, nil
}

// parseFlexibleFlags lets users place flags either before or after positional arguments
// (e.g. `refwarden plan owner/repo --preset code-lean` or `refwarden plan --preset code-lean owner/repo`).
func parseFlexibleFlags(fs *flag.FlagSet, args []string) error {
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			if !strings.Contains(a, "=") {
				name := strings.TrimLeft(a, "-")
				if f := fs.Lookup(name); f != nil {
					if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); !ok || !bf.IsBoolFlag() {
						if i+1 < len(args) {
							i++
							flagArgs = append(flagArgs, args[i])
						}
					}
				}
			}
			continue
		}
		posArgs = append(posArgs, a)
	}
	return fs.Parse(append(flagArgs, posArgs...))
}

func cmdPlan(args []string) error {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "config file path")
	presetID := fs.String("preset", "", "preset ID (default: config defaults.preset)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlexibleFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: refwarden plan <owner/repo> [--preset ID]")
	}
	owner, name, err := splitOwnerRepo(fs.Arg(0))
	if err != nil {
		return err
	}
	cfg, _, eng, err := loadEngine(*cfgPath)
	if err != nil {
		return err
	}
	pid := *presetID
	if pid == "" {
		pid = cfg.Defaults.Preset
	}
	pol := eng.ResolvePolicy(pid, nil)
	plan, err := eng.BuildPlan(context.Background(), owner, name, pol)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(plan)
	}
	printPlan(plan)
	return nil
}

func printPlan(p *engine.Plan) {
	fmt.Printf("Repo:            %s (default branch: %s)\n", p.FullName, p.DefaultBranch)
	fmt.Printf("Direction:       %s  |  Preset: %s  |  Plan hash: %s\n", p.Direction, p.TargetPolicy.Preset, p.PlanHash)
	fmt.Printf("Disk now:        %s  (kept: %s, reclaimable: %s, other: %s)\n",
		engine.HumanBytes(p.DiskBytes), engine.HumanBytes(p.KeptBytes), engine.HumanBytes(p.ReclaimableBytes), engine.HumanBytes(p.OtherBytes))
	fmt.Printf("Delete refs:     %d (branches=%d tags=%d pull=%d other=%d)\n",
		len(p.DeleteRefs), p.DeleteCounts["branches"], p.DeleteCounts["tags"], p.DeleteCounts["pull"], p.DeleteCounts["other"])
	fmt.Printf("Recoverability:  %s (require_type_name=%v)\n", p.Recoverability, p.RequireTypeName)
	if p.RemoveWikiDir {
		fmt.Printf("Wiki directory:  WILL REMOVE .wiki.git\n")
	}
	if len(p.ForgejoChanges) > 0 {
		fmt.Printf("Forgejo edits:   %s\n", strings.Join(p.ForgejoChanges, "; "))
	}
	fmt.Printf("Target refspecs:\n")
	for _, s := range p.TargetRefspecs {
		fmt.Printf("  %s\n", s)
	}
	for _, w := range p.Warnings {
		fmt.Printf("WARNING: %s\n", w)
	}
}

func cmdApply(args []string) error {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "config file path")
	presetID := fs.String("preset", "", "preset ID")
	confirm := fs.String("confirm", "", "type owner/repo for irrecoverable deletions")
	yes := fs.Bool("yes", false, "proceed without interactive prompt for recoverable changes")
	actor := fs.String("actor", "cli", "actor name recorded in audit log")
	if err := parseFlexibleFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: refwarden apply <owner/repo> [--preset ID] [--yes]")
	}
	owner, name, err := splitOwnerRepo(fs.Arg(0))
	if err != nil {
		return err
	}
	cfg, _, eng, err := loadEngine(*cfgPath)
	if err != nil {
		return err
	}
	pid := *presetID
	if pid == "" {
		pid = cfg.Defaults.Preset
	}
	pol := eng.ResolvePolicy(pid, nil)
	ctx := context.Background()
	plan, err := eng.BuildPlan(ctx, owner, name, pol)
	if err != nil {
		return err
	}
	printPlan(plan)
	if plan.RequireTypeName && !strings.EqualFold(strings.TrimSpace(*confirm), plan.FullName) {
		return fmt.Errorf("plan has irrecoverable deletions; re-run with --confirm %s", plan.FullName)
	}
	if !*yes && !plan.RequireTypeName {
		fmt.Print("Proceed? [y/N]: ")
		var ans string
		_, _ = fmt.Scanln(&ans)
		if strings.ToLower(strings.TrimSpace(ans)) != "y" {
			fmt.Println("aborted")
			return nil
		}
	}
	j := &store.Job{
		ID:        "cli-" + time.Now().UTC().Format("20060102-150405"),
		Kind:      "apply",
		Target:    plan.FullName,
		Actor:     *actor,
		State:     store.JobQueued,
		CreatedAt: time.Now().UTC(),
	}
	err = eng.ApplyPlan(ctx, plan, *actor, j, func(msg string) {
		fmt.Println("  " + msg)
	})
	if err != nil {
		j.State = store.JobFailed
		j.Error = err.Error()
	} else {
		j.State = store.JobDone
	}
	j.FinishedAt = time.Now().UTC()
	_ = eng.Store.SaveJob(j)
	return err
}

func cmdAdopt(args []string) error {
	fs := flag.NewFlagSet("adopt", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "config file path")
	unmanaged := fs.Bool("unmanaged", true, "adopt unmanaged mirrors")
	orgFilter := fs.String("org", "", "only mirrors owned by this org/user")
	presetID := fs.String("preset", "", "preset ID")
	dryRun := fs.Bool("dry-run", false, "only print plans")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, _, eng, err := loadEngine(*cfgPath)
	if err != nil {
		return err
	}
	pid := *presetID
	if pid == "" {
		pid = cfg.Defaults.Preset
	}
	pol := eng.ResolvePolicy(pid, nil)
	ctx := context.Background()
	mirrors, err := eng.FJ.ListMirrors(ctx)
	if err != nil {
		return err
	}
	var totalBefore, totalReclaim int64
	var adopted, skipped, failed int
	for _, m := range mirrors {
		sum, err := eng.InspectMirror(ctx, m)
		if err != nil {
			continue
		}
		if *unmanaged && sum.Managed {
			continue
		}
		if *orgFilter != "" && !strings.EqualFold(sum.Owner, *orgFilter) {
			continue
		}
		plan, err := eng.BuildPlan(ctx, sum.Owner, sum.Name, pol)
		if err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "FAILED plan %s: %v\n", sum.FullName, err)
			continue
		}
		totalBefore += plan.DiskBytes
		totalReclaim += plan.ReclaimableBytes
		if *dryRun {
			fmt.Printf("[dry-run] %-40s disk=%-9s reclaim=%-9s del=%d recov=%s\n",
				plan.FullName, engine.HumanBytes(plan.DiskBytes), engine.HumanBytes(plan.ReclaimableBytes), len(plan.DeleteRefs), plan.Recoverability)
			continue
		}
		if plan.RequireTypeName {
			skipped++
			fmt.Printf("[skip]    %-40s requires manual --confirm (irrecoverable refs=%d)\n", plan.FullName, len(plan.IrrecoverableRefs))
			continue
		}
		fmt.Printf("[apply]   %s (reclaiming ~%s)...\n", plan.FullName, engine.HumanBytes(plan.ReclaimableBytes))
		if err := eng.ApplyPlan(ctx, plan, "cli-adopt", nil, func(msg string) { fmt.Println("          " + msg) }); err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "FAILED apply %s: %v\n", plan.FullName, err)
		} else {
			adopted++
		}
	}
	fmt.Printf("summary: adopted=%d skipped=%d failed=%d total_disk=%s est_reclaim=%s\n",
		adopted, skipped, failed, engine.HumanBytes(totalBefore), engine.HumanBytes(totalReclaim))
	if failed > 0 {
		return fmt.Errorf("%d failures", failed)
	}
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "config file path")
	refresh := fs.Bool("refresh", false, "recompute exact ledger byte usage")
	if err := fs.Parse(args); err != nil {
		return err
	}
	_, _, eng, err := loadEngine(*cfgPath)
	if err != nil {
		return err
	}
	ctx := context.Background()
	if fs.NArg() == 1 {
		owner, name, err := splitOwnerRepo(fs.Arg(0))
		if err != nil {
			return err
		}
		if *refresh {
			_, _ = eng.ComputeLedger(ctx, owner, name, nil)
		}
		r, err := eng.FJ.GetRepo(ctx, owner, name)
		if err != nil {
			return err
		}
		sum, err := eng.InspectMirror(ctx, *r)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(sum)
	}
	mirrors, err := eng.FJ.ListMirrors(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("%-42s %-18s %9s %6s %9s\n", "REPO", "PRESET", "DISK", "PACKS", "RECLAIM")
	for _, m := range mirrors {
		sum, err := eng.InspectMirror(ctx, m)
		if err != nil {
			continue
		}
		if *refresh {
			if l, err := eng.ComputeLedger(ctx, sum.Owner, sum.Name, nil); err == nil {
				sum.Ledger = l
			}
		}
		preset := sum.Preset
		if !sum.Managed {
			preset = "unmanaged"
		}
		reclaim := "-"
		if sum.Ledger != nil {
			reclaim = engine.HumanBytes(sum.Ledger.ReclaimableBytes)
		}
		fmt.Printf("%-42s %-18s %9s %6d %9s\n", sum.FullName, preset, engine.HumanBytes(sum.DiskBytes), sum.PackCount, reclaim)
	}
	return nil
}

func cmdRepack(args []string) error {
	fs := flag.NewFlagSet("repack", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "config file path")
	prune := fs.String("prune", "1.hour.ago", "gc.pruneExpire value")
	if err := parseFlexibleFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: refwarden repack <owner/repo>")
	}
	owner, name, err := splitOwnerRepo(fs.Arg(0))
	if err != nil {
		return err
	}
	_, _, eng, err := loadEngine(*cfgPath)
	if err != nil {
		return err
	}
	repoDir, err := eng.Git.RepoPath(owner, name)
	if err != nil {
		return err
	}
	before, _ := gitops.DirBytes(repoDir)
	packsBefore := eng.Git.PackCount(repoDir)
	if err := eng.Git.GC(context.Background(), repoDir, *prune); err != nil {
		return err
	}
	after, _ := gitops.DirBytes(repoDir)
	packsAfter := eng.Git.PackCount(repoDir)
	_, _ = eng.ComputeLedger(context.Background(), owner, name, nil)
	fmt.Printf("%s/%s: %s (%d packs) -> %s (%d packs)\n", owner, name, engine.HumanBytes(before), packsBefore, engine.HumanBytes(after), packsAfter)
	return nil
}

func cmdSub(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: refwarden sub <list|add|run|remove>")
	}
	action := args[0]
	rest := args[1:]
	fs := flag.NewFlagSet("sub", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "config file path")
	targetOrg := fs.String("to", "", "target Forgejo org")
	presetID := fs.String("preset", "own-backup", "preset ID")
	mode := fs.String("mode", "continuous", "once or continuous")
	if err := parseFlexibleFlags(fs, rest); err != nil {
		return err
	}
	_, st, eng, err := loadEngine(*cfgPath)
	if err != nil {
		return err
	}
	switch action {
	case "list":
		subs, err := st.ListSubscriptions()
		if err != nil {
			return err
		}
		for _, s := range subs {
			fmt.Printf("%-20s -> %-20s mode=%-10s preset=%-16s last=%s\n", s.SourceOwner, s.TargetOrg, s.Mode, s.Preset, s.LastSummary)
		}
		return nil
	case "add":
		if fs.NArg() != 1 {
			return errors.New("usage: refwarden sub add <org> [--to target] [--preset own-backup] [--mode continuous]")
		}
		src := strings.TrimPrefix(fs.Arg(0), "github:")
		to := *targetOrg
		if to == "" {
			to = src
		}
		sub := store.Subscription{
			ID:               strings.ToLower(src),
			SourceType:       "github-org",
			SourceOwner:      src,
			TargetOrg:        to,
			Mode:             *mode,
			Preset:           *presetID,
			IncludeArchived:  true,
			Visibility:       "all",
			PrivateMirror:    true,
			OnUpstreamDelete: "mark",
			OnNameConflict:   "conflict",
			ScheduleUTC:      "01:30",
			Enabled:          *mode == "continuous",
			CreatedBy:        "cli",
		}
		return st.SaveSubscription(sub)
	case "run":
		if fs.NArg() != 1 {
			return errors.New("usage: refwarden sub run <id>")
		}
		sub, err := st.LoadSubscription(fs.Arg(0))
		if err != nil {
			return err
		}
		sum, err := eng.RunSubscription(context.Background(), *sub, "cli", func(msg string) { fmt.Println(msg) })
		fmt.Println("summary:", sum)
		return err
	case "remove":
		if fs.NArg() != 1 {
			return errors.New("usage: refwarden sub remove <id>")
		}
		return st.DeleteSubscription(fs.Arg(0))
	default:
		return fmt.Errorf("unknown sub action %q", action)
	}
}

func cmdImportLegacy(args []string) error {
	fs := flag.NewFlagSet("import-legacy", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "config file path")
	envPath := fs.String("env", "/etc/forgejo-sync/sync.env", "path to legacy sync.env")
	presetID := fs.String("preset", "own-backup", "preset for imported org subscriptions")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, st, _, err := loadEngine(*cfgPath)
	if err != nil {
		return err
	}
	_ = cfg
	raw, err := os.ReadFile(*envPath)
	if err != nil {
		return fmt.Errorf("read legacy env %s: %w", *envPath, err)
	}
	orgsVal := ""
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "GITHUB_ORGS=") {
			orgsVal = strings.Trim(strings.TrimPrefix(line, "GITHUB_ORGS="), "\"'")
		}
	}
	if orgsVal == "" {
		return errors.New("no GITHUB_ORGS found in " + *envPath)
	}
	for _, org := range strings.Split(orgsVal, ",") {
		org = strings.TrimSpace(org)
		if org == "" {
			continue
		}
		sub := store.Subscription{
			ID:               strings.ToLower(org),
			SourceType:       "github-org",
			SourceOwner:      org,
			TargetOrg:        org,
			Mode:             "continuous",
			Preset:           *presetID,
			IncludeArchived:  true,
			Visibility:       "all",
			PrivateMirror:    true,
			OnUpstreamDelete: "mark",
			OnNameConflict:   "conflict",
			ScheduleUTC:      "01:30",
			Enabled:          true,
			CreatedBy:        "import-legacy",
		}
		if err := st.SaveSubscription(sub); err != nil {
			return err
		}
		fmt.Printf("imported continuous subscription: github:%s -> %s (preset=%s)\n", org, org, *presetID)
	}
	return nil
}

type exportManifest struct {
	Version       int                  `toml:"version"`
	ExportedAt    string               `toml:"exported_at"`
	ForgejoURL    string               `toml:"forgejo_url"`
	DefaultPreset string               `toml:"default_preset"`
	Subscriptions []store.Subscription `toml:"subscriptions"`
	Mirrors       []exportMirror       `toml:"mirrors"`
}

type exportMirror struct {
	Owner          string        `toml:"owner"`
	Name           string        `toml:"name"`
	OriginalURL    string        `toml:"original_url"`
	Private        bool          `toml:"private"`
	MirrorInterval string        `toml:"mirror_interval"`
	Policy         policy.Policy `toml:"policy"`
}

func cmdExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, st, eng, err := loadEngine(*cfgPath)
	if err != nil {
		return err
	}
	ctx := context.Background()
	subs, _ := st.ListSubscriptions()
	mirrors, err := eng.FJ.ListMirrors(ctx)
	if err != nil {
		return err
	}
	m := exportManifest{
		Version:       1,
		ExportedAt:    time.Now().UTC().Format(time.RFC3339),
		ForgejoURL:    cfg.Forgejo.RootURL,
		DefaultPreset: cfg.Defaults.Preset,
		Subscriptions: subs,
	}
	for _, r := range mirrors {
		sum, err := eng.InspectMirror(ctx, r)
		if err != nil || !sum.Managed || sum.Policy == nil {
			continue
		}
		pol := sum.Policy.Clone()
		pol.MirrorInterval = sum.MirrorInterval
		pol.HasReleases = sum.HasReleases
		pol.HasWiki = sum.HasWiki
		pol.HasIssues = sum.HasIssues
		pol.HasProjects = sum.HasProjects
		pol.HasPackages = sum.HasPackages
		m.Mirrors = append(m.Mirrors, exportMirror{
			Owner:          sum.Owner,
			Name:           sum.Name,
			OriginalURL:    sum.OriginalURL,
			Private:        sum.Private,
			MirrorInterval: sum.MirrorInterval,
			Policy:         pol,
		})
	}
	out, err := toml.Marshal(m)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(out)
	return err
}

func cmdImport(args []string) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "config file path")
	dryRun := fs.Bool("dry-run", false, "preview without creating mirrors")
	if err := parseFlexibleFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: refwarden import <manifest.toml> [--dry-run]")
	}
	raw, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	var m exportManifest
	if err := toml.Unmarshal(raw, &m); err != nil {
		return err
	}
	_, st, eng, err := loadEngine(*cfgPath)
	if err != nil {
		return err
	}
	ctx := context.Background()
	for _, sub := range m.Subscriptions {
		if *dryRun {
			fmt.Printf("[dry-run] subscription %s -> %s (preset=%s)\n", sub.SourceOwner, sub.TargetOrg, sub.Preset)
			continue
		}
		_ = st.SaveSubscription(sub)
		fmt.Printf("[sub] saved %s -> %s\n", sub.SourceOwner, sub.TargetOrg)
	}
	for _, mr := range m.Mirrors {
		if _, err := eng.FJ.GetRepo(ctx, mr.Owner, mr.Name); err == nil {
			fmt.Printf("[exists] %s/%s\n", mr.Owner, mr.Name)
			continue
		}
		if *dryRun {
			fmt.Printf("[dry-run] create %s/%s from %s (preset=%s)\n", mr.Owner, mr.Name, mr.OriginalURL, mr.Policy.Preset)
			continue
		}
		_, err := eng.CreateMirror(ctx, engine.CreateMirrorRequest{
			Source:    mr.OriginalURL,
			TargetOrg: mr.Owner,
			RepoName:  mr.Name,
			Private:   mr.Private,
			Policy:    mr.Policy,
		}, "cli-import", func(msg string) { fmt.Println("  " + msg) })
		if err != nil {
			fmt.Fprintf(os.Stderr, "[FAILED] %s/%s: %v\n", mr.Owner, mr.Name, err)
		} else {
			fmt.Printf("[created] %s/%s\n", mr.Owner, mr.Name)
		}
	}
	return nil
}

func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	okAll := true
	check := func(name string, ok bool, detail string) {
		tag := "OK  "
		if !ok {
			tag = "FAIL"
			okAll = false
		}
		fmt.Printf("[%s] %-24s %s\n", tag, name, detail)
	}

	gitVerOut, err := exec.Command(cfg.Maintenance.GitBinary, "--version").CombinedOutput()
	check("git binary", err == nil, strings.TrimSpace(string(gitVerOut)))

	if shimOut, err := exec.Command("/usr/local/libexec/refwarden-git", "--version").CombinedOutput(); err == nil {
		check("refwarden-git shim", strings.TrimSpace(string(shimOut)) == strings.TrimSpace(string(gitVerOut)), strings.TrimSpace(string(shimOut)))
	} else {
		check("refwarden-git shim", false, "not installed at /usr/local/libexec/refwarden-git (optional before M3)")
	}

	_, err = os.Stat(cfg.Forgejo.RepoRoot)
	check("forgejo repo root", err == nil, cfg.Forgejo.RepoRoot)

	total, avail, freePct, err := gitops.DiskUsage(cfg.Forgejo.RepoRoot)
	minPct, _ := cfg.MinFreeDiskPercent()
	check("disk headroom", err == nil && freePct >= minPct, fmt.Sprintf("%s free / %s (%d%%, min %d%%)", engine.HumanBytes(avail), engine.HumanBytes(total), freePct, minPct))

	check("cred forgejo-token", cfg.HasCredential("forgejo-token"), "present")
	check("cred oidc-client-secret", cfg.HasCredential("oidc-client-secret"), "present (needed for serve)")

	if tok, err := cfg.Credential("forgejo-token"); err == nil {
		_, _, eng, err := loadEngine(*cfgPath)
		_ = tok
		if err == nil {
			v, verr := eng.FJ.Version(context.Background())
			check("forgejo API", verr == nil, v)
		}
	}

	if !okAll {
		return errors.New("one or more checks failed")
	}
	return nil
}

func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	_ = fs.Bool("print", true, "print installation snippets")
	_ = fs.Parse(args)
	fmt.Print(`Refwarden installation checklist:
1. Binary:      install -m 755 refwarden /usr/local/bin/refwarden
2. Git shim:    install -m 755 deploy/refwarden-git /usr/local/libexec/refwarden-git
3. Config:      /etc/refwarden/refwarden.toml and 0600 secrets in /etc/refwarden/credentials/
4. Socket grp:  groupadd -r refwarden-web && usermod -aG refwarden-web caddy
5. Navbar link: /var/lib/forgejo/custom/templates/custom/extra_links.tmpl
6. app.ini:     [git] PATH = /usr/local/libexec/refwarden-git
                [repository] DEFAULT_MIRROR_REPO_UNITS = repo.code,repo.releases
7. Caddyfile:   handle /_mirror/* with forward_auth -> 127.0.0.1:3000 /user/stopwatches
8. systemd:     install deploy/refwarden.service -> systemctl enable --now refwarden
9. Verify:      refwarden doctor
`)
	return nil
}

func cmdPauseResume(args []string, pause bool) error {
	fs := flag.NewFlagSet("pause", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "config file path")
	_ = fs.Bool("wait", true, "wait for active job to complete")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 15 * time.Minute,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				if cfg.Listen.TCP != "" {
					return (&net.Dialer{}).DialContext(ctx, "tcp", cfg.Listen.TCP)
				}
				return (&net.Dialer{}).DialContext(ctx, "unix", cfg.Listen.Socket)
			},
		},
	}
	ep := "http://unix/internal/resume"
	if pause {
		ep = "http://unix/internal/pause"
	}
	resp, err := client.Post(ep, "application/json", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	fmt.Println(strings.TrimSpace(string(body)))
	return nil
}
