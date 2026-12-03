# Refwarden Architecture

Refwarden runs on the same host as a self-hosted Forgejo instance and provides fine-grained mirror policy control without forking or patching Forgejo.

## Extension points used

1. **`[git] PATH` shim (`deploy/refwarden-git`)**: passes normal git invocations directly to `/usr/bin/git` via `exec`. Only `clone ... --mirror` invocations whose target path matches an active intent file in `/var/lib/refwarden/intents/` are initialized with compiled refspecs before fetching, so `refs/pull/*` objects are never downloaded on initial mirror creation.
2. **Same-origin navbar link (`deploy/extra_links.tmpl`)**: renders an admin-only link (`{{if .IsAdmin}}`) to `/_mirror/` inside Forgejo's top bar.
3. **Two-gate authentication**:
   - Gate 1: Caddy `forward_auth` probes `GET /user/stopwatches` on Forgejo using the browser's existing cookies. Any non-2xx status redirects straight to `/user/login?redirect_to=...` without touching Refwarden.
   - Gate 2: Forgejo OAuth2/OIDC confidential client with PKCE S256 establishes user identity, enforces `auth.allowed_users` plus `is_admin`, binds the in-memory session to the SHA-256 fingerprint of the Forgejo session cookie, and enforces same-origin plus CSRF tokens on all POST mutations.
4. **REST API**: creates mirrors, edits mirror intervals and UI units, triggers `mirror-sync`, converts mirrors to regular repos, or deletes them.

## Zero-downtime reclaim

Shrinking a mirror does not stop Forgejo:

1. Compute a dry-run `Plan` with exact kept/reclaimable byte counts (`git rev-list --objects --disk-usage`) and upstream recoverability classification (`recoverable`, `irrecoverable`, `unknown`).
2. Persist the repo's original `mirror_interval` into the job record and `PATCH` the single repo's interval to `0s`.
3. Poll `/proc` until no git process operates on that bare repository.
4. Rewrite `remote.origin.fetch`, delete out-of-policy refs via `git update-ref --stdin` (and clear their reflogs), and persist `[refwarden]` into the repository's `git config`.
5. Run bounded cruft-pack GC (`pack.threads=1`, `pack.windowMemory=256m`, `gc.cruftPacks=true`, `gc.pruneExpire=1.hour.ago`) under `nice -n 19`.
6. Restore the mirror interval, update Forgejo UI units, trigger `mirror-sync`, and refresh the cached ledger.
7. If Refwarden restarts mid-job, `RecoverInterruptedJobs` restores any saved mirror interval automatically.

## Backup and portability

- Every managed repository carries its policy inside `<repo>.git/config` under `[refwarden]`. Restoring `/var/lib/forgejo` restores every policy automatically.
- `refwarden export` emits a portable TOML manifest containing subscriptions and managed mirror policies (zero secrets); `refwarden import` recreates them on a new Forgejo instance.
- `refwarden pause --wait` and `refwarden resume` allow backup scripts (such as `forgejo-backup`) to drain active repacks cleanly before snapshotting.
