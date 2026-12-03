# Refwarden

Mirror control for self-hosted Forgejo: choose which Git refs each pull mirror keeps, reclaim the disk space wasted by upstream pull-request refs without stopping Forgejo, and import whole GitHub organizations (one-shot or on a daily schedule), all behind your Forgejo login.

Forgejo stays an unmodified upstream release binary. Refwarden uses only official Forgejo extension points: `[git] PATH`, `custom/templates/custom/extra_links.tmpl`, Forgejo's built-in OAuth2/OIDC provider, and the REST API.

## Why Refwarden exists

Forgejo creates pull mirrors with `git clone --mirror` (`+refs/*:refs/*`). On GitHub projects that use squash merges, `refs/pull/<n>/head` keeps every pre-squash commit and file version alive forever. On real mirrors we measured 79% to 94% of repository disk usage reachable only from pull-request refs (for example, 1.59 GB out of 1.6 GB on `QuantumNous/new-api`).

Unlike external API-only mirroring tools, Refwarden runs alongside Forgejo on the same host with direct access to the bare repositories:

- **Lean from the first clone**: a 20-line POSIX `[git] PATH` shim intercepts mirror clones that carry a Refwarden intent file and fetches only the compiled refspecs. Native Forgejo UI clones are untouched and discovered automatically.
- **Zero-downtime reclaim**: changing a mirror's policy previews the exact refs to delete, byte savings (`git rev-list --objects --disk-usage`), and upstream recoverability. Applying quiesces only that single mirror (interval set to `0s`), runs bounded cruft-pack GC (`pack.threads=1`, `pack.windowMemory=256m`, `gc.cruftPacks=true`, 1-hour grace), triggers `mirror-sync`, and restores the interval.
- **Same-origin login gate**: mounted at `/_mirror/` behind Caddy `forward_auth` against Forgejo's `/user/stopwatches` plus Forgejo OAuth2/OIDC (PKCE S256) with an admin allowlist and Forgejo session-cookie fingerprint binding. Unauthenticated requests never reach Refwarden.
- **Portable by design**: each mirror's policy lives in its own bare `git config` under `[refwarden]`, so existing restic or disk backups automatically capture it. `refwarden export` and `refwarden import` migrate policies and subscriptions to a fresh Forgejo instance.

## Built-in presets

| Preset | Branches | Tags | PR refs | Prune | Wiki / LFS | Sync | Best for |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `code-lean` (default) | All (excludes `dependabot/*`, `renovate/*`, `gh-readonly-queue/*`) | All | Exclude | On | Off | 8h | Third-party open-source code backups |
| `mainline-releases` | Default branch only | All | Exclude | On | Off | 8h | Projects with many branches where only mainline and tags matter |
| `latest-only` | Default branch only | None | Exclude | On | Off | 24h | Smallest reference mirror |
| `own-backup` | All | All | Exclude | Off | On | 2h | Your own personal or org repos (keeps upstream-deleted branches) |
| `full-fidelity` | All | All | Include | On | On | 8h | Auditing upstream pull requests (Forgejo default behavior) |

Every option can also be customized per mirror or subscription. See [docs/architecture.md](docs/architecture.md) and [docs/options.md](docs/options.md).

## Quick start

```bash
go build -o refwarden ./cmd/refwarden
./refwarden install --print
./refwarden doctor --config /etc/refwarden/refwarden.toml
```

See `deploy/` for ready-to-use `Caddyfile.example`, `refwarden.service`, `refwarden-git`, `extra_links.tmpl`, and `refwarden.toml.example`.

## CLI commands

```bash
refwarden serve --config /etc/refwarden/refwarden.toml
refwarden plan backup-repos/new-api --preset code-lean
refwarden apply backup-repos/new-api --preset code-lean
refwarden adopt --unmanaged --org backup-repos --preset code-lean --dry-run
refwarden status --refresh
refwarden repack backup-repos/magpie
refwarden sub add github:LatticeNet --to LatticeNet --preset own-backup --mode continuous
refwarden sub run LatticeNet
refwarden import-legacy --env /etc/forgejo-sync/sync.env
refwarden export > refwarden-manifest.toml
refwarden import refwarden-manifest.toml --dry-run
refwarden doctor
refwarden pause --wait && refwarden resume
```

## License

MIT.
