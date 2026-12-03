# Mirror Options and Presets

Refwarden compiles high-level presets into standard `remote.origin.fetch` refspecs stored in each bare repository's `git config`, plus Forgejo repository settings applied through the REST API.

## Presets

- **`code-lean` (default)**: `+refs/heads/*:refs/heads/*`, excludes `dependabot/*`, `renovate/*`, `gh-readonly-queue/*`, `+refs/tags/*:refs/tags/*`, excludes `^refs/pull/*` and `^refs/merge-requests/*`. Sync interval `8h`, prune enabled, Releases tab enabled, Wiki/LFS/Issues/Projects/Packages disabled.
- **`mainline-releases`**: default branch only (`+refs/heads/<default>:refs/heads/<default>`) plus all tags, excludes PR refs. Tracks default-branch renames.
- **`latest-only`**: default branch only, `^refs/tags/*`, excludes PR refs, sync interval `24h`, Code tab only.
- **`own-backup`**: all branches and tags, excludes PR refs, prune disabled (keeps upstream-deleted branches), Wiki and LFS enabled, sync interval `2h`.
- **`full-fidelity`**: `+refs/*:refs/*` (Forgejo native mirror behavior).

## Deliberate non-options

- **Tag allowlists (e.g. only `v*`)**: Forgejo always invokes `git fetch --prune --tags origin`. Git ignores positive-only tag restrictions when `--tags` is passed, while negative refspecs (`^refs/tags/nightly-*` or `^refs/tags/*`) still take effect. Therefore Refwarden offers `all`, `none`, and `exclude` patterns for tags.
- **Shallow clones or path-filtered mirrors**: Forgejo's mirror sync, branch views, and commit pages assume full commit history for kept branches.
