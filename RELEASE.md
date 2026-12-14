# Releasing

`neotales/rs-vaelx-auth` ships ten publishable crates in dependency order from
immutable annotated `vVERSION` tags on the `dev` lineage, never from a branch
or an uncommitted working tree. The two E2E harness packages (`e2e-axum/` and
`e2e-laravel/`) are non-publishing (`publish = false`). Publishing authenticates
with a short-lived crates.io token exchanged over OIDC; there is no
`CARGO_REGISTRY_TOKEN` secret in this repository.

Repository automation pins VaelJS `v0.0.0-alpha.15` (SHA-256 and exact version
verified) and Rust `1.100.0` (MSRV `1.100`). Scripts take environment overrides
rather than trailing CLI arguments.

## Publishable crates and order

All ten publishable workspace crates carry the same literal version and are
published one at a time in topological order:

| Order | Crate | Directory | Internal workspace dependencies |
| ---: | --- | --- | --- |
| 1 | `vaelx-auth-core` | `auth-core/` | none |
| 2 | `vaelx-auth-verify` | `auth-verify/` | none |
| 3 | `vaelx-auth-oidc` | `auth-oidc/` | `vaelx-auth-core`, `vaelx-auth-verify` |
| 4 | `vaelx-auth` | `auth/` | `vaelx-auth-core` |
| 5 | `vaelx-auth-store-sqlite` | `auth-store-sqlite/` | `vaelx-auth-core` (normal), `vaelx-auth` (dev) |
| 6 | `vaelx-auth-store-postgres` | `auth-store-postgres/` | `vaelx-auth-core` (normal), `vaelx-auth` (dev) |
| 7 | `vaelx-auth-store-mysql` | `auth-store-mysql/` | `vaelx-auth-core` (normal), `vaelx-auth` (dev) |
| 8 | `vaelx-auth-store-mssql` | `auth-store-mssql/` | `vaelx-auth-core` (normal), `vaelx-auth` (dev) |
| 9 | `vaelx-axum-auth` | `axum-auth/` | `vaelx-auth-core`, `vaelx-auth` (normal), `vaelx-auth-store-sqlite` (dev) |
| 10 | `vaelx-laravel-auth` | `laravel-auth/` | `vaelx-auth-core`, `vaelx-auth`, optional `vaelx-auth-store-{sqlite,postgres,mysql,mssql}` |

All `[workspace.dependencies]` sibling pins in root `Cargo.toml` must move
together with all ten member `[package] version` fields (`=VERSION` for
lockstep workspace siblings at `0.1.0+`). `.github/scripts/check-release-tag.vts`,
`.github/scripts/publish-plan.vts`, and `.github/scripts/check-e2e-non-publishing.vts`
verify all ten publishable versions, MSRV `1.100` across all twelve workspace
packages, `publish = false` on both E2E crates, topological order, and
`[workspace.dependencies]` sibling pins.

## Prepare and rehearse

1. On `dev`, update all ten `[package] version` values and the sibling pins in
   `[workspace.dependencies]` in lockstep, refresh `Cargo.lock`, and review any
   dependency changes.
2. Run the local checks in `AGENTS.md` from that clean checkout and commit the
   verified candidate.
3. Run `release.yml` via `workflow_dispatch` as a rehearsal. Dispatch on either a
   branch or a tag runs `check` (pins, MSRV, E2E non-publishing, publish plan,
   gate fixtures, format, Clippy, per-crate feature matrix tests and doctests,
   warning-denied rustdoc, `cargo deny --locked check`,
   `cargo audit --deny yanked`, leaf dry-run, and
   `cargo package --locked --no-verify` for all ten publishable crates) and
   never enters `version` or `publish`.
4. Only after full CI (including live SQLite/PostgreSQL/MySQL/MSSQL lanes),
   `action-pins`, and `audit` are green on that commit, create an immutable
   annotated `vVERSION` tag and push it:

   ```sh
   git tag -a v0.1.0 -m "v0.1.0"
   SSH_AUTH_SOCK=/run/user/1000/ssh-agent.socket git push origin dev
   SSH_AUTH_SOCK=/run/user/1000/ssh-agent.socket git push origin v0.1.0
   ```

   Never delete, move, or reuse a release tag.

## What the release workflow enforces

- Both `version` and `publish` require
  `github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')`.
- `version` checks out with `fetch-depth: 0` and `persist-credentials: false`,
  verifies that `refs/tags/$TAG` is an annotated `tag` object pointing at
  `$GITHUB_SHA`, verifies `$GITHUB_SHA` is an ancestor of `origin/dev`, and
  validates `TAG=vVERSION` against all ten publishable manifests and
  `[workspace.dependencies]`.
- `publish` requires `needs: [check, version]`, holds `id-token: write` only in
  that job, uses `persist-credentials: false`, sets `cache: "false"` on
  `setup-rust`, sets `CARGO_TERM_COLOR: never`, and sets no GitHub environment
  (crates.io trusted publishers must have an empty environment).
- In `publish-plan.vts` order, each crate is packaged with
  `cargo package -p "$package" --locked --no-verify`, its `.crate` SHA-256 is
  computed, and `https://index.crates.io/va/el/$package` is verified via
  `.github/scripts/verify-sparse-index.vts`:
  - Before upload: only an exact, single, non-yanked matching name/version/SHA-256
    permits skipping upload; mismatched, yanked, duplicate, malformed, or
    unreachable responses fail closed.
  - Upload runs once per crate with `cargo publish -p "$package" --locked --no-verify`.
  - After upload (or on an `already uploaded` / lost-response condition), bounded
    sparse-index polling must verify the exact archive SHA-256 before advancing to
    the next dependent crate.

## Recovery (reconcile before retrying)

Multi-crate publishing is not atomic. If a run fails partway through:

1. Inspect the failed step logs and `GITHUB_STEP_SUMMARY` (`status=VERIFIED` /
   `status=FAILED` lines with crate, version, commit, and `.crate` SHA-256).
2. Reconcile against the sparse index before retrying: verify whether the
   interrupted crate actually landed with the exact SHA-256 built from the tag.
   Never blindly replay an ambiguous upload, delete/move the tag, or bump the
   version just because a runner or token expired.
3. Re-run the failed `release.yml` workflow on the same immutable tag: already-verified
   crates with matching non-yanked digests are skipped and publishing resumes at the
   first absent crate.
4. Only if an already-uploaded archive or tag points at wrong source bytes should
   you preserve the old tag and prepare a separately reviewed new patch version
   across all ten crates and `[workspace.dependencies]`.

## First publish of a new crate

crates.io trusted publishing cannot create a brand-new crate. Any brand-new crate
must first be uploaded manually at `0.0.0-alpha.0` in dependency order through
`/home/dev/work/rs/publish.sh <dir>`, configured with a trusted publisher (`neotales`,
`rs-vaelx-auth`, `release.yml`, empty environment), and switched to Trusted
Publishing Only mode. Do not run `publish.sh` again once a crate exists on
crates.io.

## What is not allowed

- No `pull_request_target` or `workflow_run`.
- No long-lived `CARGO_REGISTRY_TOKEN` in repository secrets.
- No publishing from a branch, dirty tree, or `workflow_dispatch`.
- No deleting, moving, or force-pushing release tags.
- No `[patch]`, local registry, or unversioned sibling path dependencies (except
  the dev-only self-references on `auth-store-mysql` and `auth-store-mssql`).
