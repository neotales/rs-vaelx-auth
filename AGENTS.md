# Repository checks

Ten publishable workspace crates in dependency order: `vaelx-auth-core` ->
`vaelx-auth-verify` -> `vaelx-auth-oidc` -> `vaelx-auth` ->
`vaelx-auth-store-sqlite` -> `vaelx-auth-store-postgres` ->
`vaelx-auth-store-mysql` -> `vaelx-auth-store-mssql` -> `vaelx-axum-auth` ->
`vaelx-laravel-auth`, plus two non-publishing E2E packages (`e2e-axum` and
`e2e-laravel`). Integration branch is `dev`.

Pin Rust `1.100.0` (`rust-toolchain.toml`) and MSRV `1.100` across all twelve
workspace packages. Use VaelJS `v0.0.0-alpha.15` for automation, synchronous
`node:fs` / `vael:exec`, and environment variables rather than trailing script
arguments. Do not restore mutable build caches in the OIDC `publish` job.

For local checks:

```sh
export TMPDIR=/home/dev/work/tmp/vaelx CARGO_BUILD_JOBS=2
vjs .github/scripts/check-action-pins.vts
vjs .github/scripts/check-msrv.vts
vjs .github/scripts/check-e2e-non-publishing.vts
# Set TAG to v plus the candidate's actual version:
TAG=v0.0.0-alpha.4 vjs .github/scripts/check-release-tag.vts
vjs .github/scripts/publish-plan.vts
vjs .github/scripts/test-release-gates.vts
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo test --workspace --locked --all-targets --all-features
cargo test --workspace --locked --doc --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --locked --all-features --no-deps
cargo deny --offline --locked check
cargo audit --deny yanked --ignore RUSTSEC-2025-0134 --ignore RUSTSEC-2026-0440 --ignore RUSTSEC-2026-0543
```

The gate fixtures are offline and never upload. They must also work with
`TMPDIR` unset. CI covers Linux/macOS/Windows, per-crate isolated feature
matrices, and live PostgreSQL/MySQL/MSSQL lanes; VaelJS setup is Linux-only.
See `RELEASE.md` for rehearsal, immutable annotated tags, `origin/dev` lineage
checks, and sparse-index archive provenance. Never push, tag, or publish
without approval.
