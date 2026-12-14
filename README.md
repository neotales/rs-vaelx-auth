<div align="center">

<picture>
  <img src="https://github.com/neotales/brand/raw/main/assets/logo.png" alt="Neotales" width="160">
</picture>

# rs-vaelx-auth

**Zero-unsafe, multi-tenant authentication, RBAC, OIDC, and storage adapters for Rust 1.100+.**

[![CI](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-1.100%2B-orange.svg)](https://www.rust-lang.org)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md)

</div>

`rs-vaelx-auth` is a modular authentication workspace built on `neotales-dbapi` with `#![forbid(unsafe_code)]`, keyed BLAKE3 token digests, Argon2id password hashing (with legacy bcrypt auto-upgrade), multi-tenant RBAC, transactional audit trails, and optional HTTP framework integrations.

## ✨ Crates

| Crate | Purpose | Link |
| --- | --- | --- |
| `vaelx-auth-core` | Core domain models, `AuthStore` trait, audit hooks, and `AuthModules` | [auth-core](https://github.com/neotales/rs-vaelx-auth/blob/dev/auth-core/README.md) |
| `vaelx-auth` | Authentication state machine, password hashing, MFA, passkeys, social sign-in, RBAC, and API keys | [auth](https://github.com/neotales/rs-vaelx-auth/blob/dev/auth/README.md) |
| `vaelx-auth-verify` | Offline JWKS and JWT verification for `ES384` and `EdDSA` (`Ed25519`) tokens | [auth-verify](https://github.com/neotales/rs-vaelx-auth/blob/dev/auth-verify/README.md) |
| `vaelx-auth-oidc` | Minimal OpenID Connect provider supporting `ES384` (default) and `EdDSA` with truncated thumbprint `kid`s | [auth-oidc](https://github.com/neotales/rs-vaelx-auth/blob/dev/auth-oidc/README.md) |
| `vaelx-auth-store-sqlite` | SQLite storage and schema migration adapter (`AuthStore` + WebAuthn passkeys) | [auth-store-sqlite](https://github.com/neotales/rs-vaelx-auth/blob/dev/auth-store-sqlite/README.md) |
| `vaelx-auth-store-postgres` | PostgreSQL storage and schema migration adapter over `neotales-dbapi` | [auth-store-postgres](https://github.com/neotales/rs-vaelx-auth/blob/dev/auth-store-postgres/README.md) |
| `vaelx-auth-store-mysql` | MySQL storage and schema migration adapter over `neotales-dbapi` | [auth-store-mysql](https://github.com/neotales/rs-vaelx-auth/blob/dev/auth-store-mysql/README.md) |
| `vaelx-auth-store-mssql` | SQL Server (`MSSQL`) storage and schema migration adapter over `neotales-dbapi` | [auth-store-mssql](https://github.com/neotales/rs-vaelx-auth/blob/dev/auth-store-mssql/README.md) |
| `vaelx-axum-auth` | Axum router, CSRF/Origin guards, extractors, and Tower RBAC middleware | [axum-auth](https://github.com/neotales/rs-vaelx-auth/blob/dev/axum-auth/README.md) |
| `vaelx-laravel-auth` | Laravel Rust (`0.2`) service provider, request guards, route helpers, and 4-dialect migrations | [laravel-auth](https://github.com/neotales/rs-vaelx-auth/blob/dev/laravel-auth/README.md) |

## 🔐 Security invariants

- `#![forbid(unsafe_code)]` across every crate in the workspace.
- Zero `sqlx` dependency; database access goes exclusively through `neotales-dbapi` and `neotales-migration`.
- Constant-time double-submit CSRF tokens (`32` random OS bytes), Origin/`Sec-Fetch-Site` validation, and explicit header precedence for API keys over session cookies.
- Server-controlled WebAuthn relying-party (`rp_id` and `origin`) validation and fail-closed RBAC scoping across tenants.

## 🧪 Examples and E2E harnesses

The workspace includes non-shipping E2E servers and frontend integration apps:

- [e2e-axum](https://github.com/neotales/rs-vaelx-auth/blob/dev/e2e-axum/README.md): Axum HTTP and HTMX test server for `vaelx-axum-auth`.
- [e2e-laravel](https://github.com/neotales/rs-vaelx-auth/blob/dev/e2e-laravel/README.md): Laravel Rust HTTP and HTMX test server for `vaelx-laravel-auth`.
- [React + shadcn UI](https://github.com/neotales/rs-vaelx-auth/blob/dev/examples/react-shadcn/README.md): React SPA example backed by the Axum or Laravel E2E API.
- [Svelte + shadcn UI](https://github.com/neotales/rs-vaelx-auth/blob/dev/examples/svelte-shadcn/README.md): Svelte SPA example backed by the Axum or Laravel E2E API.
- [Vue UI](https://github.com/neotales/rs-vaelx-auth/blob/dev/examples/vue/README.md): Vue SPA example backed by the Axum or Laravel E2E API.
- [Solid UI](https://github.com/neotales/rs-vaelx-auth/blob/dev/examples/solid/README.md): SolidJS SPA example backed by the Axum or Laravel E2E API.
- [HTMX UI](https://github.com/neotales/rs-vaelx-auth/blob/dev/examples/htmx/README.md): Server-rendered HTML fragment example.
- [Playwright UI suite](https://github.com/neotales/rs-vaelx-auth/blob/dev/examples/e2e/package.json): Cross-framework browser E2E suite exercising the UI examples.

## 📦 Requirements

- Rust toolchain `1.100.0` (MSRV `1.100`, pinned in `rust-toolchain.toml`).
- Default workspace branch is `dev`.

## 📄 License

Licensed under the [MIT License](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md).

By [x0craft](https://github.com/x0craft).
