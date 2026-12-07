# rs-vaelx-auth

Embeddable multi-tenant Rust authentication engine, database stores, OIDC/JWT crates, and Axum/Laravel integrations.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-vaelx-auth)

By [x0craft](https://github.com/x0craft).

[![CI](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml) [![Crates.io](https://img.shields.io/crates/v/vaelx-auth.svg)](https://crates.io/crates/vaelx-auth) [![docs.rs](https://docs.rs/vaelx-auth/badge.svg)](https://docs.rs/vaelx-auth)

## Crates

| Crate | Path | Purpose |
| --- | --- | --- |
| `vaelx-auth-core` | [`auth-core/`](auth-core/README.md) | I/O-independent types and `AuthStore` trait contracts |
| `vaelx-auth-verify` | [`auth-verify/`](auth-verify/README.md) | Zero-DB EdDSA (`Ed25519`) JWT and JWKS verifier |
| `vaelx-auth` | [`auth/`](auth/README.md) | Workflows for Argon2id, BLAKE3 sessions, MFA, passkeys, API keys, and RBAC |
| `vaelx-auth-oidc` | [`auth-oidc/`](auth-oidc/README.md) | OIDC 1.0 and OAuth 2.0 Identity Provider engine |
| `vaelx-auth-store-sqlite` | [`auth-store-sqlite/`](auth-store-sqlite/README.md) | SQLite `AuthStore` adapter over `neotales-dbapi` |
| `vaelx-auth-store-postgres` | [`auth-store-postgres/`](auth-store-postgres/README.md) | PostgreSQL `AuthStore` adapter over `neotales-dbapi` |
| `vaelx-auth-store-mysql` | [`auth-store-mysql/`](auth-store-mysql/README.md) | MySQL `AuthStore` adapter over `neotales-dbapi` |
| `vaelx-auth-store-mssql` | [`auth-store-mssql/`](auth-store-mssql/README.md) | SQL Server `AuthStore` adapter over `neotales-dbapi` |
| `vaelx-axum-auth` | [`axum-auth/`](axum-auth/README.md) | Framework-agnostic Axum extractors, Tower layers, and routers |
| `vaelx-laravel-auth` | [`laravel-auth/`](laravel-auth/README.md) | Laravel Rust service provider, guards, models, and routers |

## Non-shipping E2E test apps & UI examples 🔐

The workspace includes two `publish = false` backend test harnesses ([`e2e-axum/`](e2e-axum/Cargo.toml) and [`e2e-laravel/`](e2e-laravel/Cargo.toml)) and five frontend auth workbench examples under `examples/`:

- [`examples/react-shadcn/`](examples/react-shadcn/README.md) — React 19 + shadcn/ui + Tailwind CSS v4
- [`examples/svelte-shadcn/`](examples/svelte-shadcn/README.md) — Svelte 5 + shadcn-svelte + Tailwind CSS v4
- [`examples/vue/`](examples/vue/README.md) — Vue 3 + TypeScript + Tailwind CSS v4
- [`examples/solid/`](examples/solid/README.md) — SolidJS + TypeScript + Tailwind CSS v4
- [`examples/htmx/`](examples/htmx/README.md) — Declarative HTML fragments with HTMX
- [`examples/e2e/`](examples/e2e/package.json) — Playwright headless browser suite testing all five UIs against the Rust E2E servers

Run the Rust server and one of the SPAs locally:

```sh
cargo run -p vaelx-auth-e2e-axum -- --bind 127.0.0.1:4100
cd examples/react-shadcn && pnpm install && pnpm dev
```

## Licence

[MIT](LICENSE.md)
