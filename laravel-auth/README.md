<div align="center">

<picture>
  <img src="https://github.com/neotales/brand/raw/main/assets/logo.png" alt="Neotales" width="160">
</picture>

# vaelx-laravel-auth

**Multi-tenant Vael Auth service provider, request guards, RBAC middleware, and 4-dialect migrations for `laravel-rust` `0.2`.**

[![crates.io](https://img.shields.io/crates/v/vaelx-laravel-auth.svg)](https://crates.io/crates/vaelx-laravel-auth)
[![docs.rs](https://docs.rs/vaelx-laravel-auth/badge.svg)](https://docs.rs/vaelx-laravel-auth)
[![CI](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md)

</div>

`vaelx-laravel-auth` integrates `vaelx-auth` with `laravel-rust` `0.2` and `vaelx-laravel-dbapi` across SQLite, PostgreSQL, MySQL, and MSSQL with `#![forbid(unsafe_code)]`.

## ✨ Features

- `VaelAuthServiceProvider` and `VaelAuthExt::with_vael_auth` setup replacing default bcrypt/`SQLx` auth with Argon2id + BLAKE3 authentication.
- Request guards (`VaelGuard`, `VaelSessionGuard`, `VaelApiKeyGuard`) prioritizing explicit `X-Api-Key` / `Authorization: Bearer` headers ahead of session cookies with zero fallback on invalid keys.
- RBAC middlewares (`RequireRole`, `RequirePermission`, `RequireGroup`, `RequireScope`) scoped per resolved tenant (`for_tenant`), denying API keys on role/permission/group routes unless `.require_scope(...)` is explicitly configured and passed.
- Explicit separation between `register_routes` (self-service user auth, caller-bound API key minting) and `register_admin_routes` (RBAC, membership, group, and invitation issuance gated behind `admin_roles`, opt-in via `.mount_admin_routes(true)`).
- Constant-time 32-byte OS-random `CsrfPolicy::DoubleSubmit` tokens rotated on sign-in, `Origin` / `Sec-Fetch-Site` enforcement, `Max-Age` session cookies, server-controlled WebAuthn `passkey_rp_id` / `passkey_origin`, `TenantResolutionConfig::auto_create = false` default, bounded tenant cache, right-to-left `trusted_proxy_hops`, and 4-dialect `auth_migration_modules_for_dialect`.

## 🚀 Quick start

```sh
cargo add laravel-rust@0.2 --no-default-features
cargo add vaelx-laravel-auth vaelx-laravel-dbapi
cargo add tokio --features tokio/full
```

```rust
use laravel::Application;
use laravel::auth::{Authenticate, Authenticated};
use vaelx_laravel_auth::{VaelAuthConfig, VaelAuthExt, VaelGuard, VaelUser};
use vaelx_laravel_dbapi::{DbapiConfig, DbapiExt};

async fn me(user: Authenticated<VaelUser>) -> String {
    format!("user {} in tenant {}", user.id, user.tenant_id)
}

#[tokio::main]
async fn main() {
    let app = Application::configure()
        .with_dbapi(DbapiConfig::sqlite_memory())
        .with_vael_auth(
            VaelAuthConfig::from_dbapi("acme", [0x42_u8; 32])
                .cookie_secure(false)
                .api_keys("vael")
                .api_key_allowed_scopes(["api:read"])
                .roles(true)
                .auditing(true),
        )
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/me", me).middleware(Authenticate::via::<VaelGuard>());
            });
        })
        .create();

    app.serve("127.0.0.1:3000".parse().unwrap()).await.unwrap();
}
```

Mount tenant admin endpoints behind role authorization only when desired:

```rust,ignore
let cfg = VaelAuthConfig::from_dbapi("acme", [0x42_u8; 32])
    .roles(true)
    .groups(true)
    .mount_admin_routes(true)
    .admin_roles(["owner", "admin"]);
```

For Postgres-only builds without pulling SQLite dependencies:

```sh
cargo add vaelx-laravel-auth --no-default-features --features postgres,social
```

## 📄 License

Licensed under the [MIT License](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md).

By [x0craft](https://github.com/x0craft).
