<div align="center">

<picture>
  <img src="https://github.com/neotales/brand/raw/main/assets/logo.png" alt="Neotales" width="160">
</picture>

# vaelx-axum-auth

**Relocatable Axum auth router, extractors, and Tower RBAC middleware for `vaelx-auth`.**

[![crates.io](https://img.shields.io/crates/v/vaelx-axum-auth.svg)](https://crates.io/crates/vaelx-axum-auth)
[![docs.rs](https://docs.rs/vaelx-axum-auth/badge.svg)](https://docs.rs/vaelx-axum-auth)
[![CI](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md)

</div>

`vaelx-axum-auth` mounts Vael Auth session and API key routes onto any `axum::Router` prefix and protects application routes with `AuthenticatedUser`, `OptionalAuthUser`, and `RequireAuthLayer` under `#![forbid(unsafe_code)]`.

## ✨ Features

- `axum_auth_router` mounts `/sign-up`, `/sign-in`, `/sign-out`, `/session`, and `/api-keys` routes cleanly under any `.nest(...)` path.
- `CsrfPolicy::DoubleSubmit` (default) enforces `Origin` / `Sec-Fetch-Site` plus constant-time 32-byte OS-random `neotales.csrf` cookie vs `x-csrf-token` header checks on cookie mutations (API key headers remain exempt).
- Explicit `X-Api-Key` and `Authorization: Bearer` headers take precedence over session cookies without falling back on invalid keys.
- `AxumAuth::api_key_allowed_scopes` enforces allowed scopes and rejects unrestricted `["*"]` wildcard keys; `RequireAuthLayer` denies API keys on `require_role` / `require_permission` / `require_group` unless `.require_scope(...)` is explicitly configured.
- `TenantResolutionConfig` defaults to `auto_create: false` with bounded tenant-lookup caching and right-to-left `trusted_proxy_hops` IP extraction.
- Remaining session TTL is emitted as `Max-Age` on login and sliding extension cookies.

## 🚀 Quick start

```sh
cargo add vaelx-axum-auth vaelx-auth-core vaelx-auth-store-sqlite axum serde_json
cargo add tokio --features tokio/full
```

```rust
use std::sync::Arc;
use axum::{Json, Router, routing::get};
use serde_json::{Value, json};
use vaelx_auth_core::{AuthStore, Timestamp};
use vaelx_auth_store_sqlite::open_memory;
use vaelx_axum_auth::{AuthenticatedUser, AxumAuth, axum_auth_router};

async fn me(user: AuthenticatedUser) -> Json<Value> {
    Json(json!({
        "user_id": user.id.to_string(),
        "tenant_id": user.tenant_id.to_string(),
    }))
}

#[tokio::main]
async fn main() {
    let store: Arc<dyn AuthStore> = Arc::new(open_memory().await.unwrap());
    let tenant_id = AxumAuth::tenant_id_for_slug("acme");
    store
        .create_tenant(tenant_id, "acme", Timestamp::now_utc())
        .await
        .unwrap();

    let auth = AxumAuth::new(store, tenant_id, [0x42_u8; 32])
        .cookie_secure(false)
        .api_keys("vael")
        .api_key_allowed_scopes(["api:read"]);

    let app = Router::new()
        .route("/me", get(me))
        .with_state(auth.clone())
        .nest("/auth", axum_auth_router(auth));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000")
        .await
        .unwrap();
    axum::serve(listener, app).await.unwrap();
}
```

## 📄 License

Licensed under the [MIT License](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md).

By [x0craft](https://github.com/x0craft).
