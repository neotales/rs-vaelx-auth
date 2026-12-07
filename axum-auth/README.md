# vaelx-axum-auth

Framework-agnostic Axum integration for `vaelx-auth` with zero `laravel-rust` dependency.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-vaelx-auth)

By [x0craft](https://github.com/x0craft).

<!-- badges: crates.io, docs.rs, CI. Add once the crate name and first version exist. -->

## Install

```sh
cargo add vaelx-axum-auth vaelx-auth-store-sqlite
```

## What you can do 🌐

**Add multi-tenant auth routes, extractors, and RBAC layers to Axum.** Mount `axum_auth_router` at `/` or behind `.nest("/auth", ...)`, extract `AuthenticatedUser` or `OptionalAuthUser` from session cookies or Bearer API keys, and protect handlers with `RequireAuthLayer`.

```rust,no_run
use std::sync::Arc;
use axum::{Router, routing::get};
use vaelx_auth_core::Id;
use vaelx_axum_auth::{AuthenticatedUser, AxumAuth, axum_auth_router};

async fn me(user: AuthenticatedUser) -> String {
    user.id.to_string()
}

fn app(store: Arc<dyn vaelx_auth_core::AuthStore>) -> Router {
    let auth = AxumAuth::new(store, Id::nil(), [0x42_u8; 32])
        .cookie_secure(false)
        .api_keys("vael");

    Router::new()
        .nest("/auth", axum_auth_router(auth.clone()))
        .route("/me", get(me))
        .with_state(auth)
}
```

## Licence

[MIT](LICENSE.md)
