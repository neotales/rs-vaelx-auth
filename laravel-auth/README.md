# vaelx-laravel-auth

Embeddable Vael Auth for `laravel-rust` over `neotales-dbapi`.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-vaelx-auth)

By [x0craft](https://github.com/x0craft).

<!-- badges: crates.io, docs.rs, CI. Add once the crate name and first version exist. -->

## Install

```sh
cargo add vaelx-laravel-auth vaelx-laravel-dbapi
cargo add laravel-rust --no-default-features
```

Default features are `sqlite`, `password`, `session`, and `apikeys`. Optional features are `postgres`, `mysql`, `mssql`, `mfa`, `email-signin`, `passkey`, and `social`.

## What you can do 🔐

**Protect routes with Vael Auth guards and middleware.** `with_vael_auth` registers `VaelAuth`, `VaelUserProvider`, `VaelGuard` (cookie session or API key), `VaelSessionGuard`, and `VaelApiKeyGuard`, along with `RequireRole`, `RequirePermission`, `RequireGroup`, and `RequireScope`.

```rust,no_run
use laravel::Application;
use laravel::auth::{Authenticate, Authenticated};
use vaelx_laravel_auth::{VaelAuthConfig, VaelAuthExt, VaelGuard, VaelUser};
use vaelx_laravel_dbapi::{DbapiConfig, DbapiExt};

async fn me(user: Authenticated<VaelUser>) -> String {
    format!("user {}", user.id)
}

let key = [0x42_u8; 32];
let app = Application::configure()
    .with_dbapi(DbapiConfig::sqlite_memory())
    .with_vael_auth(
        VaelAuthConfig::from_dbapi("acme", key)
            .cookie_secure(false)
            .api_keys("vael")
            .roles(true)
            .auditing(true),
    )
    .with_routing(|routing, _| {
        routing.web(|route| {
            route
                .get("/me", me)
                .middleware(Authenticate::via::<VaelGuard>());
        });
    })
    .create();
```

**Serve HTTP auth endpoints on Laravel's `Router`.** Under `/auth` (or a custom `.prefix(...)`), `VaelAuthServiceProvider` mounts sign-up, sign-in, sign-out, session listing and revocation, password change, email change, user deletion, memberships, invitations, RBAC, groups, effective access, and API key endpoints.

## Licence

[MIT](LICENSE.md)
