<div align="center">

<picture>
  <img src="https://github.com/neotales/brand/raw/main/assets/logo.png" alt="Neotales" width="160">
</picture>

# vaelx-auth-store-postgres

**PostgreSQL storage and schema migration adapter for `vaelx-auth` over `neotales-dbapi`.**

[![crates.io](https://img.shields.io/crates/v/vaelx-auth-store-postgres.svg)](https://crates.io/crates/vaelx-auth-store-postgres)
[![docs.rs](https://docs.rs/vaelx-auth-store-postgres/badge.svg)](https://docs.rs/vaelx-auth-store-postgres)
[![CI](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md)

</div>

`vaelx-auth-store-postgres` implements `vaelx_auth_core::AuthStore` backed by `neotales-dbapi-postgres` and `neotales-migration-postgres`, with zero `sqlx` and `#![forbid(unsafe_code)]`.

## ✨ Features

- Explicit schema-qualified PostgreSQL statements immune to connection `search_path` overrides.
- Separate `migrate` / `migrate_with_modules` / `migrate_with_modules_and_ledger` (taking `&dyn neotales_dbapi::Pool`) and `open` / `open_with_modules` (returning `PostgresStore`).
- `PostgresStore::new` / `PostgresStore::with_modules` constructors for externally migrated pools.
- Conditional schema modules (`schema::module_specs(modules)`) covering core auth, sessions, RBAC, groups, API keys, MFA, auditing, and social links (`social` feature).
- WebAuthn passkeys are currently only implemented in `vaelx-auth-store-sqlite`; passkey store methods return `AuthError::Unsupported`.

## 🚀 Quick start

```sh
cargo add vaelx-auth-store-postgres vaelx-auth-core neotales-dbapi neotales-dbapi-postgres
cargo add tokio --features tokio/full
```

```rust
use neotales_dbapi_postgres::PostgresPool;
use vaelx_auth_core::{AuthStore, Id, Timestamp};
use vaelx_auth_store_postgres::{PostgresStore, migrate, open};

async fn init_store(pool: PostgresPool) -> PostgresStore {
    // Either open + migrate together:
    let store = open(pool).await.unwrap();
    let tenant_id = Id::now_v7();
    store.create_tenant(tenant_id, "acme", Timestamp::now_utc()).await.unwrap();
    store
}

async fn migrate_only(pool: &dyn neotales_dbapi::Pool) {
    migrate(pool).await.unwrap();
}
```

## 📄 License

Licensed under the [MIT License](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md).

By [x0craft](https://github.com/x0craft).
