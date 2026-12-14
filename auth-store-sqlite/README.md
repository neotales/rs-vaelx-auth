<div align="center">

<picture>
  <img src="https://github.com/neotales/brand/raw/main/assets/logo.png" alt="Neotales" width="160">
</picture>

# vaelx-auth-store-sqlite

**SQLite storage and schema migration adapter for `vaelx-auth` over `neotales-dbapi`.**

[![crates.io](https://img.shields.io/crates/v/vaelx-auth-store-sqlite.svg)](https://crates.io/crates/vaelx-auth-store-sqlite)
[![docs.rs](https://docs.rs/vaelx-auth-store-sqlite/badge.svg)](https://docs.rs/vaelx-auth-store-sqlite)
[![CI](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md)

</div>

`vaelx-auth-store-sqlite` implements `vaelx_auth_core::AuthStore` backed by `neotales-dbapi-sqlite` and `neotales-migration-sqlite`, with zero `sqlx` and `#![forbid(unsafe_code)]`.

## ✨ Features

- Automatic, conditional schema migration via `open`, `open_memory`, `open_with_modules`, `open_with_modules_and_ledger`, `migrate`, and `migrate_with_pool`.
- `SqliteStore` constructor (`SqliteStore::new` / `SqliteStore::with_modules`) accepting `SqlitePoolProvider` or `SharedSqlitePool` for custom pools.
- Transactional audit recording, Argon2id/legacy credential updates, sessions, RBAC, groups, API keys, MFA, and social accounts (`social` feature).
- Built-in WebAuthn passkey storage (`supports_passkeys() == true`), the only built-in SQL store adapter with native passkey tables.
- Exports `schema::module_specs(modules)` for multi-module migration registries.

## 🚀 Quick start

```sh
cargo add vaelx-auth-store-sqlite vaelx-auth-core neotales-dbapi-sqlite
cargo add tokio --features tokio/full
```

```rust
use neotales_dbapi_sqlite::{SqliteConfig, SqlitePoolProvider};
use vaelx_auth_core::{AuthModules, AuthStore, Id, Timestamp};
use vaelx_auth_store_sqlite::{SqliteStore, migrate_with_pool, open_memory_with_modules};

#[tokio::main]
async fn main() {
    let store = open_memory_with_modules(AuthModules::all()).await.unwrap();
    let tenant_id = Id::now_v7();
    store.create_tenant(tenant_id, "acme", Timestamp::now_utc()).await.unwrap();

    // Or migrate and wrap an externally managed SQLite pool:
    let pool = SqlitePoolProvider::connect(SqliteConfig::new(":memory:").max_connections(1))
        .await
        .unwrap();
    migrate_with_pool(&pool).await.unwrap();
    let pooled = SqliteStore::new(pool);
    pooled
        .create_tenant(Id::now_v7(), "pooled-acme", Timestamp::now_utc())
        .await
        .unwrap();
}
```

## 📄 License

Licensed under the [MIT License](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md).

By [x0craft](https://github.com/x0craft).
