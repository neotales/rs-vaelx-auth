<div align="center">

<picture>
  <img src="https://github.com/neotales/brand/raw/main/assets/logo.png" alt="Neotales" width="160">
</picture>

# vaelx-auth-store-mysql

**MySQL storage and schema migration adapter for `vaelx-auth` over `neotales-dbapi`.**

[![crates.io](https://img.shields.io/crates/v/vaelx-auth-store-mysql.svg)](https://crates.io/crates/vaelx-auth-store-mysql)
[![docs.rs](https://docs.rs/vaelx-auth-store-mysql/badge.svg)](https://docs.rs/vaelx-auth-store-mysql)
[![CI](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md)

</div>

`vaelx-auth-store-mysql` implements `vaelx_auth_core::AuthStore` backed by `neotales-dbapi-mysql` and `neotales-migration-mysql`, with zero `sqlx` and `#![forbid(unsafe_code)]`.

## ✨ Features

- `migrate`, `migrate_with_modules`, `migrate_with_modules_on_ledger`, and `migrate_with_modules_and_ledger` helpers taking `&MySqlPoolProvider`.
- `open` and `open_with_modules` returning `MySqlStore`, plus `MySqlStore::new` / `MySqlStore::with_modules` for externally migrated pools.
- Multi-tenant RBAC, groups, sessions, API keys, MFA, auditing, and social account mappings (`social` feature).
- Exports `schema::module_specs(modules)` for modular schema registration.
- WebAuthn passkeys are currently only implemented in `vaelx-auth-store-sqlite`; passkey store methods return `AuthError::Unsupported`.

## 🚀 Quick start

```sh
cargo add vaelx-auth-store-mysql vaelx-auth-core neotales-dbapi-mysql
cargo add tokio --features tokio/full
```

```rust
use std::sync::Arc;
use neotales_dbapi_mysql::MySqlPoolProvider;
use vaelx_auth_core::{AuthStore, Id, Timestamp};
use vaelx_auth_store_mysql::{MySqlStore, migrate, open};

async fn init_store(pool: Arc<MySqlPoolProvider>) -> MySqlStore {
    let store = open(pool).await.unwrap();
    let tenant_id = Id::now_v7();
    store.create_tenant(tenant_id, "acme", Timestamp::now_utc()).await.unwrap();
    store
}

async fn migrate_only(pool: &MySqlPoolProvider) {
    migrate(pool).await.unwrap();
}
```

## 📄 License

Licensed under the [MIT License](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md).

By [x0craft](https://github.com/x0craft).
