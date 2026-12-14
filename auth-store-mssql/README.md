<div align="center">

<picture>
  <img src="https://github.com/neotales/brand/raw/main/assets/logo.png" alt="Neotales" width="160">
</picture>

# vaelx-auth-store-mssql

**SQL Server (`MSSQL`) storage and schema migration adapter for `vaelx-auth` over `neotales-dbapi`.**

[![crates.io](https://img.shields.io/crates/v/vaelx-auth-store-mssql.svg)](https://crates.io/crates/vaelx-auth-store-mssql)
[![docs.rs](https://docs.rs/vaelx-auth-store-mssql/badge.svg)](https://docs.rs/vaelx-auth-store-mssql)
[![CI](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md)

</div>

`vaelx-auth-store-mssql` implements `vaelx_auth_core::AuthStore` backed by `neotales-dbapi-mssql` and `neotales-migration-mssql`, with zero `sqlx` and `#![forbid(unsafe_code)]`.

## ✨ Features

- `migrate`, `migrate_with_modules`, and `migrate_with_modules_and_ledger` helpers taking `&MssqlPoolProvider`.
- `open` and `open_with_modules` returning `MssqlStore`, plus `MssqlStore::new` / `MssqlStore::with_modules` for externally migrated pools.
- Schema-qualified `dbo.*` relations, transactional audit writes, RBAC, groups, API keys, MFA, and social accounts (`social` feature).
- Exports `schema::module_specs(modules)` for modular migration registration.
- WebAuthn passkeys are currently only implemented in `vaelx-auth-store-sqlite`; passkey store methods return `AuthError::Unsupported`.

## 🚀 Quick start

```sh
cargo add vaelx-auth-store-mssql vaelx-auth-core neotales-dbapi-mssql
cargo add tokio --features tokio/full
```

```rust
use std::sync::Arc;
use neotales_dbapi_mssql::MssqlPoolProvider;
use vaelx_auth_core::{AuthStore, Id, Timestamp};
use vaelx_auth_store_mssql::{MssqlStore, migrate, open};

async fn init_store(pool: Arc<MssqlPoolProvider>) -> MssqlStore {
    let store = open(pool).await.unwrap();
    let tenant_id = Id::now_v7();
    store.create_tenant(tenant_id, "acme", Timestamp::now_utc()).await.unwrap();
    store
}

async fn migrate_only(pool: &MssqlPoolProvider) {
    migrate(pool).await.unwrap();
}
```

## 📄 License

Licensed under the [MIT License](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md).

By [x0craft](https://github.com/x0craft).
