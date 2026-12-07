# vaelx-auth-store-mssql

Microsoft SQL Server `AuthStore` implementation over `neotales-dbapi` for `vaelx-auth`.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-vaelx-auth)

By [x0craft](https://github.com/x0craft).

<!-- badges: crates.io, docs.rs, CI. Add once the crate name and first version exist. -->

## Install

```sh
cargo add vaelx-auth-store-mssql --features password,session
```

Optional features are `password`, `session`, `mfa`, `social`, and `oidc`.

## What you can do 🗄️

**Run transactional multi-tenant auth storage on SQL Server.** `open` and `migrate_with_pool` apply auth migrations via `neotales-migration-mssql` and return an `MsSqlStore` backed by `neotales-dbapi-mssql`.

## Licence

[MIT](LICENSE.md)
