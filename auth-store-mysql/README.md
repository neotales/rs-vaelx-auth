# vaelx-auth-store-mysql

MySQL `AuthStore` implementation over `neotales-dbapi` for `vaelx-auth`.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-vaelx-auth)

By [x0craft](https://github.com/x0craft).

<!-- badges: crates.io, docs.rs, CI. Add once the crate name and first version exist. -->

## Install

```sh
cargo add vaelx-auth-store-mysql --features password,session
```

Optional features are `password`, `session`, `mfa`, `social`, and `oidc`.

## What you can do 🐬

**Run transactional multi-tenant auth storage on MySQL.** `open` and `migrate_with_pool` apply auth migrations via `neotales-migration-mysql` and return a `MySqlStore` backed by `neotales-dbapi-mysql`.

## Licence

[MIT](LICENSE.md)
