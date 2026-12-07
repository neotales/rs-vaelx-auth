# vaelx-auth-core

Storage-independent authentication types and `AuthStore` trait contracts.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-vaelx-auth)

By [x0craft](https://github.com/x0craft).

<!-- badges: crates.io, docs.rs, CI. Add once the first version exists. -->

## Install

```sh
cargo add vaelx-auth-core --features password,session
```

Optional features are `password`, `session`, `social`, and `oidc`.

## What you can do 🧱

**Implement custom storage backends cleanly.** `AuthStore` defines transactional identity, session, credential, membership, invitation, RBAC, and audit operations with opaque `AuthError` outcomes so driver strings and submitted secrets never leak upward.

**Inspect tenant and privacy policies without database I/O.** Exports `Id` (`UUIDv7`), `Timestamp`, `SEEDED_ROLES` (`["owner", "admin", "member"]`), privacy helpers, and extension types.

## Licence

[MIT](LICENSE.md)
