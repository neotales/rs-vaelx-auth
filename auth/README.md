# vaelx-auth

Embeddable multi-tenant authentication workflows with Argon2id, BLAKE3 sessions, MFA, passkeys, API keys, and RBAC.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-vaelx-auth)

By [x0craft](https://github.com/x0craft).

<!-- badges: crates.io, docs.rs, CI. Add once the first version exists. -->

## Install

```sh
cargo add vaelx-auth
```

Default features are `password` and `session`. Optional features are `apikeys`, `email-signin`, `mfa`, `social`, `oidc`, and `passkey`.

## What you can do ⚙️

**Keep CPU hashing off async executor threads.** Callers run `hash_password` and `verify_password` (Argon2id with transparent bcrypt verification and rehash signals) on a blocking pool between `Auth::begin_sign_in` and `Auth::finish_sign_in`.

**Commit covered mutations and audit events atomically.** Enable `.auditing(true)` on `Auth` to write an `auth_audit` row inside the store transaction for covered identity/session mutations and denials (catalogue, tenant status, and group writes emit no row). Attached external `AuditHook` sinks fire **post-commit**; under `AuditHookMode::Strict`, sink failures surface as `AuthError::AuditDelivery` rather than `AuthError::Store`.

## Licence

[MIT](LICENSE.md)
