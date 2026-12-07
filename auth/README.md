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

**Commit mutations and audit events atomically.** Enable `.auditing(true)` on `Auth` to pass one `AuditEvent` alongside each persisted mutation inside the store transaction, with keyed BLAKE3 digests protecting session tokens, API keys, and one-time proofs.

## Licence

[MIT](LICENSE.md)
