<div align="center">

<picture>
  <img src="https://github.com/neotales/brand/raw/main/assets/logo.png" alt="Neotales" width="160">
</picture>

# vaelx-auth

**Storage-agnostic multi-tenant authentication engine with Argon2id, sessions, MFA, passkeys, RBAC, and audit hooks.**

[![crates.io](https://img.shields.io/crates/v/vaelx-auth.svg)](https://crates.io/crates/vaelx-auth)
[![docs.rs](https://docs.rs/vaelx-auth/badge.svg)](https://docs.rs/vaelx-auth)
[![CI](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md)

</div>

`vaelx-auth` drives authentication workflows over any `AuthStore` implementation with `#![forbid(unsafe_code)]`.

## ✨ Features

- Password credentials using Argon2id with transparent legacy `$2a$`/`$2b$`/`$2y$` bcrypt upgrade on sign-in.
- Keyed BLAKE3 digests (`token_digest`) for sessions, API keys, MFA pending tokens, and one-time verification/reset proofs.
- Bounded in-memory `SessionCache`, sliding session expiry, and single-or-all session revocation.
- Optional feature gates: `password`, `session`, `mfa` (TOTP + recovery codes), `email-signin`, `passkey` (WebAuthn), `social` (OIDC providers), and `apikeys`.
- Multi-tenant RBAC (memberships, roles, permissions, inherited groups) and post-commit `AuditHook` delivery with configurable `AuditHookMode` (`BestEffort` or `Strict`, surfacing `AuthError::AuditDelivery`).

## 🚀 Quick start

```sh
cargo add vaelx-auth vaelx-auth-core vaelx-auth-store-sqlite
cargo add tokio --features tokio/full
```

```rust
use vaelx_auth::{
    Auth, FinishedSignIn, Policy, SignInOutcome, hash_password, verify_password,
};
use vaelx_auth_core::{AuthStore, Id, Timestamp};
use vaelx_auth_store_sqlite::open_memory;

#[tokio::main]
async fn main() {
    let store = open_memory().await.unwrap();
    let tenant_id = Id::now_v7();
    let now = Timestamp::now_utc();
    store.create_tenant(tenant_id, "acme", now).await.unwrap();

    let auth = Auth::new(&store, [0x42_u8; 32], Policy::default());
    let hash = hash_password(b"correct horse battery staple").unwrap();
    let user = auth
        .sign_up(tenant_id, "alice@example.test", &hash, now)
        .await
        .unwrap();

    let attempt = auth.begin_sign_in(tenant_id, "alice@example.test", now).await.unwrap();
    assert!(verify_password(b"correct horse battery staple", attempt.password_hash()).unwrap());
    let finished = auth
        .finish_sign_in(
            attempt,
            SignInOutcome::Verified {
                replacement_hash: None,
            },
            now,
        )
        .await
        .unwrap();

    if let FinishedSignIn::Session(issued) = finished {
        let sess = auth
            .resolve_session(issued.token().expose(), now)
            .await
            .unwrap();
        assert_eq!(sess.user_id, user.id);
    }
}
```

## 📄 License

Licensed under the [MIT License](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md).

By [x0craft](https://github.com/x0craft).
