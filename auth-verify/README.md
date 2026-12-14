<div align="center">

<picture>
  <img src="https://github.com/neotales/brand/raw/main/assets/logo.png" alt="Neotales" width="160">
</picture>

# vaelx-auth-verify

**Offline JWKS and JWT verification for `ES384` and `EdDSA` tokens.**

[![crates.io](https://img.shields.io/crates/v/vaelx-auth-verify.svg)](https://crates.io/crates/vaelx-auth-verify)
[![docs.rs](https://docs.rs/vaelx-auth-verify/badge.svg)](https://docs.rs/vaelx-auth-verify)
[![CI](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md)

</div>

`vaelx-auth-verify` verifies JWT signatures and standard claims locally from a JWKS document with zero network dependencies and `#![forbid(unsafe_code)]`.

## ✨ Features

- Verifies both `ES384` (`P-384`) and `EdDSA` (`Ed25519`) asymmetric signatures.
- Parses standard `Jwks` JSON, ignoring non-signing keys (`use != "sig"` when present) and supporting mixed-family JWKS sets (for example `RSA` alongside `EC`/`OKP` entries).
- Rejects malformed curves, mismatched `alg` vs key type, critical unsupported `crit` headers, invalid `nbf` or `exp` windows, and clock skew violations.
- Enforces expected issuer (`require_issuer`), audience (`require_audience`), and explicit token-use claims (`require_token_use`).

## 🚀 Quick start

```sh
cargo add vaelx-auth-verify time
```

```rust
use time::OffsetDateTime;
use vaelx_auth_verify::{TokenVerifier, VerifyError};

fn verify_bearer(jwks_json: &str, token: &str) -> Result<String, VerifyError> {
    let verifier = TokenVerifier::from_jwks_json(jwks_json)?
        .require_issuer("https://auth.example.com")
        .require_audience("api://backend")
        .require_token_use("access")
        .clock_skew_secs(30);

    let claims = verifier.verify(token, OffsetDateTime::now_utc())?;
    Ok(claims.sub)
}
```

## 📄 License

Licensed under the [MIT License](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md).

By [x0craft](https://github.com/x0craft).
