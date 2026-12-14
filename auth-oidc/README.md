<div align="center">

<picture>
  <img src="https://github.com/neotales/brand/raw/main/assets/logo.png" alt="Neotales" width="160">
</picture>

# vaelx-auth-oidc

**Minimal OpenID Connect provider with `ES384` and `EdDSA` signing, PKCE, and key rotation.**

[![crates.io](https://img.shields.io/crates/v/vaelx-auth-oidc.svg)](https://crates.io/crates/vaelx-auth-oidc)
[![docs.rs](https://docs.rs/vaelx-auth-oidc/badge.svg)](https://docs.rs/vaelx-auth-oidc)
[![CI](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md)

</div>

`vaelx-auth-oidc` implements a focused OpenID Connect and OAuth 2.0 provider state machine pairing with `vaelx-auth-verify` and `#![forbid(unsafe_code)]`.

## ✨ Features

- Signs ID tokens and JWT access tokens with `ES384` (`P-384`, default) or `EdDSA` (`Ed25519`), not full Discovery `RS256`.
- Derives each `kid` from a truncated `16`-byte SHA-256 RFC 7638 JWK thumbprint and retains retired public keys across `rotate_signing_key` calls for zero-downtime rollover.
- Supports authorization code flow with `S256` PKCE, refresh token rotation with reuse detection, confidential `client_credentials`, `userinfo`, RFC 7662 introspection, and RFC 7009 revocation.
- Enforces `email`-scope gating on `access_token` claims and `userinfo` payloads and bounds in-memory authorization code, refresh token, and revoked JTI stores.

## 🚀 Quick start

```sh
cargo add vaelx-auth-oidc
```

```rust
use vaelx_auth_oidc::{OidcProvider, OidcProviderConfig, SigningAlgorithm};

fn main() {
    let config = OidcProviderConfig::new("https://auth.example.com", [0x42_u8; 32])
        .with_signing_algorithm(SigningAlgorithm::Es384);
    let provider = OidcProvider::new(config).expect("valid oidc config");

    let doc = provider.discovery();
    let jwks = provider.jwks().expect("jwks");
    assert_eq!(doc.issuer, "https://auth.example.com");
    assert!(!jwks.keys.is_empty());
}
```

## 📄 License

Licensed under the [MIT License](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md).

By [x0craft](https://github.com/x0craft).
