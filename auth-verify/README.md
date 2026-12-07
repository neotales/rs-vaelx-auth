# vaelx-auth-verify

Zero-database stateless EdDSA (`Ed25519`) JWT and JWKS verifier for OIDC tokens.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-vaelx-auth)

By [x0craft](https://github.com/x0craft).

<!-- badges: crates.io, docs.rs, CI. Add once the first version exists. -->

## Install

```sh
cargo add vaelx-auth-verify
```

## What you can do 🪪

**Verify access and ID tokens with zero database or network hops.** Load a JWKS JSON document once and validate Ed25519 signatures, issuer, audience, expiry, and granted scopes in process.

```rust,no_run
use time::OffsetDateTime;
use vaelx_auth_verify::{TokenVerifier, VerifyError};

fn verify_token(jwks_json: &str, bearer: &str) -> Result<(), VerifyError> {
    let verifier = TokenVerifier::from_jwks_json(jwks_json)?
        .require_issuer("https://auth.example.test")
        .require_audience("gateway");

    let claims = verifier.verify(bearer, OffsetDateTime::now_utc())?;
    assert!(claims.has_scope("openid"));
    Ok(())
}
```

## Licence

[MIT](LICENSE.md)
