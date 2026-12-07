# vaelx-auth-oidc

OpenID Connect 1.0 and OAuth 2.0 Identity Provider engine with rotating Ed25519 JWKS, PKCE, and refresh rotation.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-vaelx-auth)

By [x0craft](https://github.com/x0craft).

<!-- badges: crates.io, docs.rs, CI. Add once the first version exists. -->

## Install

```sh
cargo add vaelx-auth-oidc
```

## What you can do 🔑

**Issue standard OIDC discovery, JWKS, and signed tokens.** Supports rotating Ed25519 (`EdDSA`) signing keys, RFC 7638 key thumbprints, Authorization Code with PKCE (`S256`), refresh token rotation with reuse detection, `client_credentials` scope attenuation, introspection, revocation, and UserInfo endpoints.

**Pair with `vaelx-auth-verify`.** Resource gateways consume the emitted JWKS document directly with zero per-request database lookup.

## Licence

[MIT](LICENSE.md)
