# Changelog

All notable changes to `rs-vaelx-auth` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this workspace uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-14

### Added

- Multi-crate authentication workspace under `#![forbid(unsafe_code)]` with Rust 1.100 MSRV and `neotales-dbapi` / `neotales-migration` storage (zero `sqlx`).
- `vaelx-auth-core`: domain models, `AuthStore` async trait, `SEEDED_ROLES`, conditional `AuthModules`, and post-commit `AuditHook` / `AuditTraceContext` extensions.
- `vaelx-auth`: Argon2id + bcrypt auto-upgrade, keyed BLAKE3 token hashing, `SessionCache`, `FinishedSignIn` MFA challenge flow, WebAuthn passkeys, social OIDC flows, RBAC + inherited groups, and API keys.
- `vaelx-auth-verify`: offline `ES384` and `EdDSA` (`Ed25519`) JWT verifier with `require_token_use`, `nbf` checks, `use = "sig"` key filtering, and mixed-family JWKS support.
- `vaelx-auth-oidc`: OpenID Connect provider supporting `ES384` (default) and `EdDSA`, truncated 16-byte SHA-256 RFC 7638 thumbprint `kid`s, `S256` PKCE, refresh rotation, introspection, revocation, and bounded state stores.
- `vaelx-auth-store-sqlite`, `vaelx-auth-store-postgres`, `vaelx-auth-store-mysql`, and `vaelx-auth-store-mssql` storage adapters and schema migration modules.
- `vaelx-axum-auth`: Axum router, `AuthenticatedUser` / `OptionalAuthUser` extractors, Tower `RequireAuthLayer`, CSRF/Origin protections, API-key allowlists, and right-to-left `trusted_proxy_hops` parsing.
- `vaelx-laravel-auth`: Laravel Rust (`0.2`) service provider, `VaelGuard` / `VaelSessionGuard` / `VaelApiKeyGuard`, `RequireRole` / `RequirePermission` / `RequireGroup` / `RequireScope` middlewares, `register_routes` / `register_admin_routes`, and 4-dialect `auth_migration_modules_for_dialect` registry.

### Changed

- Set `TenantResolutionConfig::auto_create` default to `false` across both `vaelx-axum-auth` and `vaelx-laravel-auth` and bounded in-memory `ensured_tenants` caches.
- Split `vaelx-laravel-auth` routes so administrative RBAC, membership, group, and invitation issuance endpoints live in `register_admin_routes` behind role + session authorization (`mount_admin_routes = false` by default).
- Updated `RequireRole`, `RequirePermission`, and `RequireGroup` middlewares in both HTTP adapters to deny API-key principals unless explicit `require_scope` / `require_scopes` checks are configured and satisfied.
- Emitted remaining session TTL via cookie `Max-Age` on sign-in and sliding extension across both `vaelx-axum-auth` and `vaelx-laravel-auth`.
- Constructed dialect-specific `MigrationModule` metadata per backend via `auth_migration_modules_for_dialect` preserving distinct schema fingerprints and managed object lists across SQLite, PostgreSQL, MySQL, and MSSQL.
- Isolated HTTP adapter feature gates (`session` vs `password` vs `apikeys` vs `passkey` vs `social`) so `vaelx-laravel-auth` compiles cleanly without SQLite when targeting `postgres,social`.

### Security

- Required authenticated caller session binding in `vaelx-laravel-auth` `issue_api_key` (rejecting cross-user `user_id` spoofing with `403`) and session + admin role verification across all admin/RBAC handlers.
- Fixed cross-tenant RBAC checks in `vaelx-laravel-auth` middleware so `resolve_user_and_auth` binds to `auth.for_tenant(user.tenant_id)` after verifying tenant parity.
- Enforced `Origin` / `Sec-Fetch-Site` and constant-time 32-byte OS-random double-submit CSRF validation on cookie-authenticated mutations across both `vaelx-axum-auth` and `vaelx-laravel-auth` with CSRF token rotation on login.
- Disallowed unrestricted `["*"]` wildcard API key minting and intersection-bounded scope rotation across both HTTP adapters.
- Enforced server-side WebAuthn `rp_id` and `origin` configuration in `vaelx-laravel-auth`, rejecting client-supplied `rp_id` / `origin` overrides (`400`).
- Prioritized explicit `X-Api-Key` / `Authorization: Bearer` headers over ambient session cookies with no silent fallback on invalid API keys.
- Replaced naive leftmost `X-Forwarded-For` parsing with right-to-left `trusted_proxy_hops` IP resolution.

### Fixed

- Fixed Tower `RequireAuthMiddleware` readiness in `vaelx-axum-auth` to invoke the polled inner service via `std::mem::replace` rather than an unpolled clone.
- Preserved `5xx` error responses on backing store failures while still clearing browser session cookies during sign-out.
- Fixed hardcoded `0` TTL / non-blocking sync lock edge cases and store transaction invariants across `auth-core`, `auth`, `auth-verify`, `auth-oidc`, and all four SQL store adapters.

[0.1.0]: https://github.com/neotales/rs-vaelx-auth/releases/tag/v0.1.0
