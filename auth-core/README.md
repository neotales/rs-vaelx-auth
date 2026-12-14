<div align="center">

<picture>
  <img src="https://github.com/neotales/brand/raw/main/assets/logo.png" alt="Neotales" width="160">
</picture>

# vaelx-auth-core

**Core models, `AuthStore` trait, audit hooks, and schema module definitions.**

[![crates.io](https://img.shields.io/crates/v/vaelx-auth-core.svg)](https://crates.io/crates/vaelx-auth-core)
[![docs.rs](https://docs.rs/vaelx-auth-core/badge.svg)](https://docs.rs/vaelx-auth-core)
[![CI](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-vaelx-auth/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md)

</div>

`vaelx-auth-core` defines the storage-agnostic types and async `AuthStore` contract shared by `vaelx-auth`, storage adapters, and HTTP framework integrations.

## ✨ Features

- Shared domain structs (`User`, `Session`, `ApiKey`, `Membership`, `RoleRecord`, `PermissionRecord`, `GroupRecord`, `PasskeyRecord`, `AuditEvent`).
- `AuthError` enum implementing `std::fmt::Display` and `std::error::Error`.
- Seeded tenant roles (`SEEDED_ROLES = ["owner", "admin", "member"]`).
- Conditional schema feature toggles via `AuthModules` (`core`, `sessions`, `rbac`, `groups`, `api_keys`, `mfa`, `passkeys`, `social`, `auditing`) with validation.
- Structured post-commit `AuditHook`, `AuditHookEvent`, `AuditHookMode`, and `AuditTraceContext` extensions.
- `#![forbid(unsafe_code)]`.

## 🚀 Quick start

```sh
cargo add vaelx-auth-core
```

```rust
use vaelx_auth_core::{AuthModules, SEEDED_ROLES};

fn main() {
    let modules = AuthModules::core_only().with_rbac(true);
    assert!(modules.validate().is_ok());
    assert!(modules.rbac);
    assert_eq!(SEEDED_ROLES, ["owner", "admin", "member"]);
}
```

## 📄 License

Licensed under the [MIT License](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md).

By [x0craft](https://github.com/x0craft).
