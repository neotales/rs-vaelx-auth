#![forbid(unsafe_code)]
//! Embeddable Vael Auth for `laravel-rust` over `neotales-dbapi`.
//!
//! This crate replaces Laravel Rust's built-in bcrypt/`SQLx` auth stack with
//! [`vaelx_auth`] (Argon2id + legacy bcrypt auto-upgrade, keyed BLAKE3 session
//! and token digests, API keys, RBAC, and transactional audit trails) backed by
//! `neotales-dbapi`.
//!
//! # Quick start
//!
//! ```no_run
//! use laravel::Application;
//! use laravel::auth::{Authenticate, Authenticated};
//! use laravel::config::Env;
//! use vaelx_laravel_dbapi::{DbapiConfig, DbapiExt};
//! use vaelx_laravel_auth::{VaelAuthConfig, VaelAuthExt, VaelGuard, VaelUser};
//!
//! async fn me(user: Authenticated<VaelUser>) -> String {
//!     format!("user {}", user.id)
//! }
//!
//! let key = [0x42_u8; 32];
//! let app = Application::configure()
//!     .with_dbapi(DbapiConfig::from_env(&Env::default()))
//!     .with_vael_auth(
//!         VaelAuthConfig::from_dbapi("acme", key)
//!             .cookie_secure(false)
//!             .api_keys("vael")
//!             .roles(true)
//!             .auditing(true),
//!     )
//!     .with_routing(|routing, _| {
//!         routing.web(|route| {
//!             route.get("/me", me).middleware(Authenticate::via::<VaelGuard>());
//!         });
//!     })
//!     .create();
//! ```

mod config;
mod guards;
mod middleware;
pub mod models;
mod provider;
mod routes;
mod service;
mod user;

pub use config::{
    CsrfPolicy, ProofCallback, StoreSource, TenantResolutionConfig, TokenKind, VaelAuthConfig,
};
pub use guards::{VaelApiKeyGuard, VaelGuard, VaelSessionGuard, VaelUserProvider};
pub use middleware::{RequireGroup, RequirePermission, RequireRole, RequireScope};
pub use models::{
    VaelApiKeyModel, VaelGroupModel, VaelRoleModel, VaelTenantModel, VaelUserModel, id_query_value,
};
pub use provider::{VaelAuthExt, VaelAuthServiceProvider};
pub use routes::{register_admin_routes, register_routes};
pub use service::{
    SharedAuthStore, VaelAuth, auth_migration_modules, auth_migration_modules_for_dialect,
};
pub use user::{AuthMethod, VaelUser};
pub use vaelx_auth::{Policy, Secret};
pub use vaelx_auth_core::{
    ApiKeySummary, AuditHook, AuditHookEvent, AuditHookMode, AuditTraceContext, AuthError,
    AuthModules, AuthStore, EffectiveAccess, GroupRecord, Id, Membership, MembershipStatus,
    NoopAuditHook, PermissionRecord, Purpose, RoleRecord, SEEDED_ROLES, Timestamp,
};
