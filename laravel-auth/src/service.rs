//! Vael Auth service registered as a singleton in Laravel's container.

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use laravel::auth::AuthenticateVia;
#[cfg(feature = "apikeys")]
use vaelx_auth::ApiKeys;
#[cfg(feature = "session")]
use vaelx_auth::SessionCache;
use vaelx_auth::{Auth, Policy};
#[cfg(feature = "password")]
use vaelx_auth::{hash_password, verify_password};
use vaelx_auth_core::{
    ApiKey, ApiKeySummary, AuditEvent, AuditHook, AuditHookMode, AuthError, AuthModules, AuthStore,
    EffectiveAccess, GroupRecord, Id, Invitation, Membership, MembershipStatus, MfaFactor, OneTime,
    PasskeyRecord, PasswordCredential, PermissionRecord, Purpose, RoleRecord, Session, Timestamp,
    User,
};
use vaelx_laravel_dbapi::{MigrationModule, MigrationRegistryError};
use zeroize::Zeroizing;

use crate::config::{ProofCallback, StoreSource, TenantResolutionConfig, VaelAuthConfig};
use crate::guards::VaelGuard;
#[cfg(any(feature = "session", feature = "apikeys"))]
use crate::user::{AuthMethod, VaelUser};

const MAX_ENSURED_TENANTS: usize = 1024;

#[derive(Debug, Default)]
struct BoundedTenantCache {
    set: HashSet<Id>,
    order: VecDeque<Id>,
}

impl BoundedTenantCache {
    fn with_initial(tenant_id: Id) -> Self {
        let mut cache = Self::default();
        cache.insert(tenant_id);
        cache
    }

    fn contains(&self, id: &Id) -> bool {
        self.set.contains(id)
    }

    fn insert(&mut self, id: Id) {
        if self.set.contains(&id) {
            return;
        }
        if self.set.len() >= MAX_ENSURED_TENANTS
            && let Some(evicted) = self.order.pop_front()
        {
            self.set.remove(&evicted);
        }
        self.set.insert(id);
        self.order.push_back(id);
    }
}

const TENANT_NAMESPACE: Id = Id::from_bytes([
    0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
]);

/// Cloneable `AuthStore` adapter wrapping `Arc<dyn AuthStore>` so [`Auth`] works without type
/// parameters on the store backend.
#[derive(Clone)]
pub struct SharedAuthStore(pub Arc<dyn AuthStore>);

impl fmt::Debug for SharedAuthStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SharedAuthStore").finish_non_exhaustive()
    }
}

#[async_trait]
impl AuthStore for SharedAuthStore {
    async fn save_mfa(&self, user: Id, secret_crypt: &[u8], key_id: &str) -> Result<(), AuthError> {
        self.0.save_mfa(user, secret_crypt, key_id).await
    }

    async fn load_mfa(&self, user: Id) -> Result<MfaFactor, AuthError> {
        self.0.load_mfa(user).await
    }

    async fn enable_mfa(
        &self,
        user: Id,
        secret_crypt: &[u8],
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.enable_mfa(user, secret_crypt, now).await
    }

    async fn insert_recovery_code(&self, id: Id, user: Id, digest: &[u8]) -> Result<(), AuthError> {
        self.0.insert_recovery_code(id, user, digest).await
    }

    async fn consume_recovery_code(
        &self,
        user: Id,
        digest: &[u8],
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.consume_recovery_code(user, digest, now).await
    }

    async fn create_mfa_pending(
        &self,
        digest: &[u8],
        user: Id,
        tenant: Id,
        expected_hash: &str,
        replacement_hash: Option<&str>,
        expires: Timestamp,
    ) -> Result<(), AuthError> {
        self.0
            .create_mfa_pending(
                digest,
                user,
                tenant,
                expected_hash,
                replacement_hash,
                expires,
            )
            .await
    }

    async fn complete_mfa_login(
        &self,
        digest: &[u8],
        session: &Session,
        recovery_digest: Option<&[u8]>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0
            .complete_mfa_login(digest, session, recovery_digest, audit, now)
            .await
    }

    async fn record_mfa_failure(
        &self,
        digest: &[u8],
        max_attempts: i32,
        audit: Option<AuditEvent>,
        now: Timestamp,
        until: Timestamp,
        limit: i32,
    ) -> Result<(), AuthError> {
        self.0
            .record_mfa_failure(digest, max_attempts, audit, now, until, limit)
            .await
    }

    async fn mfa_pending_user(&self, digest: &[u8], now: Timestamp) -> Result<Id, AuthError> {
        self.0.mfa_pending_user(digest, now).await
    }

    fn supports_passkeys(&self) -> bool {
        self.0.supports_passkeys()
    }

    async fn save_passkey_ceremony(
        &self,
        user: Id,
        kind: &str,
        challenge: &[u8],
        ceremony: &str,
        expires: Timestamp,
    ) -> Result<(), AuthError> {
        self.0
            .save_passkey_ceremony(user, kind, challenge, ceremony, expires)
            .await
    }

    async fn load_passkey_ceremony(
        &self,
        kind: &str,
        challenge: &[u8],
        now: Timestamp,
    ) -> Result<(Id, String), AuthError> {
        self.0.load_passkey_ceremony(kind, challenge, now).await
    }

    async fn complete_passkey_registration(
        &self,
        user: Id,
        kind: &str,
        challenge: &[u8],
        passkey: &PasskeyRecord,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0
            .complete_passkey_registration(user, kind, challenge, passkey, audit, now)
            .await
    }

    async fn list_passkeys(&self, user: Id) -> Result<Vec<PasskeyRecord>, AuthError> {
        self.0.list_passkeys(user).await
    }

    async fn complete_passkey_login(
        &self,
        kind: &str,
        challenge: &[u8],
        session: &Session,
        passkey: &PasskeyRecord,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0
            .complete_passkey_login(kind, challenge, session, passkey, audit, now)
            .await
    }

    async fn user_tenant(&self, user: Id) -> Result<Id, AuthError> {
        self.0.user_tenant(user).await
    }

    async fn create_tenant(&self, id: Id, name: &str, now: Timestamp) -> Result<(), AuthError> {
        self.0.create_tenant(id, name, now).await
    }

    async fn create_user(
        &self,
        user: &User,
        hash: &str,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.create_user(user, hash, audit, now).await
    }

    async fn find_user(&self, tenant: Id, email: &str) -> Result<User, AuthError> {
        self.0.find_user(tenant, email).await
    }

    async fn password(&self, user: Id) -> Result<PasswordCredential, AuthError> {
        self.0.password(user).await
    }

    async fn record_failure(
        &self,
        user: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
        until: Timestamp,
        limit: i32,
    ) -> Result<(), AuthError> {
        self.0.record_failure(user, audit, now, until, limit).await
    }

    async fn complete_login(
        &self,
        session: &Session,
        expected_hash: &str,
        replacement: Option<&str>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0
            .complete_login(session, expected_hash, replacement, audit, now)
            .await
    }

    async fn create_direct_session(
        &self,
        session: &Session,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.create_direct_session(session, audit, now).await
    }

    async fn find_session(&self, digest: &[u8], now: Timestamp) -> Result<Session, AuthError> {
        self.0.find_session(digest, now).await
    }

    async fn extend_session(
        &self,
        digest: &[u8],
        expires_at: Timestamp,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.extend_session(digest, expires_at, audit, now).await
    }

    async fn revoke_session(
        &self,
        digest: &[u8],
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.revoke_session(digest, audit, now).await
    }

    async fn list_sessions(&self, user: Id, now: Timestamp) -> Result<Vec<Session>, AuthError> {
        self.0.list_sessions(user, now).await
    }

    async fn revoke_session_by_id(
        &self,
        user: Id,
        session: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.revoke_session_by_id(user, session, audit, now).await
    }

    async fn revoke_sessions(
        &self,
        user: Id,
        keep: Option<Id>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.revoke_sessions(user, keep, audit, now).await
    }

    async fn change_password(
        &self,
        user: Id,
        keep: Id,
        expected_hash: &str,
        hash: &str,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0
            .change_password(user, keep, expected_hash, hash, audit, now)
            .await
    }

    async fn change_email(
        &self,
        user: Id,
        tenant: Id,
        email: &str,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.change_email(user, tenant, email, audit, now).await
    }

    async fn delete_user(
        &self,
        user: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.delete_user(user, audit, now).await
    }

    async fn create_one_time(
        &self,
        proof: &OneTime,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.create_one_time(proof, audit, now).await
    }

    async fn consume_one_time(
        &self,
        purpose: Purpose,
        digest: &[u8],
        hash: Option<&str>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Id, AuthError> {
        self.0
            .consume_one_time(purpose, digest, hash, audit, now)
            .await
    }

    async fn complete_email_sign_in(
        &self,
        digest: &[u8],
        session_id: Id,
        session_digest: &[u8],
        expires_at: Timestamp,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Session, AuthError> {
        self.0
            .complete_email_sign_in(digest, session_id, session_digest, expires_at, audit, now)
            .await
    }

    #[cfg(feature = "social")]
    async fn create_social_state(
        &self,
        digest: &[u8],
        tenant: Id,
        provider: &str,
        expires_at: Timestamp,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0
            .create_social_state(digest, tenant, provider, expires_at, now)
            .await
    }

    #[cfg(feature = "social")]
    async fn check_social_state(
        &self,
        digest: &[u8],
        tenant: Id,
        provider: &str,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0
            .check_social_state(digest, tenant, provider, now)
            .await
    }

    #[cfg(feature = "social")]
    async fn complete_social_sign_in(
        &self,
        state_digest: &[u8],
        tenant: Id,
        provider: &str,
        subject: &str,
        email: &str,
        email_verified: bool,
        session_id: Id,
        session_digest: &[u8],
        expires_at: Timestamp,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Session, AuthError> {
        self.0
            .complete_social_sign_in(
                state_digest,
                tenant,
                provider,
                subject,
                email,
                email_verified,
                session_id,
                session_digest,
                expires_at,
                audit,
                now,
            )
            .await
    }

    async fn create_api_key(&self, key: &ApiKey, now: Timestamp) -> Result<(), AuthError> {
        self.0.create_api_key(key, now).await
    }

    async fn find_api_key(
        &self,
        digest: &[u8],
        prefix: &str,
        now: Timestamp,
    ) -> Result<ApiKey, AuthError> {
        self.0.find_api_key(digest, prefix, now).await
    }

    async fn revoke_api_key(
        &self,
        user: Id,
        key: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.revoke_api_key(user, key, audit, now).await
    }

    async fn record_api_key_use(&self, key: Id, now: Timestamp) -> Result<(), AuthError> {
        self.0.record_api_key_use(key, now).await
    }

    async fn insert_audit(&self, event: &AuditEvent, now: Timestamp) -> Result<(), AuthError> {
        self.0.insert_audit(event, now).await
    }

    async fn suspend_tenant(&self, tenant: Id, now: Timestamp) -> Result<(), AuthError> {
        self.0.suspend_tenant(tenant, now).await
    }

    async fn create_membership(
        &self,
        membership: &Membership,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.create_membership(membership, audit, now).await
    }

    async fn find_membership(&self, tenant: Id, user: Id) -> Result<Membership, AuthError> {
        self.0.find_membership(tenant, user).await
    }

    async fn set_membership_status(
        &self,
        membership: Id,
        status: MembershipStatus,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Membership, AuthError> {
        self.0
            .set_membership_status(membership, status, audit, now)
            .await
    }

    async fn create_permission(&self, id: Id, tenant: Id, name: &str) -> Result<(), AuthError> {
        self.0.create_permission(id, tenant, name).await
    }

    async fn create_role(&self, id: Id, tenant: Id, name: &str) -> Result<(), AuthError> {
        self.0.create_role(id, tenant, name).await
    }

    async fn create_group(
        &self,
        id: Id,
        tenant: Id,
        name: &str,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.create_group(id, tenant, name, now).await
    }

    async fn add_group_member(
        &self,
        tenant: Id,
        group: Id,
        membership: Id,
    ) -> Result<(), AuthError> {
        self.0.add_group_member(tenant, group, membership).await
    }

    async fn remove_group_member(
        &self,
        tenant: Id,
        group: Id,
        membership: Id,
    ) -> Result<(), AuthError> {
        self.0.remove_group_member(tenant, group, membership).await
    }

    async fn assign_role(
        &self,
        membership: Id,
        role: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Membership, AuthError> {
        self.0.assign_role(membership, role, audit, now).await
    }

    async fn create_invitation(
        &self,
        invitation: &Invitation,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.create_invitation(invitation, audit, now).await
    }

    async fn accept_invitation(
        &self,
        id: Id,
        digest: &[u8],
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Membership, AuthError> {
        self.0.accept_invitation(id, digest, audit, now).await
    }

    async fn has_role(&self, tenant: Id, user: Id, role: &str) -> Result<bool, AuthError> {
        self.0.has_role(tenant, user, role).await
    }

    async fn has_permission(
        &self,
        tenant: Id,
        user: Id,
        permission: &str,
    ) -> Result<bool, AuthError> {
        self.0.has_permission(tenant, user, permission).await
    }

    async fn list_roles(&self, tenant: Id) -> Result<Vec<RoleRecord>, AuthError> {
        self.0.list_roles(tenant).await
    }

    async fn list_permissions(&self, tenant: Id) -> Result<Vec<PermissionRecord>, AuthError> {
        self.0.list_permissions(tenant).await
    }

    async fn grant_permission_to_role(
        &self,
        tenant: Id,
        role: Id,
        permission: Id,
    ) -> Result<(), AuthError> {
        self.0
            .grant_permission_to_role(tenant, role, permission)
            .await
    }

    async fn revoke_permission_from_role(
        &self,
        tenant: Id,
        role: Id,
        permission: Id,
    ) -> Result<(), AuthError> {
        self.0
            .revoke_permission_from_role(tenant, role, permission)
            .await
    }

    async fn revoke_role(
        &self,
        membership: Id,
        role: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.revoke_role(membership, role, audit, now).await
    }

    async fn list_groups(&self, tenant: Id) -> Result<Vec<GroupRecord>, AuthError> {
        self.0.list_groups(tenant).await
    }

    async fn list_group_members(&self, tenant: Id, group: Id) -> Result<Vec<Id>, AuthError> {
        self.0.list_group_members(tenant, group).await
    }

    async fn assign_role_to_group(&self, tenant: Id, group: Id, role: Id) -> Result<(), AuthError> {
        self.0.assign_role_to_group(tenant, group, role).await
    }

    async fn remove_role_from_group(
        &self,
        tenant: Id,
        group: Id,
        role: Id,
    ) -> Result<(), AuthError> {
        self.0.remove_role_from_group(tenant, group, role).await
    }

    async fn in_group(&self, tenant: Id, user: Id, group: &str) -> Result<bool, AuthError> {
        self.0.in_group(tenant, user, group).await
    }

    async fn effective_access(&self, tenant: Id, user: Id) -> Result<EffectiveAccess, AuthError> {
        self.0.effective_access(tenant, user).await
    }

    async fn rotate_api_key(
        &self,
        user: Id,
        old_key: Id,
        new_key: &ApiKey,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<ApiKey, AuthError> {
        self.0
            .rotate_api_key(user, old_key, new_key, audit, now)
            .await
    }

    async fn list_user_api_keys(
        &self,
        tenant: Id,
        user: Id,
    ) -> Result<Vec<ApiKeySummary>, AuthError> {
        self.0.list_user_api_keys(tenant, user).await
    }
}

#[cfg(any(
    feature = "sqlite",
    feature = "postgres",
    feature = "mysql",
    feature = "mssql"
))]
fn build_single_dialect_module(
    name: &str,
    depends_on: &[&str],
    enabled: bool,
    fingerprint: &str,
    objects: impl IntoIterator<Item = String>,
    dialect: neotales_dbapi::Dialect,
    col: neotales_migration::Migrations,
) -> Result<MigrationModule, MigrationRegistryError> {
    let mut module = MigrationModule::new(name, fingerprint)?
        .enabled(enabled)
        .managed_objects(objects)
        .dialect(dialect, col);
    for dep in depends_on {
        module = module.depends_on(*dep);
    }
    Ok(module)
}

/// Converts conditional Vael Auth [`AuthModules`] into dialect-specific [`MigrationModule`]
/// entries matching that driver's standalone `schema::module_specs` fingerprint, managed objects,
/// and ordered migrations (`v1`, plus `v2` where defined).
///
/// # Errors
/// Returns [`MigrationRegistryError`] if `modules` fails validation, the requested `dialect`
/// feature is disabled or unsupported, or module definitions fail validation.
pub fn auth_migration_modules_for_dialect(
    dialect: neotales_dbapi::Dialect,
    modules: AuthModules,
) -> Result<Vec<MigrationModule>, MigrationRegistryError> {
    modules
        .validate()
        .map_err(|_| MigrationRegistryError::InvalidModule("auth_groups".to_owned()))?;

    let mut entries: Vec<MigrationModule> = Vec::new();
    match dialect {
        #[cfg(feature = "sqlite")]
        neotales_dbapi::Dialect::Sqlite => {
            for spec in vaelx_auth_store_sqlite::schema::module_specs(modules) {
                let col = spec
                    .migrations()
                    .map_err(|_| MigrationRegistryError::InvalidModule(spec.name.to_owned()))?;
                entries.push(build_single_dialect_module(
                    spec.name,
                    spec.depends_on,
                    spec.enabled,
                    spec.fingerprint,
                    spec.managed_objects.iter().map(|s| (*s).to_owned()),
                    neotales_dbapi::Dialect::Sqlite,
                    col,
                )?);
            }
            Ok(entries)
        }
        #[cfg(feature = "postgres")]
        neotales_dbapi::Dialect::Postgres => {
            for spec in vaelx_auth_store_postgres::schema::module_specs(modules) {
                let col = spec
                    .migrations()
                    .map_err(|_| MigrationRegistryError::InvalidModule(spec.name.to_owned()))?;
                entries.push(build_single_dialect_module(
                    spec.name,
                    spec.depends_on,
                    spec.enabled,
                    spec.fingerprint,
                    spec.managed_objects
                        .iter()
                        .map(|(schema, tbl)| format!("{schema}.{tbl}")),
                    neotales_dbapi::Dialect::Postgres,
                    col,
                )?);
            }
            Ok(entries)
        }
        #[cfg(feature = "mysql")]
        neotales_dbapi::Dialect::MySql => {
            for spec in vaelx_auth_store_mysql::schema::module_specs(modules) {
                let col = spec
                    .migrations()
                    .map_err(|_| MigrationRegistryError::InvalidModule(spec.name.to_owned()))?;
                entries.push(build_single_dialect_module(
                    spec.name,
                    spec.depends_on,
                    spec.enabled,
                    spec.fingerprint,
                    spec.managed_objects.iter().map(|s| (*s).to_owned()),
                    neotales_dbapi::Dialect::MySql,
                    col,
                )?);
            }
            Ok(entries)
        }
        #[cfg(feature = "mssql")]
        neotales_dbapi::Dialect::Mssql => {
            for spec in vaelx_auth_store_mssql::schema::module_specs(modules) {
                let col = spec
                    .migrations()
                    .map_err(|_| MigrationRegistryError::InvalidModule(spec.name.to_owned()))?;
                entries.push(build_single_dialect_module(
                    spec.name,
                    spec.depends_on,
                    spec.enabled,
                    spec.fingerprint,
                    spec.managed_objects
                        .iter()
                        .map(|(schema, tbl)| format!("{schema}.{tbl}")),
                    neotales_dbapi::Dialect::Mssql,
                    col,
                )?);
            }
            Ok(entries)
        }
        other => {
            let _ = &mut entries;
            Err(MigrationRegistryError::UnsupportedDialect(other))
        }
    }
}

/// Converts conditional Vael Auth [`AuthModules`] into [`MigrationModule`] entries compatible
/// with [`vaelx_laravel_dbapi::MigrationRegistry`].
///
/// When only a single store backend feature is enabled, entries carry that dialect's exact
/// standalone fingerprint and managed object list. When multiple backend features are compiled
/// simultaneously, prefer [`auth_migration_modules_for_dialect`] so non-SQLite databases preserve
/// their dialect-specific fingerprints and object lists.
///
/// # Errors
/// Returns [`MigrationRegistryError`] if module definitions fail validation.
#[allow(clippy::too_many_lines)]
pub fn auth_migration_modules(
    modules: AuthModules,
) -> Result<Vec<MigrationModule>, MigrationRegistryError> {
    modules
        .validate()
        .map_err(|_| MigrationRegistryError::InvalidModule("auth_groups".to_owned()))?;

    #[cfg(not(any(
        feature = "sqlite",
        feature = "postgres",
        feature = "mysql",
        feature = "mssql"
    )))]
    {
        Ok(Vec::new())
    }

    #[cfg(all(
        feature = "sqlite",
        not(any(feature = "postgres", feature = "mysql", feature = "mssql"))
    ))]
    {
        auth_migration_modules_for_dialect(neotales_dbapi::Dialect::Sqlite, modules)
    }

    #[cfg(all(
        feature = "postgres",
        not(any(feature = "sqlite", feature = "mysql", feature = "mssql"))
    ))]
    {
        auth_migration_modules_for_dialect(neotales_dbapi::Dialect::Postgres, modules)
    }

    #[cfg(all(
        feature = "mysql",
        not(any(feature = "sqlite", feature = "postgres", feature = "mssql"))
    ))]
    {
        auth_migration_modules_for_dialect(neotales_dbapi::Dialect::MySql, modules)
    }

    #[cfg(all(
        feature = "mssql",
        not(any(feature = "sqlite", feature = "postgres", feature = "mysql"))
    ))]
    {
        auth_migration_modules_for_dialect(neotales_dbapi::Dialect::Mssql, modules)
    }

    #[cfg(any(
        all(feature = "sqlite", feature = "postgres"),
        all(feature = "sqlite", feature = "mysql"),
        all(feature = "sqlite", feature = "mssql"),
        all(feature = "postgres", feature = "mysql"),
        all(feature = "postgres", feature = "mssql"),
        all(feature = "mysql", feature = "mssql")
    ))]
    {
        let mut entries: Vec<MigrationModule> = Vec::new();
        let attach = |entries: &mut Vec<MigrationModule>,
                      name: &str,
                      depends_on: &[&str],
                      enabled: bool,
                      fingerprint: &str,
                      objects: Vec<String>,
                      dialect: neotales_dbapi::Dialect,
                      col: neotales_migration::Migrations|
         -> Result<(), MigrationRegistryError> {
            if let Some(existing) = entries.iter_mut().find(|m| m.name() == name) {
                let updated = std::mem::replace(existing, MigrationModule::new(name, fingerprint)?)
                    .dialect(dialect, col);
                *existing = updated;
            } else {
                entries.push(build_single_dialect_module(
                    name,
                    depends_on,
                    enabled,
                    fingerprint,
                    objects,
                    dialect,
                    col,
                )?);
            }
            Ok(())
        };

        #[cfg(feature = "sqlite")]
        for spec in vaelx_auth_store_sqlite::schema::module_specs(modules) {
            let col = spec
                .migrations()
                .map_err(|_| MigrationRegistryError::InvalidModule(spec.name.to_owned()))?;
            attach(
                &mut entries,
                spec.name,
                spec.depends_on,
                spec.enabled,
                spec.fingerprint,
                spec.managed_objects
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
                neotales_dbapi::Dialect::Sqlite,
                col,
            )?;
        }

        #[cfg(feature = "postgres")]
        for spec in vaelx_auth_store_postgres::schema::module_specs(modules) {
            let col = spec
                .migrations()
                .map_err(|_| MigrationRegistryError::InvalidModule(spec.name.to_owned()))?;
            attach(
                &mut entries,
                spec.name,
                spec.depends_on,
                spec.enabled,
                spec.fingerprint,
                spec.managed_objects
                    .iter()
                    .map(|(schema, tbl)| format!("{schema}.{tbl}"))
                    .collect(),
                neotales_dbapi::Dialect::Postgres,
                col,
            )?;
        }

        #[cfg(feature = "mysql")]
        for spec in vaelx_auth_store_mysql::schema::module_specs(modules) {
            let col = spec
                .migrations()
                .map_err(|_| MigrationRegistryError::InvalidModule(spec.name.to_owned()))?;
            attach(
                &mut entries,
                spec.name,
                spec.depends_on,
                spec.enabled,
                spec.fingerprint,
                spec.managed_objects
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
                neotales_dbapi::Dialect::MySql,
                col,
            )?;
        }

        #[cfg(feature = "mssql")]
        for spec in vaelx_auth_store_mssql::schema::module_specs(modules) {
            let col = spec
                .migrations()
                .map_err(|_| MigrationRegistryError::InvalidModule(spec.name.to_owned()))?;
            attach(
                &mut entries,
                spec.name,
                spec.depends_on,
                spec.enabled,
                spec.fingerprint,
                spec.managed_objects
                    .iter()
                    .map(|(schema, tbl)| format!("{schema}.{tbl}"))
                    .collect(),
                neotales_dbapi::Dialect::Mssql,
                col,
            )?;
        }

        Ok(entries)
    }
}

#[allow(clippy::too_many_lines)]
async fn open_from_dbapi(
    container: &laravel::container::Container,
    connection: Option<&str>,
    modules: AuthModules,
    ledger: &str,
) -> laravel::Result<(Arc<dyn AuthStore>, bool)> {
    let _ = (modules, ledger);
    let manager = container
        .resolve::<vaelx_laravel_dbapi::DbapiManager>()
        .await?;
    let dialect = manager.dialect(connection).ok_or_else(|| {
        laravel::Error::msg("vael-auth FromDbapi connection has no configured dialect")
    })?;
    match dialect {
        neotales_dbapi::Dialect::Sqlite => {
            #[cfg(feature = "sqlite")]
            {
                let sqlite_pool = manager.sqlite_pool(connection).ok_or_else(|| {
                    laravel::Error::msg(
                        "vael-auth FromDbapi store requires a SQLite handle in DbapiManager",
                    )
                })?;
                let shared = vaelx_auth_store_sqlite::SharedSqlitePool(sqlite_pool);
                vaelx_auth_store_sqlite::migrate_with_modules_and_ledger(&shared, modules, ledger)
                    .await
                    .map_err(|err| {
                        laravel::Error::msg(format!("vael-auth sqlite migrate: {err}"))
                    })?;
                Ok((
                    Arc::new(vaelx_auth_store_sqlite::SqliteStore::with_modules(
                        shared, modules,
                    )),
                    true,
                ))
            }
            #[cfg(not(feature = "sqlite"))]
            Err(laravel::Error::msg(
                "vael-auth FromDbapi resolved a SQLite connection, but `sqlite` feature is disabled",
            ))
        }
        neotales_dbapi::Dialect::Postgres => {
            if cfg!(feature = "passkey") && modules.passkeys {
                return Err(laravel::Error::msg(
                    "vael-auth `passkey` feature is only supported on SQLite; PostgreSQL built-in store does not support passkeys",
                ));
            }
            #[cfg(feature = "postgres")]
            {
                let pg_pool = manager.postgres_pool(connection).ok_or_else(|| {
                    laravel::Error::msg(
                        "vael-auth FromDbapi store requires a PostgreSQL pool in DbapiManager",
                    )
                })?;
                vaelx_auth_store_postgres::migrate_with_modules_and_ledger(
                    &pg_pool, modules, ledger,
                )
                .await
                .map_err(|err| laravel::Error::msg(format!("vael-auth postgres migrate: {err}")))?;
                Ok((
                    Arc::new(vaelx_auth_store_postgres::PostgresStore::with_modules(
                        pg_pool, modules,
                    )),
                    true,
                ))
            }
            #[cfg(not(feature = "postgres"))]
            Err(laravel::Error::msg(
                "vael-auth FromDbapi resolved a PostgreSQL connection, but `postgres` feature is disabled",
            ))
        }
        neotales_dbapi::Dialect::MySql => {
            if cfg!(feature = "passkey") && modules.passkeys {
                return Err(laravel::Error::msg(
                    "vael-auth `passkey` feature is only supported on SQLite; MySQL built-in store does not support passkeys",
                ));
            }
            #[cfg(feature = "mysql")]
            {
                let mysql_pool = manager.mysql_pool(connection).ok_or_else(|| {
                    laravel::Error::msg(
                        "vael-auth FromDbapi store requires a MySQL pool in DbapiManager",
                    )
                })?;
                vaelx_auth_store_mysql::migrate_with_modules_on_ledger(
                    mysql_pool.as_ref(),
                    modules,
                    ledger,
                )
                .await
                .map_err(|err| laravel::Error::msg(format!("vael-auth mysql migrate: {err}")))?;
                Ok((
                    Arc::new(vaelx_auth_store_mysql::MySqlStore::with_modules(
                        mysql_pool, modules,
                    )),
                    true,
                ))
            }
            #[cfg(not(feature = "mysql"))]
            Err(laravel::Error::msg(
                "vael-auth FromDbapi resolved a MySQL connection, but `mysql` feature is disabled",
            ))
        }
        neotales_dbapi::Dialect::Mssql => {
            if cfg!(feature = "passkey") && modules.passkeys {
                return Err(laravel::Error::msg(
                    "vael-auth `passkey` feature is only supported on SQLite; MSSQL built-in store does not support passkeys",
                ));
            }
            #[cfg(feature = "mssql")]
            {
                let mssql_pool = manager.mssql_pool(connection).ok_or_else(|| {
                    laravel::Error::msg(
                        "vael-auth FromDbapi store requires an MSSQL pool in DbapiManager",
                    )
                })?;
                vaelx_auth_store_mssql::migrate_with_modules_and_ledger(
                    mssql_pool.as_ref(),
                    modules,
                    ledger,
                )
                .await
                .map_err(|err| laravel::Error::msg(format!("vael-auth mssql migrate: {err}")))?;
                Ok((
                    Arc::new(vaelx_auth_store_mssql::MssqlStore::with_modules(
                        mssql_pool, modules,
                    )),
                    true,
                ))
            }
            #[cfg(not(feature = "mssql"))]
            Err(laravel::Error::msg(
                "vael-auth FromDbapi resolved an MSSQL connection, but `mssql` feature is disabled",
            ))
        }
        other => Err(laravel::Error::msg(format!(
            "vael-auth FromDbapi unsupported dialect: {other:?}"
        ))),
    }
}

async fn open_store_from_config(
    container: &laravel::container::Container,
    config: &VaelAuthConfig,
    modules: AuthModules,
    ledger: &str,
) -> laravel::Result<(Arc<dyn AuthStore>, bool)> {
    match &config.store {
        #[cfg(feature = "sqlite")]
        StoreSource::SqlitePath(path) => {
            let opened =
                vaelx_auth_store_sqlite::open_with_modules_and_ledger(path, modules, ledger)
                    .await
                    .map_err(|err| laravel::Error::msg(format!("vael-auth sqlite open: {err}")))?;
            Ok((Arc::new(opened), true))
        }
        #[cfg(feature = "sqlite")]
        StoreSource::SqliteMemory => {
            let opened =
                vaelx_auth_store_sqlite::open_memory_with_modules_and_ledger(modules, ledger)
                    .await
                    .map_err(|err| {
                        laravel::Error::msg(format!("vael-auth memory sqlite open: {err}"))
                    })?;
            Ok((Arc::new(opened), true))
        }
        StoreSource::FromDbapi { connection } => {
            open_from_dbapi(container, connection.as_deref(), modules, ledger).await
        }
        #[cfg(feature = "postgres")]
        StoreSource::Postgres(pool) => {
            if cfg!(feature = "passkey") && modules.passkeys {
                return Err(laravel::Error::msg(
                    "vael-auth `passkey` feature is only supported on SQLite; PostgreSQL built-in store does not support passkeys",
                ));
            }
            vaelx_auth_store_postgres::migrate_with_modules_and_ledger(pool, modules, ledger)
                .await
                .map_err(|err| laravel::Error::msg(format!("vael-auth postgres migrate: {err}")))?;
            Ok((
                Arc::new(vaelx_auth_store_postgres::PostgresStore::with_modules(
                    pool.clone(),
                    modules,
                )),
                true,
            ))
        }
        #[cfg(feature = "mysql")]
        StoreSource::MySql(pool) => {
            if cfg!(feature = "passkey") && modules.passkeys {
                return Err(laravel::Error::msg(
                    "vael-auth `passkey` feature is only supported on SQLite; MySQL built-in store does not support passkeys",
                ));
            }
            vaelx_auth_store_mysql::migrate_with_modules_on_ledger(pool.as_ref(), modules, ledger)
                .await
                .map_err(|err| laravel::Error::msg(format!("vael-auth mysql migrate: {err}")))?;
            Ok((
                Arc::new(vaelx_auth_store_mysql::MySqlStore::with_modules(
                    Arc::clone(pool),
                    modules,
                )),
                true,
            ))
        }
        #[cfg(feature = "mssql")]
        StoreSource::Mssql(pool) => {
            if cfg!(feature = "passkey") && modules.passkeys {
                return Err(laravel::Error::msg(
                    "vael-auth `passkey` feature is only supported on SQLite; MSSQL built-in store does not support passkeys",
                ));
            }
            vaelx_auth_store_mssql::migrate_with_modules_and_ledger(pool.as_ref(), modules, ledger)
                .await
                .map_err(|err| laravel::Error::msg(format!("vael-auth mssql migrate: {err}")))?;
            Ok((
                Arc::new(vaelx_auth_store_mssql::MssqlStore::with_modules(
                    Arc::clone(pool),
                    modules,
                )),
                true,
            ))
        }
        StoreSource::Custom(store) => Ok((Arc::clone(store), config.tenant_id.is_none())),
    }
}

/// Laravel container singleton exposing Vael Auth authentication, session validation, API keys,
/// password helpers, and RBAC checks.
#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct VaelAuth {
    store: SharedAuthStore,
    tenant_id: Id,
    digest_key: Arc<Zeroizing<[u8; 32]>>,
    policy: Policy,
    #[cfg(feature = "session")]
    session_cache: Arc<SessionCache>,
    tenant_resolution: TenantResolutionConfig,
    ensured_tenants: Arc<tokio::sync::RwLock<BoundedTenantCache>>,
    pub(crate) session_cookie: String,
    pub(crate) csrf_cookie: String,
    pub(crate) csrf_header: String,
    pub(crate) cookie_secure: bool,
    pub(crate) cookie_domain: Option<String>,
    pub(crate) origins: Option<Vec<String>>,
    pub(crate) csrf: crate::config::CsrfPolicy,
    pub(crate) auditing: bool,
    pub(crate) audit_hook: Option<Arc<dyn AuditHook>>,
    pub(crate) audit_hook_mode: AuditHookMode,
    pub(crate) audit_node: Option<String>,
    pub(crate) roles: bool,
    pub(crate) groups: bool,
    pub(crate) admin_roles: Vec<String>,
    pub(crate) api_key_prefix: Option<String>,
    pub(crate) api_key_allowed_scopes: Option<Vec<String>>,
    pub(crate) passkey_rp_id: Option<String>,
    pub(crate) passkey_origin: Option<String>,
    pub(crate) on_proof: Option<ProofCallback>,
    pub(crate) trust_proxy: bool,
    pub(crate) trusted_proxy_hops: usize,
}

impl fmt::Debug for VaelAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaelAuth")
            .field("tenant_id", &self.tenant_id)
            .field("session_cookie", &self.session_cookie)
            .field("csrf_cookie", &self.csrf_cookie)
            .field("auditing", &self.auditing)
            .field("roles", &self.roles)
            .field("groups", &self.groups)
            .field("api_key_prefix", &self.api_key_prefix)
            .finish_non_exhaustive()
    }
}

impl VaelAuth {
    /// Builds [`VaelAuth`] from a resolved Laravel container and [`VaelAuthConfig`].
    ///
    /// # Errors
    /// Fails if the digest key is missing/invalid, module flags fail validation, the store cannot
    /// be opened/migrated, or tenant creation fails with a non-conflict error.
    pub async fn from_container(
        container: &laravel::container::Container,
        config: &VaelAuthConfig,
    ) -> laravel::Result<Self> {
        if let Some(reason) = &config.key_error {
            return Err(laravel::Error::msg(reason.clone()));
        }
        let digest_key = config
            .digest_key
            .as_ref()
            .ok_or_else(|| laravel::Error::msg("VaelAuthConfig requires a 32-byte digest_key"))?;
        let modules = config.resolved_modules();
        modules.validate().map_err(|_| {
            laravel::Error::msg("auth `groups` module requires `rbac` to be enabled")
        })?;
        let ledger = config.resolved_ledger();

        let (store, should_create_tenant) =
            open_store_from_config(container, config, modules, ledger).await?;

        let tenant_id = config
            .tenant_id
            .unwrap_or_else(|| Id::new_v5(&TENANT_NAMESPACE, config.tenant_slug.as_bytes()));

        if should_create_tenant {
            match store
                .create_tenant(tenant_id, &config.tenant_slug, Timestamp::now_utc())
                .await
            {
                Ok(()) | Err(AuthError::Conflict) => {}
                Err(err) => {
                    return Err(laravel::Error::msg(format!(
                        "vael-auth tenant initialization failed: {err:?}"
                    )));
                }
            }
        }

        #[cfg(feature = "session")]
        let session_cache = Arc::new(SessionCache::new(config.session_cache_ttl));
        let initial_ensured = BoundedTenantCache::with_initial(tenant_id);

        Ok(Self {
            store: SharedAuthStore(store),
            tenant_id,
            digest_key: Arc::new(Zeroizing::new(**digest_key)),
            policy: config.policy,
            #[cfg(feature = "session")]
            session_cache,
            tenant_resolution: config.tenant_resolution.clone(),
            ensured_tenants: Arc::new(tokio::sync::RwLock::new(initial_ensured)),
            session_cookie: config.session_cookie.clone(),
            csrf_cookie: config.csrf_cookie.clone(),
            csrf_header: config.csrf_header.clone(),
            cookie_secure: config.cookie_secure,
            cookie_domain: config.cookie_domain.clone(),
            origins: config.origins.clone(),
            csrf: config.csrf,
            auditing: config.auditing,
            audit_hook: config.audit_hook.clone(),
            audit_hook_mode: config.audit_hook_mode,
            audit_node: config.audit_node.clone(),
            roles: config.roles,
            groups: config.groups.unwrap_or(config.roles),
            admin_roles: config.admin_roles.clone(),
            api_key_prefix: config.api_key_prefix.clone(),
            api_key_allowed_scopes: config.api_key_allowed_scopes.clone(),
            passkey_rp_id: config.passkey_rp_id.clone(),
            passkey_origin: config.passkey_origin.clone(),
            on_proof: config.on_proof.clone(),
            trust_proxy: config.trust_proxy,
            trusted_proxy_hops: config.trusted_proxy_hops,
        })
    }

    /// Returns Laravel route middleware [`AuthenticateVia<VaelGuard>`].
    #[must_use]
    pub fn middleware() -> AuthenticateVia<VaelGuard> {
        laravel::auth::Authenticate::via::<VaelGuard>()
    }

    /// Returns the shared auth store adapter.
    #[must_use]
    pub const fn store(&self) -> &SharedAuthStore {
        &self.store
    }

    /// Returns the active tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> Id {
        self.tenant_id
    }

    /// Computes the deterministic tenant [`Id`] derived from `slug`.
    #[must_use]
    pub fn tenant_id_for_slug(slug: &str) -> Id {
        Id::new_v5(&TENANT_NAMESPACE, slug.as_bytes())
    }

    /// Returns a lightweight clone scoped to `tenant_id`, sharing storage and caches.
    #[must_use]
    pub fn for_tenant(&self, tenant_id: Id) -> Self {
        let mut cloned = self.clone();
        cloned.tenant_id = tenant_id;
        cloned
    }

    /// Returns a lightweight clone scoped to the deterministic tenant ID for `slug`.
    #[must_use]
    pub fn for_tenant_slug(&self, slug: &str) -> Self {
        self.for_tenant(Self::tenant_id_for_slug(slug))
    }

    /// Ensures that the tenant identified by `slug` exists in the backing store.
    ///
    /// # Errors
    /// Returns [`AuthError::Invalid`] if `slug` is malformed or [`AuthError`] if tenant creation
    /// fails with a non-conflict error.
    pub async fn ensure_tenant(&self, slug: &str) -> Result<Id, AuthError> {
        let normalized = normalize_tenant_slug(slug).ok_or(AuthError::Invalid)?;
        let tenant_id = Self::tenant_id_for_slug(&normalized);
        if self.ensured_tenants.read().await.contains(&tenant_id) {
            return Ok(tenant_id);
        }
        match self
            .store
            .create_tenant(tenant_id, &normalized, Timestamp::now_utc())
            .await
        {
            Ok(()) | Err(AuthError::Conflict) => {
                self.ensured_tenants.write().await.insert(tenant_id);
                Ok(tenant_id)
            }
            Err(err) => Err(err),
        }
    }

    /// Extracts and validates the target tenant slug from incoming request headers, if any.
    #[must_use]
    pub fn resolve_slug_for_headers(
        &self,
        headers: &laravel::axum::http::HeaderMap,
    ) -> Option<String> {
        if let Some(ref hdr_name) = self.tenant_resolution.header_name
            && let Some(raw) = headers.get(hdr_name.as_str()).and_then(|v| v.to_str().ok())
            && let Some(slug) = normalize_tenant_slug(raw)
        {
            return Some(slug);
        }
        if self.tenant_resolution.host_map.is_empty() {
            return None;
        }
        let host_raw = if self.trust_proxy {
            headers
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next_back())
                .or_else(|| {
                    headers
                        .get(laravel::axum::http::header::HOST)
                        .and_then(|v| v.to_str().ok())
                })
        } else {
            headers
                .get(laravel::axum::http::header::HOST)
                .and_then(|v| v.to_str().ok())
        }?;
        let host = host_raw
            .trim()
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if let Some(slug) = self.tenant_resolution.host_map.get(&host) {
            return normalize_tenant_slug(slug);
        }
        for (pattern, slug) in &self.tenant_resolution.host_map {
            if let Some(suffix) = pattern.strip_prefix("*.")
                && let Some(sub) = host.strip_suffix(&format!(".{suffix}"))
                && !sub.is_empty()
                && !sub.contains('.')
            {
                if slug == "*" {
                    return normalize_tenant_slug(sub);
                }
                return normalize_tenant_slug(slug);
            }
        }
        None
    }

    /// Resolves a tenant-scoped [`VaelAuth`] handle from incoming HTTP headers.
    ///
    /// # Errors
    /// Returns [`AuthError`] if auto-creating a newly resolved tenant fails.
    pub async fn resolve_for_headers(
        &self,
        headers: &laravel::axum::http::HeaderMap,
    ) -> Result<Self, AuthError> {
        let Some(slug) = self.resolve_slug_for_headers(headers) else {
            return Ok(self.clone());
        };
        let tenant_id = if self.tenant_resolution.auto_create {
            self.ensure_tenant(&slug).await?
        } else {
            Self::tenant_id_for_slug(&slug)
        };
        Ok(self.for_tenant(tenant_id))
    }

    /// Returns the configured session cookie name.
    #[must_use]
    pub fn session_cookie_name(&self) -> &str {
        &self.session_cookie
    }

    /// Returns the configured CSRF double-submit cookie name.
    #[must_use]
    pub fn csrf_cookie_name(&self) -> &str {
        &self.csrf_cookie
    }

    /// Returns the optional `Domain` attribute applied to session/CSRF cookies.
    #[must_use]
    pub fn cookie_domain(&self) -> Option<&str> {
        self.cookie_domain.as_deref()
    }

    /// Returns the configured tenant admin role names.
    #[must_use]
    pub fn admin_roles(&self) -> &[String] {
        &self.admin_roles
    }

    /// Returns the configured API key scope allow-list, if any.
    #[must_use]
    pub fn allowed_api_key_scopes(&self) -> Option<&[String]> {
        self.api_key_allowed_scopes.as_deref()
    }

    /// Returns the configured server-side `WebAuthn` relying party ID, if any.
    #[must_use]
    pub fn passkey_rp_id(&self) -> Option<&str> {
        self.passkey_rp_id.as_deref()
    }

    /// Returns the configured server-side `WebAuthn` origin, if any.
    #[must_use]
    pub fn passkey_origin(&self) -> Option<&str> {
        self.passkey_origin.as_deref()
    }

    /// Returns the configured trusted reverse-proxy hop count for `X-Forwarded-For` parsing.
    #[must_use]
    pub const fn trusted_proxy_hop_count(&self) -> usize {
        self.trusted_proxy_hops
    }

    /// Returns the active [`Policy`] governing session TTL, sliding expiry, and lockouts.
    #[must_use]
    pub const fn policy(&self) -> Policy {
        self.policy
    }

    /// Returns the 256-bit keyed BLAKE3 digest key used for session and token digests.
    #[must_use]
    pub fn digest_key(&self) -> &[u8; 32] {
        &self.digest_key
    }

    /// Formats a `Set-Cookie` header value with the configured `Secure`, `HttpOnly`, `Domain`,
    /// and optional `Max-Age` flags.
    #[must_use]
    pub fn format_cookie_with_max_age(
        &self,
        name: &str,
        value: &str,
        http_only: bool,
        max_age_secs: Option<i64>,
    ) -> String {
        let mut text = format!("{name}={value}; Path=/; SameSite=Lax");
        if let Some(secs) = max_age_secs {
            use std::fmt::Write as _;
            let _ = write!(text, "; Max-Age={}", secs.max(0));
        }
        if let Some(domain) = &self.cookie_domain {
            text.push_str("; Domain=");
            text.push_str(domain);
        }
        if http_only {
            text.push_str("; HttpOnly");
        }
        if self.cookie_secure {
            text.push_str("; Secure");
        }
        text
    }

    /// Formats a `Set-Cookie` header value with the configured `Secure`, `HttpOnly`, and `Domain` flags.
    #[must_use]
    pub fn format_cookie(&self, name: &str, value: &str, http_only: bool, clear: bool) -> String {
        self.format_cookie_with_max_age(name, value, http_only, clear.then_some(0))
    }

    /// Formats the `Set-Cookie` header value for a session cookie using the configured session TTL.
    #[must_use]
    pub fn format_session_cookie(&self, raw_token: &str) -> String {
        let max_age = self.policy.session_ttl.whole_seconds().max(0);
        self.format_session_cookie_with_ttl(raw_token, max_age)
    }

    /// Formats the `Set-Cookie` header value for a session cookie with an explicit `Max-Age`.
    #[must_use]
    pub fn format_session_cookie_with_ttl(&self, raw_token: &str, max_age_secs: i64) -> String {
        self.format_cookie_with_max_age(
            &self.session_cookie,
            raw_token,
            true,
            Some(max_age_secs.max(0)),
        )
    }

    /// Formats a `Max-Age=0` `Set-Cookie` header clearing the session cookie.
    #[must_use]
    pub fn format_cleared_session_cookie(&self) -> String {
        self.format_cookie_with_max_age(&self.session_cookie, "", true, Some(0))
    }

    /// Issues a session directly for `user_id` after trusted external authentication (SSO).
    ///
    /// # Errors
    /// Returns [`AuthError`] if the user/tenant is inactive or persistence fails.
    #[cfg(feature = "session")]
    pub async fn issue_session(
        &self,
        user_id: Id,
        now: Timestamp,
    ) -> Result<vaelx_auth::IssuedSession, AuthError> {
        self.engine()
            .issue_direct_session(self.tenant_id, user_id, now)
            .await
    }

    /// Returns the configured [`Auth`] workflow handle with session caching and auditing wired.
    #[must_use]
    pub fn engine(&self) -> Auth<'_, SharedAuthStore> {
        let mut engine = Auth::new(&self.store, **self.digest_key, self.policy)
            .auditing(self.auditing)
            .audit_hook_mode(self.audit_hook_mode);
        if let Some(ref hook) = self.audit_hook {
            engine = engine.audit_hook(Arc::clone(hook));
        }
        if let Some(ref node) = self.audit_node {
            engine = engine.audit_node(node);
        }
        #[cfg(feature = "session")]
        {
            engine = engine.session_cache(Arc::clone(&self.session_cache));
        }
        engine
    }

    /// Returns an [`ApiKeys`] issuer/verifier when API keys are configured.
    #[cfg(feature = "apikeys")]
    #[must_use]
    pub fn api_keys(&self) -> Option<ApiKeys<'_, SharedAuthStore>> {
        let prefix = self.api_key_prefix.as_deref()?;
        ApiKeys::new(&self.store, **self.digest_key, Some(prefix))
            .ok()
            .map(|keys| {
                let mut configured = keys
                    .auditing(self.auditing)
                    .audit_hook_mode(self.audit_hook_mode);
                if let Some(ref hook) = self.audit_hook {
                    configured = configured.audit_hook(Arc::clone(hook));
                }
                if let Some(ref node) = self.audit_node {
                    configured = configured.audit_node(node);
                }
                if let Some(ref allowed) = self.api_key_allowed_scopes {
                    configured = configured.allowed_scopes(allowed.clone());
                }
                configured
            })
    }

    #[cfg(feature = "apikeys")]
    pub(crate) fn api_keys_with_default(&self) -> Option<ApiKeys<'_, SharedAuthStore>> {
        self.api_keys()
    }

    /// Validates a raw Vael Auth session bearer token and returns the authenticated user.
    ///
    /// # Errors
    /// Returns [`AuthError::Unauthorized`] if the token is missing, revoked, or expired.
    #[cfg(feature = "session")]
    pub async fn authenticate_session_cookie(
        &self,
        raw_cookie: &str,
    ) -> Result<Option<VaelUser>, AuthError> {
        if raw_cookie.is_empty() {
            return Ok(None);
        }
        match self
            .engine()
            .resolve_session(raw_cookie, Timestamp::now_utc())
            .await
        {
            Ok(session) if session.tenant_id == self.tenant_id => Ok(Some(VaelUser {
                id: session.user_id,
                tenant_id: session.tenant_id,
                email: None,
                scopes: Vec::new(),
                auth_method: AuthMethod::Session {
                    session_id: session.id,
                },
            })),
            Ok(_) | Err(AuthError::Unauthorized | AuthError::NotFound) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Validates a raw Bearer / `X-Api-Key` secret and returns the authenticated user.
    ///
    /// # Errors
    /// Returns [`AuthError::Store`] if the underlying storage lookup fails.
    #[cfg(feature = "apikeys")]
    pub async fn authenticate_api_key(&self, raw_key: &str) -> Result<Option<VaelUser>, AuthError> {
        let Some(keys) = self.api_keys_with_default() else {
            return Ok(None);
        };
        if raw_key.is_empty() {
            return Ok(None);
        }
        match keys.lookup(raw_key, Timestamp::now_utc()).await {
            Ok(key) if key.tenant_id == self.tenant_id => Ok(Some(VaelUser {
                id: key.user_id,
                tenant_id: key.tenant_id,
                email: None,
                scopes: key.scopes,
                auth_method: AuthMethod::ApiKey { key_id: key.id },
            })),
            Ok(_) | Err(AuthError::Unauthorized | AuthError::NotFound | AuthError::Invalid) => {
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    /// Checks whether `user_id` holds an active membership with `role` in this tenant.
    ///
    /// # Errors
    /// Returns [`AuthError`] if the store fails or does not support role lookup.
    pub async fn has_role(&self, user_id: Id, role: &str) -> Result<bool, AuthError> {
        self.store.has_role(self.tenant_id, user_id, role).await
    }

    /// Checks whether `user_id` holds an active membership granted `permission` in this tenant.
    ///
    /// # Errors
    /// Returns [`AuthError`] if the store fails or does not support permission lookup.
    pub async fn has_permission(&self, user_id: Id, permission: &str) -> Result<bool, AuthError> {
        self.store
            .has_permission(self.tenant_id, user_id, permission)
            .await
    }

    /// Checks whether `user_id` holds an active membership belonging to `group` in this tenant.
    ///
    /// # Errors
    /// Returns [`AuthError`] if the store fails or does not support group lookup.
    pub async fn in_group(&self, user_id: Id, group: &str) -> Result<bool, AuthError> {
        self.store.in_group(self.tenant_id, user_id, group).await
    }

    /// Resolves effective groups, roles (direct + group-inherited), and permissions for `user_id`.
    ///
    /// # Errors
    /// Returns [`AuthError`] if the store fails or does not support access resolution.
    pub async fn effective_access(&self, user_id: Id) -> Result<EffectiveAccess, AuthError> {
        self.store.effective_access(self.tenant_id, user_id).await
    }

    /// Lists non-secret API key summaries owned by `user_id` in this tenant.
    ///
    /// # Errors
    /// Returns [`AuthError`] if the store fails or API keys are disabled.
    pub async fn list_api_keys(&self, user_id: Id) -> Result<Vec<ApiKeySummary>, AuthError> {
        self.store.list_user_api_keys(self.tenant_id, user_id).await
    }

    /// Hashes `password` using Argon2id on Tokio's blocking thread pool.
    ///
    /// # Errors
    /// Returns [`AuthError::Invalid`] when the password fails policy validation or [`AuthError::Store`]
    /// if the blocking worker fails.
    #[cfg(feature = "password")]
    pub async fn hash_password(&self, password: Zeroizing<String>) -> Result<String, AuthError> {
        tokio::task::spawn_blocking(move || hash_password(password.as_bytes()))
            .await
            .map_err(|_| AuthError::Store)?
    }

    /// Verifies `password` against an Argon2id or legacy bcrypt `hash` on Tokio's blocking pool.
    ///
    /// # Errors
    /// Returns [`AuthError::Store`] if the blocking worker panics or cancels.
    #[cfg(feature = "password")]
    pub async fn verify_password(
        &self,
        password: Zeroizing<String>,
        hash: String,
    ) -> Result<bool, AuthError> {
        tokio::task::spawn_blocking(move || {
            Ok(verify_password(password.as_bytes(), &hash).unwrap_or(false))
        })
        .await
        .map_err(|_| AuthError::Store)?
    }
}

fn normalize_tenant_slug(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(trimmed)
}
