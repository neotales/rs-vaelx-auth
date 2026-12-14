//! Cloneable `AuthStore` adapter wrapping `Arc<dyn AuthStore>`.

use std::{fmt, sync::Arc};

use async_trait::async_trait;
use vaelx_auth_core::{
    ApiKey, ApiKeySummary, AuditEvent, AuthError, AuthStore, EffectiveAccess, GroupRecord, Id,
    Invitation, Membership, MembershipStatus, MfaFactor, OneTime, PasskeyRecord,
    PasswordCredential, PermissionRecord, Purpose, RoleRecord, Session, Timestamp, User,
};

/// Cloneable `AuthStore` adapter wrapping `Arc<dyn AuthStore>` so [`vaelx_auth::Auth`] operates
/// without static store type parameters.
#[derive(Clone)]
pub struct SharedAuthStore(pub Arc<dyn AuthStore>);

impl fmt::Debug for SharedAuthStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedAuthStore").finish_non_exhaustive()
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

    async fn list_user_api_keys(
        &self,
        tenant: Id,
        user: Id,
    ) -> Result<Vec<ApiKeySummary>, AuthError> {
        self.0.list_user_api_keys(tenant, user).await
    }
}
