//! Modular `SQLite` DDL definitions split into conditional migration modules.

use vaelx_auth_core::AuthModules;

/// Migration binding fingerprint for `auth_core` on `SQLite`.
pub const CORE_FINGERPRINT: &str = "neotales-auth/sqlite/auth_core/v1";

/// Schema descriptor for one toggleable authentication module on `SQLite`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqliteModuleSpec {
    /// Stable module name stored in the `neotales-migration` ledger.
    pub name: &'static str,
    /// Upstream module names required before this module can apply.
    pub depends_on: &'static [&'static str],
    /// Whether the module is enabled for the active [`AuthModules`] configuration.
    pub enabled: bool,
    /// Binding fingerprint stored in the ledger.
    pub fingerprint: &'static str,
    /// DDL statements applied by version `1` of this module.
    pub sql: &'static str,
    /// Optional schema evolution DDL statements applied by version `2` of this module.
    pub v2_sql: Option<&'static str>,
    /// Application objects owned by this module for pre-existing schema collision checks.
    pub managed_objects: &'static [&'static str],
}

impl SqliteModuleSpec {
    /// Build the ordered migration sequence (`v1`, and `v2` when present) for this module.
    ///
    /// # Errors
    /// Returns [`neotales_migration::Error`] if a migration definition is malformed.
    pub fn migrations(&self) -> Result<neotales_migration::Migrations, neotales_migration::Error> {
        let mut list = vec![neotales_migration::Migration::new(
            1, self.name, self.sql, None,
        )?];
        if let Some(v2_sql) = self.v2_sql {
            list.push(neotales_migration::Migration::new(
                2,
                format!("{}_v2", self.name),
                v2_sql,
                None,
            )?);
        }
        neotales_migration::Migrations::new(list)
    }
}

const CORE_SQL: &str = "\
CREATE TABLE auth_tenant(id BLOB PRIMARY KEY CHECK(length(id)=16), name TEXT NOT NULL UNIQUE, status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, row_version INTEGER NOT NULL DEFAULT 0);
CREATE TABLE auth_user(id BLOB PRIMARY KEY CHECK(length(id)=16), tenant_id BLOB NOT NULL REFERENCES auth_tenant(id), email TEXT NOT NULL, username TEXT, display_name TEXT, status TEXT NOT NULL, email_verified_at TEXT, last_login_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, deleted_at TEXT, row_version INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX auth_user_email_live ON auth_user(tenant_id,email) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX auth_user_username_live ON auth_user(tenant_id,username) WHERE username IS NOT NULL AND deleted_at IS NULL;
CREATE TABLE auth_password(user_id BLOB PRIMARY KEY REFERENCES auth_user(id), password_hash TEXT NOT NULL, algorithm TEXT NOT NULL, parameters TEXT NOT NULL, failed_attempts INTEGER NOT NULL DEFAULT 0, locked_until TEXT, password_changed_at TEXT NOT NULL, row_version INTEGER NOT NULL DEFAULT 0);
CREATE TABLE auth_session(id BLOB PRIMARY KEY, user_id BLOB NOT NULL REFERENCES auth_user(id), tenant_id BLOB NOT NULL REFERENCES auth_tenant(id), token_digest BLOB NOT NULL UNIQUE, expires_at TEXT NOT NULL, revoked_at TEXT, rotated_from_id BLOB REFERENCES auth_session(id), created_at TEXT NOT NULL, last_seen_at TEXT);
CREATE TABLE auth_one_time(id BLOB PRIMARY KEY,user_id BLOB NOT NULL REFERENCES auth_user(id),purpose TEXT NOT NULL,token_digest BLOB NOT NULL,expires_at TEXT NOT NULL,consumed_at TEXT,attempt_count INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL,UNIQUE(purpose,token_digest));
CREATE TABLE auth_membership(id BLOB PRIMARY KEY,tenant_id BLOB NOT NULL REFERENCES auth_tenant(id),user_id BLOB NOT NULL REFERENCES auth_user(id),status TEXT NOT NULL);";

const AUDIT_SQL: &str = "\
CREATE TABLE auth_audit(id BLOB PRIMARY KEY,tenant_id BLOB,actor_id BLOB,action TEXT NOT NULL,subject_kind TEXT,subject_id BLOB,outcome TEXT NOT NULL,ip TEXT,user_agent TEXT,created_at TEXT NOT NULL);
CREATE TRIGGER auth_audit_no_update BEFORE UPDATE ON auth_audit BEGIN SELECT RAISE(ABORT,'append-only'); END;
CREATE TRIGGER auth_audit_no_delete BEFORE DELETE ON auth_audit BEGIN SELECT RAISE(ABORT,'append-only'); END;";

const RBAC_SQL: &str = "\
CREATE TABLE auth_permission(id BLOB PRIMARY KEY,tenant_id BLOB NOT NULL REFERENCES auth_tenant(id),name TEXT NOT NULL,UNIQUE(tenant_id,name));
CREATE TABLE auth_role(id BLOB PRIMARY KEY,tenant_id BLOB NOT NULL REFERENCES auth_tenant(id),name TEXT NOT NULL,UNIQUE(tenant_id,name));
CREATE TABLE auth_role_permission(role_id BLOB NOT NULL REFERENCES auth_role(id),permission_id BLOB NOT NULL REFERENCES auth_permission(id),PRIMARY KEY(role_id,permission_id));
CREATE TABLE auth_membership_role(membership_id BLOB NOT NULL REFERENCES auth_membership(id),role_id BLOB NOT NULL REFERENCES auth_role(id),PRIMARY KEY(membership_id,role_id));
CREATE TABLE auth_invitation(id BLOB PRIMARY KEY,tenant_id BLOB NOT NULL REFERENCES auth_tenant(id),email TEXT NOT NULL,token_digest BLOB NOT NULL UNIQUE,expires_at TEXT NOT NULL,accepted_at TEXT);
CREATE TABLE auth_invitation_role(invitation_id BLOB NOT NULL REFERENCES auth_invitation(id),role_id BLOB NOT NULL REFERENCES auth_role(id),PRIMARY KEY(invitation_id,role_id));";

const GROUPS_SQL: &str = "\
CREATE TABLE auth_group(id BLOB PRIMARY KEY CHECK(length(id)=16), tenant_id BLOB NOT NULL REFERENCES auth_tenant(id), name TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE(tenant_id,name));
CREATE TABLE auth_group_member(group_id BLOB NOT NULL REFERENCES auth_group(id), membership_id BLOB NOT NULL REFERENCES auth_membership(id), PRIMARY KEY(group_id,membership_id));
CREATE TABLE auth_group_role(group_id BLOB NOT NULL REFERENCES auth_group(id), role_id BLOB NOT NULL REFERENCES auth_role(id), PRIMARY KEY(group_id,role_id));";

const API_KEYS_SQL: &str = "\
CREATE TABLE auth_service_account(id BLOB PRIMARY KEY,tenant_id BLOB NOT NULL REFERENCES auth_tenant(id),name TEXT NOT NULL,status TEXT NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,UNIQUE(tenant_id,name));
CREATE TABLE auth_api_key(id BLOB PRIMARY KEY,tenant_id BLOB NOT NULL REFERENCES auth_tenant(id),user_id BLOB REFERENCES auth_user(id),service_account_id BLOB,name TEXT NOT NULL,prefix TEXT NOT NULL,secret_digest BLOB NOT NULL UNIQUE,scopes TEXT NOT NULL,expires_at TEXT,revoked_at TEXT,last_used_at TEXT,created_at TEXT NOT NULL,CHECK((user_id IS NULL) != (service_account_id IS NULL)));";

const MFA_SQL: &str = "\
CREATE TABLE auth_mfa(user_id BLOB PRIMARY KEY REFERENCES auth_user(id),totp_secret_crypt BLOB NOT NULL,key_id TEXT NOT NULL,enabled_at TEXT NOT NULL);
CREATE TABLE auth_recovery_code(id BLOB PRIMARY KEY,user_id BLOB NOT NULL REFERENCES auth_user(id),code_digest BLOB NOT NULL,consumed_at TEXT);";

const PASSKEYS_SQL: &str = "\
CREATE TABLE auth_passkey(id BLOB PRIMARY KEY,user_id BLOB NOT NULL REFERENCES auth_user(id),credential_id BLOB NOT NULL UNIQUE,public_key BLOB NOT NULL,sign_count INTEGER NOT NULL,transports TEXT NOT NULL,aaguid BLOB,backed_up INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL);
CREATE TABLE auth_webauthn_challenge(id BLOB PRIMARY KEY,user_id BLOB REFERENCES auth_user(id),kind TEXT NOT NULL,challenge BLOB NOT NULL,expires_at TEXT NOT NULL,consumed_at TEXT,expected_password_hash TEXT,ceremony TEXT);";

const SOCIAL_SQL: &str = "\
CREATE TABLE auth_social_state(id BLOB PRIMARY KEY CHECK(length(id)=16), tenant_id BLOB NOT NULL REFERENCES auth_tenant(id), provider TEXT NOT NULL, token_digest BLOB NOT NULL UNIQUE, expires_at TEXT NOT NULL, consumed_at TEXT, created_at TEXT NOT NULL);
CREATE TABLE auth_social_identity(provider TEXT NOT NULL, subject TEXT NOT NULL, user_id BLOB NOT NULL REFERENCES auth_user(id), created_at TEXT NOT NULL, PRIMARY KEY(provider,subject));
CREATE INDEX auth_social_identity_user ON auth_social_identity(user_id);";

const CORE_V2_SQL: &str = "\
CREATE UNIQUE INDEX auth_membership_tenant_user ON auth_membership(tenant_id, user_id);";

const PASSKEYS_V2_SQL: &str = "\
ALTER TABLE auth_webauthn_challenge ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE auth_webauthn_challenge ADD COLUMN replacement_password_hash TEXT;";

const SOCIAL_V2_SQL: &str = "\
CREATE TABLE auth_social_identity_v2(tenant_id BLOB NOT NULL REFERENCES auth_tenant(id), provider TEXT NOT NULL, subject TEXT NOT NULL, user_id BLOB NOT NULL REFERENCES auth_user(id), created_at TEXT NOT NULL, PRIMARY KEY(tenant_id,provider,subject));
INSERT INTO auth_social_identity_v2(tenant_id,provider,subject,user_id,created_at) SELECT u.tenant_id,s.provider,s.subject,s.user_id,s.created_at FROM auth_social_identity s JOIN auth_user u ON u.id=s.user_id WHERE u.deleted_at IS NULL;
DROP TABLE auth_social_identity;
ALTER TABLE auth_social_identity_v2 RENAME TO auth_social_identity;
CREATE INDEX auth_social_identity_user ON auth_social_identity(user_id);";

const CORE_OBJECTS: &[&str] = &[
    "auth_tenant",
    "auth_user",
    "auth_user_email_live",
    "auth_user_username_live",
    "auth_password",
    "auth_session",
    "auth_one_time",
    "auth_membership",
    "auth_membership_tenant_user",
];
const AUDIT_OBJECTS: &[&str] = &["auth_audit", "auth_audit_no_update", "auth_audit_no_delete"];
const RBAC_OBJECTS: &[&str] = &[
    "auth_permission",
    "auth_role",
    "auth_role_permission",
    "auth_membership_role",
    "auth_invitation",
    "auth_invitation_role",
];
const GROUPS_OBJECTS: &[&str] = &["auth_group", "auth_group_member", "auth_group_role"];
const API_KEY_OBJECTS: &[&str] = &["auth_api_key", "auth_service_account"];
const MFA_OBJECTS: &[&str] = &["auth_mfa", "auth_recovery_code"];
const PASSKEY_OBJECTS: &[&str] = &["auth_passkey", "auth_webauthn_challenge"];
const SOCIAL_OBJECTS: &[&str] = &[
    "auth_social_state",
    "auth_social_identity",
    "auth_social_identity_user",
];

/// Returns all 8 conditional `SQLite` auth modules in dependency order.
#[must_use]
pub fn module_specs(modules: AuthModules) -> Vec<SqliteModuleSpec> {
    vec![
        SqliteModuleSpec {
            name: "auth_core",
            depends_on: &[],
            enabled: true,
            fingerprint: CORE_FINGERPRINT,
            sql: CORE_SQL,
            v2_sql: Some(CORE_V2_SQL),
            managed_objects: CORE_OBJECTS,
        },
        SqliteModuleSpec {
            name: "auth_audit",
            depends_on: &["auth_core"],
            enabled: modules.audit,
            fingerprint: "neotales-auth/sqlite/auth_audit/v1",
            sql: AUDIT_SQL,
            v2_sql: None,
            managed_objects: AUDIT_OBJECTS,
        },
        SqliteModuleSpec {
            name: "auth_rbac",
            depends_on: &["auth_core"],
            enabled: modules.rbac,
            fingerprint: "neotales-auth/sqlite/auth_rbac/v1",
            sql: RBAC_SQL,
            v2_sql: None,
            managed_objects: RBAC_OBJECTS,
        },
        SqliteModuleSpec {
            name: "auth_groups",
            depends_on: &["auth_core", "auth_rbac"],
            enabled: modules.groups,
            fingerprint: "neotales-auth/sqlite/auth_groups/v1",
            sql: GROUPS_SQL,
            v2_sql: None,
            managed_objects: GROUPS_OBJECTS,
        },
        SqliteModuleSpec {
            name: "auth_api_keys",
            depends_on: &["auth_core"],
            enabled: modules.api_keys,
            fingerprint: "neotales-auth/sqlite/auth_api_keys/v1",
            sql: API_KEYS_SQL,
            v2_sql: None,
            managed_objects: API_KEY_OBJECTS,
        },
        SqliteModuleSpec {
            name: "auth_mfa",
            depends_on: &["auth_core"],
            enabled: modules.mfa,
            fingerprint: "neotales-auth/sqlite/auth_mfa/v1",
            sql: MFA_SQL,
            v2_sql: None,
            managed_objects: MFA_OBJECTS,
        },
        SqliteModuleSpec {
            name: "auth_passkeys",
            depends_on: &["auth_core"],
            enabled: modules.passkeys || modules.mfa,
            fingerprint: "neotales-auth/sqlite/auth_passkeys/v1",
            sql: PASSKEYS_SQL,
            v2_sql: Some(PASSKEYS_V2_SQL),
            managed_objects: PASSKEY_OBJECTS,
        },
        SqliteModuleSpec {
            name: "auth_social",
            depends_on: &["auth_core"],
            enabled: modules.social,
            fingerprint: "neotales-auth/sqlite/auth_social/v1",
            sql: SOCIAL_SQL,
            v2_sql: Some(SOCIAL_V2_SQL),
            managed_objects: SOCIAL_OBJECTS,
        },
    ]
}
