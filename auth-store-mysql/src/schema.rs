#![forbid(unsafe_code)]
//! Modular `MySQL` DDL definitions split into conditional migration modules.

use vaelx_auth_core::AuthModules;

/// Migration binding fingerprint for `auth_core` on `MySQL`.
pub const CORE_FINGERPRINT: &str = "neotales-auth/mysql/auth_core/v1";

/// Schema descriptor for one toggleable authentication module on `MySQL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MySqlModuleSpec {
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
    /// Unqualified table names owned by this module in the active database.
    pub managed_objects: &'static [&'static str],
}

const CORE_SQL: &str = "\
CREATE TABLE auth_tenant(id BINARY(16) PRIMARY KEY,name VARCHAR(255) NOT NULL UNIQUE,status VARCHAR(32) NOT NULL,created_at BIGINT NOT NULL,updated_at BIGINT NOT NULL,row_version BIGINT NOT NULL DEFAULT 0);
CREATE TABLE auth_user(id BINARY(16) PRIMARY KEY,tenant_id BINARY(16) NOT NULL REFERENCES auth_tenant(id),email VARCHAR(254) NOT NULL,username VARCHAR(255),display_name TEXT,status VARCHAR(32) NOT NULL,email_verified_at BIGINT,last_login_at BIGINT,created_at BIGINT NOT NULL,updated_at BIGINT NOT NULL,deleted_at BIGINT,row_version BIGINT NOT NULL DEFAULT 0,live_email VARCHAR(254) GENERATED ALWAYS AS (CASE WHEN deleted_at IS NULL THEN email ELSE NULL END) STORED,live_username VARCHAR(255) GENERATED ALWAYS AS (CASE WHEN deleted_at IS NULL THEN username ELSE NULL END) STORED,UNIQUE KEY auth_user_email_live (tenant_id,live_email),UNIQUE KEY auth_user_username_live (tenant_id,live_username));
CREATE TABLE auth_password(user_id BINARY(16) PRIMARY KEY REFERENCES auth_user(id),password_hash TEXT NOT NULL,algorithm VARCHAR(64) NOT NULL,parameters TEXT NOT NULL,failed_attempts BIGINT NOT NULL DEFAULT 0,locked_until BIGINT,password_changed_at BIGINT NOT NULL,row_version BIGINT NOT NULL DEFAULT 0);
CREATE TABLE auth_session(id BINARY(16) PRIMARY KEY,user_id BINARY(16) NOT NULL REFERENCES auth_user(id),tenant_id BINARY(16) NOT NULL REFERENCES auth_tenant(id),token_digest VARBINARY(64) NOT NULL UNIQUE,expires_at BIGINT NOT NULL,revoked_at BIGINT,rotated_from_id BINARY(16) REFERENCES auth_session(id),created_at BIGINT NOT NULL,last_seen_at BIGINT);
CREATE TABLE auth_one_time(id BINARY(16) PRIMARY KEY,user_id BINARY(16) NOT NULL REFERENCES auth_user(id),purpose VARCHAR(64) NOT NULL,token_digest VARBINARY(64) NOT NULL,expires_at BIGINT NOT NULL,consumed_at BIGINT,attempt_count BIGINT NOT NULL DEFAULT 0,created_at BIGINT NOT NULL,UNIQUE KEY auth_one_time_purpose_digest (purpose,token_digest));
CREATE TABLE auth_membership(id BINARY(16) PRIMARY KEY,tenant_id BINARY(16) NOT NULL REFERENCES auth_tenant(id),user_id BINARY(16) NOT NULL REFERENCES auth_user(id),status VARCHAR(32) NOT NULL);";

const AUDIT_SQL: &str = "\
CREATE TABLE auth_audit(id BINARY(16) PRIMARY KEY,tenant_id BINARY(16),actor_id BINARY(16),action VARCHAR(255) NOT NULL,subject_kind VARCHAR(64),subject_id BINARY(16),outcome VARCHAR(64) NOT NULL,ip VARCHAR(128),user_agent TEXT,created_at BIGINT NOT NULL);
CREATE TRIGGER auth_audit_no_update BEFORE UPDATE ON auth_audit FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'append-only';
CREATE TRIGGER auth_audit_no_delete BEFORE DELETE ON auth_audit FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'append-only';";

const RBAC_SQL: &str = "\
CREATE TABLE auth_permission(id BINARY(16) PRIMARY KEY,tenant_id BINARY(16) NOT NULL REFERENCES auth_tenant(id),name VARCHAR(255) NOT NULL,UNIQUE KEY auth_permission_tenant_name (tenant_id,name));
CREATE TABLE auth_role(id BINARY(16) PRIMARY KEY,tenant_id BINARY(16) NOT NULL REFERENCES auth_tenant(id),name VARCHAR(255) NOT NULL,UNIQUE KEY auth_role_tenant_name (tenant_id,name));
CREATE TABLE auth_role_permission(role_id BINARY(16) NOT NULL REFERENCES auth_role(id),permission_id BINARY(16) NOT NULL REFERENCES auth_permission(id),PRIMARY KEY(role_id,permission_id));
CREATE TABLE auth_membership_role(membership_id BINARY(16) NOT NULL REFERENCES auth_membership(id),role_id BINARY(16) NOT NULL REFERENCES auth_role(id),PRIMARY KEY(membership_id,role_id));
CREATE TABLE auth_invitation(id BINARY(16) PRIMARY KEY,tenant_id BINARY(16) NOT NULL REFERENCES auth_tenant(id),email VARCHAR(254) NOT NULL,token_digest VARBINARY(64) NOT NULL UNIQUE,expires_at BIGINT NOT NULL,accepted_at BIGINT);
CREATE TABLE auth_invitation_role(invitation_id BINARY(16) NOT NULL REFERENCES auth_invitation(id),role_id BINARY(16) NOT NULL REFERENCES auth_role(id),PRIMARY KEY(invitation_id,role_id));";

const GROUPS_SQL: &str = "\
CREATE TABLE auth_group(id BINARY(16) PRIMARY KEY,tenant_id BINARY(16) NOT NULL REFERENCES auth_tenant(id),name VARCHAR(255) NOT NULL,created_at BIGINT NOT NULL,UNIQUE KEY auth_group_tenant_name (tenant_id,name));
CREATE TABLE auth_group_member(group_id BINARY(16) NOT NULL REFERENCES auth_group(id),membership_id BINARY(16) NOT NULL REFERENCES auth_membership(id),PRIMARY KEY(group_id,membership_id));
CREATE TABLE auth_group_role(group_id BINARY(16) NOT NULL REFERENCES auth_group(id),role_id BINARY(16) NOT NULL REFERENCES auth_role(id),PRIMARY KEY(group_id,role_id));";

const API_KEYS_SQL: &str = "\
CREATE TABLE auth_service_account(id BINARY(16) PRIMARY KEY,tenant_id BINARY(16) NOT NULL REFERENCES auth_tenant(id),name VARCHAR(255) NOT NULL,status VARCHAR(32) NOT NULL,created_at BIGINT NOT NULL,updated_at BIGINT NOT NULL,UNIQUE KEY auth_service_account_tenant_name (tenant_id,name));
CREATE TABLE auth_api_key(id BINARY(16) PRIMARY KEY,tenant_id BINARY(16) NOT NULL REFERENCES auth_tenant(id),user_id BINARY(16) REFERENCES auth_user(id),service_account_id BINARY(16),name VARCHAR(255) NOT NULL,prefix VARCHAR(64) NOT NULL,secret_digest VARBINARY(64) NOT NULL UNIQUE,scopes LONGTEXT NOT NULL,expires_at BIGINT,revoked_at BIGINT,last_used_at BIGINT,created_at BIGINT NOT NULL,CHECK((user_id IS NULL) <> (service_account_id IS NULL)));";

const MFA_SQL: &str = "\
CREATE TABLE auth_mfa(user_id BINARY(16) PRIMARY KEY REFERENCES auth_user(id),totp_secret_crypt LONGBLOB NOT NULL,key_id VARCHAR(255) NOT NULL,enabled_at BIGINT NOT NULL);
CREATE TABLE auth_recovery_code(id BINARY(16) PRIMARY KEY,user_id BINARY(16) NOT NULL REFERENCES auth_user(id),code_digest VARBINARY(64) NOT NULL,consumed_at BIGINT);";

const PASSKEYS_SQL: &str = "\
CREATE TABLE auth_passkey(id BINARY(16) PRIMARY KEY,user_id BINARY(16) NOT NULL REFERENCES auth_user(id),credential_id VARBINARY(512) NOT NULL UNIQUE,public_key LONGBLOB NOT NULL,sign_count BIGINT NOT NULL,transports TEXT NOT NULL,aaguid BINARY(16),backed_up BOOLEAN NOT NULL DEFAULT FALSE,created_at BIGINT NOT NULL);
CREATE TABLE auth_webauthn_challenge(id BINARY(16) PRIMARY KEY,user_id BINARY(16) REFERENCES auth_user(id),kind VARCHAR(64) NOT NULL,challenge LONGBLOB NOT NULL,expires_at BIGINT NOT NULL,consumed_at BIGINT,expected_password_hash TEXT,ceremony LONGTEXT);";

const SOCIAL_SQL: &str = "\
CREATE TABLE auth_social_state(id BINARY(16) PRIMARY KEY,tenant_id BINARY(16) NOT NULL REFERENCES auth_tenant(id),provider VARCHAR(64) NOT NULL,token_digest VARBINARY(64) NOT NULL UNIQUE,expires_at BIGINT NOT NULL,consumed_at BIGINT,created_at BIGINT NOT NULL);
CREATE TABLE auth_social_identity(provider VARCHAR(64) NOT NULL,subject VARCHAR(255) NOT NULL,user_id BINARY(16) NOT NULL REFERENCES auth_user(id),created_at BIGINT NOT NULL,PRIMARY KEY(provider,subject),KEY auth_social_identity_user (user_id));";

const CORE_OBJECTS: &[&str] = &[
    "auth_tenant",
    "auth_user",
    "auth_password",
    "auth_session",
    "auth_one_time",
    "auth_membership",
];
const AUDIT_OBJECTS: &[&str] = &["auth_audit"];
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
const SOCIAL_OBJECTS: &[&str] = &["auth_social_state", "auth_social_identity"];

/// Returns all 8 conditional `MySQL` auth modules in dependency order.
#[must_use]
pub fn module_specs(modules: AuthModules) -> Vec<MySqlModuleSpec> {
    vec![
        MySqlModuleSpec {
            name: "auth_core",
            depends_on: &[],
            enabled: true,
            fingerprint: CORE_FINGERPRINT,
            sql: CORE_SQL,
            managed_objects: CORE_OBJECTS,
        },
        MySqlModuleSpec {
            name: "auth_audit",
            depends_on: &["auth_core"],
            enabled: modules.audit,
            fingerprint: "neotales-auth/mysql/auth_audit/v1",
            sql: AUDIT_SQL,
            managed_objects: AUDIT_OBJECTS,
        },
        MySqlModuleSpec {
            name: "auth_rbac",
            depends_on: &["auth_core"],
            enabled: modules.rbac,
            fingerprint: "neotales-auth/mysql/auth_rbac/v1",
            sql: RBAC_SQL,
            managed_objects: RBAC_OBJECTS,
        },
        MySqlModuleSpec {
            name: "auth_groups",
            depends_on: &["auth_core", "auth_rbac"],
            enabled: modules.groups,
            fingerprint: "neotales-auth/mysql/auth_groups/v1",
            sql: GROUPS_SQL,
            managed_objects: GROUPS_OBJECTS,
        },
        MySqlModuleSpec {
            name: "auth_api_keys",
            depends_on: &["auth_core"],
            enabled: modules.api_keys,
            fingerprint: "neotales-auth/mysql/auth_api_keys/v1",
            sql: API_KEYS_SQL,
            managed_objects: API_KEY_OBJECTS,
        },
        MySqlModuleSpec {
            name: "auth_mfa",
            depends_on: &["auth_core"],
            enabled: modules.mfa,
            fingerprint: "neotales-auth/mysql/auth_mfa/v1",
            sql: MFA_SQL,
            managed_objects: MFA_OBJECTS,
        },
        MySqlModuleSpec {
            name: "auth_passkeys",
            depends_on: &["auth_core"],
            enabled: modules.passkeys,
            fingerprint: "neotales-auth/mysql/auth_passkeys/v1",
            sql: PASSKEYS_SQL,
            managed_objects: PASSKEY_OBJECTS,
        },
        MySqlModuleSpec {
            name: "auth_social",
            depends_on: &["auth_core"],
            enabled: modules.social,
            fingerprint: "neotales-auth/mysql/auth_social/v1",
            sql: SOCIAL_SQL,
            managed_objects: SOCIAL_OBJECTS,
        },
    ]
}
