#![forbid(unsafe_code)]
//! Modular `Microsoft SQL Server` T-SQL DDL definitions split into conditional migration modules.

use vaelx_auth_core::AuthModules;

/// Migration binding fingerprint for `auth_core` on `MSSQL`.
pub const CORE_FINGERPRINT: &str = "neotales-auth/mssql/auth_core/v1";

/// Schema that owns every application relation on `MSSQL`.
pub const SCHEMA_NAME: &str = "dbo";

/// Schema descriptor for one toggleable authentication module on `MSSQL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MssqlModuleSpec {
    /// Stable module name stored in the `neotales-migration` ledger.
    pub name: &'static str,
    /// Upstream module names required before this module can apply.
    pub depends_on: &'static [&'static str],
    /// Whether the module is enabled for the active [`AuthModules`] configuration.
    pub enabled: bool,
    /// Binding fingerprint stored in the ledger.
    pub fingerprint: &'static str,
    /// T-SQL DDL script (batches separated by `\nGO\n` when needed) applied by version `1`.
    pub sql: &'static str,
    /// Optional schema evolution T-SQL DDL script (batches separated by `\nGO\n` when needed) applied by version `2`.
    pub v2_sql: Option<&'static str>,
    /// Schema-qualified relations (`("dbo", table)`) owned by this module.
    pub managed_objects: &'static [(&'static str, &'static str)],
}

impl MssqlModuleSpec {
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
CREATE TABLE dbo.auth_tenant(id VARBINARY(16) PRIMARY KEY CHECK(DATALENGTH(id)=16),name NVARCHAR(255) NOT NULL UNIQUE,status NVARCHAR(32) NOT NULL,created_at BIGINT NOT NULL,updated_at BIGINT NOT NULL,row_version BIGINT NOT NULL DEFAULT 0);
CREATE TABLE dbo.auth_user(id VARBINARY(16) PRIMARY KEY CHECK(DATALENGTH(id)=16),tenant_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_tenant(id),email NVARCHAR(254) NOT NULL,username NVARCHAR(255),display_name NVARCHAR(MAX),status NVARCHAR(32) NOT NULL,email_verified_at BIGINT,last_login_at BIGINT,created_at BIGINT NOT NULL,updated_at BIGINT NOT NULL,deleted_at BIGINT,row_version BIGINT NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX auth_user_email_live ON dbo.auth_user(tenant_id,email) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX auth_user_username_live ON dbo.auth_user(tenant_id,username) WHERE username IS NOT NULL AND deleted_at IS NULL;
CREATE TABLE dbo.auth_password(user_id VARBINARY(16) PRIMARY KEY REFERENCES dbo.auth_user(id),password_hash NVARCHAR(MAX) NOT NULL,algorithm NVARCHAR(64) NOT NULL,parameters NVARCHAR(MAX) NOT NULL,failed_attempts BIGINT NOT NULL DEFAULT 0,locked_until BIGINT,password_changed_at BIGINT NOT NULL,row_version BIGINT NOT NULL DEFAULT 0);
CREATE TABLE dbo.auth_session(id VARBINARY(16) PRIMARY KEY CHECK(DATALENGTH(id)=16),user_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_user(id),tenant_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_tenant(id),token_digest VARBINARY(64) NOT NULL UNIQUE,expires_at BIGINT NOT NULL,revoked_at BIGINT,rotated_from_id VARBINARY(16) REFERENCES dbo.auth_session(id),created_at BIGINT NOT NULL,last_seen_at BIGINT);
CREATE TABLE dbo.auth_one_time(id VARBINARY(16) PRIMARY KEY CHECK(DATALENGTH(id)=16),user_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_user(id),purpose NVARCHAR(64) NOT NULL,token_digest VARBINARY(64) NOT NULL,expires_at BIGINT NOT NULL,consumed_at BIGINT,attempt_count BIGINT NOT NULL DEFAULT 0,created_at BIGINT NOT NULL,UNIQUE(purpose,token_digest));
CREATE TABLE dbo.auth_membership(id VARBINARY(16) PRIMARY KEY CHECK(DATALENGTH(id)=16),tenant_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_tenant(id),user_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_user(id),status NVARCHAR(32) NOT NULL);";

const AUDIT_SQL: &str = "\
CREATE TABLE dbo.auth_audit(id VARBINARY(16) PRIMARY KEY CHECK(DATALENGTH(id)=16),tenant_id VARBINARY(16),actor_id VARBINARY(16),action NVARCHAR(255) NOT NULL,subject_kind NVARCHAR(64),subject_id VARBINARY(16),outcome NVARCHAR(64) NOT NULL,ip NVARCHAR(128),user_agent NVARCHAR(MAX),created_at BIGINT NOT NULL);
GO
CREATE TRIGGER dbo.auth_audit_immutable ON dbo.auth_audit INSTEAD OF UPDATE, DELETE AS THROW 50001, 'append-only', 1;";

const RBAC_SQL: &str = "\
CREATE TABLE dbo.auth_permission(id VARBINARY(16) PRIMARY KEY CHECK(DATALENGTH(id)=16),tenant_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_tenant(id),name NVARCHAR(255) NOT NULL,UNIQUE(tenant_id,name));
CREATE TABLE dbo.auth_role(id VARBINARY(16) PRIMARY KEY CHECK(DATALENGTH(id)=16),tenant_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_tenant(id),name NVARCHAR(255) NOT NULL,UNIQUE(tenant_id,name));
CREATE TABLE dbo.auth_role_permission(role_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_role(id),permission_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_permission(id),PRIMARY KEY(role_id,permission_id));
CREATE TABLE dbo.auth_membership_role(membership_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_membership(id),role_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_role(id),PRIMARY KEY(membership_id,role_id));
CREATE TABLE dbo.auth_invitation(id VARBINARY(16) PRIMARY KEY CHECK(DATALENGTH(id)=16),tenant_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_tenant(id),email NVARCHAR(254) NOT NULL,token_digest VARBINARY(64) NOT NULL UNIQUE,expires_at BIGINT NOT NULL,accepted_at BIGINT);
CREATE TABLE dbo.auth_invitation_role(invitation_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_invitation(id),role_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_role(id),PRIMARY KEY(invitation_id,role_id));";

const GROUPS_SQL: &str = "\
CREATE TABLE dbo.auth_group(id VARBINARY(16) PRIMARY KEY CHECK(DATALENGTH(id)=16),tenant_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_tenant(id),name NVARCHAR(255) NOT NULL,created_at BIGINT NOT NULL,UNIQUE(tenant_id,name));
CREATE TABLE dbo.auth_group_member(group_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_group(id),membership_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_membership(id),PRIMARY KEY(group_id,membership_id));
CREATE TABLE dbo.auth_group_role(group_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_group(id),role_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_role(id),PRIMARY KEY(group_id,role_id));";

const API_KEYS_SQL: &str = "\
CREATE TABLE dbo.auth_service_account(id VARBINARY(16) PRIMARY KEY CHECK(DATALENGTH(id)=16),tenant_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_tenant(id),name NVARCHAR(255) NOT NULL,status NVARCHAR(32) NOT NULL,created_at BIGINT NOT NULL,updated_at BIGINT NOT NULL,UNIQUE(tenant_id,name));
CREATE TABLE dbo.auth_api_key(id VARBINARY(16) PRIMARY KEY CHECK(DATALENGTH(id)=16),tenant_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_tenant(id),user_id VARBINARY(16) REFERENCES dbo.auth_user(id),service_account_id VARBINARY(16),name NVARCHAR(255) NOT NULL,prefix NVARCHAR(64) NOT NULL,secret_digest VARBINARY(64) NOT NULL UNIQUE,scopes NVARCHAR(MAX) NOT NULL,expires_at BIGINT,revoked_at BIGINT,last_used_at BIGINT,created_at BIGINT NOT NULL,CHECK((user_id IS NULL AND service_account_id IS NOT NULL) OR (user_id IS NOT NULL AND service_account_id IS NULL)));";

const MFA_SQL: &str = "\
CREATE TABLE dbo.auth_mfa(user_id VARBINARY(16) PRIMARY KEY REFERENCES dbo.auth_user(id),totp_secret_crypt VARBINARY(MAX) NOT NULL,key_id NVARCHAR(255) NOT NULL,enabled_at BIGINT NOT NULL);
CREATE TABLE dbo.auth_recovery_code(id VARBINARY(16) PRIMARY KEY CHECK(DATALENGTH(id)=16),user_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_user(id),code_digest VARBINARY(64) NOT NULL,consumed_at BIGINT);";

const PASSKEYS_SQL: &str = "\
CREATE TABLE dbo.auth_passkey(id VARBINARY(16) PRIMARY KEY CHECK(DATALENGTH(id)=16),user_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_user(id),credential_id VARBINARY(512) NOT NULL UNIQUE,public_key VARBINARY(MAX) NOT NULL,sign_count BIGINT NOT NULL,transports NVARCHAR(MAX) NOT NULL,aaguid VARBINARY(16),backed_up BIT NOT NULL DEFAULT 0,created_at BIGINT NOT NULL);
CREATE TABLE dbo.auth_webauthn_challenge(id VARBINARY(16) PRIMARY KEY CHECK(DATALENGTH(id)=16),user_id VARBINARY(16) REFERENCES dbo.auth_user(id),kind NVARCHAR(64) NOT NULL,challenge VARBINARY(MAX) NOT NULL,expires_at BIGINT NOT NULL,consumed_at BIGINT,expected_password_hash NVARCHAR(MAX),ceremony NVARCHAR(MAX));";

const SOCIAL_SQL: &str = "\
CREATE TABLE dbo.auth_social_state(id VARBINARY(16) PRIMARY KEY CHECK(DATALENGTH(id)=16),tenant_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_tenant(id),provider NVARCHAR(64) NOT NULL,token_digest VARBINARY(64) NOT NULL UNIQUE,expires_at BIGINT NOT NULL,consumed_at BIGINT,created_at BIGINT NOT NULL);
CREATE TABLE dbo.auth_social_identity(provider NVARCHAR(64) NOT NULL,subject NVARCHAR(255) NOT NULL,user_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_user(id),created_at BIGINT NOT NULL,PRIMARY KEY(provider,subject));
CREATE INDEX auth_social_identity_user ON dbo.auth_social_identity(user_id);";

const CORE_V2_SQL: &str = "\
CREATE UNIQUE INDEX auth_membership_tenant_user ON dbo.auth_membership(tenant_id, user_id);";

const PASSKEYS_V2_SQL: &str = "\
ALTER TABLE dbo.auth_webauthn_challenge ADD attempt_count BIGINT NOT NULL DEFAULT 0, replacement_password_hash NVARCHAR(MAX);";

const SOCIAL_V2_SQL: &str = "\
CREATE TABLE dbo.auth_social_identity_bak(tenant_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_tenant(id),provider NVARCHAR(64) NOT NULL,subject NVARCHAR(255) NOT NULL,user_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_user(id),created_at BIGINT NOT NULL,PRIMARY KEY(tenant_id,provider,subject));
GO
INSERT INTO dbo.auth_social_identity_bak(tenant_id,provider,subject,user_id,created_at) SELECT u.tenant_id,s.provider,s.subject,s.user_id,s.created_at FROM dbo.auth_social_identity s JOIN dbo.auth_user u ON u.id=s.user_id WHERE u.deleted_at IS NULL;
DROP TABLE dbo.auth_social_identity;
GO
CREATE TABLE dbo.auth_social_identity(tenant_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_tenant(id),provider NVARCHAR(64) NOT NULL,subject NVARCHAR(255) NOT NULL,user_id VARBINARY(16) NOT NULL REFERENCES dbo.auth_user(id),created_at BIGINT NOT NULL,PRIMARY KEY(tenant_id,provider,subject));
CREATE INDEX auth_social_identity_user ON dbo.auth_social_identity(user_id);
GO
INSERT INTO dbo.auth_social_identity(tenant_id,provider,subject,user_id,created_at) SELECT tenant_id,provider,subject,user_id,created_at FROM dbo.auth_social_identity_bak;
DROP TABLE dbo.auth_social_identity_bak;";

const CORE_OBJECTS: &[(&str, &str)] = &[
    (SCHEMA_NAME, "auth_tenant"),
    (SCHEMA_NAME, "auth_user"),
    (SCHEMA_NAME, "auth_password"),
    (SCHEMA_NAME, "auth_session"),
    (SCHEMA_NAME, "auth_one_time"),
    (SCHEMA_NAME, "auth_membership"),
];
const AUDIT_OBJECTS: &[(&str, &str)] = &[(SCHEMA_NAME, "auth_audit")];
const RBAC_OBJECTS: &[(&str, &str)] = &[
    (SCHEMA_NAME, "auth_permission"),
    (SCHEMA_NAME, "auth_role"),
    (SCHEMA_NAME, "auth_role_permission"),
    (SCHEMA_NAME, "auth_membership_role"),
    (SCHEMA_NAME, "auth_invitation"),
    (SCHEMA_NAME, "auth_invitation_role"),
];
const GROUPS_OBJECTS: &[(&str, &str)] = &[
    (SCHEMA_NAME, "auth_group"),
    (SCHEMA_NAME, "auth_group_member"),
    (SCHEMA_NAME, "auth_group_role"),
];
const API_KEY_OBJECTS: &[(&str, &str)] = &[
    (SCHEMA_NAME, "auth_api_key"),
    (SCHEMA_NAME, "auth_service_account"),
];
const MFA_OBJECTS: &[(&str, &str)] = &[
    (SCHEMA_NAME, "auth_mfa"),
    (SCHEMA_NAME, "auth_recovery_code"),
];
const PASSKEY_OBJECTS: &[(&str, &str)] = &[
    (SCHEMA_NAME, "auth_passkey"),
    (SCHEMA_NAME, "auth_webauthn_challenge"),
];
const SOCIAL_OBJECTS: &[(&str, &str)] = &[
    (SCHEMA_NAME, "auth_social_state"),
    (SCHEMA_NAME, "auth_social_identity"),
];

/// Returns all 8 conditional `MSSQL` auth modules in dependency order.
#[must_use]
pub fn module_specs(modules: AuthModules) -> Vec<MssqlModuleSpec> {
    vec![
        MssqlModuleSpec {
            name: "auth_core",
            depends_on: &[],
            enabled: true,
            fingerprint: CORE_FINGERPRINT,
            sql: CORE_SQL,
            v2_sql: Some(CORE_V2_SQL),
            managed_objects: CORE_OBJECTS,
        },
        MssqlModuleSpec {
            name: "auth_audit",
            depends_on: &["auth_core"],
            enabled: modules.audit,
            fingerprint: "neotales-auth/mssql/auth_audit/v1",
            sql: AUDIT_SQL,
            v2_sql: None,
            managed_objects: AUDIT_OBJECTS,
        },
        MssqlModuleSpec {
            name: "auth_rbac",
            depends_on: &["auth_core"],
            enabled: modules.rbac,
            fingerprint: "neotales-auth/mssql/auth_rbac/v1",
            sql: RBAC_SQL,
            v2_sql: None,
            managed_objects: RBAC_OBJECTS,
        },
        MssqlModuleSpec {
            name: "auth_groups",
            depends_on: &["auth_core", "auth_rbac"],
            enabled: modules.groups,
            fingerprint: "neotales-auth/mssql/auth_groups/v1",
            sql: GROUPS_SQL,
            v2_sql: None,
            managed_objects: GROUPS_OBJECTS,
        },
        MssqlModuleSpec {
            name: "auth_api_keys",
            depends_on: &["auth_core"],
            enabled: modules.api_keys,
            fingerprint: "neotales-auth/mssql/auth_api_keys/v1",
            sql: API_KEYS_SQL,
            v2_sql: None,
            managed_objects: API_KEY_OBJECTS,
        },
        MssqlModuleSpec {
            name: "auth_mfa",
            depends_on: &["auth_core"],
            enabled: modules.mfa,
            fingerprint: "neotales-auth/mssql/auth_mfa/v1",
            sql: MFA_SQL,
            v2_sql: None,
            managed_objects: MFA_OBJECTS,
        },
        MssqlModuleSpec {
            name: "auth_passkeys",
            depends_on: &["auth_core"],
            enabled: modules.passkeys || modules.mfa,
            fingerprint: "neotales-auth/mssql/auth_passkeys/v1",
            sql: PASSKEYS_SQL,
            v2_sql: Some(PASSKEYS_V2_SQL),
            managed_objects: PASSKEY_OBJECTS,
        },
        MssqlModuleSpec {
            name: "auth_social",
            depends_on: &["auth_core"],
            enabled: modules.social,
            fingerprint: "neotales-auth/mssql/auth_social/v1",
            sql: SOCIAL_SQL,
            v2_sql: Some(SOCIAL_V2_SQL),
            managed_objects: SOCIAL_OBJECTS,
        },
    ]
}
