//! Modular `PostgreSQL` DDL definitions split into conditional migration modules.

use vaelx_auth_core::AuthModules;

/// Migration binding fingerprint for `auth_core` on `PostgreSQL`.
pub const CORE_FINGERPRINT: &str = "neotales-auth/postgres/auth_core/v1";

/// Schema descriptor for one toggleable authentication module on `PostgreSQL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostgresModuleSpec {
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
    /// Schema-qualified relations (`(schema, table)`) owned by this module.
    pub managed_objects: &'static [(&'static str, &'static str)],
}

impl PostgresModuleSpec {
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

const SCHEMA_NAME: &str = "public";

const CORE_SQL: &str = "\
CREATE TABLE \"public\".\"auth_tenant\"(id bytea PRIMARY KEY CHECK(octet_length(id)=16),name text NOT NULL UNIQUE,status text NOT NULL,created_at bigint NOT NULL,updated_at bigint NOT NULL,row_version bigint NOT NULL DEFAULT 0);
CREATE TABLE \"public\".\"auth_user\"(id bytea PRIMARY KEY CHECK(octet_length(id)=16),tenant_id bytea NOT NULL REFERENCES \"public\".\"auth_tenant\"(id),email varchar(254) NOT NULL,username text,display_name text,status text NOT NULL,email_verified_at bigint,last_login_at bigint,created_at bigint NOT NULL,updated_at bigint NOT NULL,deleted_at bigint,row_version bigint NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX \"auth_user_email_live\" ON \"public\".\"auth_user\"(tenant_id,email) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX \"auth_user_username_live\" ON \"public\".\"auth_user\"(tenant_id,username) WHERE username IS NOT NULL AND deleted_at IS NULL;
CREATE TABLE \"public\".\"auth_password\"(user_id bytea PRIMARY KEY REFERENCES \"public\".\"auth_user\"(id),password_hash text NOT NULL,algorithm text NOT NULL,parameters text NOT NULL,failed_attempts bigint NOT NULL DEFAULT 0,locked_until bigint,password_changed_at bigint NOT NULL,row_version bigint NOT NULL DEFAULT 0);
CREATE TABLE \"public\".\"auth_session\"(id bytea PRIMARY KEY CHECK(octet_length(id)=16),user_id bytea NOT NULL REFERENCES \"public\".\"auth_user\"(id),tenant_id bytea NOT NULL REFERENCES \"public\".\"auth_tenant\"(id),token_digest bytea NOT NULL UNIQUE,expires_at bigint NOT NULL,revoked_at bigint,rotated_from_id bytea REFERENCES \"public\".\"auth_session\"(id),created_at bigint NOT NULL,last_seen_at bigint);
CREATE TABLE \"public\".\"auth_one_time\"(id bytea PRIMARY KEY CHECK(octet_length(id)=16),user_id bytea NOT NULL REFERENCES \"public\".\"auth_user\"(id),purpose text NOT NULL,token_digest bytea NOT NULL,expires_at bigint NOT NULL,consumed_at bigint,attempt_count bigint NOT NULL DEFAULT 0,created_at bigint NOT NULL,UNIQUE(purpose,token_digest));
CREATE TABLE \"public\".\"auth_membership\"(id bytea PRIMARY KEY CHECK(octet_length(id)=16),tenant_id bytea NOT NULL REFERENCES \"public\".\"auth_tenant\"(id),user_id bytea NOT NULL REFERENCES \"public\".\"auth_user\"(id),status text NOT NULL);";

const AUDIT_SQL: &str = "\
CREATE TABLE \"public\".\"auth_audit\"(id bytea PRIMARY KEY CHECK(octet_length(id)=16),tenant_id bytea,actor_id bytea,action text NOT NULL,subject_kind text,subject_id bytea,outcome text NOT NULL,ip text,user_agent text,created_at bigint NOT NULL);
CREATE FUNCTION \"public\".\"auth_audit_immutable\"() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'append-only'; END $$;
CREATE TRIGGER \"auth_audit_no_update_delete\" BEFORE UPDATE OR DELETE ON \"public\".\"auth_audit\" FOR EACH ROW EXECUTE FUNCTION \"public\".\"auth_audit_immutable\"();";

const RBAC_SQL: &str = "\
CREATE TABLE \"public\".\"auth_permission\"(id bytea PRIMARY KEY CHECK(octet_length(id)=16),tenant_id bytea NOT NULL REFERENCES \"public\".\"auth_tenant\"(id),name text NOT NULL,UNIQUE(tenant_id,name));
CREATE TABLE \"public\".\"auth_role\"(id bytea PRIMARY KEY CHECK(octet_length(id)=16),tenant_id bytea NOT NULL REFERENCES \"public\".\"auth_tenant\"(id),name text NOT NULL,UNIQUE(tenant_id,name));
CREATE TABLE \"public\".\"auth_role_permission\"(role_id bytea NOT NULL REFERENCES \"public\".\"auth_role\"(id),permission_id bytea NOT NULL REFERENCES \"public\".\"auth_permission\"(id),PRIMARY KEY(role_id,permission_id));
CREATE TABLE \"public\".\"auth_membership_role\"(membership_id bytea NOT NULL REFERENCES \"public\".\"auth_membership\"(id),role_id bytea NOT NULL REFERENCES \"public\".\"auth_role\"(id),PRIMARY KEY(membership_id,role_id));
CREATE TABLE \"public\".\"auth_invitation\"(id bytea PRIMARY KEY CHECK(octet_length(id)=16),tenant_id bytea NOT NULL REFERENCES \"public\".\"auth_tenant\"(id),email text NOT NULL,token_digest bytea NOT NULL UNIQUE,expires_at bigint NOT NULL,accepted_at bigint);
CREATE TABLE \"public\".\"auth_invitation_role\"(invitation_id bytea NOT NULL REFERENCES \"public\".\"auth_invitation\"(id),role_id bytea NOT NULL REFERENCES \"public\".\"auth_role\"(id),PRIMARY KEY(invitation_id,role_id));";

const GROUPS_SQL: &str = "\
CREATE TABLE \"public\".\"auth_group\"(id bytea PRIMARY KEY CHECK(octet_length(id)=16), tenant_id bytea NOT NULL REFERENCES \"public\".\"auth_tenant\"(id), name text NOT NULL, created_at bigint NOT NULL, UNIQUE(tenant_id,name));
CREATE TABLE \"public\".\"auth_group_member\"(group_id bytea NOT NULL REFERENCES \"public\".\"auth_group\"(id), membership_id bytea NOT NULL REFERENCES \"public\".\"auth_membership\"(id), PRIMARY KEY(group_id,membership_id));
CREATE TABLE \"public\".\"auth_group_role\"(group_id bytea NOT NULL REFERENCES \"public\".\"auth_group\"(id), role_id bytea NOT NULL REFERENCES \"public\".\"auth_role\"(id), PRIMARY KEY(group_id,role_id));";

const API_KEYS_SQL: &str = "\
CREATE TABLE \"public\".\"auth_service_account\"(id bytea PRIMARY KEY CHECK(octet_length(id)=16),tenant_id bytea NOT NULL REFERENCES \"public\".\"auth_tenant\"(id),name text NOT NULL,status text NOT NULL,created_at bigint NOT NULL,updated_at bigint NOT NULL,UNIQUE(tenant_id,name));
CREATE TABLE \"public\".\"auth_api_key\"(id bytea PRIMARY KEY CHECK(octet_length(id)=16),tenant_id bytea NOT NULL REFERENCES \"public\".\"auth_tenant\"(id),user_id bytea REFERENCES \"public\".\"auth_user\"(id),service_account_id bytea,name text NOT NULL,prefix text NOT NULL,secret_digest bytea NOT NULL UNIQUE,scopes text NOT NULL,expires_at bigint,revoked_at bigint,last_used_at bigint,created_at bigint NOT NULL,CHECK((user_id IS NULL) <> (service_account_id IS NULL)));";

const MFA_SQL: &str = "\
CREATE TABLE \"public\".\"auth_mfa\"(user_id bytea PRIMARY KEY REFERENCES \"public\".\"auth_user\"(id),totp_secret_crypt bytea NOT NULL,key_id text NOT NULL,enabled_at bigint NOT NULL);
CREATE TABLE \"public\".\"auth_recovery_code\"(id bytea PRIMARY KEY CHECK(octet_length(id)=16),user_id bytea NOT NULL REFERENCES \"public\".\"auth_user\"(id),code_digest bytea NOT NULL,consumed_at bigint);";

const PASSKEYS_SQL: &str = "\
CREATE TABLE \"public\".\"auth_passkey\"(id bytea PRIMARY KEY CHECK(octet_length(id)=16),user_id bytea NOT NULL REFERENCES \"public\".\"auth_user\"(id),credential_id bytea NOT NULL UNIQUE,public_key bytea NOT NULL,sign_count bigint NOT NULL,transports text NOT NULL,aaguid bytea,backed_up boolean NOT NULL DEFAULT false,created_at bigint NOT NULL);
CREATE TABLE \"public\".\"auth_webauthn_challenge\"(id bytea PRIMARY KEY CHECK(octet_length(id)=16),user_id bytea REFERENCES \"public\".\"auth_user\"(id),kind text NOT NULL,challenge bytea NOT NULL,expires_at bigint NOT NULL,consumed_at bigint,expected_password_hash text,ceremony text);";

const SOCIAL_SQL: &str = "\
CREATE TABLE \"public\".\"auth_social_state\"(id bytea PRIMARY KEY CHECK(octet_length(id)=16),tenant_id bytea NOT NULL REFERENCES \"public\".\"auth_tenant\"(id),provider text NOT NULL,token_digest bytea NOT NULL UNIQUE,expires_at bigint NOT NULL,consumed_at bigint,created_at bigint NOT NULL);
CREATE TABLE \"public\".\"auth_social_identity\"(provider text NOT NULL,subject text NOT NULL,user_id bytea NOT NULL REFERENCES \"public\".\"auth_user\"(id),created_at bigint NOT NULL,PRIMARY KEY(provider,subject));
CREATE INDEX \"auth_social_identity_user\" ON \"public\".\"auth_social_identity\"(user_id);";

const CORE_V2_SQL: &str = "\
ALTER TABLE \"public\".\"auth_membership\" ADD CONSTRAINT \"auth_membership_tenant_user\" UNIQUE (tenant_id, user_id);";

const PASSKEYS_V2_SQL: &str = "\
ALTER TABLE \"public\".\"auth_webauthn_challenge\" ADD COLUMN attempt_count bigint NOT NULL DEFAULT 0;
ALTER TABLE \"public\".\"auth_webauthn_challenge\" ADD COLUMN replacement_password_hash text;";

const SOCIAL_V2_SQL: &str = "\
ALTER TABLE \"public\".\"auth_social_identity\" ADD COLUMN tenant_id bytea REFERENCES \"public\".\"auth_tenant\"(id);
DELETE FROM \"public\".\"auth_social_identity\" s USING \"public\".\"auth_user\" u WHERE u.id=s.user_id AND u.deleted_at IS NOT NULL;
UPDATE \"public\".\"auth_social_identity\" s SET tenant_id=u.tenant_id FROM \"public\".\"auth_user\" u WHERE u.id=s.user_id;
ALTER TABLE \"public\".\"auth_social_identity\" ALTER COLUMN tenant_id SET NOT NULL;
ALTER TABLE \"public\".\"auth_social_identity\" DROP CONSTRAINT \"auth_social_identity_pkey\";
ALTER TABLE \"public\".\"auth_social_identity\" ADD CONSTRAINT \"auth_social_identity_pkey\" PRIMARY KEY (tenant_id, provider, subject);";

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

/// Returns all 8 conditional `PostgreSQL` auth modules in dependency order.
#[must_use]
pub fn module_specs(modules: AuthModules) -> Vec<PostgresModuleSpec> {
    vec![
        PostgresModuleSpec {
            name: "auth_core",
            depends_on: &[],
            enabled: true,
            fingerprint: CORE_FINGERPRINT,
            sql: CORE_SQL,
            v2_sql: Some(CORE_V2_SQL),
            managed_objects: CORE_OBJECTS,
        },
        PostgresModuleSpec {
            name: "auth_audit",
            depends_on: &["auth_core"],
            enabled: modules.audit,
            fingerprint: "neotales-auth/postgres/auth_audit/v1",
            sql: AUDIT_SQL,
            v2_sql: None,
            managed_objects: AUDIT_OBJECTS,
        },
        PostgresModuleSpec {
            name: "auth_rbac",
            depends_on: &["auth_core"],
            enabled: modules.rbac,
            fingerprint: "neotales-auth/postgres/auth_rbac/v1",
            sql: RBAC_SQL,
            v2_sql: None,
            managed_objects: RBAC_OBJECTS,
        },
        PostgresModuleSpec {
            name: "auth_groups",
            depends_on: &["auth_core", "auth_rbac"],
            enabled: modules.groups,
            fingerprint: "neotales-auth/postgres/auth_groups/v1",
            sql: GROUPS_SQL,
            v2_sql: None,
            managed_objects: GROUPS_OBJECTS,
        },
        PostgresModuleSpec {
            name: "auth_api_keys",
            depends_on: &["auth_core"],
            enabled: modules.api_keys,
            fingerprint: "neotales-auth/postgres/auth_api_keys/v1",
            sql: API_KEYS_SQL,
            v2_sql: None,
            managed_objects: API_KEY_OBJECTS,
        },
        PostgresModuleSpec {
            name: "auth_mfa",
            depends_on: &["auth_core"],
            enabled: modules.mfa,
            fingerprint: "neotales-auth/postgres/auth_mfa/v1",
            sql: MFA_SQL,
            v2_sql: None,
            managed_objects: MFA_OBJECTS,
        },
        PostgresModuleSpec {
            name: "auth_passkeys",
            depends_on: &["auth_core"],
            enabled: modules.passkeys || modules.mfa,
            fingerprint: "neotales-auth/postgres/auth_passkeys/v1",
            sql: PASSKEYS_SQL,
            v2_sql: Some(PASSKEYS_V2_SQL),
            managed_objects: PASSKEY_OBJECTS,
        },
        PostgresModuleSpec {
            name: "auth_social",
            depends_on: &["auth_core"],
            enabled: modules.social,
            fingerprint: "neotales-auth/postgres/auth_social/v1",
            sql: SOCIAL_SQL,
            v2_sql: Some(SOCIAL_V2_SQL),
            managed_objects: SOCIAL_OBJECTS,
        },
    ]
}
