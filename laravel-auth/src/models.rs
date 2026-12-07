//! High-level Laravel [`DbModel`] projections for Vael Auth database tables over
//! `neotales-dbapi`.

use neotales_dbapi::{DbError, ErrorKind, FromRow, Pool, Row, Value};
use serde::{Deserialize, Serialize};
use vaelx_auth_core::Id;
use vaelx_laravel_dbapi::{DbModel, Table};

fn decode_id_value(value: &Value) -> Result<Id, DbError> {
    match value {
        Value::Uuid(bytes) => Ok(Id::from_bytes(*bytes)),
        Value::Bytes(bytes) => Id::from_slice(bytes).map_err(|_| DbError::new(ErrorKind::Decode)),
        Value::Text(text) => Id::parse_str(text).map_err(|_| DbError::new(ErrorKind::Decode)),
        Value::Null(_) => Err(DbError::new(ErrorKind::Null)),
        _ => Err(DbError::new(ErrorKind::WrongType)),
    }
}

fn find_cell<'a>(row: &'a Row, col: &str) -> Result<&'a Value, DbError> {
    let mut found: Option<&'a Value> = None;
    for (name, value) in row.columns() {
        if name == col {
            if found.is_some() {
                return Err(DbError::new(ErrorKind::Ambiguous));
            }
            found = Some(value);
        }
    }
    found.ok_or_else(|| DbError::new(ErrorKind::Missing))
}

fn decode_id(row: &Row, col: &str) -> Result<Id, DbError> {
    decode_id_value(find_cell(row, col)?)
}

fn decode_opt_id(row: &Row, col: &str) -> Result<Option<Id>, DbError> {
    match find_cell(row, col)? {
        Value::Null(_) => Ok(None),
        other => decode_id_value(other).map(Some),
    }
}

fn decode_timestamp_value(value: &Value) -> Result<String, DbError> {
    match value {
        Value::Text(text) => Ok(text.clone()),
        Value::I64(micros) => {
            let ts = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(*micros) * 1_000)
                .map_err(|_| DbError::new(ErrorKind::Decode))?;
            ts.format(&time::format_description::well_known::Rfc3339)
                .map_err(|_| DbError::new(ErrorKind::Decode))
        }
        Value::Null(_) => Err(DbError::new(ErrorKind::Null)),
        _ => Err(DbError::new(ErrorKind::WrongType)),
    }
}

fn decode_timestamp(row: &Row, col: &str) -> Result<String, DbError> {
    decode_timestamp_value(find_cell(row, col)?)
}

fn decode_opt_timestamp(row: &Row, col: &str) -> Result<Option<String>, DbError> {
    match find_cell(row, col)? {
        Value::Null(_) => Ok(None),
        other => decode_timestamp_value(other).map(Some),
    }
}

/// Converts an [`Id`] (`UUIDv7`) into the 16-byte binary [`Value`] expected by all SQL stores.
#[must_use]
pub fn id_query_value(_pool: &dyn Pool, id: Id) -> Value {
    Value::Bytes(id.as_bytes().to_vec())
}

/// High-level Laravel model for `auth_tenant`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Table)]
#[db(table = "auth_tenant")]
pub struct VaelTenantModel {
    /// Tenant primary key (`UUIDv7`).
    #[db(primary_key)]
    pub id: Id,
    /// Unique tenant slug/name.
    pub name: String,
    /// Tenant status (`active`, `suspended`, etc.).
    pub status: String,
    /// Creation timestamp string.
    pub created_at: String,
    /// Update timestamp string.
    pub updated_at: String,
}

impl FromRow for VaelTenantModel {
    fn from_row(row: &Row) -> Result<Self, DbError> {
        Ok(Self {
            id: decode_id(row, "id")?,
            name: row.get("name")?,
            status: row.get("status")?,
            created_at: decode_timestamp(row, "created_at")?,
            updated_at: decode_timestamp(row, "updated_at")?,
        })
    }
}

impl DbModel for VaelTenantModel {
    type Key = Id;
    const TABLE: &'static str = "auth_tenant";
    const CREATED_AT: Option<&'static str> = Some("created_at");
    const UPDATED_AT: Option<&'static str> = Some("updated_at");

    fn primary_key(&self) -> &Self::Key {
        &self.id
    }
}

impl VaelTenantModel {
    /// Finds a tenant by `id` using dialect-appropriate UUID encoding.
    ///
    /// # Errors
    /// Returns [`DbError`] on query or decode failure.
    pub async fn find_by_id(pool: &dyn Pool, id: Id) -> Result<Option<Self>, DbError> {
        Self::query(pool)
            .where_eq(Self::PRIMARY_KEY, id_query_value(pool, id))
            .first()
            .await
    }

    /// Finds a tenant by its unique slug `name`.
    ///
    /// # Errors
    /// Returns [`DbError`] on query or decode failure.
    pub async fn find_by_name(pool: &dyn Pool, name: &str) -> Result<Option<Self>, DbError> {
        Self::query(pool).where_eq("name", name).first().await
    }
}

/// High-level Laravel model for `auth_user` (with soft deletes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Table)]
#[db(table = "auth_user")]
pub struct VaelUserModel {
    /// Account primary key (`UUIDv7`).
    #[db(primary_key)]
    pub id: Id,
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Account email.
    pub email: String,
    /// Optional username.
    pub username: Option<String>,
    /// Optional display name.
    pub display_name: Option<String>,
    /// Account status (`active`, `disabled`, etc.).
    pub status: String,
    /// Email verification timestamp, if verified.
    pub email_verified_at: Option<String>,
    /// Last sign-in timestamp, if recorded.
    pub last_login_at: Option<String>,
    /// Creation timestamp string.
    pub created_at: String,
    /// Update timestamp string.
    pub updated_at: String,
    /// Soft-delete timestamp, if deleted.
    pub deleted_at: Option<String>,
}

impl FromRow for VaelUserModel {
    fn from_row(row: &Row) -> Result<Self, DbError> {
        Ok(Self {
            id: decode_id(row, "id")?,
            tenant_id: decode_id(row, "tenant_id")?,
            email: row.get("email")?,
            username: row.get("username")?,
            display_name: row.get("display_name")?,
            status: row.get("status")?,
            email_verified_at: decode_opt_timestamp(row, "email_verified_at")?,
            last_login_at: decode_opt_timestamp(row, "last_login_at")?,
            created_at: decode_timestamp(row, "created_at")?,
            updated_at: decode_timestamp(row, "updated_at")?,
            deleted_at: decode_opt_timestamp(row, "deleted_at")?,
        })
    }
}

impl DbModel for VaelUserModel {
    type Key = Id;
    const TABLE: &'static str = "auth_user";
    const CREATED_AT: Option<&'static str> = Some("created_at");
    const UPDATED_AT: Option<&'static str> = Some("updated_at");
    const DELETED_AT: Option<&'static str> = Some("deleted_at");

    fn primary_key(&self) -> &Self::Key {
        &self.id
    }
}

impl VaelUserModel {
    /// Finds an active user by `id` using dialect-appropriate UUID encoding.
    ///
    /// # Errors
    /// Returns [`DbError`] on query or decode failure.
    pub async fn find_by_id(pool: &dyn Pool, id: Id) -> Result<Option<Self>, DbError> {
        Self::query(pool)
            .where_eq(Self::PRIMARY_KEY, id_query_value(pool, id))
            .first()
            .await
    }

    /// Queries all active users belonging to `tenant_id`.
    pub fn for_tenant(pool: &dyn Pool, tenant_id: Id) -> vaelx_laravel_dbapi::ModelQuery<'_, Self> {
        Self::query(pool).where_eq("tenant_id", id_query_value(pool, tenant_id))
    }

    /// Finds an active user by `(tenant_id, email)`.
    ///
    /// # Errors
    /// Returns [`DbError`] on query or decode failure.
    pub async fn find_by_email(
        pool: &dyn Pool,
        tenant_id: Id,
        email: &str,
    ) -> Result<Option<Self>, DbError> {
        Self::for_tenant(pool, tenant_id)
            .where_eq("email", email)
            .first()
            .await
    }
}

/// High-level Laravel model for `auth_role`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Table)]
#[db(table = "auth_role")]
pub struct VaelRoleModel {
    /// Role ID.
    #[db(primary_key)]
    pub id: Id,
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Role name (for example `owner`, `admin`, `member`).
    pub name: String,
}

impl FromRow for VaelRoleModel {
    fn from_row(row: &Row) -> Result<Self, DbError> {
        Ok(Self {
            id: decode_id(row, "id")?,
            tenant_id: decode_id(row, "tenant_id")?,
            name: row.get("name")?,
        })
    }
}

impl DbModel for VaelRoleModel {
    type Key = Id;
    const TABLE: &'static str = "auth_role";

    fn primary_key(&self) -> &Self::Key {
        &self.id
    }
}

/// High-level Laravel model for `auth_group`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Table)]
#[db(table = "auth_group")]
pub struct VaelGroupModel {
    /// Group ID.
    #[db(primary_key)]
    pub id: Id,
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Group name.
    pub name: String,
    /// Creation timestamp string.
    pub created_at: String,
}

impl FromRow for VaelGroupModel {
    fn from_row(row: &Row) -> Result<Self, DbError> {
        Ok(Self {
            id: decode_id(row, "id")?,
            tenant_id: decode_id(row, "tenant_id")?,
            name: row.get("name")?,
            created_at: decode_timestamp(row, "created_at")?,
        })
    }
}

impl DbModel for VaelGroupModel {
    type Key = Id;
    const TABLE: &'static str = "auth_group";
    const CREATED_AT: Option<&'static str> = Some("created_at");

    fn primary_key(&self) -> &Self::Key {
        &self.id
    }
}

/// High-level Laravel model for `auth_api_key` (never exposes key secrets or digests).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Table)]
#[db(table = "auth_api_key")]
pub struct VaelApiKeyModel {
    /// API key ID.
    #[db(primary_key)]
    pub id: Id,
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning user ID (if user-owned).
    pub user_id: Option<Id>,
    /// Owning service account ID (if service-account-owned).
    pub service_account_id: Option<Id>,
    /// Human-readable key label.
    pub name: String,
    /// Public key prefix.
    pub prefix: String,
    /// Serialized scope list.
    pub scopes: String,
    /// Optional expiry timestamp.
    pub expires_at: Option<String>,
    /// Optional revocation timestamp.
    pub revoked_at: Option<String>,
    /// Last usage timestamp.
    pub last_used_at: Option<String>,
    /// Creation timestamp string.
    pub created_at: String,
}

impl FromRow for VaelApiKeyModel {
    fn from_row(row: &Row) -> Result<Self, DbError> {
        Ok(Self {
            id: decode_id(row, "id")?,
            tenant_id: decode_id(row, "tenant_id")?,
            user_id: decode_opt_id(row, "user_id")?,
            service_account_id: decode_opt_id(row, "service_account_id")?,
            name: row.get("name")?,
            prefix: row.get("prefix")?,
            scopes: row.get("scopes")?,
            expires_at: decode_opt_timestamp(row, "expires_at")?,
            revoked_at: decode_opt_timestamp(row, "revoked_at")?,
            last_used_at: decode_opt_timestamp(row, "last_used_at")?,
            created_at: decode_timestamp(row, "created_at")?,
        })
    }
}

impl DbModel for VaelApiKeyModel {
    type Key = Id;
    const TABLE: &'static str = "auth_api_key";
    const CREATED_AT: Option<&'static str> = Some("created_at");

    fn primary_key(&self) -> &Self::Key {
        &self.id
    }
}
