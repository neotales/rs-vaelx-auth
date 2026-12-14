#![forbid(unsafe_code)]
//! `MySQL` adapter over `neotales-dbapi`. Each multi-row security transition is a database
//! transaction.
//!
//! The schema is net-new: [`open`] applies the conditional versioned modules through
//! `neotales-migration-mysql` and returns a store. Identifiers are `BINARY(16)`, timestamps are
//! microseconds since the Unix epoch (`BIGINT`), and arrays are stored as JSON text.

pub mod schema;

use std::{collections::BTreeSet, sync::Arc};

use neotales_dbapi::{
    DbError, DbType, ErrorKind, Parameter, Pool, QueryOptions, Row, Transaction, TxOptions, Value,
};
use neotales_dbapi_mysql::MySqlPoolProvider;
use neotales_migration_mysql::MySqlBackend;
use vaelx_auth_core::{
    ApiKey, ApiKeySummary, AuditEvent, AuthError, AuthModules, AuthStore, EffectiveAccess,
    GroupRecord, Id, Invitation, Membership, MembershipStatus, OneTime, PasswordCredential,
    PermissionRecord, Purpose, RoleRecord, SEEDED_ROLES, Session, Timestamp, User,
};

/// Default standalone ledger table owned by this crate when not sharing a workspace ledger.
const MIGRATION_LEDGER: &str = "auth_schema_history";
/// Metadata lock acquisition bound for the migration backend.
const MIGRATION_LOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Opening or migrating the `MySQL` database failed. No driver text or secret values are retained.
#[derive(Debug)]
pub enum OpenError {
    /// Querying the active `MySQL` database name failed.
    QueryDatabase(ErrorKind),
    /// The active `MySQL` database name was missing or invalid for `neotales-migration-mysql`.
    InvalidDatabase,
    /// The migration ledger or schema definition was rejected.
    Migration(neotales_migration_mysql::Error),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::QueryDatabase(kind) => {
                write!(formatter, "mysql database lookup failed: {kind:?}")
            }
            Self::InvalidDatabase => write!(
                formatter,
                "mysql active database name is missing or invalid"
            ),
            Self::Migration(error) => write!(formatter, "migration error: {error}"),
        }
    }
}

impl std::error::Error for OpenError {}

async fn resolve_database_name(pool: &MySqlPoolProvider) -> Result<String, OpenError> {
    let row = pool
        .fetch_one_async("SELECT DATABASE() AS db", QueryOptions::new())
        .await
        .map_err(|err| OpenError::QueryDatabase(err.kind()))?;
    let name: Option<String> = row.read("db").map_err(|_| OpenError::InvalidDatabase)?;
    name.filter(|s| !s.is_empty())
        .ok_or(OpenError::InvalidDatabase)
}

fn validate_mysql_modules(modules: AuthModules) -> Result<(), OpenError> {
    if modules.passkeys {
        return Err(OpenError::Migration(
            neotales_migration_mysql::Error::Configuration,
        ));
    }
    modules
        .validate()
        .map_err(|_| OpenError::Migration(neotales_migration_mysql::Error::InvalidDefinitions))
}

/// Build per-module [`neotales_migration::Migrations`] and apply every enabled module onto `ledger` in `database`.
///
/// # Errors
/// Returns [`OpenError`] if `modules` is invalid, `database`/`ledger` identifiers are rejected, or
/// execution fails.
pub async fn migrate_with_modules_and_ledger(
    pool: &MySqlPoolProvider,
    database: &str,
    modules: AuthModules,
    ledger: &str,
) -> Result<(), OpenError> {
    validate_mysql_modules(modules)?;
    let backend = MySqlBackend::new(database, ledger, MIGRATION_LOCK_TIMEOUT)
        .map_err(OpenError::Migration)?;
    for spec in schema::module_specs(modules)
        .into_iter()
        .filter(|spec| spec.enabled)
    {
        let collection = spec.migrations().map_err(|_| {
            OpenError::Migration(neotales_migration_mysql::Error::InvalidDefinitions)
        })?;
        backend
            .up(
                pool,
                spec.name,
                &collection,
                spec.fingerprint,
                spec.managed_objects,
            )
            .await
            .map_err(OpenError::Migration)?;
    }
    if modules.rbac {
        seed_existing_tenants_rbac(pool).await?;
    }
    Ok(())
}

fn migration_db_error(error: DbError) -> OpenError {
    OpenError::Migration(neotales_migration_mysql::Error::Database(error))
}

async fn seed_existing_tenants_rbac(pool: &MySqlPoolProvider) -> Result<(), OpenError> {
    let mut connection = pool
        .acquire_async()
        .await
        .map_err(|e| OpenError::Migration(neotales_migration_mysql::Error::Acquire(e)))?;
    let mut tx = connection
        .begin_async(TxOptions::default())
        .await
        .map_err(migration_db_error)?;
    let outcome: Result<(), OpenError> = async {
        let rows = tx
            .fetch_all_async("SELECT id FROM auth_tenant", QueryOptions::new())
            .await
            .map_err(migration_db_error)?;
        for row in rows {
            let tenant = read_id(&row, "id").map_err(|_| {
                OpenError::Migration(neotales_migration_mysql::Error::Configuration)
            })?;
            for role in SEEDED_ROLES {
                let params = [id(Id::now_v7()), id(tenant), text(role)];
                tx.execute_async(
                    "INSERT IGNORE INTO auth_role(id,tenant_id,name) VALUES(?,?,?)",
                    QueryOptions::new().bind_all(&params),
                )
                .await
                .map_err(migration_db_error)?;
            }
        }
        Ok(())
    }
    .await;
    finish_tx(tx, outcome, migration_db_error).await
}

/// Apply all supported conditional modules on `auth_schema_history` using the connection's active database.
///
/// Built-in `MySQL` leaves [`AuthModules::passkeys`] disabled (passkey persistence is only supported on
/// SQLite), while [`AuthModules::mfa`] provisions the challenge storage cleanly.
///
/// # Errors
/// Returns [`OpenError`] if database lookup or migration fails.
pub async fn migrate(pool: &MySqlPoolProvider) -> Result<(), OpenError> {
    migrate_with_modules(pool, AuthModules::all().with_passkeys(false)).await
}

/// Apply selected conditional modules onto `ledger` using the connection's active database.
///
/// # Errors
/// Returns [`OpenError`] if database lookup or migration fails.
pub async fn migrate_with_modules_on_ledger(
    pool: &MySqlPoolProvider,
    modules: AuthModules,
    ledger: &str,
) -> Result<(), OpenError> {
    validate_mysql_modules(modules)?;
    let database = resolve_database_name(pool).await?;
    migrate_with_modules_and_ledger(pool, &database, modules, ledger).await
}

/// Apply selected conditional modules on `auth_schema_history` using the connection's active
/// database.
///
/// # Errors
/// Returns [`OpenError`] if database lookup or migration fails.
pub async fn migrate_with_modules(
    pool: &MySqlPoolProvider,
    modules: AuthModules,
) -> Result<(), OpenError> {
    migrate_with_modules_on_ledger(pool, modules, MIGRATION_LEDGER).await
}

/// Apply all supported modules, then wrap `pool` in a store.
///
/// # Errors
/// Returns [`OpenError`] when the schema cannot be applied or is unowned.
pub async fn open(pool: Arc<MySqlPoolProvider>) -> Result<MySqlStore, OpenError> {
    open_with_modules(pool, AuthModules::all().with_passkeys(false)).await
}

/// Apply selected conditional modules, then wrap `pool` in a store.
///
/// # Errors
/// Returns [`OpenError`] when the schema cannot be applied or is unowned.
pub async fn open_with_modules(
    pool: Arc<MySqlPoolProvider>,
    modules: AuthModules,
) -> Result<MySqlStore, OpenError> {
    migrate_with_modules(pool.as_ref(), modules).await?;
    Ok(MySqlStore { pool, modules })
}

/// Cloneable `MySQL` store handle; clones share the underlying pool provider.
#[derive(Debug, Clone)]
pub struct MySqlStore {
    pool: Arc<MySqlPoolProvider>,
    modules: AuthModules,
}

impl MySqlStore {
    /// Wrap a pool whose schema has already been applied by [`migrate`] with supported modules enabled.
    #[must_use]
    pub fn new(pool: Arc<MySqlPoolProvider>) -> Self {
        Self::with_modules(pool, AuthModules::all().with_passkeys(false))
    }

    /// Wrap a pool specifying the active conditional [`AuthModules`].
    #[must_use]
    pub fn with_modules(pool: Arc<MySqlPoolProvider>, modules: AuthModules) -> Self {
        Self { pool, modules }
    }

    /// The pool provider this store queries through.
    #[must_use]
    pub fn pool(&self) -> &Arc<MySqlPoolProvider> {
        &self.pool
    }

    /// Active conditional auth schema modules configured on this store.
    #[must_use]
    pub const fn modules(&self) -> AuthModules {
        self.modules
    }

    fn ensure_audit(&self, audit: Option<&AuditEvent>) -> Result<(), AuthError> {
        if audit.is_some() && !self.modules.audit {
            return Err(AuthError::Unsupported);
        }
        Ok(())
    }
}

fn attenuate_api_key_scopes(
    old_scopes: &[String],
    requested: &[String],
) -> Result<Vec<String>, AuthError> {
    if requested.iter().any(|scope| scope == "*") {
        return Err(AuthError::Invalid);
    }
    let intersected: Vec<String> = requested
        .iter()
        .filter(|scope| old_scopes.iter().any(|old| old == *scope))
        .cloned()
        .collect();
    if !requested.is_empty() && intersected.is_empty() {
        return Err(AuthError::Invalid);
    }
    Ok(intersected)
}

fn error(error: DbError) -> AuthError {
    match error.kind() {
        ErrorKind::Constraint => AuthError::Conflict,
        ErrorKind::NoRows => AuthError::NotFound,
        _ => AuthError::Store,
    }
}

async fn finish_tx<T, E>(
    tx: Box<dyn Transaction<'_> + '_>,
    outcome: Result<T, E>,
    map_err: fn(DbError) -> E,
) -> Result<T, E> {
    match outcome {
        Ok(value) => {
            tx.commit_async().await.map_err(map_err)?;
            Ok(value)
        }
        Err(err) => {
            let _ = tx.rollback_async().await;
            Err(err)
        }
    }
}

fn text(value: &str) -> Parameter {
    Parameter::new(DbType::Text, Value::Text(value.to_owned())).expect("matching text parameter")
}

fn optional_text(value: Option<&str>) -> Parameter {
    value.map_or_else(
        || Parameter::new(DbType::Text, Value::Null(DbType::Text)).expect("typed null"),
        text,
    )
}

fn bytes(value: &[u8]) -> Parameter {
    Parameter::new(DbType::Bytes, Value::Bytes(value.to_vec())).expect("matching bytes parameter")
}

fn id(value: Id) -> Parameter {
    bytes(value.as_bytes())
}

fn optional_id(value: Option<Id>) -> Parameter {
    value.map_or_else(
        || Parameter::new(DbType::Bytes, Value::Null(DbType::Bytes)).expect("typed null"),
        id,
    )
}

fn integer(value: i64) -> Parameter {
    Parameter::new(DbType::I64, Value::I64(value)).expect("matching integer parameter")
}

fn time(value: Timestamp) -> Result<Parameter, AuthError> {
    let micros = (value - Timestamp::UNIX_EPOCH).whole_microseconds();
    i64::try_from(micros)
        .map(integer)
        .map_err(|_| AuthError::Store)
}

fn read_id(row: &Row, column: &str) -> Result<Id, AuthError> {
    let raw: Vec<u8> = row.read(column).map_err(error)?;
    Id::from_slice(&raw).map_err(|_| AuthError::Store)
}

fn read_optional_id(row: &Row, column: &str) -> Result<Option<Id>, AuthError> {
    let raw: Option<Vec<u8>> = row.read(column).map_err(error)?;
    raw.map(|bytes| Id::from_slice(&bytes).map_err(|_| AuthError::Store))
        .transpose()
}

fn read_time(row: &Row, column: &str) -> Result<Timestamp, AuthError> {
    let micros: i64 = row.read(column).map_err(error)?;
    Timestamp::UNIX_EPOCH
        .checked_add(time::Duration::microseconds(micros))
        .ok_or(AuthError::Store)
}

fn read_optional_time(row: &Row, column: &str) -> Result<Option<Timestamp>, AuthError> {
    let micros: Option<i64> = row.read(column).map_err(error)?;
    micros.map_or(Ok(None), |value| {
        Timestamp::UNIX_EPOCH
            .checked_add(time::Duration::microseconds(value))
            .map(Some)
            .ok_or(AuthError::Store)
    })
}

fn session(row: &Row) -> Result<Session, AuthError> {
    Ok(Session {
        id: read_id(row, "id")?,
        user_id: read_id(row, "user_id")?,
        tenant_id: read_id(row, "tenant_id")?,
        token_digest: row.read("token_digest").map_err(error)?,
        expires_at: read_time(row, "expires_at")?,
    })
}

fn read_membership(row: &Row) -> Result<Membership, AuthError> {
    let status: String = row.read("status").map_err(error)?;
    Ok(Membership {
        id: read_id(row, "id")?,
        tenant_id: read_id(row, "tenant_id")?,
        user_id: read_id(row, "user_id")?,
        status: MembershipStatus::parse(&status)?,
    })
}

fn profile(hash: &str) -> String {
    let phc_parameters = hash.split('$').nth(3).unwrap_or("");
    serde_json::json!({ "phc_parameters": phc_parameters }).to_string()
}

async fn audit_row(
    tx: &mut (dyn Transaction<'_> + '_),
    audit: Option<&AuditEvent>,
    now: Timestamp,
) -> Result<(), AuthError> {
    let Some(event) = audit else {
        return Ok(());
    };
    event.validate()?;
    let field = |name: &str| {
        event
            .fields
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    let parameters = [
        id(event.id),
        optional_id(event.tenant_id),
        optional_id(event.actor_id),
        text(&event.action),
        text(&event.outcome),
        optional_text(field("ip")),
        optional_text(field("user_agent")),
        time(now)?,
    ];
    let affected = tx
        .execute_async(
            "INSERT IGNORE INTO auth_audit(id,tenant_id,actor_id,action,outcome,ip,user_agent,created_at) VALUES(?,?,?,?,?,?,?,?)",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(|_| AuthError::Store)?;
    if affected != 1 {
        return Err(AuthError::Conflict);
    }
    Ok(())
}

async fn consume_mysql_mfa_challenge(
    tx: &mut (dyn Transaction<'_> + '_),
    digest: &[u8],
    user_id: Id,
    now_time: &Parameter,
) -> Result<(String, Option<String>), AuthError> {
    let lock_params = [bytes(digest), id(user_id), now_time.clone()];
    let challenge_row = tx
        .fetch_first_async(
            "SELECT expected_password_hash,replacement_password_hash FROM auth_webauthn_challenge WHERE kind='mfa_login' AND challenge=? AND user_id=? AND consumed_at IS NULL AND expires_at>? FOR UPDATE",
            QueryOptions::new().bind_all(&lock_params),
        )
        .await
        .map_err(error)?
        .ok_or(AuthError::Unauthorized)?;
    let expected_hash: Option<String> = challenge_row
        .read("expected_password_hash")
        .map_err(error)?;
    let expected_hash = expected_hash.ok_or(AuthError::Unauthorized)?;
    let replacement_hash: Option<String> = challenge_row
        .read("replacement_password_hash")
        .map_err(error)?;
    if let Some(ref repl) = replacement_hash
        && !repl.starts_with("$argon2id$")
    {
        return Err(AuthError::Conflict);
    }
    let parameters = [
        now_time.clone(),
        bytes(digest),
        id(user_id),
        now_time.clone(),
    ];
    let n = tx
        .execute_async(
            "UPDATE auth_webauthn_challenge SET consumed_at=? WHERE kind='mfa_login' AND challenge=? AND user_id=? AND consumed_at IS NULL AND expires_at>?",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
    if n != 1 {
        return Err(AuthError::Unauthorized);
    }
    Ok((expected_hash, replacement_hash))
}

async fn insert_mysql_mfa_session(
    tx: &mut (dyn Transaction<'_> + '_),
    value: &Session,
    now_time: &Parameter,
) -> Result<(), AuthError> {
    let parameters = [
        id(value.id),
        id(value.user_id),
        id(value.tenant_id),
        bytes(&value.token_digest),
        time(value.expires_at)?,
        now_time.clone(),
        now_time.clone(),
    ];
    tx.execute_async(
        "INSERT INTO auth_session(id,user_id,tenant_id,token_digest,expires_at,created_at,last_seen_at) VALUES(?,?,?,?,?,?,?)",
        QueryOptions::new().bind_all(&parameters),
    )
    .await
    .map_err(error)?;
    let parameters = [now_time.clone(), now_time.clone(), id(value.user_id)];
    tx.execute_async(
        "UPDATE auth_user SET last_login_at=?,updated_at=?,row_version=row_version+1 WHERE id=?",
        QueryOptions::new().bind_all(&parameters),
    )
    .await
    .map_err(error)?;
    Ok(())
}

async fn record_mysql_password_failure(
    tx: &mut (dyn Transaction<'_> + '_),
    user: Id,
    now_micros: i64,
    until_param: Parameter,
    limit: i32,
) -> Result<bool, AuthError> {
    let uid_param = id(user);
    let Some(pwd) = tx
        .fetch_first_async(
            "SELECT failed_attempts, locked_until, row_version FROM auth_password WHERE user_id=? FOR UPDATE",
            QueryOptions::new().bind(uid_param.clone()),
        )
        .await
        .map_err(error)?
    else {
        return Ok(false);
    };
    let failed_attempts: i64 = pwd.read("failed_attempts").map_err(error)?;
    let locked_until: Option<i64> = pwd.read("locked_until").map_err(error)?;
    let row_version: i64 = pwd.read("row_version").map_err(error)?;
    if locked_until.is_none_or(|lu| lu <= now_micros) {
        let next_attempts = if locked_until.is_some() {
            1
        } else {
            failed_attempts.saturating_add(1)
        };
        let next_locked = if next_attempts >= i64::from(limit) {
            until_param
        } else {
            Parameter::new(DbType::I64, Value::Null(DbType::I64)).expect("typed null")
        };
        let params = [
            integer(next_attempts),
            next_locked,
            integer(row_version.saturating_add(1)),
            uid_param,
        ];
        tx.execute_async(
            "UPDATE auth_password SET failed_attempts=?, locked_until=?, row_version=? WHERE user_id=?",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(error)?;
    }
    Ok(true)
}

async fn apply_mysql_reset_password(
    tx: &mut (dyn Transaction<'_> + '_),
    user: Id,
    hash: &str,
    now_time: &Parameter,
) -> Result<(), AuthError> {
    let profile_json = profile(hash);
    let parameters = [text(hash), text(&profile_json), now_time.clone(), id(user)];
    let updated = tx
        .execute_async(
            "UPDATE auth_password SET password_hash=?,algorithm='argon2id',parameters=?,failed_attempts=0,locked_until=NULL,password_changed_at=?,row_version=row_version+1 WHERE user_id=?",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
    if updated == 0 {
        let parameters = [id(user), text(hash), text(&profile_json), now_time.clone()];
        tx.execute_async(
            "INSERT INTO auth_password(user_id,password_hash,algorithm,parameters,password_changed_at) VALUES(?,?,'argon2id',?,?)",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
    }
    let parameters = [now_time.clone(), id(user)];
    tx.execute_async(
        "UPDATE auth_session SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL",
        QueryOptions::new().bind_all(&parameters),
    )
    .await
    .map_err(error)?;
    tx.execute_async(
        "UPDATE auth_one_time SET consumed_at=? WHERE user_id=? AND purpose='reset_password' AND consumed_at IS NULL",
        QueryOptions::new().bind_all(&parameters),
    )
    .await
    .map_err(error)?;
    tx.execute_async(
        "UPDATE auth_one_time SET consumed_at=? WHERE user_id=? AND purpose='email_otp' AND consumed_at IS NULL",
        QueryOptions::new().bind_all(&parameters),
    )
    .await
    .map_err(error)?;
    Ok(())
}

#[async_trait::async_trait]
impl AuthStore for MySqlStore {
    async fn mfa_pending_user(&self, digest: &[u8], now: Timestamp) -> Result<Id, AuthError> {
        if !self.modules.mfa {
            return Err(AuthError::Unsupported);
        }
        let parameters = [bytes(digest), time(now)?];
        let row = self
            .pool
            .fetch_first_async(
                "SELECT user_id FROM auth_webauthn_challenge WHERE kind='mfa_login' AND challenge=? AND consumed_at IS NULL AND expires_at>?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?
            .ok_or(AuthError::Unauthorized)?;
        read_id(&row, "user_id")
    }

    async fn user_tenant(&self, user: Id) -> Result<Id, AuthError> {
        let row = self
            .pool
            .fetch_one_async(
                "SELECT tenant_id FROM auth_user WHERE id=? AND deleted_at IS NULL",
                QueryOptions::new().bind(id(user)),
            )
            .await
            .map_err(error)?;
        read_id(&row, "tenant_id")
    }

    async fn create_mfa_pending(
        &self,
        digest: &[u8],
        user: Id,
        _tenant: Id,
        expected_hash: &str,
        replacement_hash: Option<&str>,
        expires: Timestamp,
    ) -> Result<(), AuthError> {
        if !self.modules.mfa {
            return Err(AuthError::Unsupported);
        }
        if !replacement_hash
            .unwrap_or(expected_hash)
            .starts_with("$argon2id$")
        {
            return Err(AuthError::Conflict);
        }
        let parameters = [
            id(Id::now_v7()),
            id(user),
            bytes(digest),
            time(expires)?,
            text(expected_hash),
            optional_text(replacement_hash),
        ];
        self.pool
            .execute_async(
                "INSERT INTO auth_webauthn_challenge(id,user_id,kind,challenge,expires_at,expected_password_hash,replacement_password_hash) VALUES(?,?,'mfa_login',?,?,?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        Ok(())
    }

    async fn complete_mfa_login(
        &self,
        digest: &[u8],
        value: &Session,
        recovery_digest: Option<&[u8]>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        if !self.modules.mfa {
            return Err(AuthError::Unsupported);
        }
        self.ensure_audit(audit.as_ref())?;
        let now_time = time(now)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let (expected_hash, replacement_hash) =
                consume_mysql_mfa_challenge(&mut *tx, digest, value.user_id, &now_time).await?;
            let parameters = [
                optional_text(replacement_hash.as_deref()),
                optional_text(replacement_hash.as_deref().map(profile).as_deref()),
                id(value.user_id),
                text(&expected_hash),
                now_time.clone(),
                id(value.user_id),
                id(value.tenant_id),
            ];
            let count = tx
                .execute_async(
                    "UPDATE auth_password SET password_hash=COALESCE(?,password_hash),parameters=COALESCE(?,parameters),algorithm='argon2id',failed_attempts=0,locked_until=NULL,row_version=row_version+1 WHERE user_id=? AND password_hash=? AND (locked_until IS NULL OR locked_until<=?) AND EXISTS(SELECT 1 FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.id=? AND u.tenant_id=? AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active')",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if count != 1 {
                return Err(AuthError::Unauthorized);
            }
            if let Some(code) = recovery_digest {
                let parameters = [now_time.clone(), id(value.user_id), bytes(code)];
                let n = tx
                    .execute_async(
                        "UPDATE auth_recovery_code SET consumed_at=? WHERE user_id=? AND code_digest=? AND consumed_at IS NULL",
                        QueryOptions::new().bind_all(&parameters),
                    )
                    .await
                    .map_err(error)?;
                if n != 1 {
                    return Err(AuthError::Unauthorized);
                }
            }
            insert_mysql_mfa_session(&mut *tx, value, &now_time).await?;
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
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
        if !self.modules.mfa {
            return Err(AuthError::Unsupported);
        }
        if max_attempts < 1 {
            return Err(AuthError::Invalid);
        }
        self.ensure_audit(audit.as_ref())?;
        let now_micros = i64::try_from((now - Timestamp::UNIX_EPOCH).whole_microseconds())
            .map_err(|_| AuthError::Store)?;
        let now_time = time(now)?;
        let until_param = time(until)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let lock_params = [bytes(digest), now_time.clone()];
            let row = tx
                .fetch_first_async(
                    "SELECT user_id,attempt_count FROM auth_webauthn_challenge WHERE kind='mfa_login' AND challenge=? AND consumed_at IS NULL AND expires_at>? FOR UPDATE",
                    QueryOptions::new().bind_all(&lock_params),
                )
                .await
                .map_err(error)?
                .ok_or(AuthError::Unauthorized)?;
            let user = read_id(&row, "user_id")?;
            let attempt_count: i64 = row.read("attempt_count").map_err(error)?;
            let next_attempt_count = attempt_count.saturating_add(1);
            let consumed_param = if next_attempt_count >= i64::from(max_attempts) {
                now_time.clone()
            } else {
                Parameter::new(DbType::I64, Value::Null(DbType::I64)).expect("typed null")
            };
            let upd_challenge = [
                integer(next_attempt_count),
                consumed_param,
                bytes(digest),
                now_time,
            ];
            tx.execute_async(
                "UPDATE auth_webauthn_challenge SET attempt_count=?,consumed_at=? WHERE kind='mfa_login' AND challenge=? AND consumed_at IS NULL AND expires_at>?",
                QueryOptions::new().bind_all(&upd_challenge),
            )
            .await
            .map_err(error)?;

            let _ =
                record_mysql_password_failure(&mut *tx, user, now_micros, until_param, limit)
                    .await?;
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn save_mfa(&self, user: Id, secret_crypt: &[u8], key_id: &str) -> Result<(), AuthError> {
        if !self.modules.mfa {
            return Err(AuthError::Unsupported);
        }
        let parameters = [
            id(user),
            bytes(secret_crypt),
            text(key_id),
            time(Timestamp::UNIX_EPOCH)?,
        ];
        self.pool
            .execute_async(
                "INSERT INTO auth_mfa(user_id,totp_secret_crypt,key_id,enabled_at) VALUES(?,?,?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        Ok(())
    }

    async fn load_mfa(&self, user: Id) -> Result<vaelx_auth_core::MfaFactor, AuthError> {
        if !self.modules.mfa {
            return Err(AuthError::NotFound);
        }
        let row = self
            .pool
            .fetch_one_async(
                "SELECT totp_secret_crypt,key_id,enabled_at FROM auth_mfa WHERE user_id=?",
                QueryOptions::new().bind(id(user)),
            )
            .await
            .map_err(error)?;
        let enabled = read_time(&row, "enabled_at")?;
        Ok(vaelx_auth_core::MfaFactor {
            secret_crypt: row.read("totp_secret_crypt").map_err(error)?,
            key_id: row.read("key_id").map_err(error)?,
            enabled_at: (enabled != Timestamp::UNIX_EPOCH).then_some(enabled),
        })
    }

    async fn enable_mfa(
        &self,
        user: Id,
        secret_crypt: &[u8],
        now: Timestamp,
    ) -> Result<(), AuthError> {
        if !self.modules.mfa {
            return Err(AuthError::Unsupported);
        }
        if now <= Timestamp::UNIX_EPOCH {
            return Err(AuthError::Invalid);
        }
        let parameters = [
            time(now)?,
            id(user),
            bytes(secret_crypt),
            time(Timestamp::UNIX_EPOCH)?,
        ];
        let n = self
            .pool
            .execute_async(
                "UPDATE auth_mfa SET enabled_at=? WHERE user_id=? AND totp_secret_crypt=? AND enabled_at=?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if n != 1 {
            return Err(AuthError::Conflict);
        }
        Ok(())
    }

    async fn insert_recovery_code(
        &self,
        id_value: Id,
        user: Id,
        digest: &[u8],
    ) -> Result<(), AuthError> {
        if !self.modules.mfa {
            return Err(AuthError::Unsupported);
        }
        let parameters = [id(id_value), id(user), bytes(digest)];
        self.pool
            .execute_async(
                "INSERT INTO auth_recovery_code(id,user_id,code_digest) VALUES(?,?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        Ok(())
    }

    async fn consume_recovery_code(
        &self,
        user: Id,
        digest: &[u8],
        now: Timestamp,
    ) -> Result<(), AuthError> {
        if !self.modules.mfa {
            return Err(AuthError::Unsupported);
        }
        let parameters = [time(now)?, id(user), bytes(digest)];
        let n = self
            .pool
            .execute_async(
                "UPDATE auth_recovery_code SET consumed_at=? WHERE user_id=? AND code_digest=? AND consumed_at IS NULL",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if n != 1 {
            return Err(AuthError::Unauthorized);
        }
        Ok(())
    }

    async fn create_tenant(&self, tenant: Id, name: &str, now: Timestamp) -> Result<(), AuthError> {
        let now_time = time(now)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [id(tenant), text(name), now_time.clone(), now_time];
            tx.execute_async(
                "INSERT INTO auth_tenant(id,name,status,created_at,updated_at) VALUES(?,?,'active',?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            if self.modules.rbac {
                for role in SEEDED_ROLES {
                    let parameters = [id(Id::now_v7()), id(tenant), text(role)];
                    tx.execute_async(
                        "INSERT INTO auth_role(id,tenant_id,name) VALUES(?,?,?)",
                        QueryOptions::new().bind_all(&parameters),
                    )
                    .await
                    .map_err(error)?;
                }
            }
            Ok(())
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn create_user(
        &self,
        user: &User,
        hash: &str,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.ensure_audit(audit.as_ref())?;
        if !hash.starts_with("$argon2id$") {
            return Err(AuthError::Conflict);
        }
        let now_time = time(now)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [
                id(user.id),
                id(user.tenant_id),
                text(&user.email),
                now_time.clone(),
                now_time.clone(),
            ];
            tx.execute_async(
                "INSERT INTO auth_user(id,tenant_id,email,status,created_at,updated_at) VALUES(?,?,?,'active',?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            let parameters = [id(user.id), text(hash), text(&profile(hash)), now_time];
            tx.execute_async(
                "INSERT INTO auth_password(user_id,password_hash,algorithm,parameters,password_changed_at) VALUES(?,?,'argon2id',?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn find_user(&self, tenant: Id, email: &str) -> Result<User, AuthError> {
        let parameters = [id(tenant), text(email)];
        let row = self
            .pool
            .fetch_one_async(
                "SELECT u.id,u.tenant_id,u.email FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.tenant_id=? AND u.email=? AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active'",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        Ok(User {
            id: read_id(&row, "id")?,
            tenant_id: read_id(&row, "tenant_id")?,
            email: row.read("email").map_err(error)?,
        })
    }

    async fn password(&self, user: Id) -> Result<PasswordCredential, AuthError> {
        let row = self
            .pool
            .fetch_one_async(
                "SELECT password_hash,failed_attempts,locked_until FROM auth_password WHERE user_id=?",
                QueryOptions::new().bind(id(user)),
            )
            .await
            .map_err(error)?;
        Ok(PasswordCredential {
            password_hash: row.read("password_hash").map_err(error)?,
            failed_attempts: row.read("failed_attempts").map_err(error)?,
            locked_until: read_optional_time(&row, "locked_until")?,
        })
    }

    async fn record_failure(
        &self,
        user: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
        until: Timestamp,
        limit: i32,
    ) -> Result<(), AuthError> {
        self.ensure_audit(audit.as_ref())?;
        let now_micros = i64::try_from((now - Timestamp::UNIX_EPOCH).whole_microseconds())
            .map_err(|_| AuthError::Store)?;
        let until_param = time(until)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            if !record_mysql_password_failure(&mut *tx, user, now_micros, until_param, limit)
                .await?
            {
                return Err(AuthError::NotFound);
            }
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn create_direct_session(
        &self,
        value: &Session,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.ensure_audit(audit.as_ref())?;
        let now_time = time(now)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [id(value.user_id), id(value.tenant_id)];
            let live = tx
                .fetch_one_async(
                    "SELECT count(*) AS live FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.id=? AND u.tenant_id=? AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active'",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?
                .read::<i64>("live")
                .map_err(error)?;
            if live != 1 {
                return Err(AuthError::Unauthorized);
            }
            let parameters = [
                id(value.id),
                id(value.user_id),
                id(value.tenant_id),
                bytes(&value.token_digest),
                time(value.expires_at)?,
                now_time.clone(),
                now_time.clone(),
            ];
            tx.execute_async(
                "INSERT INTO auth_session(id,user_id,tenant_id,token_digest,expires_at,created_at,last_seen_at) VALUES(?,?,?,?,?,?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            let parameters = [now_time.clone(), now_time, id(value.user_id)];
            tx.execute_async(
                "UPDATE auth_user SET last_login_at=?,updated_at=?,row_version=row_version+1 WHERE id=?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn complete_login(
        &self,
        value: &Session,
        expected_hash: &str,
        replacement: Option<&str>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.ensure_audit(audit.as_ref())?;
        if !replacement
            .unwrap_or(expected_hash)
            .starts_with("$argon2id$")
        {
            return Err(AuthError::Conflict);
        }
        let now_time = time(now)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [
                optional_text(replacement),
                optional_text(replacement.map(profile).as_deref()),
                id(value.user_id),
                text(expected_hash),
                now_time.clone(),
                id(value.user_id),
                id(value.tenant_id),
            ];
            let count = tx
                .execute_async(
                    "UPDATE auth_password SET password_hash=COALESCE(?,password_hash),parameters=COALESCE(?,parameters),algorithm='argon2id',failed_attempts=0,locked_until=NULL,row_version=row_version+1 WHERE user_id=? AND password_hash=? AND (locked_until IS NULL OR locked_until<=?) AND EXISTS(SELECT 1 FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.id=? AND u.tenant_id=? AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active')",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if count != 1 {
                return Err(AuthError::Unauthorized);
            }
            let parameters = [
                id(value.id),
                id(value.user_id),
                id(value.tenant_id),
                bytes(&value.token_digest),
                time(value.expires_at)?,
                now_time.clone(),
                now_time.clone(),
            ];
            tx.execute_async(
                "INSERT INTO auth_session(id,user_id,tenant_id,token_digest,expires_at,created_at,last_seen_at) VALUES(?,?,?,?,?,?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            let parameters = [now_time.clone(), now_time, id(value.user_id)];
            tx.execute_async(
                "UPDATE auth_user SET last_login_at=?,updated_at=?,row_version=row_version+1 WHERE id=?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn find_session(&self, digest: &[u8], now: Timestamp) -> Result<Session, AuthError> {
        let parameters = [bytes(digest), time(now)?];
        let row = self
            .pool
            .fetch_one_async(
                "SELECT s.* FROM auth_session s JOIN auth_user u ON u.id=s.user_id JOIN auth_tenant t ON t.id=s.tenant_id WHERE s.token_digest=? AND s.revoked_at IS NULL AND s.expires_at>? AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active'",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        session(&row)
    }

    async fn extend_session(
        &self,
        digest: &[u8],
        expires_at: Timestamp,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.ensure_audit(audit.as_ref())?;
        let now_time = time(now)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [time(expires_at)?, now_time.clone(), bytes(digest), now_time];
            let count = tx
                .execute_async(
                    "UPDATE auth_session SET expires_at=?,last_seen_at=? WHERE token_digest=? AND revoked_at IS NULL AND expires_at>? AND EXISTS(SELECT 1 FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.id=auth_session.user_id AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active')",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if count != 1 {
                return Err(AuthError::NotFound);
            }
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn revoke_session(
        &self,
        digest: &[u8],
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.ensure_audit(audit.as_ref())?;
        let now_time = time(now)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [now_time, bytes(digest)];
            tx.execute_async(
                "UPDATE auth_session SET revoked_at=? WHERE token_digest=? AND revoked_at IS NULL",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn list_sessions(&self, user: Id, now: Timestamp) -> Result<Vec<Session>, AuthError> {
        let parameters = [id(user), time(now)?];
        let rows = self
            .pool
            .fetch_all_async(
                "SELECT s.id,s.user_id,s.tenant_id,s.token_digest,s.expires_at FROM auth_session s WHERE s.user_id=? AND s.revoked_at IS NULL AND s.expires_at>? ORDER BY s.created_at DESC,s.id DESC",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        rows.iter().map(session).collect()
    }

    async fn revoke_session_by_id(
        &self,
        user: Id,
        session_id: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.ensure_audit(audit.as_ref())?;
        let now_time = time(now)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [now_time.clone(), id(session_id), id(user), now_time];
            let count = tx
                .execute_async(
                    "UPDATE auth_session SET revoked_at=? WHERE id=? AND user_id=? AND revoked_at IS NULL AND expires_at>?",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if count != 1 {
                return Err(AuthError::NotFound);
            }
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn revoke_sessions(
        &self,
        user: Id,
        keep: Option<Id>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.ensure_audit(audit.as_ref())?;
        let now_time = time(now)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            if let Some(keep) = keep {
                let parameters = [now_time.clone(), id(user), now_time, id(keep)];
                tx.execute_async(
                    "UPDATE auth_session SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL AND expires_at>? AND id<>?",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            } else {
                let parameters = [now_time.clone(), id(user), now_time];
                tx.execute_async(
                    "UPDATE auth_session SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL AND expires_at>?",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            }
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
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
        self.ensure_audit(audit.as_ref())?;
        if !hash.starts_with("$argon2id$") {
            return Err(AuthError::Conflict);
        }
        let now_time = time(now)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [
                text(hash),
                text(&profile(hash)),
                now_time.clone(),
                id(user),
                text(expected_hash),
                id(user),
            ];
            let count = tx
                .execute_async(
                    "UPDATE auth_password SET password_hash=?,algorithm='argon2id',parameters=?,failed_attempts=0,locked_until=NULL,password_changed_at=?,row_version=row_version+1 WHERE user_id=? AND password_hash=? AND EXISTS(SELECT 1 FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.id=? AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active')",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if count != 1 {
                return Err(AuthError::Unauthorized);
            }
            let parameters = [now_time.clone(), id(user), now_time.clone(), id(keep)];
            tx.execute_async(
                "UPDATE auth_session SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL AND expires_at>? AND id<>?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            let parameters = [now_time, id(user)];
            tx.execute_async(
                "UPDATE auth_one_time SET consumed_at=? WHERE user_id=? AND purpose='email_otp' AND consumed_at IS NULL",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn change_email(
        &self,
        user: Id,
        tenant: Id,
        email: &str,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.ensure_audit(audit.as_ref())?;
        let now_time = time(now)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [text(email), now_time, id(user), id(tenant)];
            let count = tx
                .execute_async(
                    "UPDATE auth_user SET email=?,email_verified_at=NULL,updated_at=?,row_version=row_version+1 WHERE id=? AND tenant_id=? AND deleted_at IS NULL",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if count != 1 {
                return Err(AuthError::NotFound);
            }
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn delete_user(
        &self,
        user: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.ensure_audit(audit.as_ref())?;
        let now_time = time(now)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [now_time.clone(), now_time.clone(), id(user)];
            let count = tx
                .execute_async(
                    "UPDATE auth_user SET deleted_at=?,updated_at=?,row_version=row_version+1 WHERE id=? AND deleted_at IS NULL",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if count != 1 {
                return Err(AuthError::NotFound);
            }
            let parameters = [now_time, id(user)];
            tx.execute_async(
                "UPDATE auth_session SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            if self.modules.social {
                tx.execute_async(
                    "DELETE FROM auth_social_identity WHERE user_id=?",
                    QueryOptions::new().bind(id(user)),
                )
                .await
                .map_err(error)?;
            }
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn create_one_time(
        &self,
        proof: &OneTime,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.ensure_audit(audit.as_ref())?;
        let now_time = time(now)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [
                id(proof.id),
                id(proof.user_id),
                text(proof.purpose.as_str()),
                bytes(&proof.token_digest),
                time(proof.expires_at)?,
                now_time,
            ];
            tx.execute_async(
                "INSERT INTO auth_one_time(id,user_id,purpose,token_digest,expires_at,created_at) VALUES(?,?,?,?,?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn consume_one_time(
        &self,
        purpose: Purpose,
        digest: &[u8],
        hash: Option<&str>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Id, AuthError> {
        self.ensure_audit(audit.as_ref())?;
        if (purpose == Purpose::ResetPassword) != hash.is_some()
            || hash.is_some_and(|value| !value.starts_with("$argon2id$"))
        {
            return Err(AuthError::Conflict);
        }
        let now_time = time(now)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<Id, AuthError> = async {
            let parameters = [text(purpose.as_str()), bytes(digest)];
            let user = tx
                .fetch_first_async(
                    "SELECT u.id AS user_id FROM auth_user u JOIN auth_one_time o ON o.user_id=u.id WHERE o.purpose=? AND o.token_digest=? FOR UPDATE",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?
                .ok_or(AuthError::Unauthorized)?;
            let user = read_id(&user, "user_id")?;
            let parameters = [
                now_time.clone(),
                text(purpose.as_str()),
                bytes(digest),
                now_time.clone(),
            ];
            let count = tx
                .execute_async(
                    "UPDATE auth_one_time SET consumed_at=?,attempt_count=attempt_count+1 WHERE purpose=? AND token_digest=? AND consumed_at IS NULL AND expires_at>? AND EXISTS(SELECT 1 FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.id=auth_one_time.user_id AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active')",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if count != 1 {
                return Err(AuthError::Unauthorized);
            }
            match purpose {
                Purpose::ResetPassword => {
                    let Some(hash) = hash else {
                        return Err(AuthError::Conflict);
                    };
                    apply_mysql_reset_password(&mut *tx, user, hash, &now_time).await?;
                }
                Purpose::VerifyEmail => {
                    let parameters = [now_time.clone(), now_time, id(user)];
                    tx.execute_async(
                        "UPDATE auth_user SET email_verified_at=?,status='active',updated_at=?,row_version=row_version+1 WHERE id=?",
                        QueryOptions::new().bind_all(&parameters),
                    )
                    .await
                    .map_err(error)?;
                }
                Purpose::EmailOtp => {}
            }
            if let Some(mut event) = audit {
                event.actor_id = Some(event.actor_id.unwrap_or(user));
                audit_row(&mut *tx, Some(&event), now).await?;
            }
            Ok(user)
        }
        .await;
        finish_tx(tx, outcome, error).await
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
        self.ensure_audit(audit.as_ref())?;
        let now_time = time(now)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<Session, AuthError> = async {
            let user = tx
                .fetch_first_async(
                    "SELECT u.id AS user_id FROM auth_user u JOIN auth_one_time o ON o.user_id=u.id WHERE o.purpose='email_otp' AND o.token_digest=? FOR UPDATE",
                    QueryOptions::new().bind(bytes(digest)),
                )
                .await
                .map_err(error)?
                .ok_or(AuthError::Unauthorized)?;
            let user = read_id(&user, "user_id")?;
            let parameters = [now_time.clone(), bytes(digest), now_time.clone()];
            let count = tx
                .execute_async(
                    "UPDATE auth_one_time SET consumed_at=?,attempt_count=attempt_count+1 WHERE purpose='email_otp' AND token_digest=? AND consumed_at IS NULL AND expires_at>? AND EXISTS(SELECT 1 FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.id=auth_one_time.user_id AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active')",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if count != 1 {
                return Err(AuthError::Unauthorized);
            }
            let tenant = tx
                .fetch_one_async(
                    "SELECT tenant_id FROM auth_user WHERE id=?",
                    QueryOptions::new().bind(id(user)),
                )
                .await
                .map_err(error)?;
            let tenant = read_id(&tenant, "tenant_id")?;
            let parameters = [
                id(session_id),
                id(user),
                id(tenant),
                bytes(session_digest),
                time(expires_at)?,
                now_time.clone(),
                now_time.clone(),
            ];
            tx.execute_async(
                "INSERT INTO auth_session(id,user_id,tenant_id,token_digest,expires_at,created_at,last_seen_at) VALUES(?,?,?,?,?,?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            let parameters = [now_time.clone(), now_time, id(user)];
            tx.execute_async(
                "UPDATE auth_user SET last_login_at=?,updated_at=?,row_version=row_version+1 WHERE id=?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            if let Some(mut event) = audit {
                event.tenant_id = Some(event.tenant_id.unwrap_or(tenant));
                event.actor_id = Some(event.actor_id.unwrap_or(user));
                audit_row(&mut *tx, Some(&event), now).await?;
            }
            Ok(Session {
                id: session_id,
                user_id: user,
                tenant_id: tenant,
                token_digest: session_digest.to_vec(),
                expires_at,
            })
        }
        .await;
        finish_tx(tx, outcome, error).await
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
        if !self.modules.social {
            return Err(AuthError::Unsupported);
        }
        let parameters = [
            id(Id::now_v7()),
            id(tenant),
            text(provider),
            bytes(digest),
            time(expires_at)?,
            time(now)?,
            id(tenant),
        ];
        let count = self
            .pool
            .execute_async(
                "INSERT INTO auth_social_state(id,tenant_id,provider,token_digest,expires_at,created_at) SELECT ?,?,?,?,?,? FROM DUAL WHERE EXISTS(SELECT 1 FROM auth_tenant WHERE id=? AND status='active')",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    #[cfg(feature = "social")]
    async fn check_social_state(
        &self,
        digest: &[u8],
        tenant: Id,
        provider: &str,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        if !self.modules.social {
            return Err(AuthError::Unsupported);
        }
        let parameters = [bytes(digest), id(tenant), text(provider), time(now)?];
        let found = self
            .pool
            .fetch_first_async(
                "SELECT 1 AS found FROM auth_social_state WHERE token_digest=? AND tenant_id=? AND provider=? AND consumed_at IS NULL AND expires_at>?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        found.map(|_| ()).ok_or(AuthError::Unauthorized)
    }

    #[cfg(feature = "social")]
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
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
        if !self.modules.social {
            return Err(AuthError::Unsupported);
        }
        self.ensure_audit(audit.as_ref())?;
        let now_time = time(now)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<Session, AuthError> = async {
            let parameters = [
                now_time.clone(),
                bytes(state_digest),
                id(tenant),
                text(provider),
                now_time.clone(),
            ];
            let spent = tx
                .execute_async(
                    "UPDATE auth_social_state SET consumed_at=? WHERE token_digest=? AND tenant_id=? AND provider=? AND consumed_at IS NULL AND expires_at>?",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if spent != 1 {
                return Err(AuthError::Unauthorized);
            }
            let parameters = [id(tenant), text(provider), text(subject)];
            let existing = tx
                .fetch_first_async(
                    "SELECT i.user_id FROM auth_social_identity i JOIN auth_user u ON u.id=i.user_id JOIN auth_tenant t ON t.id=u.tenant_id WHERE i.tenant_id=? AND i.provider=? AND i.subject=? AND u.tenant_id=i.tenant_id AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active'",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            let user = if let Some(row) = existing {
                read_id(&row, "user_id")?
            } else {
                let parameters = [id(tenant), text(email)];
                let taken = tx
                    .fetch_first_async(
                        "SELECT id FROM auth_user WHERE tenant_id=? AND email=? AND deleted_at IS NULL",
                        QueryOptions::new().bind_all(&parameters),
                    )
                    .await
                    .map_err(error)?;
                if taken.is_some() {
                    return Err(AuthError::Conflict);
                }
                let user = Id::now_v7();
                let verified_at = if email_verified {
                    now_time.clone()
                } else {
                    Parameter::new(DbType::I64, Value::Null(DbType::I64)).expect("typed null")
                };
                let parameters = [
                    id(user),
                    id(tenant),
                    text(email),
                    verified_at,
                    now_time.clone(),
                    now_time.clone(),
                ];
                tx.execute_async(
                    "INSERT INTO auth_user(id,tenant_id,email,status,email_verified_at,created_at,updated_at) VALUES(?,?,?,'active',?,?,?)",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
                let parameters = [
                    id(tenant),
                    text(provider),
                    text(subject),
                    id(user),
                    now_time.clone(),
                ];
                tx.execute_async(
                    "INSERT INTO auth_social_identity(tenant_id,provider,subject,user_id,created_at) VALUES(?,?,?,?,?)",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
                user
            };
            let parameters = [
                id(session_id),
                id(user),
                id(tenant),
                bytes(session_digest),
                time(expires_at)?,
                now_time.clone(),
                now_time.clone(),
            ];
            tx.execute_async(
                "INSERT INTO auth_session(id,user_id,tenant_id,token_digest,expires_at,created_at,last_seen_at) VALUES(?,?,?,?,?,?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            let parameters = [now_time.clone(), now_time, id(user)];
            tx.execute_async(
                "UPDATE auth_user SET last_login_at=?,updated_at=?,row_version=row_version+1 WHERE id=?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            if let Some(mut event) = audit {
                event.tenant_id = Some(event.tenant_id.unwrap_or(tenant));
                event.actor_id = Some(event.actor_id.unwrap_or(user));
                audit_row(&mut *tx, Some(&event), now).await?;
            }
            Ok(Session {
                id: session_id,
                user_id: user,
                tenant_id: tenant,
                token_digest: session_digest.to_vec(),
                expires_at,
            })
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn create_api_key(&self, key: &ApiKey, now: Timestamp) -> Result<(), AuthError> {
        if !self.modules.api_keys {
            return Err(AuthError::Unsupported);
        }
        let scopes = serde_json::to_string(&key.scopes).map_err(|_| AuthError::Store)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [
                id(key.id),
                id(key.tenant_id),
                id(key.user_id),
                text(&key.prefix),
                bytes(&key.secret_digest),
                text(&scopes),
                time(key.expires_at)?,
                time(now)?,
                id(key.user_id),
                id(key.tenant_id),
            ];
            let count = tx
                .execute_async(
                    "INSERT INTO auth_api_key(id,tenant_id,user_id,name,prefix,secret_digest,scopes,expires_at,created_at) SELECT ?,?,?,'',?,?,?,?,? FROM DUAL WHERE EXISTS(SELECT 1 FROM auth_user WHERE id=? AND tenant_id=?)",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if count != 1 {
                return Err(AuthError::Conflict);
            }
            Ok(())
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn find_api_key(
        &self,
        digest: &[u8],
        prefix: &str,
        now: Timestamp,
    ) -> Result<ApiKey, AuthError> {
        if !self.modules.api_keys {
            return Err(AuthError::Unsupported);
        }
        let parameters = [bytes(digest), text(prefix), time(now)?];
        let row = self
            .pool
            .fetch_one_async(
                "SELECT k.id,k.tenant_id,k.user_id,k.prefix,k.secret_digest,k.scopes,k.expires_at,k.last_used_at FROM auth_api_key k JOIN auth_user u ON u.id=k.user_id JOIN auth_tenant t ON t.id=k.tenant_id WHERE k.secret_digest=? AND k.prefix=? AND k.revoked_at IS NULL AND k.expires_at>? AND u.deleted_at IS NULL AND u.status='active' AND t.status='active'",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        let scopes: String = row.read("scopes").map_err(error)?;
        let scopes = serde_json::from_str(&scopes).map_err(|_| AuthError::Store)?;
        Ok(ApiKey {
            id: read_id(&row, "id")?,
            tenant_id: read_id(&row, "tenant_id")?,
            user_id: read_id(&row, "user_id")?,
            prefix: row.read("prefix").map_err(error)?,
            secret_digest: row.read("secret_digest").map_err(error)?,
            scopes,
            expires_at: read_time(&row, "expires_at")?,
            last_used_at: read_optional_time(&row, "last_used_at")?,
        })
    }

    async fn revoke_api_key(
        &self,
        user: Id,
        key: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        if !self.modules.api_keys {
            return Err(AuthError::Unsupported);
        }
        self.ensure_audit(audit.as_ref())?;
        let now_time = time(now)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [now_time.clone(), id(key), id(user), now_time];
            let count = tx
                .execute_async(
                    "UPDATE auth_api_key SET revoked_at=? WHERE id=? AND user_id=? AND revoked_at IS NULL AND expires_at>?",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if count != 1 {
                return Err(AuthError::NotFound);
            }
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn record_api_key_use(&self, key: Id, now: Timestamp) -> Result<(), AuthError> {
        if !self.modules.api_keys {
            return Err(AuthError::Unsupported);
        }
        let parameters = [time(now)?, id(key)];
        let count = self
            .pool
            .execute_async(
                "UPDATE auth_api_key SET last_used_at=? WHERE id=?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count == 0 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    async fn rotate_api_key(
        &self,
        user: Id,
        old_key: Id,
        new_key: &ApiKey,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<ApiKey, AuthError> {
        if !self.modules.api_keys {
            return Err(AuthError::Unsupported);
        }
        self.ensure_audit(audit.as_ref())?;
        let now_time = time(now)?;
        let expires_time = time(new_key.expires_at)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<ApiKey, AuthError> = async {
            let params = [
                id(old_key),
                id(user),
                id(new_key.tenant_id),
                now_time.clone(),
            ];
            let row = tx
                .fetch_first_async(
                    "SELECT k.scopes FROM auth_api_key k JOIN auth_user u ON u.id=k.user_id JOIN auth_tenant t ON t.id=k.tenant_id WHERE k.id=? AND k.user_id=? AND k.tenant_id=? AND k.revoked_at IS NULL AND k.expires_at>? AND u.deleted_at IS NULL AND u.status='active' AND t.status='active' FOR UPDATE",
                    QueryOptions::new().bind_all(&params),
                )
                .await
                .map_err(error)?
                .ok_or(AuthError::NotFound)?;
            let raw_old_scopes: String = row.read("scopes").map_err(error)?;
            let old_scopes: Vec<String> =
                serde_json::from_str(&raw_old_scopes).map_err(|_| AuthError::Store)?;
            let effective_scopes = attenuate_api_key_scopes(&old_scopes, &new_key.scopes)?;
            let scopes_json =
                serde_json::to_string(&effective_scopes).map_err(|_| AuthError::Store)?;
            let revoke_params = [now_time.clone(), id(old_key), id(user), now_time.clone()];
            let revoked = tx
                .execute_async(
                    "UPDATE auth_api_key SET revoked_at=? WHERE id=? AND user_id=? AND revoked_at IS NULL AND expires_at>?",
                    QueryOptions::new().bind_all(&revoke_params),
                )
                .await
                .map_err(error)?;
            if revoked != 1 {
                return Err(AuthError::NotFound);
            }
            let insert_params = [
                id(new_key.id),
                id(new_key.tenant_id),
                id(new_key.user_id),
                text(&new_key.prefix),
                bytes(&new_key.secret_digest),
                text(&scopes_json),
                expires_time,
                now_time,
            ];
            tx.execute_async(
                "INSERT INTO auth_api_key(id,tenant_id,user_id,name,prefix,secret_digest,scopes,expires_at,created_at) VALUES(?,?,?,'',?,?,?,?,?)",
                QueryOptions::new().bind_all(&insert_params),
            )
            .await
            .map_err(error)?;
            if let Some(mut event) = audit {
                event.tenant_id = Some(event.tenant_id.unwrap_or(new_key.tenant_id));
                event.actor_id = Some(event.actor_id.unwrap_or(user));
                audit_row(&mut *tx, Some(&event), now).await?;
            }
            let mut persisted = new_key.clone();
            persisted.scopes = effective_scopes;
            Ok(persisted)
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn insert_audit(&self, event: &AuditEvent, now: Timestamp) -> Result<(), AuthError> {
        if !self.modules.audit {
            return Err(AuthError::Unsupported);
        }
        event.validate()?;
        let field = |name: &str| {
            event
                .fields
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        };
        let parameters = [
            id(event.id),
            optional_id(event.tenant_id),
            optional_id(event.actor_id),
            text(&event.action),
            text(&event.outcome),
            optional_text(field("ip")),
            optional_text(field("user_agent")),
            time(now)?,
        ];
        let affected = self
            .pool
            .execute_async(
                "INSERT IGNORE INTO auth_audit(id,tenant_id,actor_id,action,outcome,ip,user_agent,created_at) VALUES(?,?,?,?,?,?,?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(|_| AuthError::Store)?;
        if affected != 1 {
            return Err(AuthError::Conflict);
        }
        Ok(())
    }

    async fn suspend_tenant(&self, tenant: Id, now: Timestamp) -> Result<(), AuthError> {
        let parameters = [time(now)?, id(tenant)];
        let count = self
            .pool
            .execute_async(
                "UPDATE auth_tenant SET status='suspended',updated_at=?,row_version=row_version+1 WHERE id=?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count == 0 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    async fn create_membership(
        &self,
        membership: &Membership,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.ensure_audit(audit.as_ref())?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [
                id(membership.id),
                id(membership.tenant_id),
                id(membership.user_id),
                text(membership.status.as_str()),
                id(membership.user_id),
                id(membership.tenant_id),
            ];
            let count = tx
                .execute_async(
                    "INSERT INTO auth_membership(id,tenant_id,user_id,status) SELECT ?,?,?,? FROM DUAL WHERE EXISTS(SELECT 1 FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.id=? AND u.tenant_id=? AND u.deleted_at IS NULL AND t.status='active')",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if count != 1 {
                return Err(AuthError::Conflict);
            }
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn find_membership(&self, tenant: Id, user: Id) -> Result<Membership, AuthError> {
        let parameters = [id(tenant), id(user)];
        let row = self
            .pool
            .fetch_one_async(
                "SELECT id,tenant_id,user_id,status FROM auth_membership WHERE tenant_id=? AND user_id=? LIMIT 1",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        read_membership(&row)
    }

    async fn set_membership_status(
        &self,
        membership: Id,
        status: MembershipStatus,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Membership, AuthError> {
        self.ensure_audit(audit.as_ref())?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<Membership, AuthError> = async {
            let existing = tx
                .fetch_first_async(
                    "SELECT id,tenant_id,user_id,status FROM auth_membership WHERE id=? FOR UPDATE",
                    QueryOptions::new().bind(id(membership)),
                )
                .await
                .map_err(error)?
                .ok_or(AuthError::NotFound)?;
            let mut updated = read_membership(&existing)?;
            let parameters = [text(status.as_str()), id(membership)];
            tx.execute_async(
                "UPDATE auth_membership SET status=? WHERE id=?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            updated.status = status;
            if let Some(mut event) = audit {
                event.tenant_id = Some(event.tenant_id.unwrap_or(updated.tenant_id));
                audit_row(&mut *tx, Some(&event), now).await?;
            }
            Ok(updated)
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn create_permission(
        &self,
        id_value: Id,
        tenant: Id,
        name: &str,
    ) -> Result<(), AuthError> {
        if !self.modules.rbac {
            return Err(AuthError::Unsupported);
        }
        let parameters = [id(id_value), id(tenant), text(name)];
        self.pool
            .execute_async(
                "INSERT INTO auth_permission(id,tenant_id,name) VALUES(?,?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        Ok(())
    }

    async fn create_role(&self, id_value: Id, tenant: Id, name: &str) -> Result<(), AuthError> {
        if !self.modules.rbac {
            return Err(AuthError::Unsupported);
        }
        let parameters = [id(id_value), id(tenant), text(name)];
        self.pool
            .execute_async(
                "INSERT INTO auth_role(id,tenant_id,name) VALUES(?,?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        Ok(())
    }

    async fn create_group(
        &self,
        group: Id,
        tenant: Id,
        name: &str,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        if !self.modules.groups {
            return Err(AuthError::Unsupported);
        }
        let parameters = [id(group), id(tenant), text(name), time(now)?];
        self.pool
            .execute_async(
                "INSERT INTO auth_group(id,tenant_id,name,created_at) VALUES(?,?,?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        Ok(())
    }

    async fn add_group_member(
        &self,
        tenant: Id,
        group: Id,
        membership: Id,
    ) -> Result<(), AuthError> {
        if !self.modules.groups {
            return Err(AuthError::Unsupported);
        }
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [id(group), id(tenant)];
            let group_tenant = tx
                .fetch_first_async(
                    "SELECT tenant_id FROM auth_group WHERE id=? AND tenant_id=?",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?
                .ok_or(AuthError::NotFound)?;
            let group_tenant = read_id(&group_tenant, "tenant_id")?;
            let member_tenant = tx
                .fetch_first_async(
                    "SELECT tenant_id FROM auth_membership WHERE id=?",
                    QueryOptions::new().bind(id(membership)),
                )
                .await
                .map_err(error)?
                .ok_or(AuthError::NotFound)?;
            let member_tenant = read_id(&member_tenant, "tenant_id")?;
            if group_tenant != member_tenant {
                return Err(AuthError::Conflict);
            }
            let parameters = [id(group), id(membership)];
            tx.execute_async(
                "INSERT IGNORE INTO auth_group_member(group_id,membership_id) VALUES(?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            Ok(())
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn remove_group_member(
        &self,
        tenant: Id,
        group: Id,
        membership: Id,
    ) -> Result<(), AuthError> {
        if !self.modules.groups {
            return Err(AuthError::Unsupported);
        }
        let parameters = [id(group), id(membership), id(group), id(tenant)];
        let count = self
            .pool
            .execute_async(
                "DELETE FROM auth_group_member WHERE group_id=? AND membership_id=? AND EXISTS(SELECT 1 FROM auth_group WHERE id=? AND tenant_id=?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    async fn assign_role(
        &self,
        membership: Id,
        role: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Membership, AuthError> {
        if !self.modules.rbac {
            return Err(AuthError::Unsupported);
        }
        self.ensure_audit(audit.as_ref())?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<Membership, AuthError> = async {
            let parameters = [id(membership), id(role)];
            let same_tenant = tx
                .fetch_first_async(
                    "SELECT 1 AS found FROM auth_membership m JOIN auth_role r ON r.tenant_id=m.tenant_id WHERE m.id=? AND r.id=?",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if same_tenant.is_none() {
                return Err(AuthError::Conflict);
            }
            let parameters = [id(membership), id(role)];
            tx.execute_async(
                "INSERT IGNORE INTO auth_membership_role(membership_id,role_id) VALUES(?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            let row = tx
                .fetch_one_async(
                    "SELECT id,tenant_id,user_id,status FROM auth_membership WHERE id=?",
                    QueryOptions::new().bind(id(membership)),
                )
                .await
                .map_err(error)?;
            let updated = read_membership(&row)?;
            if let Some(mut event) = audit {
                event.tenant_id = Some(event.tenant_id.unwrap_or(updated.tenant_id));
                audit_row(&mut *tx, Some(&event), now).await?;
            }
            Ok(updated)
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn create_invitation(
        &self,
        invitation: &Invitation,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        if !self.modules.rbac {
            return Err(AuthError::Unsupported);
        }
        self.ensure_audit(audit.as_ref())?;
        if invitation.expires_at <= now {
            return Err(AuthError::Invalid);
        }
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [
                id(invitation.id),
                id(invitation.tenant_id),
                text(&invitation.email),
                bytes(&invitation.token_digest),
                time(invitation.expires_at)?,
                id(invitation.tenant_id),
            ];
            let count = tx
                .execute_async(
                    "INSERT INTO auth_invitation(id,tenant_id,email,token_digest,expires_at) SELECT ?,?,?,?,? FROM DUAL WHERE EXISTS(SELECT 1 FROM auth_tenant WHERE id=? AND status='active')",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if count != 1 {
                return Err(AuthError::Conflict);
            }
            for role in &invitation.role_ids {
                let parameters = [
                    id(invitation.id),
                    id(*role),
                    id(*role),
                    id(invitation.tenant_id),
                ];
                let count = tx
                    .execute_async(
                        "INSERT INTO auth_invitation_role(invitation_id,role_id) SELECT ?,? FROM DUAL WHERE EXISTS(SELECT 1 FROM auth_role WHERE id=? AND tenant_id=?)",
                        QueryOptions::new().bind_all(&parameters),
                    )
                    .await
                    .map_err(error)?;
                if count != 1 {
                    return Err(AuthError::Conflict);
                }
            }
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn accept_invitation(
        &self,
        membership_id: Id,
        digest: &[u8],
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Membership, AuthError> {
        if !self.modules.rbac {
            return Err(AuthError::Unsupported);
        }
        self.ensure_audit(audit.as_ref())?;
        let now_time = time(now)?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<Membership, AuthError> = async {
            let parameters = [bytes(digest), now_time.clone()];
            let row = tx
                .fetch_first_async(
                    "SELECT id,tenant_id,email FROM auth_invitation WHERE token_digest=? AND accepted_at IS NULL AND expires_at>? AND EXISTS(SELECT 1 FROM auth_tenant t WHERE t.id=auth_invitation.tenant_id AND t.status='active') FOR UPDATE",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?
                .ok_or(AuthError::Unauthorized)?;
            let invitation = read_id(&row, "id")?;
            let tenant = read_id(&row, "tenant_id")?;
            let email: String = row.read("email").map_err(error)?;
            let parameters = [now_time, id(invitation)];
            let spent = tx
                .execute_async(
                    "UPDATE auth_invitation SET accepted_at=? WHERE id=? AND accepted_at IS NULL",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if spent != 1 {
                return Err(AuthError::Unauthorized);
            }
            let parameters = [id(tenant), text(&email)];
            let user = tx
                .fetch_first_async(
                    "SELECT id FROM auth_user WHERE tenant_id=? AND email=? AND deleted_at IS NULL",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?
                .ok_or(AuthError::NotFound)?;
            let user = read_id(&user, "id")?;
            let parameters = [id(membership_id), id(tenant), id(user)];
            tx.execute_async(
                "INSERT INTO auth_membership(id,tenant_id,user_id,status) VALUES(?,?,?,'active') ON DUPLICATE KEY UPDATE status='active'",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            let parameters = [id(tenant), id(user)];
            let membership_row = tx
                .fetch_one_async(
                    "SELECT id FROM auth_membership WHERE tenant_id=? AND user_id=? FOR UPDATE",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            let membership = read_id(&membership_row, "id")?;
            let parameters = [id(membership), id(invitation)];
            tx.execute_async(
                "INSERT IGNORE INTO auth_membership_role(membership_id,role_id) SELECT ?,role_id FROM auth_invitation_role WHERE invitation_id=?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            if let Some(mut event) = audit {
                event.tenant_id = Some(event.tenant_id.unwrap_or(tenant));
                event.actor_id = Some(event.actor_id.unwrap_or(user));
                audit_row(&mut *tx, Some(&event), now).await?;
            }
            Ok(Membership {
                id: membership,
                tenant_id: tenant,
                user_id: user,
                status: MembershipStatus::Active,
            })
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn has_role(&self, tenant: Id, user: Id, role: &str) -> Result<bool, AuthError> {
        if !self.modules.rbac {
            return Ok(false);
        }
        let row = if self.modules.groups {
            let parameters = [id(tenant), text(role), id(user), id(user)];
            self.pool
                .fetch_first_async(
                    "SELECT 1 AS found FROM auth_role r \
                     WHERE r.tenant_id=? AND r.name=? AND ( \
                       EXISTS ( \
                         SELECT 1 FROM auth_membership m \
                         JOIN auth_membership_role mr ON mr.membership_id=m.id \
                         WHERE m.tenant_id=r.tenant_id AND m.user_id=? AND m.status='active' AND mr.role_id=r.id \
                       ) OR EXISTS ( \
                         SELECT 1 FROM auth_membership m \
                         JOIN auth_group_member gm ON gm.membership_id=m.id \
                         JOIN auth_group g ON g.id=gm.group_id \
                         JOIN auth_group_role gr ON gr.group_id=g.id \
                         WHERE m.tenant_id=r.tenant_id AND g.tenant_id=r.tenant_id AND m.user_id=? AND m.status='active' AND gr.role_id=r.id \
                       ) \
                     ) LIMIT 1",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?
        } else {
            let parameters = [id(tenant), id(user), text(role)];
            self.pool
                .fetch_first_async(
                    "SELECT 1 AS found FROM auth_membership m \
                     JOIN auth_membership_role mr ON mr.membership_id=m.id \
                     JOIN auth_role r ON r.id=mr.role_id \
                     WHERE m.tenant_id=? AND m.user_id=? AND m.status='active' AND r.name=? LIMIT 1",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?
        };
        Ok(row.is_some())
    }

    async fn has_permission(
        &self,
        tenant: Id,
        user: Id,
        permission: &str,
    ) -> Result<bool, AuthError> {
        if !self.modules.rbac {
            return Ok(false);
        }
        let row = if self.modules.groups {
            let parameters = [id(tenant), text(permission), id(user), id(user)];
            self.pool
                .fetch_first_async(
                    "SELECT 1 AS found FROM auth_permission p \
                     JOIN auth_role_permission rp ON rp.permission_id=p.id \
                     WHERE p.tenant_id=? AND p.name=? AND ( \
                       EXISTS ( \
                         SELECT 1 FROM auth_membership m \
                         JOIN auth_membership_role mr ON mr.membership_id=m.id \
                         WHERE m.tenant_id=p.tenant_id AND m.user_id=? AND m.status='active' AND mr.role_id=rp.role_id \
                       ) OR EXISTS ( \
                         SELECT 1 FROM auth_membership m \
                         JOIN auth_group_member gm ON gm.membership_id=m.id \
                         JOIN auth_group g ON g.id=gm.group_id \
                         JOIN auth_group_role gr ON gr.group_id=g.id \
                         WHERE m.tenant_id=p.tenant_id AND g.tenant_id=p.tenant_id AND m.user_id=? AND m.status='active' AND gr.role_id=rp.role_id \
                       ) \
                     ) LIMIT 1",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?
        } else {
            let parameters = [id(tenant), id(user), text(permission)];
            self.pool
                .fetch_first_async(
                    "SELECT 1 AS found FROM auth_membership m \
                     JOIN auth_membership_role mr ON mr.membership_id=m.id \
                     JOIN auth_role_permission rp ON rp.role_id=mr.role_id \
                     JOIN auth_permission p ON p.id=rp.permission_id \
                     WHERE m.tenant_id=? AND m.user_id=? AND m.status='active' AND p.name=? LIMIT 1",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?
        };
        Ok(row.is_some())
    }

    async fn list_roles(&self, tenant: Id) -> Result<Vec<RoleRecord>, AuthError> {
        if !self.modules.rbac {
            return Err(AuthError::Unsupported);
        }
        let rows = self
            .pool
            .fetch_all_async(
                "SELECT id,tenant_id,name FROM auth_role WHERE tenant_id=? ORDER BY name ASC",
                QueryOptions::new().bind(id(tenant)),
            )
            .await
            .map_err(error)?;
        rows.into_iter()
            .map(|row| {
                Ok(RoleRecord {
                    id: read_id(&row, "id")?,
                    tenant_id: read_id(&row, "tenant_id")?,
                    name: row.read("name").map_err(error)?,
                })
            })
            .collect()
    }

    async fn list_permissions(&self, tenant: Id) -> Result<Vec<PermissionRecord>, AuthError> {
        if !self.modules.rbac {
            return Err(AuthError::Unsupported);
        }
        let rows = self
            .pool
            .fetch_all_async(
                "SELECT id,tenant_id,name FROM auth_permission WHERE tenant_id=? ORDER BY name ASC",
                QueryOptions::new().bind(id(tenant)),
            )
            .await
            .map_err(error)?;
        rows.into_iter()
            .map(|row| {
                Ok(PermissionRecord {
                    id: read_id(&row, "id")?,
                    tenant_id: read_id(&row, "tenant_id")?,
                    name: row.read("name").map_err(error)?,
                })
            })
            .collect()
    }

    async fn grant_permission_to_role(
        &self,
        tenant: Id,
        role: Id,
        permission: Id,
    ) -> Result<(), AuthError> {
        if !self.modules.rbac {
            return Err(AuthError::Unsupported);
        }
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let check_params = [id(role), id(tenant), id(permission)];
            let valid = tx
                .fetch_first_async(
                    "SELECT 1 AS ok FROM auth_role r JOIN auth_permission p ON p.tenant_id=r.tenant_id WHERE r.id=? AND r.tenant_id=? AND p.id=?",
                    QueryOptions::new().bind_all(&check_params),
                )
                .await
                .map_err(error)?;
            if valid.is_none() {
                return Err(AuthError::NotFound);
            }
            let params = [id(role), id(permission)];
            tx.execute_async(
                "INSERT IGNORE INTO auth_role_permission(role_id,permission_id) VALUES(?,?)",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(error)?;
            Ok(())
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn revoke_permission_from_role(
        &self,
        tenant: Id,
        role: Id,
        permission: Id,
    ) -> Result<(), AuthError> {
        if !self.modules.rbac {
            return Err(AuthError::Unsupported);
        }
        let params = [id(role), id(permission), id(role), id(tenant)];
        let count = self
            .pool
            .execute_async(
                "DELETE FROM auth_role_permission WHERE role_id=? AND permission_id=? AND EXISTS(SELECT 1 FROM auth_role WHERE id=? AND tenant_id=?)",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    async fn revoke_role(
        &self,
        membership: Id,
        role: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        if !self.modules.rbac {
            return Err(AuthError::Unsupported);
        }
        self.ensure_audit(audit.as_ref())?;
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let Some(row) = tx
                .fetch_first_async(
                    "SELECT tenant_id FROM auth_membership WHERE id=?",
                    QueryOptions::new().bind(id(membership)),
                )
                .await
                .map_err(error)?
            else {
                return Err(AuthError::NotFound);
            };
            let tenant_id = read_id(&row, "tenant_id")?;
            let params = [id(membership), id(role)];
            let count = tx
                .execute_async(
                    "DELETE FROM auth_membership_role WHERE membership_id=? AND role_id=?",
                    QueryOptions::new().bind_all(&params),
                )
                .await
                .map_err(error)?;
            if count != 1 {
                return Err(AuthError::NotFound);
            }
            if let Some(mut event) = audit {
                event.tenant_id = Some(event.tenant_id.unwrap_or(tenant_id));
                audit_row(&mut *tx, Some(&event), now).await?;
            }
            Ok(())
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn list_groups(&self, tenant: Id) -> Result<Vec<GroupRecord>, AuthError> {
        if !self.modules.groups {
            return Err(AuthError::Unsupported);
        }
        let rows = self
            .pool
            .fetch_all_async(
                "SELECT id,tenant_id,name,created_at FROM auth_group WHERE tenant_id=? ORDER BY name ASC",
                QueryOptions::new().bind(id(tenant)),
            )
            .await
            .map_err(error)?;
        rows.into_iter()
            .map(|row| {
                Ok(GroupRecord {
                    id: read_id(&row, "id")?,
                    tenant_id: read_id(&row, "tenant_id")?,
                    name: row.read("name").map_err(error)?,
                    created_at: read_time(&row, "created_at")?,
                })
            })
            .collect()
    }

    async fn list_group_members(&self, tenant: Id, group: Id) -> Result<Vec<Id>, AuthError> {
        if !self.modules.groups {
            return Err(AuthError::Unsupported);
        }
        let check = [id(group), id(tenant)];
        let exists = self
            .pool
            .fetch_first_async(
                "SELECT 1 AS ok FROM auth_group WHERE id=? AND tenant_id=?",
                QueryOptions::new().bind_all(&check),
            )
            .await
            .map_err(error)?;
        if exists.is_none() {
            return Err(AuthError::NotFound);
        }
        let rows = self
            .pool
            .fetch_all_async(
                "SELECT membership_id FROM auth_group_member WHERE group_id=?",
                QueryOptions::new().bind(id(group)),
            )
            .await
            .map_err(error)?;
        rows.into_iter()
            .map(|row| read_id(&row, "membership_id"))
            .collect()
    }

    async fn assign_role_to_group(&self, tenant: Id, group: Id, role: Id) -> Result<(), AuthError> {
        if !(self.modules.groups && self.modules.rbac) {
            return Err(AuthError::Unsupported);
        }
        let mut connection = self.pool.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let check_params = [id(group), id(tenant), id(role)];
            let valid = tx
                .fetch_first_async(
                    "SELECT 1 AS ok FROM auth_group g JOIN auth_role r ON r.tenant_id=g.tenant_id WHERE g.id=? AND g.tenant_id=? AND r.id=?",
                    QueryOptions::new().bind_all(&check_params),
                )
                .await
                .map_err(error)?;
            if valid.is_none() {
                return Err(AuthError::NotFound);
            }
            let params = [id(group), id(role)];
            tx.execute_async(
                "INSERT IGNORE INTO auth_group_role(group_id,role_id) VALUES(?,?)",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(error)?;
            Ok(())
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn remove_role_from_group(
        &self,
        tenant: Id,
        group: Id,
        role: Id,
    ) -> Result<(), AuthError> {
        if !(self.modules.groups && self.modules.rbac) {
            return Err(AuthError::Unsupported);
        }
        let params = [id(group), id(role), id(group), id(tenant)];
        let count = self
            .pool
            .execute_async(
                "DELETE FROM auth_group_role WHERE group_id=? AND role_id=? AND EXISTS(SELECT 1 FROM auth_group WHERE id=? AND tenant_id=?)",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    async fn in_group(&self, tenant: Id, user: Id, group: &str) -> Result<bool, AuthError> {
        if !self.modules.groups {
            return Ok(false);
        }
        let params = [id(tenant), id(user), text(group)];
        let row = self
            .pool
            .fetch_first_async(
                "SELECT 1 AS found FROM auth_membership m \
                 JOIN auth_group_member gm ON gm.membership_id=m.id \
                 JOIN auth_group g ON g.id=gm.group_id \
                 WHERE m.tenant_id=? AND g.tenant_id=m.tenant_id AND m.user_id=? AND m.status='active' AND g.name=? LIMIT 1",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(error)?;
        Ok(row.is_some())
    }

    async fn effective_access(&self, tenant: Id, user: Id) -> Result<EffectiveAccess, AuthError> {
        let mut groups_set = BTreeSet::new();
        if self.modules.groups {
            let group_params = [id(tenant), id(user)];
            let rows = self
                .pool
                .fetch_all_async(
                    "SELECT g.name FROM auth_membership m \
                     JOIN auth_group_member gm ON gm.membership_id=m.id \
                     JOIN auth_group g ON g.id=gm.group_id \
                     WHERE m.tenant_id=? AND g.tenant_id=m.tenant_id AND m.user_id=? AND m.status='active'",
                    QueryOptions::new().bind_all(&group_params),
                )
                .await
                .map_err(error)?;
            for row in rows {
                let name: String = row.read("name").map_err(error)?;
                groups_set.insert(name);
            }
        }

        let mut roles_set = BTreeSet::new();
        let mut permissions_set = BTreeSet::new();
        if self.modules.rbac {
            let role_rows = if self.modules.groups {
                let role_params = [id(tenant), id(user), id(user)];
                self.pool
                    .fetch_all_async(
                        "SELECT DISTINCT r.id, r.name FROM auth_role r \
                         WHERE r.tenant_id=? AND ( \
                           EXISTS ( \
                             SELECT 1 FROM auth_membership m \
                             JOIN auth_membership_role mr ON mr.membership_id=m.id \
                             WHERE m.tenant_id=r.tenant_id AND m.user_id=? AND m.status='active' AND mr.role_id=r.id \
                           ) OR EXISTS ( \
                             SELECT 1 FROM auth_membership m \
                             JOIN auth_group_member gm ON gm.membership_id=m.id \
                             JOIN auth_group g ON g.id=gm.group_id \
                             JOIN auth_group_role gr ON gr.group_id=g.id \
                             WHERE m.tenant_id=r.tenant_id AND g.tenant_id=r.tenant_id AND m.user_id=? AND m.status='active' AND gr.role_id=r.id \
                           ) \
                         )",
                        QueryOptions::new().bind_all(&role_params),
                    )
                    .await
                    .map_err(error)?
            } else {
                let role_params = [id(tenant), id(user)];
                self.pool
                    .fetch_all_async(
                        "SELECT DISTINCT r.id, r.name FROM auth_role r \
                         JOIN auth_membership_role mr ON mr.role_id=r.id \
                         JOIN auth_membership m ON m.id=mr.membership_id \
                         WHERE r.tenant_id=? AND m.tenant_id=r.tenant_id AND m.user_id=? AND m.status='active'",
                        QueryOptions::new().bind_all(&role_params),
                    )
                    .await
                    .map_err(error)?
            };

            for role_row in role_rows {
                let role_id = read_id(&role_row, "id")?;
                let role_name: String = role_row.read("name").map_err(error)?;
                roles_set.insert(role_name);
                let perm_rows = self
                    .pool
                    .fetch_all_async(
                        "SELECT p.name FROM auth_role_permission rp \
                         JOIN auth_permission p ON p.id=rp.permission_id \
                         WHERE rp.role_id=? AND p.tenant_id=?",
                        QueryOptions::new().bind_all(&[id(role_id), id(tenant)]),
                    )
                    .await
                    .map_err(error)?;
                for perm_row in perm_rows {
                    let perm_name: String = perm_row.read("name").map_err(error)?;
                    permissions_set.insert(perm_name);
                }
            }
        }

        Ok(EffectiveAccess {
            groups: groups_set.into_iter().collect(),
            roles: roles_set.into_iter().collect(),
            permissions: permissions_set.into_iter().collect(),
        })
    }

    async fn list_user_api_keys(
        &self,
        tenant: Id,
        user: Id,
    ) -> Result<Vec<ApiKeySummary>, AuthError> {
        if !self.modules.api_keys {
            return Err(AuthError::Unsupported);
        }
        let params = [id(tenant), id(user)];
        let rows = self
            .pool
            .fetch_all_async(
                "SELECT id,tenant_id,user_id,service_account_id,name,prefix,scopes,expires_at,revoked_at,last_used_at,created_at \
                 FROM auth_api_key WHERE tenant_id=? AND user_id=? ORDER BY created_at DESC",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(error)?;
        rows.into_iter()
            .map(|row| {
                let raw_scopes: String = row.read("scopes").map_err(error)?;
                let scopes = serde_json::from_str(&raw_scopes).map_err(|_| AuthError::Store)?;
                Ok(ApiKeySummary {
                    id: read_id(&row, "id")?,
                    tenant_id: read_id(&row, "tenant_id")?,
                    user_id: read_optional_id(&row, "user_id")?,
                    service_account_id: read_optional_id(&row, "service_account_id")?,
                    name: row.read("name").map_err(error)?,
                    prefix: row.read("prefix").map_err(error)?,
                    scopes,
                    expires_at: read_optional_time(&row, "expires_at")?,
                    revoked_at: read_optional_time(&row, "revoked_at")?,
                    last_used_at: read_optional_time(&row, "last_used_at")?,
                    created_at: read_time(&row, "created_at")?,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use vaelx_auth_core::AuthModules;

    #[test]
    fn mysql_module_specs_cover_all_eight_modules_in_order() {
        let specs = super::schema::module_specs(AuthModules::all());
        assert_eq!(specs.len(), 8);
        assert_eq!(specs[0].name, "auth_core");
        assert_eq!(specs[0].fingerprint, "neotales-auth/mysql/auth_core/v1");
        assert!(specs.iter().all(|s| s.enabled && !s.sql.is_empty()));
        assert!(
            specs[0]
                .sql
                .contains("live_email VARCHAR(254) GENERATED ALWAYS AS")
        );
        assert!(specs[1].sql.contains("CREATE TRIGGER auth_audit_no_update"));
        assert!(specs[1].sql.contains("CREATE TRIGGER auth_audit_no_delete"));
    }

    #[test]
    fn mysql_minimal_modules_only_enable_core() {
        let specs = super::schema::module_specs(AuthModules::core_only());
        assert!(specs[0].enabled);
        assert!(specs[1..].iter().all(|s| !s.enabled));

        let mfa_only = super::schema::module_specs(AuthModules::core_only().with_mfa(true));
        assert!(
            mfa_only
                .iter()
                .find(|s| s.name == "auth_passkeys")
                .unwrap()
                .enabled
        );
    }

    #[test]
    fn all_v1_and_v2_mysql_migrations_pass_preflight() {
        for spec in super::schema::module_specs(AuthModules::all()) {
            let migrations = spec.migrations().expect("valid mysql migrations");
            for migration in migrations.as_slice() {
                neotales_dbapi::trusted_sql::preflight(
                    migration.up_sql(),
                    neotales_dbapi::Dialect::MySql,
                )
                .unwrap_or_else(|e| {
                    panic!(
                        "mysql module `{}` v{} failed preflight: {e:?}",
                        spec.name,
                        migration.version()
                    )
                });
            }
        }
    }

    #[test]
    fn passkeys_module_is_rejected_on_mysql_migration() {
        let err = super::validate_mysql_modules(AuthModules::all()).unwrap_err();
        assert!(matches!(
            err,
            super::OpenError::Migration(neotales_migration_mysql::Error::Configuration)
        ));
    }
}
