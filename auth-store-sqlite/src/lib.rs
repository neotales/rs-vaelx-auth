#![forbid(unsafe_code)]
//! SQLite adapter over `neotales-dbapi`. Each multi-row security transition is a database
//! transaction.
//!
//! The schema is net-new: [`open`] connects and applies the migration through
//! `neotales-migration-sqlite`, and returns a store. An existing database that predates the
//! migration ledger is refused rather than adopted. Use [`migrate_with_pool`] and
//! [`SqliteStore::new`] with any `neotales_dbapi::SqlitePool` implementation.

pub mod schema;

use std::collections::BTreeSet;
use std::sync::Arc;

use neotales_dbapi::{
    Capabilities, DbError, DbFuture, DbType, Dialect, ErrorKind, ImmediateTransaction, Parameter,
    Pool, QueryOptions, Row, Session as DbSession, SqlitePool, Transaction, TxOptions, Value,
};
use neotales_dbapi_sqlite::{SqliteConfig, SqlitePoolProvider};
use neotales_migration_sqlite::SqliteBackend;
use vaelx_auth_core::{
    ApiKey, ApiKeySummary, AuditEvent, AuthError, AuthModules, AuthStore, EffectiveAccess,
    GroupRecord, Id, Invitation, Membership, MembershipStatus, OneTime, PasskeyRecord,
    PasswordCredential, PermissionRecord, Purpose, RoleRecord, SEEDED_ROLES, Session, Timestamp,
    User,
};

/// The complete schema script (all modules), retained for reference.
pub const SCHEMA: &str = include_str!("../migrations/0001_auth.sql");

/// Default standalone ledger table owned by this crate when not sharing a workspace ledger.
const MIGRATION_LEDGER: &str = "auth_schema_history";
/// Busy-handler wait bound used by the migration backend for its exclusive transaction.
const MIGRATION_BUSY_TIMEOUT_MS: u64 = 5_000;

/// Opening or migrating the database failed. No driver text or submitted value is retained.
#[derive(Debug)]
pub enum OpenError {
    /// The provider could not be opened or queried.
    Database(DbError),
    /// The migration ledger or schema definition was rejected.
    Migration(neotales_migration_sqlite::Error),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Database(error) => write!(formatter, "database error: {error}"),
            Self::Migration(error) => write!(formatter, "migration error: {error}"),
        }
    }
}

impl std::error::Error for OpenError {}

/// Build per-module [`neotales_migration::Migrations`] and apply every enabled module onto `ledger`.
///
/// # Errors
/// Returns [`OpenError::Migration`] if `modules` is invalid (`groups` without `rbac`), a ledger
/// entry drifted or belongs to another module, or execution fails.
pub async fn migrate_with_modules_and_ledger(
    provider: &dyn SqlitePool,
    modules: AuthModules,
    ledger: &str,
) -> Result<(), OpenError> {
    modules
        .validate()
        .map_err(|_| OpenError::Migration(neotales_migration_sqlite::Error::Configuration))?;
    let backend =
        SqliteBackend::new(ledger, MIGRATION_BUSY_TIMEOUT_MS).map_err(OpenError::Migration)?;
    for spec in schema::module_specs(modules)
        .into_iter()
        .filter(|spec| spec.enabled)
    {
        let collection = spec
            .migrations()
            .map_err(|_| OpenError::Migration(neotales_migration_sqlite::Error::Configuration))?;
        backend
            .up_with_pool(
                provider,
                spec.name,
                &collection,
                spec.fingerprint,
                spec.managed_objects,
            )
            .await
            .map_err(OpenError::Migration)?;
    }
    if modules.rbac {
        seed_existing_tenants_rbac(provider).await?;
    }
    Ok(())
}

async fn seed_existing_tenants_rbac(provider: &dyn SqlitePool) -> Result<(), OpenError> {
    let mut connection = provider
        .acquire_async()
        .await
        .map_err(OpenError::Database)?;
    let mut tx = connection
        .begin_async(TxOptions::default())
        .await
        .map_err(OpenError::Database)?;
    let outcome: Result<(), OpenError> = async {
        let rows = tx
            .fetch_all_async("SELECT id FROM auth_tenant", QueryOptions::new())
            .await
            .map_err(OpenError::Database)?;
        for row in rows {
            let tenant = read_id(&row, "id").map_err(|_| {
                OpenError::Migration(neotales_migration_sqlite::Error::Configuration)
            })?;
            for role in SEEDED_ROLES {
                let params = [id(Id::now_v7()), id(tenant), text(role)];
                tx.execute_async(
                    "INSERT OR IGNORE INTO auth_role(id,tenant_id,name) VALUES(?,?,?)",
                    QueryOptions::new().bind_all(&params),
                )
                .await
                .map_err(OpenError::Database)?;
            }
        }
        Ok(())
    }
    .await;
    finish_tx(tx, outcome, OpenError::Database).await
}

/// Apply all modules on `auth_schema_history` to an already-connected provider.
///
/// # Errors
/// Returns [`OpenError::Migration`] for an unowned or corrupt history, or
/// [`OpenError::Database`] when the provider cannot be opened or queried.
pub async fn migrate(provider: &SqlitePoolProvider) -> Result<(), OpenError> {
    migrate_with_modules(provider, AuthModules::all()).await
}

/// Apply selected conditional modules on `auth_schema_history` to a concrete SQLite provider.
///
/// # Errors
/// Returns [`OpenError::Migration`] for invalid module dependencies, unowned objects, or failure.
pub async fn migrate_with_modules(
    provider: &SqlitePoolProvider,
    modules: AuthModules,
) -> Result<(), OpenError> {
    migrate_with_modules_and_ledger(provider, modules, MIGRATION_LEDGER).await
}

/// Apply all modules through a SQLite pool.
///
/// # Errors
/// Returns a sanitized migration error if the schema cannot be applied or verified.
pub async fn migrate_with_pool(provider: &dyn SqlitePool) -> Result<(), OpenError> {
    migrate_with_modules_and_ledger(provider, AuthModules::all(), MIGRATION_LEDGER).await
}

/// Open or create the database at `path` and apply all auth schema modules.
///
/// # Errors
/// Returns [`OpenError::Database`] when the file cannot be opened and
/// [`OpenError::Migration`] when the schema cannot be applied or is unowned.
pub async fn open(path: impl Into<std::path::PathBuf>) -> Result<SqliteStore, OpenError> {
    open_with_modules(path, AuthModules::all()).await
}

/// Open or create the database at `path` and apply selected conditional auth modules.
///
/// # Errors
/// Returns [`OpenError::Database`] when the file cannot be opened and
/// [`OpenError::Migration`] when the schema cannot be applied or is unowned.
pub async fn open_with_modules(
    path: impl Into<std::path::PathBuf>,
    modules: AuthModules,
) -> Result<SqliteStore, OpenError> {
    open_with_modules_and_ledger(path, modules, MIGRATION_LEDGER).await
}

/// Open or create the database at `path` and apply selected conditional auth modules on `ledger`.
///
/// # Errors
/// Returns [`OpenError::Database`] when the file cannot be opened and
/// [`OpenError::Migration`] when the schema cannot be applied or is unowned.
pub async fn open_with_modules_and_ledger(
    path: impl Into<std::path::PathBuf>,
    modules: AuthModules,
    ledger: &str,
) -> Result<SqliteStore, OpenError> {
    let provider = SqlitePoolProvider::connect(SqliteConfig::new(path))
        .await
        .map_err(OpenError::Database)?;
    migrate_with_modules_and_ledger(&provider, modules, ledger).await?;
    Ok(SqliteStore { provider, modules })
}

/// Open an isolated single-connection in-memory SQLite database and apply all auth schema modules.
///
/// # Errors
/// Returns [`OpenError::Database`] when the in-memory database cannot be initialized and
/// [`OpenError::Migration`] when the schema cannot be applied.
pub async fn open_memory() -> Result<SqliteStore, OpenError> {
    open_memory_with_modules(AuthModules::all()).await
}

/// Open an isolated in-memory SQLite database and apply selected conditional auth modules.
///
/// # Errors
/// Returns [`OpenError::Database`] or [`OpenError::Migration`].
pub async fn open_memory_with_modules(modules: AuthModules) -> Result<SqliteStore, OpenError> {
    open_memory_with_modules_and_ledger(modules, MIGRATION_LEDGER).await
}

/// Open an isolated in-memory SQLite database and apply selected conditional auth modules on `ledger`.
///
/// # Errors
/// Returns [`OpenError::Database`] or [`OpenError::Migration`].
pub async fn open_memory_with_modules_and_ledger(
    modules: AuthModules,
    ledger: &str,
) -> Result<SqliteStore, OpenError> {
    let provider = SqlitePoolProvider::connect(SqliteConfig::new(":memory:").max_connections(1))
        .await
        .map_err(OpenError::Database)?;
    migrate_with_modules_and_ledger(&provider, modules, ledger).await?;
    Ok(SqliteStore { provider, modules })
}

/// Wraps an `Arc<dyn SqlitePool>` so a caller sharing a pool (for example from a DB manager) can
/// build a [`SqliteStore<SharedSqlitePool>`] without knowing the concrete pool type.
#[derive(Clone)]
pub struct SharedSqlitePool(pub Arc<dyn SqlitePool>);

impl std::fmt::Debug for SharedSqlitePool {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("SharedSqlitePool")
            .finish_non_exhaustive()
    }
}

impl Pool for SharedSqlitePool {
    fn dialect(&self) -> Option<Dialect> {
        self.0.dialect()
    }

    fn capabilities(&self) -> Capabilities {
        self.0.capabilities()
    }

    fn acquire_async(&self) -> DbFuture<'_, Box<dyn DbSession>> {
        self.0.acquire_async()
    }

    fn close(&self) {
        self.0.close();
    }

    fn wait_for_cleanup_async(&self) -> DbFuture<'_, ()> {
        self.0.wait_for_cleanup_async()
    }
}

impl SqlitePool for SharedSqlitePool {
    fn busy_timeout(&self) -> std::time::Duration {
        self.0.busy_timeout()
    }

    fn acquire_sqlite_async(&self) -> DbFuture<'_, Box<dyn ImmediateTransaction>> {
        self.0.acquire_sqlite_async()
    }
}

type DefaultProvider = SqlitePoolProvider;

/// Cloneable store handle. Clones share the pool; dropping the final handle releases it.
/// For mutations, [`AuthError::Store`] can mean the write committed without
/// acknowledgement. Reconcile persisted state before retrying.
#[derive(Debug, Clone)]
pub struct SqliteStore<P = DefaultProvider> {
    provider: P,
    modules: AuthModules,
}

impl<P: SqlitePool> SqliteStore<P> {
    /// Wrap an already-migrated provider satisfying [`migrate_with_pool`]'s connection requirements
    /// with every module enabled.
    #[must_use]
    pub fn new(provider: P) -> Self {
        Self::with_modules(provider, AuthModules::all())
    }

    /// Wrap an already-migrated provider specifying the active conditional [`AuthModules`].
    #[must_use]
    pub fn with_modules(provider: P, modules: AuthModules) -> Self {
        Self { provider, modules }
    }

    /// The provider this store queries through.
    #[must_use]
    pub fn provider(&self) -> &P {
        &self.provider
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

// SQLite compares TEXT timestamps lexically. Always write nine fraction digits at UTC so
// `.5Z` does not sort before `Z`.
fn time(value: Timestamp) -> Result<Parameter, AuthError> {
    let format = time::macros::format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z"
    );
    let formatted = value
        .to_offset(time::UtcOffset::UTC)
        .format(&format)
        .map_err(|_| AuthError::Store)?;
    Ok(text(&formatted))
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
    let stored: String = row.read(column).map_err(error)?;
    Timestamp::parse(&stored, &time::format_description::well_known::Rfc3339)
        .map_err(|_| AuthError::Store)
}

fn read_optional_time(row: &Row, column: &str) -> Result<Option<Timestamp>, AuthError> {
    let stored: Option<String> = row.read(column).map_err(error)?;
    stored.map_or(Ok(None), |value| {
        Timestamp::parse(&value, &time::format_description::well_known::Rfc3339)
            .map(Some)
            .map_err(|_| AuthError::Store)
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

/// Hash parameter profile, stored as JSON text.
fn profile(hash: &str) -> String {
    let phc_parameters = hash.split('$').nth(3).unwrap_or("");
    serde_json::json!({ "phc_parameters": phc_parameters }).to_string()
}

/// Append a mutation's audit row inside the transaction that writes the mutation, so
/// a failed insert rolls the mutation back instead of leaving it committed.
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
            "INSERT INTO auth_audit(id,tenant_id,actor_id,action,outcome,ip,user_agent,created_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        // A duplicate audit id is a caller conflict, while any other write failure is a
        // storage failure. The row count tells them apart without relying on a
        // sanitized error category that also covers trigger aborts.
        .map_err(|_| AuthError::Store)?;
    if affected != 1 {
        return Err(AuthError::Conflict);
    }
    Ok(())
}

#[async_trait::async_trait]
impl<P: SqlitePool> AuthStore for SqliteStore<P> {
    async fn mfa_pending_user(&self, digest: &[u8], now: Timestamp) -> Result<Id, AuthError> {
        if !self.modules.mfa {
            return Err(AuthError::Unsupported);
        }
        let parameters = [bytes(digest), time(now)?];
        let row = self
            .provider
            .fetch_first_async(
                "SELECT user_id FROM auth_webauthn_challenge WHERE kind='mfa_login' AND challenge=? AND consumed_at IS NULL AND expires_at>?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?
            .ok_or(AuthError::Unauthorized)?;
        read_id(&row, "user_id")
    }

    fn supports_passkeys(&self) -> bool {
        self.modules.passkeys
    }

    async fn save_passkey_ceremony(
        &self,
        user: Id,
        kind: &str,
        challenge: &[u8],
        ceremony: &str,
        expires: Timestamp,
    ) -> Result<(), AuthError> {
        if !self.modules.passkeys {
            return Err(AuthError::Unsupported);
        }
        let parameters = [
            id(Id::now_v7()),
            id(user),
            text(kind),
            bytes(challenge),
            time(expires)?,
            text(ceremony),
        ];
        self.provider
            .execute_async(
                "INSERT INTO auth_webauthn_challenge(id,user_id,kind,challenge,expires_at,ceremony) VALUES(?,?,?,?,?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        Ok(())
    }

    async fn load_passkey_ceremony(
        &self,
        kind: &str,
        challenge: &[u8],
        now: Timestamp,
    ) -> Result<(Id, String), AuthError> {
        if !self.modules.passkeys {
            return Err(AuthError::Unsupported);
        }
        let parameters = [text(kind), bytes(challenge), time(now)?];
        let row = self
            .provider
            .fetch_first_async(
                "SELECT user_id, ceremony FROM auth_webauthn_challenge WHERE kind=? AND challenge=? AND ceremony IS NOT NULL AND expires_at>?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(|failure| match failure.kind() {
                ErrorKind::NoRows => AuthError::Unauthorized,
                _ => error(failure),
            })?
            .ok_or(AuthError::Unauthorized)?;
        let user = read_id(&row, "user_id")?;
        let ceremony: String = row.read("ceremony").map_err(error)?;
        Ok((user, ceremony))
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
        if !self.modules.passkeys {
            return Err(AuthError::Unsupported);
        }
        self.ensure_audit(audit.as_ref())?;
        let now_time = time(now)?;
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [text(kind), bytes(challenge), id(user), now_time.clone()];
            let n = tx
                .execute_async(
                    "DELETE FROM auth_webauthn_challenge WHERE kind=? AND challenge=? AND user_id=? AND expires_at>?",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if n != 1 {
                return Err(AuthError::Unauthorized);
            }
            let parameters = [
                id(Id::now_v7()),
                id(user),
                bytes(&passkey.credential_id),
                bytes(&passkey.public_key),
                integer(passkey.sign_count),
                now_time,
            ];
            tx.execute_async(
                "INSERT INTO auth_passkey(id,user_id,credential_id,public_key,sign_count,transports,backed_up,created_at) VALUES(?,?,?,?,?,'[]',0,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn list_passkeys(&self, user: Id) -> Result<Vec<PasskeyRecord>, AuthError> {
        if !self.modules.passkeys {
            return Err(AuthError::Unsupported);
        }
        let rows = self
            .provider
            .fetch_all_async(
                "SELECT credential_id, public_key, sign_count FROM auth_passkey WHERE user_id=? ORDER BY created_at",
                QueryOptions::new().bind(id(user)),
            )
            .await
            .map_err(error)?;
        rows.iter()
            .map(|row| {
                Ok(PasskeyRecord {
                    credential_id: row.read("credential_id").map_err(error)?,
                    public_key: row.read("public_key").map_err(error)?,
                    sign_count: row.read("sign_count").map_err(error)?,
                })
            })
            .collect()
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
        if !self.modules.passkeys {
            return Err(AuthError::Unsupported);
        }
        self.ensure_audit(audit.as_ref())?;
        let now_time = time(now)?;
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [
                text(kind),
                bytes(challenge),
                id(session.user_id),
                now_time.clone(),
            ];
            let n = tx
                .execute_async(
                    "DELETE FROM auth_webauthn_challenge WHERE kind=? AND challenge=? AND user_id=? AND expires_at>?",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if n != 1 {
                return Err(AuthError::Unauthorized);
            }
            let parameters = [
                bytes(&passkey.public_key),
                integer(passkey.sign_count),
                bytes(&passkey.credential_id),
                id(session.user_id),
            ];
            let updated = tx
                .execute_async(
                    "UPDATE auth_passkey SET public_key=?, sign_count=? WHERE credential_id=? AND user_id=?",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if updated != 1 {
                return Err(AuthError::Unauthorized);
            }
            let parameters = [id(session.user_id), id(session.tenant_id)];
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
                id(session.id),
                id(session.user_id),
                id(session.tenant_id),
                bytes(&session.token_digest),
                time(session.expires_at)?,
                now_time.clone(),
                now_time,
            ];
            tx.execute_async(
                "INSERT INTO auth_session(id,user_id,tenant_id,token_digest,expires_at,created_at,last_seen_at) VALUES(?,?,?,?,?,?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn user_tenant(&self, user: Id) -> Result<Id, AuthError> {
        let row = self
            .provider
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
        self.provider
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            // Consume the pending MFA challenge first so parallel replays fail before touching session/password state.
            let parameters = [
                now_time.clone(),
                bytes(digest),
                id(value.user_id),
                now_time.clone(),
            ];
            let row = tx
                .fetch_first_async(
                    "UPDATE auth_webauthn_challenge SET consumed_at=? WHERE kind='mfa_login' AND challenge=? AND user_id=? AND consumed_at IS NULL AND expires_at>? RETURNING expected_password_hash,replacement_password_hash",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?
                .ok_or(AuthError::Unauthorized)?;
            let expected_hash: Option<String> = row.read("expected_password_hash").map_err(error)?;
            let expected_hash = expected_hash.ok_or(AuthError::Unauthorized)?;
            let replacement_hash: Option<String> =
                row.read("replacement_password_hash").map_err(error)?;
            if let Some(ref repl) = replacement_hash
                && !repl.starts_with("$argon2id$")
            {
                return Err(AuthError::Conflict);
            }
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
        let now_time = time(now)?;
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [
                integer(i64::from(max_attempts)),
                now_time.clone(),
                bytes(digest),
                now_time.clone(),
            ];
            let row = tx
                .fetch_first_async(
                    "UPDATE auth_webauthn_challenge SET attempt_count=attempt_count+1,consumed_at=CASE WHEN attempt_count+1>=? THEN ? ELSE consumed_at END WHERE kind='mfa_login' AND challenge=? AND consumed_at IS NULL AND expires_at>? RETURNING user_id",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?
                .ok_or(AuthError::Unauthorized)?;
            let user = read_id(&row, "user_id")?;
            let parameters = [
                now_time.clone(),
                now_time.clone(),
                integer(i64::from(limit)),
                time(until)?,
                id(user),
                now_time,
            ];
            tx.execute_async(
                "UPDATE auth_password SET failed_attempts=CASE WHEN locked_until IS NOT NULL AND locked_until<=? THEN 1 ELSE failed_attempts+1 END, locked_until=CASE WHEN (CASE WHEN locked_until IS NOT NULL AND locked_until<=? THEN 1 ELSE failed_attempts+1 END)>=? THEN ? ELSE NULL END, row_version=row_version+1 WHERE user_id=? AND (locked_until IS NULL OR locked_until<=?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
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
        self.provider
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
            .provider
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
            .provider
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
        self.provider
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
            .provider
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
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
        let now_time = time(now)?;
        if !hash.starts_with("$argon2id$") {
            return Err(AuthError::Conflict);
        }
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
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
            .provider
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
            .provider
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
        let now_time = time(now)?;
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [
                now_time.clone(),
                now_time.clone(),
                integer(i64::from(limit)),
                time(until)?,
                id(user),
                now_time,
            ];
            tx.execute_async(
                "UPDATE auth_password SET failed_attempts=CASE WHEN locked_until IS NOT NULL AND locked_until<=? THEN 1 ELSE failed_attempts+1 END, locked_until=CASE WHEN (CASE WHEN locked_until IS NOT NULL AND locked_until<=? THEN 1 ELSE failed_attempts+1 END)>=? THEN ? ELSE NULL END, row_version=row_version+1 WHERE user_id=? AND (locked_until IS NULL OR locked_until<=?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            audit_row(&mut *tx, audit.as_ref(), now).await
        }
        .await;
        finish_tx(tx, outcome, error).await
    }

    async fn create_direct_session(
        &self,
        session: &Session,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.ensure_audit(audit.as_ref())?;
        let now_time = time(now)?;
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [id(session.user_id), id(session.tenant_id)];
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
                id(session.id),
                id(session.user_id),
                id(session.tenant_id),
                bytes(&session.token_digest),
                time(session.expires_at)?,
                now_time.clone(),
                now_time.clone(),
            ];
            tx.execute_async(
                "INSERT INTO auth_session(id,user_id,tenant_id,token_digest,expires_at,created_at,last_seen_at) VALUES(?,?,?,?,?,?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            let parameters = [now_time.clone(), now_time, id(session.user_id)];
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
        let now_time = time(now)?;
        if !replacement
            .unwrap_or(expected_hash)
            .starts_with("$argon2id$")
        {
            return Err(AuthError::Conflict);
        }
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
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
            .provider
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let parameters = [
                time(expires_at)?,
                now_time.clone(),
                bytes(digest),
                now_time.clone(),
            ];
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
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
            .provider
            .fetch_all_async(
                "SELECT id,user_id,tenant_id,token_digest,expires_at FROM auth_session WHERE user_id=? AND revoked_at IS NULL AND expires_at>? ORDER BY created_at DESC,id DESC",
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            if let Some(keep) = keep {
                let parameters = [now_time.clone(), id(user), now_time.clone(), id(keep)];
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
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
            let parameters = [now_time.clone(), id(user)];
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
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
            let parameters = [now_time.clone(), id(user)];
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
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
        let now_time = time(now)?;
        if (purpose == Purpose::ResetPassword) != hash.is_some()
            || hash.is_some_and(|value| !value.starts_with("$argon2id$"))
        {
            return Err(AuthError::Conflict);
        }
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<Id, AuthError> = async {
            let parameters = [
                now_time.clone(),
                text(purpose.as_str()),
                bytes(digest),
                now_time.clone(),
            ];
            let row = tx
                .fetch_first_async(
                    "UPDATE auth_one_time SET consumed_at=?,attempt_count=attempt_count+1 WHERE purpose=? AND token_digest=? AND consumed_at IS NULL AND expires_at>? AND EXISTS(SELECT 1 FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.id=auth_one_time.user_id AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active') RETURNING user_id",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?
                .ok_or(AuthError::Unauthorized)?;
            let user = read_id(&row, "user_id")?;
            match purpose {
                Purpose::ResetPassword => {
                    let Some(hash) = hash else {
                        return Err(AuthError::Conflict);
                    };
                    let profile_json = profile(hash);
                    let parameters =
                        [text(hash), text(&profile_json), now_time.clone(), id(user)];
                    let updated = tx
                        .execute_async(
                            "UPDATE auth_password SET password_hash=?,algorithm='argon2id',parameters=?,failed_attempts=0,locked_until=NULL,password_changed_at=?,row_version=row_version+1 WHERE user_id=?",
                            QueryOptions::new().bind_all(&parameters),
                        )
                        .await
                        .map_err(error)?;
                    if updated == 0 {
                        let parameters =
                            [id(user), text(hash), text(&profile_json), now_time.clone()];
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
                    let parameters = [now_time.clone(), id(user)];
                    tx.execute_async(
                        "UPDATE auth_one_time SET consumed_at=? WHERE user_id=? AND purpose='reset_password' AND consumed_at IS NULL",
                        QueryOptions::new().bind_all(&parameters),
                    )
                    .await
                    .map_err(error)?;
                    let parameters = [now_time.clone(), id(user)];
                    tx.execute_async(
                        "UPDATE auth_one_time SET consumed_at=? WHERE user_id=? AND purpose='email_otp' AND consumed_at IS NULL",
                        QueryOptions::new().bind_all(&parameters),
                    )
                    .await
                    .map_err(error)?;
                }
                Purpose::VerifyEmail => {
                    let parameters = [now_time.clone(), now_time.clone(), id(user)];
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<Session, AuthError> = async {
            let parameters = [now_time.clone(), bytes(digest), now_time.clone()];
            let row = tx
                .fetch_first_async(
                    "UPDATE auth_one_time SET consumed_at=?,attempt_count=attempt_count+1 WHERE purpose='email_otp' AND token_digest=? AND consumed_at IS NULL AND expires_at>? AND EXISTS(SELECT 1 FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.id=auth_one_time.user_id AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active') RETURNING user_id",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?
                .ok_or(AuthError::Unauthorized)?;
            let user = read_id(&row, "user_id")?;
            let tenant_row = tx
                .fetch_one_async(
                    "SELECT tenant_id FROM auth_user WHERE id=?",
                    QueryOptions::new().bind(id(user)),
                )
                .await
                .map_err(error)?;
            let tenant = read_id(&tenant_row, "tenant_id")?;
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
            .provider
            .execute_async(
                "INSERT INTO auth_social_state(id,tenant_id,provider,token_digest,expires_at,created_at) SELECT ?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM auth_tenant WHERE id=? AND status='active')",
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
            .provider
            .fetch_first_async(
                "SELECT 1 AS found FROM auth_social_state WHERE token_digest=? AND tenant_id=? AND provider=? AND consumed_at IS NULL AND expires_at>?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        found.map(|_| ()).ok_or(AuthError::Unauthorized)
    }

    #[cfg(feature = "social")]
    // One transaction owns the state spend, the account/identity creation, and the
    // session insert; they cannot be split without breaking that atomicity.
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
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
                    Parameter::new(DbType::Text, Value::Null(DbType::Text)).expect("typed null")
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
        let now_time = time(now)?;
        let scopes = serde_json::to_string(&key.scopes).map_err(|_| AuthError::Store)?;
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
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
                now_time,
                id(key.user_id),
                id(key.tenant_id),
            ];
            let count = tx
                .execute_async(
                    "INSERT INTO auth_api_key(id,tenant_id,user_id,name,prefix,secret_digest,scopes,expires_at,created_at) SELECT ?,?,?, '',?,?,?, ?,? WHERE EXISTS(SELECT 1 FROM auth_user WHERE id=? AND tenant_id=?)",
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
            .provider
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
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
            .provider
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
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
                    "SELECT k.scopes FROM auth_api_key k JOIN auth_user u ON u.id=k.user_id JOIN auth_tenant t ON t.id=k.tenant_id WHERE k.id=? AND k.user_id=? AND k.tenant_id=? AND k.revoked_at IS NULL AND k.expires_at>? AND u.deleted_at IS NULL AND u.status='active' AND t.status='active'",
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
            .provider
            .execute_async(
                "INSERT INTO auth_audit(id,tenant_id,actor_id,action,outcome,ip,user_agent,created_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING",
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
            .provider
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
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
                    "INSERT INTO auth_membership(id,tenant_id,user_id,status) SELECT ?,?,?,? WHERE EXISTS(SELECT 1 FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.id=? AND u.tenant_id=? AND u.deleted_at IS NULL AND t.status='active')",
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
            .provider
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<Membership, AuthError> = async {
            let parameters = [text(status.as_str()), id(membership)];
            let row = tx
                .fetch_first_async(
                    "UPDATE auth_membership SET status=? WHERE id=? RETURNING id,tenant_id,user_id,status",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?
                .ok_or(AuthError::NotFound)?;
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
        self.provider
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
        self.provider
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
        self.provider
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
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
                "INSERT OR IGNORE INTO auth_group_member(group_id,membership_id) VALUES(?,?)",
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
            .provider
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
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
                "INSERT OR IGNORE INTO auth_membership_role(membership_id,role_id) VALUES(?,?)",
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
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
                    "INSERT INTO auth_invitation(id,tenant_id,email,token_digest,expires_at) SELECT ?,?,?,?,? WHERE EXISTS(SELECT 1 FROM auth_tenant WHERE id=? AND status='active')",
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
                        "INSERT INTO auth_invitation_role(invitation_id,role_id) SELECT ?,? WHERE EXISTS(SELECT 1 FROM auth_role WHERE id=? AND tenant_id=?)",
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<Membership, AuthError> = async {
            let parameters = [now_time.clone(), bytes(digest), now_time.clone()];
            let row = tx
                .fetch_first_async(
                    "UPDATE auth_invitation SET accepted_at=? WHERE token_digest=? AND accepted_at IS NULL AND expires_at>? AND EXISTS(SELECT 1 FROM auth_tenant t WHERE t.id=auth_invitation.tenant_id AND t.status='active') RETURNING id,tenant_id,email",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?
                .ok_or(AuthError::Unauthorized)?;
            let invitation = read_id(&row, "id")?;
            let tenant = read_id(&row, "tenant_id")?;
            let email: String = row.read("email").map_err(error)?;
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
            let membership_row = tx
                .fetch_one_async(
                    "INSERT INTO auth_membership(id,tenant_id,user_id,status) VALUES(?,?,?,'active') ON CONFLICT(tenant_id,user_id) DO UPDATE SET status='active' RETURNING id",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            let membership = read_id(&membership_row, "id")?;
            let parameters = [id(membership), id(invitation)];
            tx.execute_async(
                "INSERT OR IGNORE INTO auth_membership_role(membership_id,role_id) SELECT ?,role_id FROM auth_invitation_role WHERE invitation_id=?",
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
            self.provider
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
            self.provider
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
            self.provider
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
            self.provider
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
            .provider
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
            .provider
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let check_params = [id(role), id(tenant), id(permission), id(tenant)];
            let valid = tx
                .fetch_first_async(
                    "SELECT 1 AS ok FROM auth_role r JOIN auth_permission p ON p.tenant_id=r.tenant_id WHERE r.id=? AND r.tenant_id=? AND p.id=? AND p.tenant_id=?",
                    QueryOptions::new().bind_all(&check_params),
                )
                .await
                .map_err(error)?;
            if valid.is_none() {
                return Err(AuthError::NotFound);
            }
            let insert_params = [id(role), id(permission)];
            tx.execute_async(
                "INSERT OR IGNORE INTO auth_role_permission(role_id,permission_id) VALUES(?,?)",
                QueryOptions::new().bind_all(&insert_params),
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
            .provider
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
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
            .provider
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
            .provider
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
            .provider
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
        let mut connection = self.provider.acquire_async().await.map_err(error)?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let outcome: Result<(), AuthError> = async {
            let check_params = [id(group), id(tenant), id(role), id(tenant)];
            let valid = tx
                .fetch_first_async(
                    "SELECT 1 AS ok FROM auth_group g JOIN auth_role r ON r.tenant_id=g.tenant_id WHERE g.id=? AND g.tenant_id=? AND r.id=? AND r.tenant_id=?",
                    QueryOptions::new().bind_all(&check_params),
                )
                .await
                .map_err(error)?;
            if valid.is_none() {
                return Err(AuthError::NotFound);
            }
            let params = [id(group), id(role)];
            tx.execute_async(
                "INSERT OR IGNORE INTO auth_group_role(group_id,role_id) VALUES(?,?)",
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
            .provider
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
            .provider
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
                .provider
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
                self.provider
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
                self.provider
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
                    .provider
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
            .provider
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
mod outcome_tests {
    use super::{AuthError, DbError, ErrorKind, error};

    #[test]
    fn unknown_write_and_commit_are_store_not_proof_of_rollback() {
        for kind in [
            ErrorKind::WriteOutcomeUnknown,
            ErrorKind::CommitOutcomeUnknown,
        ] {
            assert_eq!(error(DbError::new(kind)), AuthError::Store);
        }
    }
}

// These identifiers predate the package rename and are stored or authenticated.
#[cfg(test)]
mod persisted_identity_tests {
    use vaelx_auth_core::AuthModules;

    #[test]
    fn identifiers_remain_compatible() {
        let specs = super::schema::module_specs(AuthModules::all());
        assert_eq!(specs.len(), 8);
        assert_eq!(specs[0].name, "auth_core");
        assert_eq!(specs[0].fingerprint, "neotales-auth/sqlite/auth_core/v1");
    }
}
