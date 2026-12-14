//! Configuration builders for [`crate::VaelAuthServiceProvider`].

use std::fmt;
#[cfg(feature = "sqlite")]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use vaelx_auth::{Policy, Secret};
use vaelx_auth_core::{AuditHook, AuditHookMode, AuthModules, AuthStore, Id};
use vaelx_laravel_dbapi::DEFAULT_MIGRATION_LEDGER;
use zeroize::Zeroizing;

/// Default Vael Auth session cookie name.
pub(crate) const DEFAULT_SESSION_COOKIE: &str = "neotales.session";
/// Default Vael Auth double-submit CSRF cookie name.
pub(crate) const DEFAULT_CSRF_COOKIE: &str = "neotales.csrf";

/// Where `vaelx-laravel-auth` obtains its persisted [`AuthStore`].
#[derive(Clone)]
pub enum StoreSource {
    /// Open/migrate a file-backed SQLite database using [`vaelx_auth_store_sqlite`].
    #[cfg(feature = "sqlite")]
    SqlitePath(PathBuf),
    /// Open/migrate an isolated `:memory:` SQLite database.
    #[cfg(feature = "sqlite")]
    SqliteMemory,
    /// Reuse a pool managed by [`vaelx_laravel_dbapi::DbapiManager`] (SQLite, PostgreSQL,
    /// MySQL, or SQL Server depending on enabled crate features).
    FromDbapi {
        /// Connection name in `DbapiConfig`, or `None` for the default connection.
        connection: Option<String>,
    },
    /// Reuse a [`neotales_dbapi_postgres::PostgresPool`] and run auth migrations against it.
    #[cfg(feature = "postgres")]
    Postgres(neotales_dbapi_postgres::PostgresPool),
    /// Reuse a [`neotales_dbapi_mysql::MySqlPoolProvider`] and run auth migrations against it.
    #[cfg(feature = "mysql")]
    MySql(Arc<neotales_dbapi_mysql::MySqlPoolProvider>),
    /// Reuse a [`neotales_dbapi_mssql::MssqlPoolProvider`] and run auth migrations against it.
    #[cfg(feature = "mssql")]
    Mssql(Arc<neotales_dbapi_mssql::MssqlPoolProvider>),
    /// Use a caller-supplied [`AuthStore`] directly.
    Custom(Arc<dyn AuthStore>),
}

impl fmt::Debug for StoreSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "sqlite")]
            Self::SqlitePath(path) => f.debug_tuple("SqlitePath").field(path).finish(),
            #[cfg(feature = "sqlite")]
            Self::SqliteMemory => f.write_str("SqliteMemory"),
            Self::FromDbapi { connection } => f
                .debug_struct("FromDbapi")
                .field("connection", connection)
                .finish(),
            #[cfg(feature = "postgres")]
            Self::Postgres(_) => f.debug_tuple("Postgres").finish_non_exhaustive(),
            #[cfg(feature = "mysql")]
            Self::MySql(_) => f.debug_tuple("MySql").finish_non_exhaustive(),
            #[cfg(feature = "mssql")]
            Self::Mssql(_) => f.debug_tuple("Mssql").finish_non_exhaustive(),
            Self::Custom(_) => f.debug_tuple("Custom").finish_non_exhaustive(),
        }
    }
}

/// CSRF verification policy applied to state-changing Vael Auth endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CsrfPolicy {
    /// Require the `neotales.csrf` cookie value to match the `X-CSRF-Token` header.
    #[default]
    DoubleSubmit,
    /// Disable double-submit CSRF verification (still checks the `Origin` allow-list).
    Disabled,
}

/// Purpose of an out-of-band token handed to [`VaelAuthConfig::on_proof`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// Confirm ownership of an email address.
    EmailVerification,
    /// Replace the account password.
    PasswordReset,
    /// Sign in with a one-time email proof.
    EmailSignIn,
    /// Accept a tenant membership invitation.
    Invitation,
}

/// Callback invoked whenever a token-minting endpoint produces a one-time proof.
pub type ProofCallback = Arc<dyn Fn(&str, TokenKind, &Secret) + Send + Sync>;

/// Rules for resolving the active tenant per incoming HTTP request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TenantResolutionConfig {
    /// Optional request header carrying an explicit tenant slug (e.g. `x-vael-tenant`).
    pub header_name: Option<String>,
    /// Mapping from request `Host` (lowercased, without port; or `*.domain`) to tenant slug.
    pub host_map: std::collections::BTreeMap<String, String>,
    /// Automatically call `create_tenant` on first request for a resolved slug (default `false`).
    pub auto_create: bool,
}

/// Top-level configuration for [`crate::VaelAuthServiceProvider`].
///
/// Debug output redacts the `digest_key` and callbacks.
#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct VaelAuthConfig {
    pub(crate) store: StoreSource,
    pub(crate) tenant_slug: String,
    pub(crate) tenant_id: Option<Id>,
    pub(crate) tenant_resolution: TenantResolutionConfig,
    pub(crate) digest_key: Option<Zeroizing<[u8; 32]>>,
    pub(crate) key_error: Option<String>,
    pub(crate) prefix: String,
    pub(crate) mount_routes: bool,
    pub(crate) mount_admin_routes: bool,
    pub(crate) admin_roles: Vec<String>,
    pub(crate) session_cookie: String,
    pub(crate) csrf_cookie: String,
    pub(crate) csrf_header: String,
    pub(crate) cookie_secure: bool,
    pub(crate) cookie_domain: Option<String>,
    pub(crate) origins: Option<Vec<String>>,
    pub(crate) csrf: CsrfPolicy,
    pub(crate) auditing: bool,
    pub(crate) audit_hook: Option<Arc<dyn AuditHook>>,
    pub(crate) audit_hook_mode: AuditHookMode,
    pub(crate) audit_node: Option<String>,
    pub(crate) roles: bool,
    pub(crate) groups: Option<bool>,
    pub(crate) modules_override: Option<AuthModules>,
    pub(crate) migration_ledger: Option<String>,
    pub(crate) api_key_prefix: Option<String>,
    pub(crate) api_key_allowed_scopes: Option<Vec<String>>,
    pub(crate) passkey_rp_id: Option<String>,
    pub(crate) passkey_origin: Option<String>,
    pub(crate) policy: Policy,
    pub(crate) session_cache_ttl: Duration,
    pub(crate) on_proof: Option<ProofCallback>,
    pub(crate) trust_proxy: bool,
    pub(crate) trusted_proxy_hops: usize,
    pub(crate) register_laravel_session_guard: bool,
}

impl fmt::Debug for VaelAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaelAuthConfig")
            .field("store", &self.store)
            .field("tenant_slug", &self.tenant_slug)
            .field("tenant_id", &self.tenant_id)
            .field(
                "digest_key",
                &self.digest_key.as_ref().map(|_| "[redacted]"),
            )
            .field("prefix", &self.prefix)
            .field("mount_routes", &self.mount_routes)
            .field("mount_admin_routes", &self.mount_admin_routes)
            .field("admin_roles", &self.admin_roles)
            .field("session_cookie", &self.session_cookie)
            .field("csrf_cookie", &self.csrf_cookie)
            .field("cookie_secure", &self.cookie_secure)
            .field("cookie_domain", &self.cookie_domain)
            .field("origins", &self.origins)
            .field("csrf", &self.csrf)
            .field("auditing", &self.auditing)
            .field("has_audit_hook", &self.audit_hook.is_some())
            .field("audit_hook_mode", &self.audit_hook_mode)
            .field("audit_node", &self.audit_node)
            .field("roles", &self.roles)
            .field("groups", &self.groups)
            .field("modules_override", &self.modules_override)
            .field("migration_ledger", &self.migration_ledger)
            .field("api_key_prefix", &self.api_key_prefix)
            .field("api_key_allowed_scopes", &self.api_key_allowed_scopes)
            .field("passkey_rp_id", &self.passkey_rp_id)
            .field("passkey_origin", &self.passkey_origin)
            .field("session_cache_ttl", &self.session_cache_ttl)
            .field("on_proof", &self.on_proof.is_some())
            .field("trust_proxy", &self.trust_proxy)
            .field("trusted_proxy_hops", &self.trusted_proxy_hops)
            .field(
                "register_laravel_session_guard",
                &self.register_laravel_session_guard,
            )
            .finish_non_exhaustive()
    }
}

impl VaelAuthConfig {
    fn base(store: StoreSource, tenant_slug: impl Into<String>, key: Option<[u8; 32]>) -> Self {
        Self {
            store,
            tenant_slug: tenant_slug.into(),
            tenant_id: None,
            tenant_resolution: TenantResolutionConfig::default(),
            digest_key: key.map(Zeroizing::new),
            key_error: None,
            prefix: "/auth".to_owned(),
            mount_routes: true,
            mount_admin_routes: false,
            admin_roles: vec!["owner".to_owned(), "admin".to_owned()],
            session_cookie: DEFAULT_SESSION_COOKIE.to_owned(),
            csrf_cookie: DEFAULT_CSRF_COOKIE.to_owned(),
            csrf_header: "x-csrf-token".to_owned(),
            cookie_secure: true,
            cookie_domain: None,
            origins: None,
            csrf: CsrfPolicy::DoubleSubmit,
            auditing: false,
            audit_hook: None,
            audit_hook_mode: AuditHookMode::BestEffort,
            audit_node: None,
            roles: false,
            groups: None,
            modules_override: None,
            migration_ledger: None,
            api_key_prefix: None,
            api_key_allowed_scopes: None,
            passkey_rp_id: None,
            passkey_origin: None,
            policy: Policy::default(),
            session_cache_ttl: Duration::from_secs(5),
            on_proof: None,
            trust_proxy: false,
            trusted_proxy_hops: 0,
            register_laravel_session_guard: false,
        }
    }

    /// Configures a file-backed SQLite auth database.
    #[cfg(feature = "sqlite")]
    #[must_use]
    pub fn sqlite(path: impl Into<PathBuf>, tenant_slug: impl Into<String>, key: [u8; 32]) -> Self {
        Self::base(StoreSource::SqlitePath(path.into()), tenant_slug, Some(key))
    }

    /// Configures an isolated single-connection `:memory:` SQLite auth database.
    #[cfg(feature = "sqlite")]
    #[must_use]
    pub fn sqlite_memory(tenant_slug: impl Into<String>, key: [u8; 32]) -> Self {
        Self::base(StoreSource::SqliteMemory, tenant_slug, Some(key))
    }

    /// Reuses a connection pool managed by `vaelx-laravel-dbapi` (`DbapiManager`), supporting
    /// SQLite, PostgreSQL, MySQL, and SQL Server depending on enabled crate features.
    #[must_use]
    pub fn from_dbapi(tenant_slug: impl Into<String>, key: [u8; 32]) -> Self {
        Self::base(
            StoreSource::FromDbapi { connection: None },
            tenant_slug,
            Some(key),
        )
    }

    /// Uses a PostgreSQL pool via `neotales-dbapi-postgres`.
    #[cfg(feature = "postgres")]
    #[must_use]
    pub fn postgres(
        pool: neotales_dbapi_postgres::PostgresPool,
        tenant_slug: impl Into<String>,
        key: [u8; 32],
    ) -> Self {
        Self::base(StoreSource::Postgres(pool), tenant_slug, Some(key))
    }

    /// Uses a `MySQL` pool provider via `neotales-dbapi-mysql`.
    #[cfg(feature = "mysql")]
    #[must_use]
    pub fn mysql(
        pool: Arc<neotales_dbapi_mysql::MySqlPoolProvider>,
        tenant_slug: impl Into<String>,
        key: [u8; 32],
    ) -> Self {
        Self::base(StoreSource::MySql(pool), tenant_slug, Some(key))
    }

    /// Uses a `MSSQL` pool provider via `neotales-dbapi-mssql`.
    #[cfg(feature = "mssql")]
    #[must_use]
    pub fn mssql(
        pool: Arc<neotales_dbapi_mssql::MssqlPoolProvider>,
        tenant_slug: impl Into<String>,
        key: [u8; 32],
    ) -> Self {
        Self::base(StoreSource::Mssql(pool), tenant_slug, Some(key))
    }

    /// Uses a caller-supplied [`AuthStore`] and pre-existing `tenant_id`.
    #[must_use]
    pub fn with_store(store: Arc<dyn AuthStore>, tenant_id: Id, key: [u8; 32]) -> Self {
        let mut cfg = Self::base(StoreSource::Custom(store), "default", Some(key));
        cfg.tenant_id = Some(tenant_id);
        cfg
    }

    /// Reads configuration from Laravel's [`Env`](laravel::config::Env).
    ///
    /// Reads `VAEL_AUTH_KEY` (64 hex chars), `VAEL_AUTH_TENANT_SLUG` (default `"default"`),
    /// `VAEL_AUTH_PREFIX` (default `"/auth"`), `VAEL_AUTH_COOKIE_SECURE` (defaults to `true` unless
    /// `APP_ENV=local` or `APP_ENV=testing`), `VAEL_AUTH_ALLOWED_ORIGINS` (comma-separated),
    /// `VAEL_AUTH_AUDITING`, `VAEL_AUTH_ROLES`, `VAEL_AUTH_GROUPS`, `VAEL_AUTH_MIGRATION_LEDGER`,
    /// `VAEL_AUTH_SQLITE_PATH`, and `VAEL_AUTH_API_KEY_PREFIX`.
    ///
    /// Fails closed during boot if `VAEL_AUTH_KEY` is missing or invalid.
    #[must_use]
    pub fn from_env(env: &laravel::config::Env) -> Self {
        let tenant_slug = env
            .get::<String>("VAEL_AUTH_TENANT_SLUG")
            .unwrap_or_else(|| "default".to_owned());
        let db_path = env.get::<String>("VAEL_AUTH_SQLITE_PATH");
        #[cfg(feature = "sqlite")]
        let source = match db_path.as_deref() {
            Some(":memory:") => StoreSource::SqliteMemory,
            Some(path) => StoreSource::SqlitePath(PathBuf::from(path)),
            None => StoreSource::FromDbapi { connection: None },
        };
        #[cfg(not(feature = "sqlite"))]
        let (source, sqlite_err) = if db_path.is_some() {
            (
                StoreSource::FromDbapi { connection: None },
                Some(
                    "VAEL_AUTH_SQLITE_PATH requires the `sqlite` feature on vaelx-laravel-auth"
                        .to_owned(),
                ),
            )
        } else {
            (StoreSource::FromDbapi { connection: None }, None)
        };

        let mut cfg = Self::base(source, tenant_slug, None);
        #[cfg(not(feature = "sqlite"))]
        if let Some(err) = sqlite_err {
            cfg.key_error = Some(err);
        }
        match env.get::<String>("VAEL_AUTH_KEY") {
            Some(hex) => match parse_hex_key(&hex) {
                Ok(key) => cfg.digest_key = Some(Zeroizing::new(key)),
                Err(reason) => cfg.key_error = Some(reason),
            },
            None if cfg.key_error.is_none() => {
                cfg.key_error = Some(
                    "VAEL_AUTH_KEY is required (expected 64 hexadecimal characters)".to_owned(),
                );
            }
            None => {}
        }

        if let Some(prefix) = env.get::<String>("VAEL_AUTH_PREFIX") {
            cfg.prefix = prefix;
        }
        let default_secure = !matches!(
            env.get::<String>("APP_ENV").as_deref(),
            Some("local" | "testing")
        );
        cfg.cookie_secure = env
            .get::<bool>("VAEL_AUTH_COOKIE_SECURE")
            .unwrap_or(default_secure);
        if let Some(origins) = env.get::<String>("VAEL_AUTH_ALLOWED_ORIGINS") {
            cfg.origins = Some(
                origins
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect(),
            );
        }
        if let Some(auditing) = env.get::<bool>("VAEL_AUTH_AUDITING") {
            cfg.auditing = auditing;
        }
        if let Some(roles) = env.get::<bool>("VAEL_AUTH_ROLES") {
            cfg.roles = roles;
        }
        if let Some(groups) = env.get::<bool>("VAEL_AUTH_GROUPS") {
            cfg.groups = Some(groups);
        }
        if let Some(ledger) = env.get::<String>("VAEL_AUTH_MIGRATION_LEDGER") {
            cfg.migration_ledger = Some(ledger);
        }
        apply_env_network_and_security(&mut cfg, env);
        cfg
    }

    /// Overrides the named [`vaelx_laravel_dbapi::DbapiManager`] connection used when
    /// `StoreSource::FromDbapi` is selected.
    #[must_use]
    pub fn dbapi_connection(mut self, name: impl Into<String>) -> Self {
        self.store = StoreSource::FromDbapi {
            connection: Some(name.into()),
        };
        self
    }

    /// Sets an explicit tenant ID instead of deriving a deterministic ID from `tenant_slug`.
    #[must_use]
    pub const fn tenant_id(mut self, id: Id) -> Self {
        self.tenant_id = Some(id);
        self
    }

    /// Sets the URL prefix where Vael Auth routes are mounted (default `"/auth"`).
    #[must_use]
    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    /// Enables or disables mounting Vael Auth HTTP routes automatically (default `true`).
    #[must_use]
    pub const fn mount_routes(mut self, mount: bool) -> Self {
        self.mount_routes = mount;
        self
    }

    /// Enables or disables mounting Vael Auth tenant admin/RBAC/group/membership routes under
    /// [`Self::prefix`] (default `false`). When enabled, routes are still gated behind an
    /// authenticated session holding one of [`Self::admin_roles`].
    #[must_use]
    pub const fn mount_admin_routes(mut self, mount: bool) -> Self {
        self.mount_admin_routes = mount;
        self
    }

    /// Sets the tenant roles authorized to call Vael Auth admin routes (default `["owner", "admin"]`).
    #[must_use]
    pub fn admin_roles<I, S>(mut self, roles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.admin_roles = roles
            .into_iter()
            .map(Into::into)
            .filter(|r| !r.trim().is_empty())
            .collect();
        self
    }

    /// Sets the session cookie name (default `"neotales.session"`).
    #[must_use]
    pub fn session_cookie(mut self, name: impl Into<String>) -> Self {
        self.session_cookie = name.into();
        self
    }

    /// Sets the double-submit CSRF cookie name (default `"neotales.csrf"`).
    #[must_use]
    pub fn csrf_cookie(mut self, name: impl Into<String>) -> Self {
        self.csrf_cookie = name.into();
        self
    }

    /// Sets whether auth cookies include the `Secure` attribute (default `true`).
    #[must_use]
    pub const fn cookie_secure(mut self, secure: bool) -> Self {
        self.cookie_secure = secure;
        self
    }

    /// Sets an optional `Domain` attribute for auth/CSRF cookies (e.g. `.example.com`
    /// for cross-subdomain SSO across apps protected by Vaelspire).
    #[must_use]
    pub fn cookie_domain(mut self, domain: impl Into<String>) -> Self {
        let trimmed = domain.into().trim().to_owned();
        self.cookie_domain = (!trimmed.is_empty()).then_some(trimmed);
        self
    }

    /// Sets the exact `Origin` values accepted on state-changing requests.
    #[must_use]
    pub fn allowed_origins<I, S>(mut self, origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.origins = Some(origins.into_iter().map(Into::into).collect());
        self
    }

    /// Sets the CSRF mode applied to state-changing endpoints.
    #[must_use]
    pub const fn csrf(mut self, mode: CsrfPolicy) -> Self {
        self.csrf = mode;
        self
    }

    /// Enables or disables transactional auth audit logging (default `false`).
    #[must_use]
    pub const fn auditing(mut self, enabled: bool) -> Self {
        self.auditing = enabled;
        self
    }

    /// Attaches an external [`AuditHook`] invoked on audited auth transitions and denials.
    #[must_use]
    pub fn audit_hook(mut self, hook: Arc<dyn AuditHook>) -> Self {
        self.audit_hook = Some(hook);
        self
    }

    /// Configures strict vs best-effort delivery semantics for [`Self::audit_hook`].
    #[must_use]
    pub const fn audit_hook_mode(mut self, mode: AuditHookMode) -> Self {
        self.audit_hook_mode = mode;
        self
    }

    /// Sets the execution node hostname attached to external [`vaelx_auth_core::AuditHookEvent::node`].
    #[must_use]
    pub fn audit_node(mut self, node: impl Into<String>) -> Self {
        let trimmed = node.into().trim().to_owned();
        if !trimmed.is_empty() {
            self.audit_node = Some(trimmed);
        }
        self
    }

    /// Enables or disables RBAC role, permission, and group write routes (default `false`).
    #[must_use]
    pub const fn roles(mut self, enabled: bool) -> Self {
        self.roles = enabled;
        self
    }

    /// Explicitly enables or disables group endpoints and group-inherited roles.
    ///
    /// When omitted, follows [`Self::roles`].
    #[must_use]
    pub const fn groups(mut self, enabled: bool) -> Self {
        self.groups = Some(enabled);
        self
    }

    /// Overrides the conditional [`AuthModules`] set applied during store migration.
    #[must_use]
    pub const fn modules(mut self, modules: AuthModules) -> Self {
        self.modules_override = Some(modules);
        self
    }

    /// Overrides the `neotales-migration` ledger table name used by this store.
    ///
    /// Defaults to `"neotales_migrations"` for `StoreSource::FromDbapi` and `"auth_schema_history"`
    /// for standalone stores.
    #[must_use]
    pub fn migration_ledger(mut self, ledger: impl Into<String>) -> Self {
        self.migration_ledger = Some(ledger.into());
        self
    }

    /// Resolves the effective conditional [`AuthModules`] enabled for this configuration.
    #[must_use]
    pub const fn resolved_modules(&self) -> AuthModules {
        if let Some(modules) = self.modules_override {
            return modules;
        }
        let groups_enabled = match self.groups {
            Some(explicit) => explicit,
            None => self.roles,
        };
        AuthModules::core_only()
            .with_audit(self.auditing)
            .with_rbac(self.roles)
            .with_groups(groups_enabled)
            .with_api_keys(cfg!(feature = "apikeys") && self.api_key_prefix.is_some())
            .with_mfa(cfg!(feature = "mfa"))
            .with_passkeys(cfg!(feature = "passkey"))
            .with_social(cfg!(feature = "social"))
    }

    /// Resolves the active migration ledger table name for this store configuration.
    #[must_use]
    #[allow(clippy::match_wildcard_for_single_variants)]
    pub fn resolved_ledger(&self) -> &str {
        if let Some(ledger) = &self.migration_ledger {
            return ledger.as_str();
        }
        match &self.store {
            StoreSource::FromDbapi { .. } => DEFAULT_MIGRATION_LEDGER,
            _ => "auth_schema_history",
        }
    }

    /// Enables API key issuance and verification with `prefix` (e.g., `"vael"`).
    #[must_use]
    pub fn api_keys(mut self, prefix: impl Into<String>) -> Self {
        self.api_key_prefix = Some(prefix.into());
        self
    }

    /// Restricts newly minted and rotated API key scopes to an explicit allow-list (wildcards
    /// such as `"*"` are always rejected).
    #[must_use]
    pub fn api_key_allowed_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.api_key_allowed_scopes = Some(
            scopes
                .into_iter()
                .map(Into::into)
                .filter(|s| !s.is_empty() && !s.contains('*'))
                .collect(),
        );
        self
    }

    /// Configures the server-side `WebAuthn` relying party identifier (for example `"example.com"`).
    ///
    /// Passkey HTTP handlers require server-side configuration and never trust client JSON `rp_id`.
    #[must_use]
    pub fn passkey_rp_id(mut self, rp_id: impl Into<String>) -> Self {
        let trimmed = rp_id.into().trim().to_owned();
        self.passkey_rp_id = (!trimmed.is_empty()).then_some(trimmed);
        self
    }

    /// Configures the server-side `WebAuthn` expected origin (for example `"https://app.example.com"`).
    ///
    /// Passkey HTTP handlers never trust client JSON `origin`.
    #[must_use]
    pub fn passkey_origin(mut self, origin: impl Into<String>) -> Self {
        let trimmed = origin.into().trim().to_owned();
        self.passkey_origin = (!trimmed.is_empty()).then_some(trimmed);
        self
    }

    /// Convenience setter configuring both server-side `WebAuthn` `rp_id` and `origin`.
    #[must_use]
    pub fn passkey(self, rp_id: impl Into<String>, origin: impl Into<String>) -> Self {
        self.passkey_rp_id(rp_id).passkey_origin(origin)
    }

    /// Replaces the Vael Auth security [`Policy`].
    #[must_use]
    pub fn policy(mut self, policy: Policy) -> Self {
        self.policy = policy;
        self
    }

    /// Sets the in-memory session validation cache lifetime (default 5 seconds).
    #[must_use]
    pub const fn session_cache_ttl(mut self, ttl: Duration) -> Self {
        self.session_cache_ttl = ttl;
        self
    }

    /// Registers the proof delivery callback; without it, proof-minting endpoints return 404.
    #[must_use]
    pub fn on_proof<F>(mut self, callback: F) -> Self
    where
        F: Fn(&str, TokenKind, &Secret) + Send + Sync + 'static,
    {
        self.on_proof = Some(Arc::new(callback));
        self
    }

    /// Trusts proxy headers (`X-Forwarded-Host` and rightmost `X-Forwarded-For` hop) when `true`.
    ///
    /// Sets `trusted_proxy_hops` to `1` when `trust` is `true` and `0` when `false`.
    #[must_use]
    pub const fn trust_proxy(mut self, trust: bool) -> Self {
        self.trust_proxy = trust;
        if trust {
            if self.trusted_proxy_hops == 0 {
                self.trusted_proxy_hops = 1;
            }
        } else {
            self.trusted_proxy_hops = 0;
        }
        self
    }

    /// Configures the number of trusted reverse proxies in front of this server for right-to-left
    /// `X-Forwarded-For` client IP capture (default `0`, disabling proxy header trust).
    #[must_use]
    pub const fn trusted_proxy_hops(mut self, hops: usize) -> Self {
        self.trusted_proxy_hops = hops;
        self.trust_proxy = hops > 0;
        self
    }

    /// Also registers [`crate::VaelUserProvider`] as Laravel's built-in session guard when
    /// calling [`crate::VaelAuthExt::with_vael_auth`] (default `false`).
    ///
    /// Leave `false` if you already register a custom session guard via `with_auth(...)`, since
    /// Laravel panics if `AuthConfig::session` is registered twice.
    #[must_use]
    pub const fn register_laravel_session_guard(mut self, register: bool) -> Self {
        self.register_laravel_session_guard = register;
        self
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

    /// Returns the configured cookie `Domain` attribute, if any.
    #[must_use]
    pub fn cookie_domain_value(&self) -> Option<&str> {
        self.cookie_domain.as_deref()
    }

    /// Configures a request header carrying an explicit tenant slug (e.g., `x-vael-tenant`).
    #[must_use]
    pub fn tenant_header(mut self, header_name: impl Into<String>) -> Self {
        let normalized = header_name.into().trim().to_ascii_lowercase();
        self.tenant_resolution.header_name = (!normalized.is_empty()).then_some(normalized);
        self
    }

    /// Maps an HTTP `Host` header (or wildcard `*.example.com`) to a tenant slug.
    #[must_use]
    pub fn tenant_host(mut self, host: impl Into<String>, slug: impl Into<String>) -> Self {
        let host = host.into().trim().to_ascii_lowercase();
        let slug = slug.into().trim().to_ascii_lowercase();
        if !host.is_empty() && !slug.is_empty() {
            self.tenant_resolution.host_map.insert(host, slug);
        }
        self
    }

    /// Enables or disables automatic tenant creation when a dynamic tenant slug is first seen.
    #[must_use]
    pub const fn tenant_auto_create(mut self, enable: bool) -> Self {
        self.tenant_resolution.auto_create = enable;
        self
    }

    /// Replaces the dynamic multi-tenant request resolution configuration.
    #[must_use]
    pub fn tenant_resolution(mut self, config: TenantResolutionConfig) -> Self {
        self.tenant_resolution = config;
        self
    }
}

fn parse_hex_key(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(format!(
            "VAEL_AUTH_KEY must be 64 hexadecimal characters, found {}",
            trimmed.len()
        ));
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk)
            .map_err(|_| "VAEL_AUTH_KEY contains invalid UTF-8".to_owned())?;
        out[idx] = u8::from_str_radix(pair, 16)
            .map_err(|_| "VAEL_AUTH_KEY contains non-hexadecimal characters".to_owned())?;
    }
    Ok(out)
}

fn apply_env_network_and_security(cfg: &mut VaelAuthConfig, env: &laravel::config::Env) {
    if let Some(prefix) = env.get::<String>("VAEL_AUTH_API_KEY_PREFIX") {
        cfg.api_key_prefix = Some(prefix);
    }
    if let Some(hdr) = env.get::<String>("VAEL_AUTH_TENANT_HEADER") {
        let trimmed = hdr.trim().to_ascii_lowercase();
        if !trimmed.is_empty() {
            cfg.tenant_resolution.header_name = Some(trimmed);
        }
    }
    if let Some(hosts) = env.get::<String>("VAEL_AUTH_TENANT_HOSTS") {
        for pair in hosts.split(',') {
            if let Some((host, slug)) = pair.split_once('=') {
                let host = host.trim().to_ascii_lowercase();
                let slug = slug.trim().to_ascii_lowercase();
                if !host.is_empty() && !slug.is_empty() {
                    cfg.tenant_resolution.host_map.insert(host, slug);
                }
            }
        }
    }
    if let Some(auto_create) = env.get::<bool>("VAEL_AUTH_TENANT_AUTO_CREATE") {
        cfg.tenant_resolution.auto_create = auto_create;
    }
    if let Some(mount_admin) = env.get::<bool>("VAEL_AUTH_MOUNT_ADMIN_ROUTES") {
        cfg.mount_admin_routes = mount_admin;
    }
    if let Some(scopes) = env.get::<String>("VAEL_AUTH_API_KEY_ALLOWED_SCOPES") {
        cfg.api_key_allowed_scopes = Some(
            scopes
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.contains('*'))
                .map(str::to_owned)
                .collect(),
        );
    }
    if let Some(rp_id) = env.get::<String>("VAEL_AUTH_PASSKEY_RP_ID") {
        let trimmed = rp_id.trim().to_owned();
        if !trimmed.is_empty() {
            cfg.passkey_rp_id = Some(trimmed);
        }
    }
    if let Some(origin) = env.get::<String>("VAEL_AUTH_PASSKEY_ORIGIN") {
        let trimmed = origin.trim().to_owned();
        if !trimmed.is_empty() {
            cfg.passkey_origin = Some(trimmed);
        }
    }
    if let Some(hops) = env.get::<usize>("VAEL_AUTH_TRUSTED_PROXY_HOPS") {
        cfg.trusted_proxy_hops = hops;
        cfg.trust_proxy = hops > 0;
    }
}
