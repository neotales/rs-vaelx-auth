#![forbid(unsafe_code)]
//! Framework-agnostic Axum integration for Vael Auth.
//!
//! Provides [`AxumAuth`], [`AuthenticatedUser`] / [`OptionalAuthUser`] Axum extractors, Tower
//! role/permission/group/scope layers via [`RequireAuthLayer`], and the relocatable
//! [`axum_auth_router`], with zero dependency on `laravel-rust`.

mod middleware;
mod routes;
mod store;

use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    sync::Arc,
};

use axum::{
    Json,
    extract::{FromRef, FromRequestParts},
    http::{HeaderMap, StatusCode, header, request::Parts},
    response::{IntoResponse as _, Response},
};
use serde_json::json;
use tokio::sync::RwLock;
#[cfg(feature = "apikeys")]
use vaelx_auth::ApiKeys;
#[cfg(feature = "session")]
use vaelx_auth::SessionCache;
use vaelx_auth::{Auth, Policy};
#[cfg(feature = "password")]
use vaelx_auth::{hash_password, verify_password};
use vaelx_auth_core::{ApiKeySummary, AuthError, AuthStore, EffectiveAccess, Id, Timestamp};
pub use vaelx_auth_core::{
    AuditHook, AuditHookEvent, AuditHookMode, AuditTraceContext, NoopAuditHook,
};
use zeroize::Zeroizing;

pub use middleware::{RequireAuthLayer, RequireAuthMiddleware};
pub use routes::axum_auth_router;
pub use store::SharedAuthStore;

const DEFAULT_SESSION_COOKIE: &str = "neotales.session";
const TENANT_NAMESPACE: Id = Id::from_bytes([
    0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
]);

/// Rules for resolving the active tenant per incoming HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantResolutionConfig {
    /// Optional header carrying a tenant slug (e.g., `x-vael-tenant`).
    pub header_name: Option<String>,
    /// Mapping from lowercase HTTP `Host` to tenant slug.
    pub host_map: BTreeMap<String, String>,
    /// Auto-create tenant row in storage when a resolved slug is seen for the first time.
    pub auto_create: bool,
}

impl Default for TenantResolutionConfig {
    fn default() -> Self {
        Self {
            header_name: None,
            host_map: BTreeMap::new(),
            auto_create: true,
        }
    }
}

/// Clonable Vael Auth handle for Axum extractors, middleware layers, and routers.
#[derive(Clone)]
pub struct AxumAuth {
    store: SharedAuthStore,
    tenant_id: Id,
    digest_key: Arc<Zeroizing<[u8; 32]>>,
    policy: Policy,
    #[cfg(feature = "session")]
    session_cache: Arc<SessionCache>,
    session_cookie: String,
    pub(crate) cookie_secure: bool,
    auditing: bool,
    audit_hook: Option<Arc<dyn AuditHook>>,
    audit_hook_mode: AuditHookMode,
    audit_node: Option<String>,
    api_key_prefix: Option<String>,
    tenant_resolution: TenantResolutionConfig,
    ensured_tenants: Arc<RwLock<HashSet<Id>>>,
    trust_proxy: bool,
}

impl fmt::Debug for AxumAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AxumAuth")
            .field("tenant_id", &self.tenant_id)
            .field("session_cookie", &self.session_cookie)
            .field("auditing", &self.auditing)
            .field("has_audit_hook", &self.audit_hook.is_some())
            .field("audit_hook_mode", &self.audit_hook_mode)
            .field("audit_node", &self.audit_node)
            .field("api_key_prefix", &self.api_key_prefix)
            .finish_non_exhaustive()
    }
}

impl AxumAuth {
    /// Creates a new [`AxumAuth`] handle wrapping `store` for `tenant_id`.
    #[must_use]
    pub fn new(store: Arc<dyn AuthStore>, tenant_id: Id, digest_key: [u8; 32]) -> Self {
        let mut ensured = HashSet::new();
        ensured.insert(tenant_id);
        let policy = Policy::default();
        Self {
            store: SharedAuthStore(store),
            tenant_id,
            digest_key: Arc::new(Zeroizing::new(digest_key)),
            policy,
            #[cfg(feature = "session")]
            session_cache: Arc::new(SessionCache::new(std::time::Duration::from_secs(5))),
            session_cookie: DEFAULT_SESSION_COOKIE.to_owned(),
            cookie_secure: true,
            auditing: false,
            audit_hook: None,
            audit_hook_mode: AuditHookMode::BestEffort,
            audit_node: None,
            api_key_prefix: None,
            tenant_resolution: TenantResolutionConfig::default(),
            ensured_tenants: Arc::new(RwLock::new(ensured)),
            trust_proxy: false,
        }
    }

    /// Computes the deterministic tenant `UUIDv5` ID derived from `slug`.
    #[must_use]
    pub fn tenant_id_for_slug(slug: &str) -> Id {
        Id::new_v5(&TENANT_NAMESPACE, slug.as_bytes())
    }

    /// Overrides the session and lockout [`Policy`].
    #[must_use]
    pub const fn policy(mut self, policy: Policy) -> Self {
        self.policy = policy;
        self
    }

    /// Overrides the session cookie name (default `neotales.session`).
    #[must_use]
    pub fn session_cookie(mut self, name: impl Into<String>) -> Self {
        self.session_cookie = name.into();
        self
    }

    /// Controls whether `Set-Cookie` includes the `Secure` attribute.
    #[must_use]
    pub const fn cookie_secure(mut self, secure: bool) -> Self {
        self.cookie_secure = secure;
        self
    }

    /// Enables or disables writing audit rows on identity mutations.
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

    /// Sets the execution node hostname attached to [`AuditHookEvent::node`].
    #[must_use]
    pub fn audit_node(mut self, node: impl Into<String>) -> Self {
        let trimmed = node.into().trim().to_owned();
        if !trimmed.is_empty() {
            self.audit_node = Some(trimmed);
        }
        self
    }

    /// Enables API keys using `prefix` (e.g., `"nak"`).
    #[must_use]
    pub fn api_keys(mut self, prefix: impl Into<String>) -> Self {
        self.api_key_prefix = Some(prefix.into());
        self
    }

    /// Enables proxy header trust (`X-Forwarded-Host`) for tenant host resolution.
    #[must_use]
    pub const fn trust_proxy(mut self, trust: bool) -> Self {
        self.trust_proxy = trust;
        self
    }

    /// Configures dynamic per-request tenant resolution.
    #[must_use]
    pub fn tenant_resolution(mut self, config: TenantResolutionConfig) -> Self {
        self.tenant_resolution = config;
        self
    }

    /// Returns a lightweight clone scoped to `tenant_id`.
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

    /// Returns the shared [`SharedAuthStore`] adapter.
    #[must_use]
    pub const fn store(&self) -> &SharedAuthStore {
        &self.store
    }

    /// Returns the active tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> Id {
        self.tenant_id
    }

    /// Returns the configured session cookie name.
    #[must_use]
    pub fn session_cookie_name(&self) -> &str {
        &self.session_cookie
    }

    /// Returns the configured [`Auth`] workflow handle.
    #[must_use]
    pub fn engine(&self) -> Auth<'_, SharedAuthStore> {
        let mut engine = Auth::new(&self.store, **self.digest_key, self.policy)
            .auditing(self.auditing)
            .audit_hook_mode(self.audit_hook_mode);
        #[cfg(feature = "session")]
        {
            engine = engine.session_cache(Arc::clone(&self.session_cache));
        }
        if let Some(ref hook) = self.audit_hook {
            engine = engine.audit_hook(Arc::clone(hook));
        }
        if let Some(ref node) = self.audit_node {
            engine = engine.audit_node(node);
        }
        engine
    }

    /// Returns an `ApiKeys` verifier/issuer when API keys are configured.
    #[cfg(feature = "apikeys")]
    #[must_use]
    pub fn api_keys_client(&self) -> Option<ApiKeys<'_, SharedAuthStore>> {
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
                configured
            })
    }

    /// Ensures the tenant row for `slug` exists in storage.
    ///
    /// # Errors
    /// Returns [`AuthError::Invalid`] if `slug` is invalid or any non-conflict store error.
    pub async fn ensure_tenant(&self, slug: &str) -> Result<Id, AuthError> {
        let normalized = normalize_slug(slug).ok_or(AuthError::Invalid)?;
        let tid = Self::tenant_id_for_slug(&normalized);
        if self.ensured_tenants.read().await.contains(&tid) {
            return Ok(tid);
        }
        match self
            .store
            .create_tenant(tid, &normalized, Timestamp::now_utc())
            .await
        {
            Ok(()) | Err(AuthError::Conflict) => {
                self.ensured_tenants.write().await.insert(tid);
                Ok(tid)
            }
            Err(err) => Err(err),
        }
    }

    /// Resolves a tenant-scoped [`AxumAuth`] from incoming HTTP request headers.
    ///
    /// # Errors
    /// Returns [`AuthError`] if auto-creating a resolved tenant fails.
    pub async fn resolve_for_headers(&self, headers: &HeaderMap) -> Result<Self, AuthError> {
        let Some(slug) = self.resolve_slug_for_headers(headers) else {
            return Ok(self.clone());
        };
        let tid = if self.tenant_resolution.auto_create {
            self.ensure_tenant(&slug).await?
        } else {
            Self::tenant_id_for_slug(&slug)
        };
        Ok(self.for_tenant(tid))
    }

    fn resolve_slug_for_headers(&self, headers: &HeaderMap) -> Option<String> {
        if let Some(ref hdr) = self.tenant_resolution.header_name
            && let Some(raw) = headers.get(hdr.as_str()).and_then(|v| v.to_str().ok())
            && let Some(slug) = normalize_slug(raw)
        {
            return Some(slug);
        }
        if self.tenant_resolution.host_map.is_empty() {
            return None;
        }
        let raw_host = if self.trust_proxy {
            headers
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next())
                .or_else(|| headers.get(header::HOST).and_then(|v| v.to_str().ok()))
        } else {
            headers.get(header::HOST).and_then(|v| v.to_str().ok())
        }?;
        let host = raw_host
            .trim()
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        self.tenant_resolution
            .host_map
            .get(&host)
            .and_then(|slug| normalize_slug(slug))
    }

    /// Authenticates a session cookie value within the active tenant.
    ///
    /// # Errors
    /// Returns [`AuthError`] on unexpected store failures.
    #[cfg(feature = "session")]
    pub async fn authenticate_session_cookie(
        &self,
        raw_cookie: &str,
    ) -> Result<Option<AuthenticatedUser>, AuthError> {
        if raw_cookie.is_empty() {
            return Ok(None);
        }
        match self
            .engine()
            .resolve_session(raw_cookie, Timestamp::now_utc())
            .await
        {
            Ok(sess) if sess.tenant_id == self.tenant_id => Ok(Some(AuthenticatedUser {
                id: sess.user_id,
                tenant_id: sess.tenant_id,
                scopes: Vec::new(),
                method: AxumAuthMethod::Session {
                    session_id: sess.id,
                },
            })),
            Ok(_) | Err(AuthError::Unauthorized | AuthError::NotFound) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Authenticates an API key within the active tenant.
    ///
    /// # Errors
    /// Returns [`AuthError`] on unexpected store failures.
    #[cfg(feature = "apikeys")]
    pub async fn authenticate_api_key(
        &self,
        raw_key: &str,
    ) -> Result<Option<AuthenticatedUser>, AuthError> {
        let Some(keys) = self.api_keys_client() else {
            return Ok(None);
        };
        if raw_key.is_empty() {
            return Ok(None);
        }
        match keys.lookup(raw_key, Timestamp::now_utc()).await {
            Ok(key) if key.tenant_id == self.tenant_id => Ok(Some(AuthenticatedUser {
                id: key.user_id,
                tenant_id: key.tenant_id,
                scopes: key.scopes,
                method: AxumAuthMethod::ApiKey { key_id: key.id },
            })),
            Ok(_) | Err(AuthError::Unauthorized | AuthError::NotFound | AuthError::Invalid) => {
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    /// Authenticates incoming request headers (session cookie first, then API key).
    ///
    /// # Errors
    /// Returns [`AuthError`] on unexpected store failures.
    pub async fn authenticate_headers(
        &self,
        headers: &HeaderMap,
    ) -> Result<Option<AuthenticatedUser>, AuthError> {
        #[cfg(feature = "session")]
        if let Some(cookie) = extract_cookie(headers, &self.session_cookie)
            && let Some(user) = self.authenticate_session_cookie(cookie).await?
        {
            return Ok(Some(user));
        }
        #[cfg(feature = "apikeys")]
        if let Some(raw_key) = extract_api_key(headers)
            && let Some(user) = self.authenticate_api_key(raw_key).await?
        {
            return Ok(Some(user));
        }
        let _ = headers;
        Ok(None)
    }

    /// Checks whether `user_id` holds `role` in the active tenant.
    ///
    /// # Errors
    /// Returns [`AuthError`] if the store lookup fails.
    pub async fn has_role(&self, user_id: Id, role: &str) -> Result<bool, AuthError> {
        self.store.has_role(self.tenant_id, user_id, role).await
    }

    /// Checks whether `user_id` holds `permission` in the active tenant.
    ///
    /// # Errors
    /// Returns [`AuthError`] if the store lookup fails.
    pub async fn has_permission(&self, user_id: Id, permission: &str) -> Result<bool, AuthError> {
        self.store
            .has_permission(self.tenant_id, user_id, permission)
            .await
    }

    /// Checks whether `user_id` belongs to `group` in the active tenant.
    ///
    /// # Errors
    /// Returns [`AuthError`] if the store lookup fails.
    pub async fn in_group(&self, user_id: Id, group: &str) -> Result<bool, AuthError> {
        self.store.in_group(self.tenant_id, user_id, group).await
    }

    /// Resolves effective groups, roles, and permissions for `user_id`.
    ///
    /// # Errors
    /// Returns [`AuthError`] if the store lookup fails.
    pub async fn effective_access(&self, user_id: Id) -> Result<EffectiveAccess, AuthError> {
        self.store.effective_access(self.tenant_id, user_id).await
    }

    /// Lists non-secret API key metadata owned by `user_id` in the active tenant.
    ///
    /// # Errors
    /// Returns [`AuthError`] if the store lookup fails.
    pub async fn list_api_keys(&self, user_id: Id) -> Result<Vec<ApiKeySummary>, AuthError> {
        self.store.list_user_api_keys(self.tenant_id, user_id).await
    }

    /// Hashes `password` using Argon2id on Tokio's blocking pool.
    ///
    /// # Errors
    /// Returns [`AuthError::Invalid`] if the password fails validation.
    #[cfg(feature = "password")]
    pub async fn hash_password(&self, password: Zeroizing<String>) -> Result<String, AuthError> {
        tokio::task::spawn_blocking(move || hash_password(password.as_bytes()))
            .await
            .map_err(|_| AuthError::Store)?
    }

    /// Verifies `password` against an Argon2id/bcrypt `hash` on Tokio's blocking pool.
    ///
    /// # Errors
    /// Returns [`AuthError::Store`] if the blocking worker fails.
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

    /// Returns a Tower layer requiring the authenticated caller to hold `role`.
    #[must_use]
    pub fn require_role(&self, role: impl Into<String>) -> RequireAuthLayer {
        RequireAuthLayer::role(self.clone(), role)
    }

    /// Returns a Tower layer requiring the authenticated caller to hold `permission`.
    #[must_use]
    pub fn require_permission(&self, permission: impl Into<String>) -> RequireAuthLayer {
        RequireAuthLayer::permission(self.clone(), permission)
    }

    /// Returns a Tower layer requiring the authenticated caller to belong to `group`.
    #[must_use]
    pub fn require_group(&self, group: impl Into<String>) -> RequireAuthLayer {
        RequireAuthLayer::group(self.clone(), group)
    }

    /// Returns a Tower layer requiring the presented credential (or wildcard `*`) to hold `scope`.
    #[must_use]
    pub fn require_scope(&self, scope: impl Into<String>) -> RequireAuthLayer {
        RequireAuthLayer::scope(self.clone(), scope)
    }
}

/// Credential mechanism that authenticated an [`AuthenticatedUser`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AxumAuthMethod {
    /// Cookie session authentication.
    Session {
        /// Session record identifier.
        session_id: Id,
    },
    /// API key authentication (`X-Api-Key` or `Authorization: Bearer`).
    ApiKey {
        /// API key record identifier.
        key_id: Id,
    },
}

/// Verified Vael Auth caller extracted from an Axum request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedUser {
    /// Authenticated user `UUIDv7` identifier.
    pub id: Id,
    /// Owning tenant identifier.
    pub tenant_id: Id,
    /// Granted API key scopes (empty for session authentication).
    pub scopes: Vec<String>,
    /// Credential mechanism used.
    pub method: AxumAuthMethod,
}

impl AuthenticatedUser {
    /// Returns `true` when the credential includes `scope` or wildcard `*`.
    #[must_use]
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope || s == "*")
    }
}

/// Optional Axum extractor yielding `None` when a request carries no valid credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionalAuthUser(pub Option<AuthenticatedUser>);

impl<S> FromRequestParts<S> for AuthenticatedUser
where
    S: Send + Sync,
    AxumAuth: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth = AxumAuth::from_ref(state);
        let scoped = auth
            .resolve_for_headers(&parts.headers)
            .await
            .map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "tenant resolution failed" })),
                )
                    .into_response()
            })?;
        match scoped.authenticate_headers(&parts.headers).await {
            Ok(Some(user)) => Ok(user),
            Ok(None) => Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "unauthorized" })),
            )
                .into_response()),
            Err(_) => Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "authentication store error" })),
            )
                .into_response()),
        }
    }
}

impl<S> FromRequestParts<S> for OptionalAuthUser
where
    S: Send + Sync,
    AxumAuth: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth = AxumAuth::from_ref(state);
        let Ok(scoped) = auth.resolve_for_headers(&parts.headers).await else {
            return Ok(Self(None));
        };
        Ok(Self(
            scoped
                .authenticate_headers(&parts.headers)
                .await
                .unwrap_or(None),
        ))
    }
}

#[cfg(feature = "session")]
pub(crate) fn extract_cookie<'a>(headers: &'a HeaderMap, cookie_name: &str) -> Option<&'a str> {
    for raw in headers.get_all(header::COOKIE) {
        let Ok(text) = raw.to_str() else {
            continue;
        };
        for pair in text.split(';') {
            let trimmed = pair.trim();
            if let Some((name, val)) = trimmed.split_once('=')
                && name.trim() == cookie_name
                && !val.is_empty()
            {
                return Some(val.trim());
            }
        }
    }
    None
}

#[cfg(feature = "apikeys")]
fn extract_api_key(headers: &HeaderMap) -> Option<&str> {
    if let Some(raw) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    auth.strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn normalize_slug(raw: &str) -> Option<String> {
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
