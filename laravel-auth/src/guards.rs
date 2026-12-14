//! Laravel `RequestGuard` and `UserProvider` implementations backed by [`VaelAuth`].

use laravel::auth::{RequestGuard, UserProvider};
use laravel::container::Inject;
use laravel::http::Request;
use vaelx_auth_core::{AuthError, AuthStore, Id};

use crate::service::VaelAuth;
use crate::user::{AuthMethod, VaelUser};

fn map_auth_error(err: AuthError) -> laravel::Error {
    match err {
        AuthError::Unauthorized => laravel::abort_with(401, "Unauthenticated."),
        AuthError::Invalid => laravel::abort_with(400, "Invalid authentication request."),
        AuthError::NotFound => laravel::abort_with(404, "Authentication record not found."),
        AuthError::Conflict => laravel::abort_with(409, "Authentication conflict."),
        AuthError::Store => laravel::Error::msg("authentication store error"),
        AuthError::AuditDelivery => laravel::Error::msg("authentication audit delivery failed"),
        AuthError::Unsupported => laravel::Error::msg("unsupported authentication operation"),
    }
}

pub(crate) fn extract_api_key(request: &Request) -> Option<&str> {
    request
        .header("x-api-key")
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .or_else(|| {
            request
                .bearer_token()
                .map(str::trim)
                .filter(|val| !val.is_empty())
        })
}

/// Laravel [`RequestGuard`] authenticating requests via Vael Auth API keys or session cookies.
///
/// Checks explicit `X-Api-Key` or `Authorization: Bearer <key>` headers first (when `apikeys`
/// is enabled, never falling back to a session cookie if an invalid API key is presented), and
/// otherwise checks the configured Vael Auth session cookie (when `session` is enabled).
#[derive(Debug, Clone)]
pub struct VaelGuard {
    auth: Inject<VaelAuth>,
}

impl VaelGuard {
    /// Creates a guard backed by `auth`.
    #[must_use]
    pub const fn new(auth: Inject<VaelAuth>) -> Self {
        Self { auth }
    }
}

impl RequestGuard for VaelGuard {
    type User = VaelUser;

    async fn user(&self, request: &Request) -> laravel::Result<Option<Self::User>> {
        let auth = self
            .auth
            .resolve_for_headers(request.headers())
            .await
            .map_err(map_auth_error)?;
        let _ = &auth;

        if let Some(token) = extract_api_key(request) {
            #[cfg(feature = "apikeys")]
            {
                return auth
                    .authenticate_api_key(token)
                    .await
                    .map_err(map_auth_error);
            }
            #[cfg(not(feature = "apikeys"))]
            {
                let _ = token;
                return Ok(None);
            }
        }

        #[cfg(feature = "session")]
        if let Some(cookie) = request.cookie(&auth.session_cookie)
            && !cookie.is_empty()
        {
            return auth
                .authenticate_session_cookie(&cookie)
                .await
                .map_err(map_auth_error);
        }

        Ok(None)
    }
}

/// Laravel [`RequestGuard`] accepting only Vael Auth session cookies.
#[derive(Debug, Clone)]
pub struct VaelSessionGuard {
    auth: Inject<VaelAuth>,
}

impl VaelSessionGuard {
    /// Creates a session-only guard backed by `auth`.
    #[must_use]
    pub const fn new(auth: Inject<VaelAuth>) -> Self {
        Self { auth }
    }
}

impl RequestGuard for VaelSessionGuard {
    type User = VaelUser;

    async fn user(&self, request: &Request) -> laravel::Result<Option<Self::User>> {
        let auth = self
            .auth
            .resolve_for_headers(request.headers())
            .await
            .map_err(map_auth_error)?;
        let _ = &auth;

        #[cfg(feature = "session")]
        if let Some(cookie) = request.cookie(&auth.session_cookie)
            && !cookie.is_empty()
        {
            return auth
                .authenticate_session_cookie(&cookie)
                .await
                .map_err(map_auth_error);
        }
        Ok(None)
    }
}

/// Laravel [`RequestGuard`] accepting only Vael Auth API keys (`X-Api-Key` or `Authorization: Bearer`).
#[derive(Debug, Clone)]
pub struct VaelApiKeyGuard {
    auth: Inject<VaelAuth>,
}

impl VaelApiKeyGuard {
    /// Creates an API-key-only guard backed by `auth`.
    #[must_use]
    pub const fn new(auth: Inject<VaelAuth>) -> Self {
        Self { auth }
    }
}

impl RequestGuard for VaelApiKeyGuard {
    type User = VaelUser;

    async fn user(&self, request: &Request) -> laravel::Result<Option<Self::User>> {
        let auth = self
            .auth
            .resolve_for_headers(request.headers())
            .await
            .map_err(map_auth_error)?;
        let _ = &auth;

        #[cfg(feature = "apikeys")]
        if let Some(token) = extract_api_key(request) {
            return auth
                .authenticate_api_key(token)
                .await
                .map_err(map_auth_error);
        }
        Ok(None)
    }
}

/// Optional [`UserProvider`] adapter exposing Vael Auth users to Laravel's built-in session guard.
///
/// Enable via [`crate::VaelAuthConfig::register_laravel_session_guard`] only when you do not
/// configure another session guard on [`laravel::auth::AuthConfig`].
#[derive(Debug, Clone)]
pub struct VaelUserProvider {
    auth: Inject<VaelAuth>,
}

impl VaelUserProvider {
    /// Creates a provider backed by `auth`.
    #[must_use]
    pub const fn new(auth: Inject<VaelAuth>) -> Self {
        Self { auth }
    }
}

impl UserProvider for VaelUserProvider {
    type User = VaelUser;

    async fn find(&self, id: &Id) -> laravel::Result<Option<Self::User>> {
        match self.auth.store().user_tenant(*id).await {
            Ok(tenant_id) if tenant_id == self.auth.tenant_id() => Ok(Some(VaelUser {
                id: *id,
                tenant_id,
                email: None,
                scopes: Vec::new(),
                auth_method: AuthMethod::LaravelSession,
            })),
            Ok(_) | Err(AuthError::NotFound) => Ok(None),
            Err(err) => Err(map_auth_error(err)),
        }
    }

    async fn find_for_login(&self, login: &str) -> laravel::Result<Option<Self::User>> {
        match self
            .auth
            .store()
            .find_user(self.auth.tenant_id(), login)
            .await
        {
            Ok(user) => Ok(Some(VaelUser {
                id: user.id,
                tenant_id: user.tenant_id,
                email: Some(user.email),
                scopes: Vec::new(),
                auth_method: AuthMethod::LaravelSession,
            })),
            Err(AuthError::NotFound | AuthError::Unauthorized) => Ok(None),
            Err(err) => Err(map_auth_error(err)),
        }
    }

    fn update_password(
        &self,
        _user: &Self::User,
        _password: &laravel::hash::PasswordHash,
    ) -> impl std::future::Future<Output = laravel::Result<()>> + Send {
        std::future::ready(Err(laravel::Error::msg(
            "VaelUserProvider delegates password updates to VaelAuth endpoints",
        )))
    }

    fn update_remember_token(
        &self,
        _user: &Self::User,
        _token: &str,
    ) -> impl std::future::Future<Output = laravel::Result<()>> + Send {
        std::future::ready(Err(laravel::Error::msg(
            "VaelUserProvider uses Vael Auth sessions instead of Laravel remember tokens",
        )))
    }
}
