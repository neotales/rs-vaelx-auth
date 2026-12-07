//! Authenticated principal types implementing Laravel's `Authenticatable` and `Authorizable`.

use laravel::auth::Authenticatable;
use laravel::hash::PasswordHash;
use serde::{Deserialize, Serialize};

use crate::Id;

/// How the caller was authenticated for the current request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthMethod {
    /// Authenticated via a Vael Auth `HttpOnly` session cookie.
    Session {
        /// Vael Auth session identifier.
        session_id: Id,
    },
    /// Authenticated via an `Authorization: Bearer <token>` or `X-Api-Key` API key.
    ApiKey {
        /// Vael Auth API key identifier.
        key_id: Id,
    },
    /// Authenticated via Laravel's built-in session guard when [`crate::VaelUserProvider`]
    /// is opted in.
    LaravelSession,
}

/// Authenticated user principal resolved by Vael Auth request guards or user provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaelUser {
    /// Account identifier (`UUIDv7`).
    pub id: Id,
    /// Owning tenant identifier.
    pub tenant_id: Id,
    /// Account email when loaded directly by login/account lookup.
    pub email: Option<String>,
    /// Scopes carried when authenticated by API key.
    pub scopes: Vec<String>,
    /// Mechanism that authenticated this request.
    pub auth_method: AuthMethod,
}

impl VaelUser {
    /// Returns the Vael Auth session ID when authenticated via the session cookie.
    #[must_use]
    pub const fn session_id(&self) -> Option<Id> {
        match self.auth_method {
            AuthMethod::Session { session_id } => Some(session_id),
            AuthMethod::ApiKey { .. } | AuthMethod::LaravelSession => None,
        }
    }

    /// Returns the Vael Auth API key ID when authenticated via API key.
    #[must_use]
    pub const fn api_key_id(&self) -> Option<Id> {
        match self.auth_method {
            AuthMethod::ApiKey { key_id } => Some(key_id),
            AuthMethod::Session { .. } | AuthMethod::LaravelSession => None,
        }
    }

    /// Returns `true` if `scope` is present in [`Self::scopes`] (populated for API keys).
    #[must_use]
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|candidate| candidate == scope)
    }
}

impl Authenticatable for VaelUser {
    type Id = Id;

    fn auth_id(&self) -> Self::Id {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}
