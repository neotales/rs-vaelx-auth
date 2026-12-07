//! Laravel route middleware enforcing Vael Auth roles, permissions, groups, and API key scopes.

use laravel::auth::RequestGuard as _;
use laravel::container::{Inject, resolve};
use laravel::http::{Middleware, Next, Request, Response};

use crate::guards::VaelGuard;
use crate::service::VaelAuth;
use crate::user::{AuthMethod, VaelUser};

async fn resolve_user_and_auth(request: &Request) -> laravel::Result<(VaelUser, Inject<VaelAuth>)> {
    let auth = resolve::<VaelAuth>().await?;
    if let Some(user) = VaelGuard::new(auth.clone()).user(request).await? {
        return Ok((user, auth));
    }
    if request.authenticated().await.unwrap_or(false)
        && let Some(user) = request.user::<VaelUser>().await?
    {
        return Ok((user, auth));
    }
    Err(laravel::abort_with(401, "Unauthenticated."))
}

/// Laravel middleware requiring the authenticated user to hold at least one listed role
/// (directly on their membership or inherited via group membership).
#[derive(Debug, Clone)]
pub struct RequireRole {
    roles: Vec<String>,
}

impl RequireRole {
    /// Requires the caller to hold `role`.
    #[must_use]
    pub fn new(role: impl Into<String>) -> Self {
        Self {
            roles: vec![role.into()],
        }
    }

    /// Requires the caller to hold any role listed in `roles`.
    #[must_use]
    pub fn any<I, S>(roles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            roles: roles.into_iter().map(Into::into).collect(),
        }
    }
}

impl Middleware for RequireRole {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let (user, auth) = resolve_user_and_auth(&request).await?;
        for role in &self.roles {
            let allowed = auth
                .has_role(user.id, role)
                .await
                .map_err(|_| laravel::Error::msg("role authorization lookup failed"))?;
            if allowed {
                return Ok(next.run(request).await);
            }
        }
        Err(laravel::abort_with(403, "Forbidden."))
    }
}

/// Laravel middleware requiring permissions granted to the caller's effective roles
/// (direct or group-inherited).
#[derive(Debug, Clone)]
pub struct RequirePermission {
    permissions: Vec<String>,
    require_all: bool,
}

impl RequirePermission {
    /// Requires the caller to hold `permission`.
    #[must_use]
    pub fn new(permission: impl Into<String>) -> Self {
        Self {
            permissions: vec![permission.into()],
            require_all: true,
        }
    }

    /// Requires the caller to hold at least one permission in `permissions`.
    #[must_use]
    pub fn any<I, S>(permissions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            permissions: permissions.into_iter().map(Into::into).collect(),
            require_all: false,
        }
    }

    /// Requires the caller to hold every permission listed in `permissions`.
    #[must_use]
    pub fn all<I, S>(permissions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            permissions: permissions.into_iter().map(Into::into).collect(),
            require_all: true,
        }
    }
}

impl Middleware for RequirePermission {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let (user, auth) = resolve_user_and_auth(&request).await?;
        if self.require_all {
            for perm in &self.permissions {
                let allowed = auth
                    .has_permission(user.id, perm)
                    .await
                    .map_err(|_| laravel::Error::msg("permission authorization lookup failed"))?;
                if !allowed {
                    return Err(laravel::abort_with(403, "Forbidden."));
                }
            }
            return Ok(next.run(request).await);
        }

        for perm in &self.permissions {
            let allowed = auth
                .has_permission(user.id, perm)
                .await
                .map_err(|_| laravel::Error::msg("permission authorization lookup failed"))?;
            if allowed {
                return Ok(next.run(request).await);
            }
        }
        Err(laravel::abort_with(403, "Forbidden."))
    }
}

/// Laravel middleware requiring the authenticated user's active membership to belong to
/// at least one named Vael Auth group.
#[derive(Debug, Clone)]
pub struct RequireGroup {
    groups: Vec<String>,
}

impl RequireGroup {
    /// Requires membership in `group`.
    #[must_use]
    pub fn new(group: impl Into<String>) -> Self {
        Self {
            groups: vec![group.into()],
        }
    }

    /// Requires membership in any group listed in `groups`.
    #[must_use]
    pub fn any<I, S>(groups: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            groups: groups.into_iter().map(Into::into).collect(),
        }
    }
}

impl Middleware for RequireGroup {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let (user, auth) = resolve_user_and_auth(&request).await?;
        for group in &self.groups {
            let member = auth
                .in_group(user.id, group)
                .await
                .map_err(|_| laravel::Error::msg("group authorization lookup failed"))?;
            if member {
                return Ok(next.run(request).await);
            }
        }
        Err(laravel::abort_with(403, "Forbidden."))
    }
}

/// Laravel middleware enforcing API key scopes on authenticated requests.
///
/// By default (`allow_sessions = false`), requires API-key authentication holding every required
/// scope. Call [`Self::allow_sessions`] with `true` to also permit interactive cookie sessions.
#[derive(Debug, Clone)]
pub struct RequireScope {
    scopes: Vec<String>,
    allow_sessions: bool,
}

impl RequireScope {
    /// Requires API-key authentication carrying `scope`.
    #[must_use]
    pub fn new(scope: impl Into<String>) -> Self {
        Self {
            scopes: vec![scope.into()],
            allow_sessions: false,
        }
    }

    /// Requires API-key authentication carrying every scope in `scopes`.
    #[must_use]
    pub fn all<I, S>(scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            scopes: scopes.into_iter().map(Into::into).collect(),
            allow_sessions: false,
        }
    }

    /// Controls whether interactive cookie sessions bypass API key scope checks (default `false`).
    #[must_use]
    pub const fn allow_sessions(mut self, allow: bool) -> Self {
        self.allow_sessions = allow;
        self
    }
}

impl Middleware for RequireScope {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let (user, _) = resolve_user_and_auth(&request).await?;
        match user.auth_method {
            AuthMethod::Session { .. } | AuthMethod::LaravelSession => {
                if self.allow_sessions {
                    return Ok(next.run(request).await);
                }
                Err(laravel::abort_with(403, "API key scope required."))
            }
            AuthMethod::ApiKey { .. } => {
                if self.scopes.iter().all(|scope| user.has_scope(scope)) {
                    Ok(next.run(request).await)
                } else {
                    Err(laravel::abort_with(403, "Forbidden."))
                }
            }
        }
    }
}
