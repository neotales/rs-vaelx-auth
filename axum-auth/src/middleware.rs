//! Tower/Axum authorization layers enforcing Vael Auth roles, permissions, groups, and scopes.

use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use axum::{Json, body::Body, response::IntoResponse as _, response::Response};
use http::{Request, StatusCode};
use serde_json::json;
use tower::{Layer, Service};

use crate::{AxumAuth, AxumAuthMethod};

#[derive(Clone, Debug)]
pub(crate) enum Requirement {
    Role(String),
    Permission(String),
    Group(String),
    Scope(String),
}

/// Tower [`Layer`] enforcing authentication plus a role, permission, group, or scope check.
#[derive(Clone, Debug)]
pub struct RequireAuthLayer {
    auth: AxumAuth,
    requirement: Requirement,
    required_scopes: Vec<String>,
}

impl RequireAuthLayer {
    pub(crate) fn role(auth: AxumAuth, role: impl Into<String>) -> Self {
        Self {
            auth,
            requirement: Requirement::Role(role.into()),
            required_scopes: Vec::new(),
        }
    }

    pub(crate) fn permission(auth: AxumAuth, permission: impl Into<String>) -> Self {
        Self {
            auth,
            requirement: Requirement::Permission(permission.into()),
            required_scopes: Vec::new(),
        }
    }

    pub(crate) fn group(auth: AxumAuth, group: impl Into<String>) -> Self {
        Self {
            auth,
            requirement: Requirement::Group(group.into()),
            required_scopes: Vec::new(),
        }
    }

    pub(crate) fn scope(auth: AxumAuth, scope: impl Into<String>) -> Self {
        Self {
            auth,
            requirement: Requirement::Scope(scope.into()),
            required_scopes: Vec::new(),
        }
    }

    /// Requires API-key credentials to also hold `scope` when satisfying a role, permission, or
    /// group requirement. Without configured required scopes, API-key principals are rejected.
    #[must_use]
    pub fn require_scope(mut self, scope: impl Into<String>) -> Self {
        self.required_scopes.push(scope.into());
        self
    }

    /// Requires API-key credentials to also hold every scope in `scopes` when satisfying a role,
    /// permission, or group requirement.
    #[must_use]
    pub fn require_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.required_scopes
            .extend(scopes.into_iter().map(Into::into));
        self
    }
}

impl<S> Layer<S> for RequireAuthLayer {
    type Service = RequireAuthMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RequireAuthMiddleware {
            inner,
            auth: self.auth.clone(),
            requirement: self.requirement.clone(),
            required_scopes: self.required_scopes.clone(),
        }
    }
}

/// Service wrapper returned by [`RequireAuthLayer`].
#[derive(Clone, Debug)]
pub struct RequireAuthMiddleware<S> {
    inner: S,
    auth: AxumAuth,
    requirement: Requirement,
    required_scopes: Vec<String>,
}

impl<S, ReqBody> Service<Request<ReqBody>> for RequireAuthMiddleware<S>
where
    S: Service<Request<ReqBody>, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let auth = self.auth.clone();
        let req_spec = self.requirement.clone();
        let required_scopes = self.required_scopes.clone();

        Box::pin(async move {
            let Ok(scoped) = auth.resolve_for_headers(req.headers()).await else {
                return Ok((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "tenant resolution failed" })),
                )
                    .into_response());
            };
            let user = match scoped.authenticate_headers(req.headers()).await {
                Ok(Some(u)) => u,
                Ok(None) => {
                    return Ok((
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "error": "unauthorized" })),
                    )
                        .into_response());
                }
                Err(_) => {
                    return Ok((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({ "error": "authentication store error" })),
                    )
                        .into_response());
                }
            };

            let api_key_scopes_ok = match user.method {
                AxumAuthMethod::Session { .. } => true,
                AxumAuthMethod::ApiKey { .. } => {
                    !required_scopes.is_empty()
                        && required_scopes.iter().all(|scope| user.has_scope(scope))
                }
            };

            let allowed = match &req_spec {
                Requirement::Role(role) => {
                    if api_key_scopes_ok {
                        match scoped.has_role(user.id, role).await {
                            Ok(ok) => ok,
                            Err(_) => {
                                return Ok((
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    Json(json!({ "error": "authorization store error" })),
                                )
                                    .into_response());
                            }
                        }
                    } else {
                        false
                    }
                }
                Requirement::Permission(perm) => {
                    if api_key_scopes_ok {
                        match scoped.has_permission(user.id, perm).await {
                            Ok(ok) => ok,
                            Err(_) => {
                                return Ok((
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    Json(json!({ "error": "authorization store error" })),
                                )
                                    .into_response());
                            }
                        }
                    } else {
                        false
                    }
                }
                Requirement::Group(group) => {
                    if api_key_scopes_ok {
                        match scoped.in_group(user.id, group).await {
                            Ok(ok) => ok,
                            Err(_) => {
                                return Ok((
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    Json(json!({ "error": "authorization store error" })),
                                )
                                    .into_response());
                            }
                        }
                    } else {
                        false
                    }
                }
                Requirement::Scope(scope) => {
                    matches!(user.method, AxumAuthMethod::ApiKey { .. }) && user.has_scope(scope)
                }
            };

            if !allowed {
                return Ok(
                    (StatusCode::FORBIDDEN, Json(json!({ "error": "forbidden" }))).into_response(),
                );
            }

            inner.call(req).await
        })
    }
}

/// Ensures [`Body`] type stays referenced cleanly when composing layers.
#[allow(dead_code)]
fn _assert_body_send(_: Body) {}
