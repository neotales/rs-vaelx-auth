//! Relocatable Axum HTTP router for core Vael Auth session and API key endpoints.

#[cfg(feature = "password")]
use std::fmt;

#[cfg(all(feature = "apikeys", feature = "session"))]
use axum::extract::Path;
#[cfg(any(feature = "password", feature = "session"))]
use axum::extract::State;
#[cfg(feature = "session")]
use axum::http::HeaderValue;
#[cfg(any(feature = "password", feature = "session"))]
use axum::http::{HeaderMap, header};
#[cfg(all(
    feature = "session",
    not(all(feature = "apikeys", feature = "session"))
))]
use axum::routing::get;
#[cfg(any(feature = "password", feature = "session"))]
use axum::routing::post;
#[cfg(all(feature = "apikeys", feature = "session"))]
use axum::routing::{delete, get};
use axum::{
    Json, Router,
    http::StatusCode,
    response::{IntoResponse, Response},
};
#[cfg(any(feature = "password", all(feature = "apikeys", feature = "session")))]
use serde::Deserialize;
#[cfg(all(feature = "apikeys", feature = "session"))]
use serde_json::Value;
use serde_json::json;
#[cfg(all(feature = "apikeys", feature = "session"))]
use time::Duration;
#[cfg(all(feature = "password", feature = "session"))]
use vaelx_auth::{SignInOutcome, verify_dummy_password};
#[cfg(feature = "password")]
use vaelx_auth::{hash_password, verify_password};
use vaelx_auth_core::AuthError;
#[cfg(all(
    feature = "session",
    not(any(feature = "password", all(feature = "apikeys", feature = "session")))
))]
use vaelx_auth_core::{Id, Timestamp};
#[cfg(any(feature = "password", all(feature = "apikeys", feature = "session")))]
use vaelx_auth_core::{Id, Timestamp, User};
#[cfg(feature = "password")]
use zeroize::Zeroizing;

use crate::AxumAuth;

#[cfg(feature = "password")]
#[derive(Deserialize)]
#[serde(from = "String")]
struct Password(Zeroizing<String>);

#[cfg(feature = "password")]
impl From<String> for Password {
    fn from(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

#[cfg(feature = "password")]
impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password([redacted])")
    }
}

#[cfg(feature = "password")]
#[derive(Debug, Deserialize)]
struct CredentialsBody {
    email: String,
    password: Password,
}

#[cfg(all(feature = "apikeys", feature = "session"))]
#[derive(Debug, Deserialize)]
struct CreateApiKeyBody {
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    expires_at: Option<String>,
}

fn fail(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "error": msg }))).into_response()
}

#[cfg(any(feature = "password", feature = "session"))]
fn auth_error_response(err: AuthError) -> Response {
    let (status, msg) = match err {
        AuthError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
        AuthError::Invalid => (StatusCode::BAD_REQUEST, "invalid request"),
        AuthError::NotFound => (StatusCode::NOT_FOUND, "not found"),
        AuthError::Conflict => (StatusCode::CONFLICT, "conflict"),
        AuthError::Store | AuthError::AuditDelivery => {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
        AuthError::Unsupported => (StatusCode::NOT_IMPLEMENTED, "unsupported"),
    };
    fail(status, msg)
}

#[cfg(feature = "session")]
fn format_session_cookie(auth: &AxumAuth, token: &str, clear: bool) -> String {
    let mut text = format!(
        "{}={}; Path=/; SameSite=Lax; HttpOnly",
        auth.session_cookie_name(),
        token
    );
    if clear {
        text.push_str("; Max-Age=0");
    }
    if auth.cookie_secure {
        text.push_str("; Secure");
    }
    text
}

#[cfg(any(feature = "password", feature = "session"))]
fn call_for<'a>(
    scoped: &AxumAuth,
    engine: &'a vaelx_auth::Auth<'a, crate::SharedAuthStore>,
    headers: &HeaderMap,
) -> vaelx_auth::Call<'a, crate::SharedAuthStore> {
    let mut call = engine.call();
    if scoped.trust_proxy
        && let Some(forwarded) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = forwarded.split(',').next().map(str::trim)
        && !first.is_empty()
    {
        call = call.ip(first);
    }
    if let Some(ua) = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
    {
        call = call.user_agent(ua);
    }
    if let Some(tp) = headers.get("traceparent").and_then(|v| v.to_str().ok()) {
        call = call.traceparent(tp);
    }
    if let Some(ts) = headers.get("tracestate").and_then(|v| v.to_str().ok()) {
        call = call.tracestate(ts);
    }
    call
}

#[cfg(feature = "password")]
async fn sign_up(
    State(auth): State<AxumAuth>,
    headers: HeaderMap,
    Json(body): Json<CredentialsBody>,
) -> Response {
    let Ok(scoped) = auth.resolve_for_headers(&headers).await else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "tenant error");
    };
    let hash = match scoped.hash_password(body.password.0).await {
        Ok(h) => h,
        Err(err) => return auth_error_response(err),
    };
    let engine = scoped.engine();
    let now = Timestamp::now_utc();
    match call_for(&scoped, &engine, &headers)
        .sign_up(scoped.tenant_id(), &body.email, &hash, now)
        .await
    {
        Ok(user) => (
            StatusCode::CREATED,
            Json(json!({
                "user": {
                    "id": user.id.to_string(),
                    "tenant_id": user.tenant_id.to_string(),
                    "email": user.email,
                }
            })),
        )
            .into_response(),
        Err(err) => auth_error_response(err),
    }
}

#[cfg(all(feature = "password", feature = "session"))]
async fn sign_in(
    State(auth): State<AxumAuth>,
    headers: HeaderMap,
    Json(body): Json<CredentialsBody>,
) -> Response {
    let Ok(scoped) = auth.resolve_for_headers(&headers).await else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "tenant error");
    };
    let engine = scoped.engine();
    let now = Timestamp::now_utc();
    let call = call_for(&scoped, &engine, &headers);
    let raw_pw = body.password.0;
    let attempt = match call
        .begin_sign_in(scoped.tenant_id(), &body.email, now)
        .await
    {
        Ok(a) => a,
        Err(AuthError::Unauthorized) => {
            let _ =
                tokio::task::spawn_blocking(move || verify_dummy_password(raw_pw.as_bytes())).await;
            return auth_error_response(AuthError::Unauthorized);
        }
        Err(err) => return auth_error_response(err),
    };
    let stored = attempt.password_hash().to_owned();
    let rehash = attempt.needs_rehash();
    let checked =
        tokio::task::spawn_blocking(move || -> Result<(bool, Option<String>), AuthError> {
            let bytes = raw_pw.as_bytes();
            if !verify_password(bytes, &stored).unwrap_or(false) {
                return Ok((false, None));
            }
            let replacement = if rehash {
                Some(hash_password(bytes)?)
            } else {
                None
            };
            Ok((true, replacement))
        })
        .await;

    let (verified, replacement) = match checked {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => return auth_error_response(err),
        Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    };
    let outcome = if verified {
        SignInOutcome::Verified {
            replacement_hash: replacement.as_deref(),
        }
    } else {
        SignInOutcome::Failed
    };
    match call.finish_sign_in(attempt, outcome, now).await {
        Ok(vaelx_auth::FinishedSignIn::Session(issued)) => {
            let cookie = format_session_cookie(&scoped, issued.token().expose(), false);
            let mut resp =
                (StatusCode::OK, Json(json!({ "status": "authenticated" }))).into_response();
            if let Ok(hv) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().append(header::SET_COOKIE, hv);
            }
            resp
        }
        Ok(vaelx_auth::FinishedSignIn::PendingToken(token)) => (
            StatusCode::ACCEPTED,
            Json(json!({ "mfa_required": true, "token": token.expose() })),
        )
            .into_response(),
        Err(err) => auth_error_response(err),
    }
}

#[cfg(feature = "session")]
async fn sign_out(State(auth): State<AxumAuth>, headers: HeaderMap) -> Response {
    let Ok(scoped) = auth.resolve_for_headers(&headers).await else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "tenant error");
    };
    if let Some(raw_cookie) = crate::extract_cookie(&headers, scoped.session_cookie_name()) {
        let engine = scoped.engine();
        let _ = call_for(&scoped, &engine, &headers)
            .sign_out(raw_cookie, Timestamp::now_utc())
            .await;
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    if let Ok(hv) = HeaderValue::from_str(&format_session_cookie(&scoped, "", true)) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp
}

#[cfg(feature = "session")]
async fn current_session(State(auth): State<AxumAuth>, headers: HeaderMap) -> Response {
    let Ok(scoped) = auth.resolve_for_headers(&headers).await else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "tenant error");
    };
    let Some(raw) = crate::extract_cookie(&headers, scoped.session_cookie_name()) else {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    match scoped
        .engine()
        .resolve_session_sliding(raw, Timestamp::now_utc())
        .await
    {
        Ok((sess, extended)) if sess.tenant_id == scoped.tenant_id() => {
            let mut resp = (
                StatusCode::OK,
                Json(json!({
                    "session_id": sess.id.to_string(),
                    "user_id": sess.user_id.to_string(),
                    "tenant_id": sess.tenant_id.to_string(),
                    "expires_at": sess.expires_at.unix_timestamp(),
                })),
            )
                .into_response();
            if extended
                && let Ok(hv) = HeaderValue::from_str(&format_session_cookie(&scoped, raw, false))
            {
                resp.headers_mut().append(header::SET_COOKIE, hv);
            }
            resp
        }
        _ => fail(StatusCode::UNAUTHORIZED, "unauthorized"),
    }
}

#[cfg(all(feature = "apikeys", feature = "session"))]
async fn create_api_key(
    State(auth): State<AxumAuth>,
    headers: HeaderMap,
    Json(body): Json<CreateApiKeyBody>,
) -> Response {
    let Ok(scoped) = auth.resolve_for_headers(&headers).await else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "tenant error");
    };
    let Some(raw_cookie) = crate::extract_cookie(&headers, scoped.session_cookie_name()) else {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let Ok(Some(caller)) = scoped.authenticate_session_cookie(raw_cookie).await else {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let Some(keys) = scoped.api_keys_client() else {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "api keys disabled");
    };
    let now = Timestamp::now_utc();
    let expires_at = match body.expires_at {
        Some(raw) => {
            let Ok(ts) = Timestamp::parse(&raw, &time::format_description::well_known::Rfc3339)
            else {
                return fail(StatusCode::BAD_REQUEST, "invalid expires_at timestamp");
            };
            ts
        }
        None => now + Duration::days(30),
    };
    let user = User {
        id: caller.id,
        tenant_id: scoped.tenant_id(),
        email: String::new(),
    };
    match keys.issue(&user, body.scopes, expires_at, now).await {
        Ok(secret) => {
            (StatusCode::CREATED, Json(json!({ "key": secret.expose() }))).into_response()
        }
        Err(err) => auth_error_response(err),
    }
}

#[cfg(all(feature = "apikeys", feature = "session"))]
async fn list_api_keys(State(auth): State<AxumAuth>, headers: HeaderMap) -> Response {
    let Ok(scoped) = auth.resolve_for_headers(&headers).await else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "tenant error");
    };
    let Some(raw_cookie) = crate::extract_cookie(&headers, scoped.session_cookie_name()) else {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let Ok(Some(caller)) = scoped.authenticate_session_cookie(raw_cookie).await else {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    match scoped.list_api_keys(caller.id).await {
        Ok(items) => {
            let rows: Vec<Value> = items
                .into_iter()
                .map(|item| {
                    json!({
                        "id": item.id.to_string(),
                        "prefix": item.prefix,
                        "name": item.name,
                        "scopes": item.scopes,
                        "expires_at": item.expires_at.map(Timestamp::unix_timestamp),
                        "revoked_at": item.revoked_at.map(Timestamp::unix_timestamp),
                        "created_at": item.created_at.unix_timestamp(),
                    })
                })
                .collect();
            (StatusCode::OK, Json(json!({ "api_keys": rows }))).into_response()
        }
        Err(err) => auth_error_response(err),
    }
}

#[cfg(all(feature = "apikeys", feature = "session"))]
async fn revoke_api_key(
    State(auth): State<AxumAuth>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Ok(scoped) = auth.resolve_for_headers(&headers).await else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "tenant error");
    };
    let Ok(key_id) = Id::parse_str(&raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid key identifier");
    };
    let Some(raw_cookie) = crate::extract_cookie(&headers, scoped.session_cookie_name()) else {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let Ok(sess) = scoped
        .engine()
        .resolve_session(raw_cookie, Timestamp::now_utc())
        .await
    else {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    if sess.tenant_id != scoped.tenant_id() {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Some(keys) = scoped.api_keys_client() else {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "api keys disabled");
    };
    match keys.revoke(&sess, key_id, Timestamp::now_utc()).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => auth_error_response(err),
    }
}

/// Returns an [`axum::Router`] exposing Vael Auth's core endpoints with relative paths.
///
/// Mount at `/` directly or behind `.nest("/auth", axum_auth_router(auth))`.
pub fn axum_auth_router(auth: AxumAuth) -> Router {
    let mut router = Router::new();
    #[cfg(feature = "password")]
    {
        router = router.route("/sign-up", post(sign_up));
    }
    #[cfg(all(feature = "password", feature = "session"))]
    {
        router = router.route("/sign-in", post(sign_in));
    }
    #[cfg(feature = "session")]
    {
        router = router
            .route("/sign-out", post(sign_out))
            .route("/session", get(current_session));
    }
    #[cfg(all(feature = "apikeys", feature = "session"))]
    {
        router = router
            .route("/api-keys", post(create_api_key).get(list_api_keys))
            .route("/api-keys/{id}", delete(revoke_api_key));
    }
    router.with_state(auth)
}
