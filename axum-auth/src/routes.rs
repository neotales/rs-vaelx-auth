//! Relocatable Axum HTTP router for core Vael Auth session and API key endpoints.

#[cfg(feature = "password")]
use std::fmt;
#[cfg(any(feature = "password", feature = "session"))]
use std::net::IpAddr;

use axum::Router;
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
#[cfg(any(feature = "password", feature = "session"))]
use axum::{Json, http::StatusCode, response::IntoResponse, response::Response};
#[cfg(feature = "session")]
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
#[cfg(any(feature = "password", all(feature = "apikeys", feature = "session")))]
use serde::Deserialize;
#[cfg(all(feature = "apikeys", feature = "session"))]
use serde_json::Value;
#[cfg(any(feature = "password", feature = "session"))]
use serde_json::json;
#[cfg(feature = "session")]
use subtle::ConstantTimeEq as _;
#[cfg(all(feature = "apikeys", feature = "session"))]
use time::Duration;
#[cfg(all(feature = "password", feature = "session"))]
use vaelx_auth::{SignInOutcome, hash_password, verify_dummy_password, verify_password};
#[cfg(any(feature = "password", feature = "session"))]
use vaelx_auth_core::{AuthError, Timestamp};
#[cfg(all(feature = "apikeys", feature = "session"))]
use vaelx_auth_core::{Id, User};
#[cfg(feature = "password")]
use zeroize::Zeroizing;

use crate::AxumAuth;
#[cfg(feature = "session")]
use crate::CsrfPolicy;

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

#[cfg(any(feature = "password", feature = "session"))]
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

#[cfg(any(feature = "password", feature = "session"))]
fn localhost_origin(origin: &str) -> bool {
    ["http://localhost", "http://127.0.0.1", "http://[::1]"]
        .iter()
        .any(|host| {
            origin.strip_prefix(host).is_some_and(|rest| {
                rest.is_empty()
                    || rest.strip_prefix(':').is_some_and(|port| {
                        !port.is_empty()
                            && port.bytes().all(|byte| byte.is_ascii_digit())
                            && port.parse::<u16>().is_ok()
                    })
            })
        })
}

#[cfg(any(feature = "password", feature = "session"))]
fn origin_ok(auth: &AxumAuth, headers: &HeaderMap) -> bool {
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if origin.is_empty() || origin == "null" {
            return false;
        }
        return match &auth.origins {
            None => localhost_origin(origin),
            Some(origins) => origins.iter().any(|allowed| allowed == origin),
        };
    }
    headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|site| site.trim().eq_ignore_ascii_case("same-origin"))
}

#[cfg(any(feature = "password", feature = "session"))]
fn guard_origin(auth: &AxumAuth, headers: &HeaderMap) -> Result<(), Response> {
    if !origin_ok(auth, headers) {
        return Err(fail(StatusCode::FORBIDDEN, "origin"));
    }
    Ok(())
}

#[cfg(feature = "session")]
fn csrf_ok(auth: &AxumAuth, headers: &HeaderMap) -> bool {
    match auth.csrf {
        CsrfPolicy::Disabled => true,
        CsrfPolicy::DoubleSubmit => {
            let Some(cookie) = crate::extract_cookie(headers, auth.csrf_cookie_name()) else {
                return false;
            };
            let Some(hdr) = headers
                .get(auth.csrf_header_name())
                .and_then(|v| v.to_str().ok())
            else {
                return false;
            };
            !cookie.is_empty() && bool::from(cookie.as_bytes().ct_eq(hdr.as_bytes()))
        }
    }
}

#[cfg(feature = "session")]
fn guard_cookie_mutation(auth: &AxumAuth, headers: &HeaderMap) -> Result<(), Response> {
    // Explicit API key credentials are not browser ambient cookies and are exempt from cookie CSRF.
    if crate::extract_api_key(headers).is_some() {
        return Ok(());
    }
    guard_origin(auth, headers)?;
    if !csrf_ok(auth, headers) {
        return Err(fail(StatusCode::FORBIDDEN, "csrf"));
    }
    Ok(())
}

#[cfg(feature = "session")]
fn generate_csrf_token() -> Result<String, Response> {
    let mut raw = [0_u8; 32];
    getrandom::fill(&mut raw)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?;
    Ok(URL_SAFE_NO_PAD.encode(raw))
}

#[cfg(feature = "session")]
fn format_session_cookie(auth: &AxumAuth, token: &str, max_age_secs: Option<i64>) -> String {
    let mut text = format!(
        "{}={}; Path=/; SameSite=Lax; HttpOnly",
        auth.session_cookie_name(),
        token
    );
    if let Some(secs) = max_age_secs {
        use std::fmt::Write as _;
        let _ = write!(text, "; Max-Age={}", secs.max(0));
    }
    if auth.cookie_secure {
        text.push_str("; Secure");
    }
    text
}

#[cfg(feature = "session")]
fn format_csrf_cookie(auth: &AxumAuth, token: &str, clear: bool) -> String {
    let mut text = format!(
        "{}={}; Path=/; SameSite=Lax",
        auth.csrf_cookie_name(),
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

#[cfg(feature = "session")]
fn append_set_cookie(resp: &mut Response, cookie: &str) {
    if let Ok(hv) = HeaderValue::from_str(cookie) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
}

#[cfg(any(feature = "password", feature = "session"))]
fn extract_client_ip(trusted_hops: usize, headers: &HeaderMap) -> Option<String> {
    if trusted_hops == 0 {
        return None;
    }
    let mut hops = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        let Ok(text) = value.to_str() else {
            continue;
        };
        for item in text.split(',') {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                hops.push(trimmed);
            }
        }
    }
    let candidate = hops.into_iter().rev().nth(trusted_hops - 1)?;
    candidate
        .parse::<IpAddr>()
        .ok()
        .map(|addr| addr.to_string())
}

#[cfg(any(feature = "password", feature = "session"))]
fn call_for<'a>(
    scoped: &AxumAuth,
    engine: &'a vaelx_auth::Auth<'a, crate::SharedAuthStore>,
    headers: &HeaderMap,
) -> (vaelx_auth::Call<'a, crate::SharedAuthStore>, Option<String>) {
    let mut call = engine.call();
    let client_ip = extract_client_ip(scoped.trusted_proxy_hop_count(), headers);
    if let Some(ref addr) = client_ip {
        call = call.ip(addr.as_str());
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
    (call, client_ip)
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
    if let Err(resp) = guard_origin(&scoped, &headers) {
        return resp;
    }
    let hash = match scoped.hash_password(body.password.0).await {
        Ok(h) => h,
        Err(err) => return auth_error_response(err),
    };
    let engine = scoped.engine();
    let now = Timestamp::now_utc();
    let (call, _ip) = call_for(&scoped, &engine, &headers);
    match call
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
    if let Err(resp) = guard_origin(&scoped, &headers) {
        return resp;
    }
    let engine = scoped.engine();
    let now = Timestamp::now_utc();
    let (call, _ip) = call_for(&scoped, &engine, &headers);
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
            let csrf_token = match generate_csrf_token() {
                Ok(t) => t,
                Err(resp) => return resp,
            };
            let check_ts = Timestamp::now_utc();
            let max_age = match engine
                .resolve_session(issued.token().expose(), check_ts)
                .await
            {
                Ok(sess) => (sess.expires_at - check_ts).whole_seconds().max(0),
                Err(err) => return auth_error_response(err),
            };
            let cookie = format_session_cookie(&scoped, issued.token().expose(), Some(max_age));
            let csrf_cookie = format_csrf_cookie(&scoped, &csrf_token, false);
            let mut resp =
                (StatusCode::OK, Json(json!({ "status": "authenticated" }))).into_response();
            append_set_cookie(&mut resp, &cookie);
            append_set_cookie(&mut resp, &csrf_cookie);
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
    if let Err(resp) = guard_cookie_mutation(&scoped, &headers) {
        return resp;
    }
    if crate::extract_api_key(&headers).is_some() {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let result =
        if let Some(raw_cookie) = crate::extract_cookie(&headers, scoped.session_cookie_name()) {
            let engine = scoped.engine();
            let (call, _ip) = call_for(&scoped, &engine, &headers);
            call.sign_out(raw_cookie, Timestamp::now_utc()).await
        } else {
            Ok(())
        };
    let mut resp = match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => auth_error_response(err),
    };
    append_set_cookie(&mut resp, &format_session_cookie(&scoped, "", Some(0)));
    append_set_cookie(&mut resp, &format_csrf_cookie(&scoped, "", true));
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
    let ts = Timestamp::now_utc();
    match scoped.engine().resolve_session_sliding(raw, ts).await {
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
            if extended {
                let max_age = (sess.expires_at - ts).whole_seconds().max(0);
                append_set_cookie(
                    &mut resp,
                    &format_session_cookie(&scoped, raw, Some(max_age)),
                );
            }
            if crate::extract_cookie(&headers, scoped.csrf_cookie_name()).is_none()
                && let Ok(csrf_token) = generate_csrf_token()
            {
                append_set_cookie(&mut resp, &format_csrf_cookie(&scoped, &csrf_token, false));
            }
            resp
        }
        Ok(_) | Err(AuthError::Unauthorized | AuthError::NotFound) => {
            fail(StatusCode::UNAUTHORIZED, "unauthorized")
        }
        Err(err) => auth_error_response(err),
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
    if let Err(resp) = guard_cookie_mutation(&scoped, &headers) {
        return resp;
    }
    if crate::extract_api_key(&headers).is_some() {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Some(raw_cookie) = crate::extract_cookie(&headers, scoped.session_cookie_name()) else {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let caller = match scoped.authenticate_session_cookie(raw_cookie).await {
        Ok(Some(c)) => c,
        Ok(None) => return fail(StatusCode::UNAUTHORIZED, "unauthorized"),
        Err(err) => return auth_error_response(err),
    };
    if body.scopes.is_empty() || body.scopes.iter().any(|s| s.contains('*')) {
        return fail(
            StatusCode::BAD_REQUEST,
            "explicit non-wildcard scopes required",
        );
    }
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
    let caller = match scoped.authenticate_session_cookie(raw_cookie).await {
        Ok(Some(c)) => c,
        Ok(None) => return fail(StatusCode::UNAUTHORIZED, "unauthorized"),
        Err(err) => return auth_error_response(err),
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
    if let Err(resp) = guard_cookie_mutation(&scoped, &headers) {
        return resp;
    }
    if crate::extract_api_key(&headers).is_some() {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Ok(key_id) = Id::parse_str(&raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid key identifier");
    };
    let Some(raw_cookie) = crate::extract_cookie(&headers, scoped.session_cookie_name()) else {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let sess = match scoped
        .engine()
        .resolve_session(raw_cookie, Timestamp::now_utc())
        .await
    {
        Ok(s) if s.tenant_id == scoped.tenant_id() => s,
        Ok(_) | Err(AuthError::Unauthorized | AuthError::NotFound) => {
            return fail(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        Err(err) => return auth_error_response(err),
    };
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
    #[allow(unused_mut)]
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
