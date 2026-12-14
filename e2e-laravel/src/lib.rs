#![forbid(unsafe_code)]
//! Non-shipping Laravel Rust E2E test harness for `vaelx-laravel-auth` and frontend examples.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::{Component, Path as StdPath, PathBuf};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use laravel::Application;
use laravel::auth::{Authenticate, Authenticated};
use laravel::axum::body::to_bytes;
use laravel::axum::http::{HeaderValue, StatusCode, header};
use laravel::axum::response::IntoResponse as _;
use laravel::container::Inject;
use laravel::http::{Json, Request, Response};
use serde::Serialize;
use serde_json::{Value, json};
use time::Duration;
use vaelx_auth::{FinishedSignIn, SignInOutcome, hash_password, verify_password};
use vaelx_auth_core::User;
pub use vaelx_laravel_auth::CsrfPolicy;
use vaelx_laravel_auth::{
    AuthMethod, Id, Timestamp, TokenKind, VaelAuth, VaelAuthConfig, VaelAuthExt, VaelGuard,
    VaelUser,
};
use vaelx_laravel_dbapi::{DbapiConfig, DbapiExt};
use zeroize::Zeroizing;

const MAX_FORM_BYTES: usize = 64 * 1024;

/// Proof token recorded via [`VaelAuthConfig::on_proof`] for test inspection.
#[derive(Debug, Clone, Serialize)]
pub struct RecordedProof {
    /// Target email address.
    pub email: String,
    /// Proof category (`"email_verification"`, `"password_reset"`, `"email_sign_in"`, `"invitation"`).
    pub kind: String,
    /// Clear-text proof secret (test-only harness).
    pub secret: String,
}

/// Thread-safe store of recorded proof tokens captured during tests.
#[derive(Debug, Default, Clone)]
pub struct ProofSink(pub Arc<Mutex<Vec<RecordedProof>>>);

/// Configuration for [`build_app`].
#[derive(Debug, Clone)]
pub struct LaravelE2eConfig {
    /// Optional SQLite database file path; uses in-memory SQLite when `None`.
    pub db_path: Option<PathBuf>,
    /// Tenant slug seeded at boot.
    pub tenant: String,
    /// Public base URL bridged into `APP_URL` so Laravel's Host check accepts requests.
    pub app_url: String,
    /// Optional directory containing built UI assets (`dist/` or `examples/htmx`).
    pub static_dir: Option<PathBuf>,
    /// Keyed BLAKE3 digest key for `vaelx-laravel-auth`.
    pub digest_key: [u8; 32],
    /// CSRF enforcement mode for built-in auth routes.
    pub csrf: CsrfPolicy,
}

impl Default for LaravelE2eConfig {
    fn default() -> Self {
        Self {
            db_path: None,
            tenant: "acme".to_owned(),
            app_url: "http://127.0.0.1:4200".to_owned(),
            static_dir: None,
            digest_key: [0x42_u8; 32],
            csrf: CsrfPolicy::DoubleSubmit,
        }
    }
}

#[derive(Clone)]
struct StaticRoot(Option<PathBuf>);

fn test_app_key() -> String {
    format!(
        "base64:{}",
        base64::engine::general_purpose::STANDARD.encode([0x22_u8; 32])
    )
}

/// Builds a configured [`laravel::Application`] mounting `/healthz`, `/readyz`, `/api/auth/*`,
/// `/api/me`, `/api/test/proofs`, `/htmx/auth/*`, and optional static UI assets.
#[must_use]
pub fn build_app(config: LaravelE2eConfig) -> Application {
    let proofs = ProofSink::default();
    let proof_sink = proofs.clone();
    let static_root = StaticRoot(config.static_dir);

    let db_cfg = match &config.db_path {
        Some(path) => DbapiConfig::sqlite(path),
        None => DbapiConfig::sqlite_memory(),
    };

    let auth_cfg = VaelAuthConfig::from_dbapi(&config.tenant, config.digest_key)
        .prefix("/api/auth")
        .cookie_secure(false)
        .csrf(config.csrf)
        .api_keys("vael")
        .roles(true)
        .auditing(true)
        .on_proof(move |email, kind, secret| {
            let label = match kind {
                TokenKind::EmailVerification => "email_verification",
                TokenKind::PasswordReset => "password_reset",
                TokenKind::EmailSignIn => "email_sign_in",
                TokenKind::Invitation => "invitation",
            };
            proof_sink
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(RecordedProof {
                    email: email.to_owned(),
                    kind: label.to_owned(),
                    secret: secret.expose().to_owned(),
                });
        });

    Application::configure()
        .with_env("APP_KEY", test_app_key())
        .with_env("APP_URL", &config.app_url)
        .with_env("SESSION_DRIVER", "database")
        .with_dbapi(db_cfg)
        .with_vael_auth(auth_cfg)
        .with_services(|services| {
            services.instance(proofs);
            services.instance(static_root);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/healthz", healthz);
                route.get("/readyz", healthz);
                route.get("/api/test/proofs", list_proofs);
                route
                    .get("/api/me", me)
                    .middleware(Authenticate::via::<VaelGuard>());

                route.prefix("/htmx/auth").group(|htmx| {
                    htmx.get("/state", htmx_state);
                    htmx.post("/sign-up", htmx_sign_up);
                    htmx.post("/sign-in", htmx_sign_in);
                    htmx.post("/sign-out", htmx_sign_out);
                    htmx.post("/api-keys", htmx_create_key);
                    htmx.delete("/api-keys/{id}", htmx_revoke_key);
                });

                route.get("/", serve_root);
                route.get("/{*path}", serve_static);
            });
        })
        .create()
}

async fn healthz() -> Json<Value> {
    Json(json!({ "status": "ok", "backend": "laravel" }))
}

async fn list_proofs(sink: Inject<ProofSink>) -> Json<Value> {
    let entries = sink
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    Json(json!({ "proofs": entries }))
}

async fn me(user: Authenticated<VaelUser>) -> Json<Value> {
    let method = match &user.auth_method {
        AuthMethod::Session { .. } => "session",
        AuthMethod::ApiKey { .. } => "api_key",
        AuthMethod::LaravelSession => "laravel_session",
    };
    Json(json!({
        "user_id": user.id.to_string(),
        "tenant_id": user.tenant_id.to_string(),
        "method": method,
        "scopes": user.scopes,
    }))
}

async fn serve_root(root: Inject<StaticRoot>) -> Response {
    serve_relative(root.0.as_deref(), "index.html").await
}

async fn serve_static(root: Inject<StaticRoot>, request: Request) -> Response {
    let raw = request.route("path").unwrap_or("index.html");
    serve_relative(root.0.as_deref(), raw).await
}

fn content_type_for(path: &StdPath) -> &'static str {
    match path.extension().and_then(|e| e.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        _ => "application/octet-stream",
    }
}

async fn serve_relative(root: Option<&StdPath>, rel: &str) -> Response {
    let Some(base) = root else {
        return Response::from_http((StatusCode::NOT_FOUND, "not found").into_response());
    };
    let clean = rel.trim_start_matches('/');
    let mut candidate = base.to_path_buf();
    for component in StdPath::new(clean).components() {
        match component {
            Component::Normal(part) => candidate.push(part),
            Component::CurDir => {}
            _ => return Response::from_http((StatusCode::BAD_REQUEST, "bad path").into_response()),
        }
    }
    if candidate.is_dir() {
        candidate.push("index.html");
    }
    let Ok(bytes) = tokio::fs::read(&candidate).await else {
        let fallback = base.join("index.html");
        return match tokio::fs::read(&fallback).await {
            Ok(b) => Response::from_http(
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    b,
                )
                    .into_response(),
            ),
            Err(_) => Response::from_http((StatusCode::NOT_FOUND, "not found").into_response()),
        };
    };
    let mime = content_type_for(&candidate);
    Response::from_http((StatusCode::OK, [(header::CONTENT_TYPE, mime)], bytes).into_response())
}

fn escape_html(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

async fn parse_form(request: Request) -> Result<HashMap<String, String>, Response> {
    let bytes = to_bytes(request.into_http().into_body(), MAX_FORM_BYTES)
        .await
        .map_err(|_| {
            Response::from_http((StatusCode::BAD_REQUEST, "invalid form body").into_response())
        })?;
    let mut out = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(&bytes) {
        out.insert(k.into_owned(), v.into_owned());
    }
    Ok(out)
}

fn html_response(body: String) -> Response {
    Response::from_http(
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            body,
        )
            .into_response(),
    )
}

fn append_cookie(response: &mut Response, value: &str) {
    if let Ok(hv) = HeaderValue::from_str(value) {
        response.headers_mut().append(header::SET_COOKIE, hv);
    }
}

async fn current_user(auth: &VaelAuth, request: &Request) -> Option<VaelUser> {
    let raw = request.cookie(auth.session_cookie_name())?;
    if raw.is_empty() {
        return None;
    }
    auth.authenticate_session_cookie(&raw).await.ok().flatten()
}

async fn render_panel(
    auth: &VaelAuth,
    user: Option<&VaelUser>,
    banner: Option<&str>,
    created_key: Option<&str>,
) -> String {
    let banner_html = banner.map_or_else(String::new, |msg| {
        format!(
            r#"<div class="banner" data-testid="status-banner">{}</div>"#,
            escape_html(msg)
        )
    });

    let Some(caller) = user else {
        return format!(
            r##"{banner_html}
<section class="card">
  <h2>Authenticate</h2>
  <form hx-post="/htmx/auth/sign-up" hx-target="#auth-panel" hx-swap="innerHTML" class="stack">
    <label>Email <input type="email" name="email" data-testid="auth-email" required /></label>
    <label>Password <input type="password" name="password" data-testid="auth-password" required /></label>
    <div class="row">
      <button type="submit" data-testid="btn-sign-up">Sign up</button>
      <button type="button" data-testid="btn-sign-in" hx-post="/htmx/auth/sign-in" hx-include="closest form" hx-target="#auth-panel" hx-swap="innerHTML">Sign in</button>
    </div>
  </form>
</section>"##
        );
    };

    let keys = auth.list_api_keys(caller.id).await.unwrap_or_default();
    let mut keys_html = String::new();
    for item in keys {
        if item.revoked_at.is_some() {
            continue;
        }
        let scopes = escape_html(&item.scopes.join(", "));
        let id = escape_html(&item.id.to_string());
        let prefix = escape_html(&item.prefix);
        let _ = write!(
            keys_html,
            r##"<li class="key-row"><span><code>{prefix}</code> ({scopes})</span> <button type="button" data-testid="btn-revoke-key" hx-delete="/htmx/auth/api-keys/{id}" hx-target="#auth-panel" hx-swap="innerHTML">Revoke</button></li>"##
        );
    }

    let created_html = created_key.map_or_else(String::new, |secret| {
        format!(
            r#"<div class="secret-box">New key: <code data-testid="created-api-key">{}</code></div>"#,
            escape_html(secret)
        )
    });

    format!(
        r##"{banner_html}
<section class="card">
  <div class="row-between">
    <div>
      <h2>Active session</h2>
      <p>User: <code data-testid="session-user-id">{uid}</code></p>
      <p>Tenant: <code>{tid}</code></p>
    </div>
    <button type="button" data-testid="btn-sign-out" hx-post="/htmx/auth/sign-out" hx-target="#auth-panel" hx-swap="innerHTML">Sign out</button>
  </div>
</section>
<section class="card">
  <h2>API keys</h2>
  {created_html}
  <form hx-post="/htmx/auth/api-keys" hx-target="#auth-panel" hx-swap="innerHTML" class="row">
    <input type="text" name="scopes" value="read:profile" data-testid="api-key-scopes" />
    <button type="submit" data-testid="btn-create-key">Create key</button>
  </form>
  <ul class="key-list">{keys_html}</ul>
</section>"##,
        uid = escape_html(&caller.id.to_string()),
        tid = escape_html(&caller.tenant_id.to_string()),
    )
}

async fn htmx_state(auth: Inject<VaelAuth>, request: Request) -> Response {
    let user = current_user(&auth, &request).await;
    html_response(render_panel(&auth, user.as_ref(), None, None).await)
}

async fn htmx_sign_up(auth: Inject<VaelAuth>, request: Request) -> Response {
    let form = match parse_form(request).await {
        Ok(f) => f,
        Err(resp) => return resp,
    };
    let email = form.get("email").cloned().unwrap_or_default();
    let password = Zeroizing::new(form.get("password").cloned().unwrap_or_default());
    let Ok(Ok(hash)) =
        tokio::task::spawn_blocking(move || hash_password(password.as_bytes())).await
    else {
        return html_response(
            render_panel(&auth, None, Some("Password validation failed."), None).await,
        );
    };
    let msg = match auth
        .engine()
        .call()
        .sign_up(auth.tenant_id(), &email, &hash, Timestamp::now_utc())
        .await
    {
        Ok(u) => format!("Signed up {}. Now sign in.", u.email),
        Err(err) => format!("Sign up failed: {err:?}"),
    };
    html_response(render_panel(&auth, None, Some(&msg), None).await)
}

async fn htmx_sign_in(auth: Inject<VaelAuth>, request: Request) -> Response {
    let form = match parse_form(request).await {
        Ok(f) => f,
        Err(resp) => return resp,
    };
    let email = form.get("email").cloned().unwrap_or_default();
    let password = Zeroizing::new(form.get("password").cloned().unwrap_or_default());
    let now = Timestamp::now_utc();
    let engine = auth.engine();
    let Ok(attempt) = engine
        .call()
        .begin_sign_in(auth.tenant_id(), &email, now)
        .await
    else {
        return html_response(render_panel(&auth, None, Some("Invalid credentials."), None).await);
    };
    let stored = attempt.password_hash().to_owned();
    let rehash = attempt.needs_rehash();
    let checked = tokio::task::spawn_blocking(move || {
        if !verify_password(password.as_bytes(), &stored).unwrap_or(false) {
            return Ok((false, None));
        }
        let repl = if rehash {
            Some(hash_password(password.as_bytes())?)
        } else {
            None
        };
        Ok::<_, vaelx_laravel_auth::AuthError>((true, repl))
    })
    .await;

    let (verified_ok, replacement) = match checked {
        Ok(Ok(pair)) => pair,
        _ => (false, None),
    };
    let outcome = if verified_ok {
        SignInOutcome::Verified {
            replacement_hash: replacement.as_deref(),
        }
    } else {
        SignInOutcome::Failed
    };

    match engine.call().finish_sign_in(attempt, outcome, now).await {
        Ok(FinishedSignIn::Session(issued)) => {
            let user = auth
                .authenticate_session_cookie(issued.token().expose())
                .await
                .ok()
                .flatten();
            let mut resp = html_response(
                render_panel(&auth, user.as_ref(), Some("Signed in via Laravel."), None).await,
            );
            let cookie = auth.format_session_cookie(issued.token().expose());
            append_cookie(&mut resp, &cookie);
            resp
        }
        _ => html_response(render_panel(&auth, None, Some("Invalid credentials."), None).await),
    }
}

async fn htmx_sign_out(auth: Inject<VaelAuth>, request: Request) -> Response {
    if let Some(raw) = request.cookie(auth.session_cookie_name()) {
        let _ = auth
            .engine()
            .call()
            .sign_out(&raw, Timestamp::now_utc())
            .await;
    }
    let mut resp = html_response(render_panel(&auth, None, Some("Signed out."), None).await);
    let cleared = auth.format_cleared_session_cookie();
    append_cookie(&mut resp, &cleared);
    resp
}

async fn htmx_create_key(auth: Inject<VaelAuth>, request: Request) -> Response {
    let Some(caller) = current_user(&auth, &request).await else {
        return html_response(render_panel(&auth, None, Some("Session required."), None).await);
    };
    let form = match parse_form(request).await {
        Ok(f) => f,
        Err(resp) => return resp,
    };
    let scopes: Vec<String> = form
        .get("scopes")
        .map_or("", String::as_str)
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let Some(keys) = auth.api_keys() else {
        return html_response(
            render_panel(&auth, Some(&caller), Some("API keys disabled."), None).await,
        );
    };
    let now = Timestamp::now_utc();
    let user = User {
        id: caller.id,
        tenant_id: caller.tenant_id,
        email: String::new(),
    };
    match keys
        .issue(&user, scopes, now + Duration::days(30), now)
        .await
    {
        Ok(secret) => html_response(
            render_panel(
                &auth,
                Some(&caller),
                Some("API key created."),
                Some(secret.expose()),
            )
            .await,
        ),
        Err(err) => html_response(
            render_panel(
                &auth,
                Some(&caller),
                Some(&format!("Failed to issue key: {err:?}")),
                None,
            )
            .await,
        ),
    }
}

async fn htmx_revoke_key(auth: Inject<VaelAuth>, request: Request) -> Response {
    let Some(caller) = current_user(&auth, &request).await else {
        return Response::from_http((StatusCode::UNAUTHORIZED, "unauthorized").into_response());
    };
    let Some(raw_cookie) = request.cookie(auth.session_cookie_name()) else {
        return Response::from_http((StatusCode::UNAUTHORIZED, "unauthorized").into_response());
    };
    let Ok(sess) = auth
        .engine()
        .resolve_session(&raw_cookie, Timestamp::now_utc())
        .await
    else {
        return Response::from_http((StatusCode::UNAUTHORIZED, "unauthorized").into_response());
    };
    let Some(raw_id) = request.route("id") else {
        return html_response(
            render_panel(&auth, Some(&caller), Some("Missing key ID."), None).await,
        );
    };
    let Ok(key_id) = Id::parse_str(raw_id) else {
        return html_response(
            render_panel(&auth, Some(&caller), Some("Invalid key ID."), None).await,
        );
    };
    let msg = match auth.api_keys() {
        Some(keys) => match keys.revoke(&sess, key_id, Timestamp::now_utc()).await {
            Ok(()) => "API key revoked.".to_owned(),
            Err(err) => format!("Failed to revoke key: {err:?}"),
        },
        None => "API keys disabled.".to_owned(),
    };
    html_response(render_panel(&auth, Some(&caller), Some(&msg), None).await)
}
