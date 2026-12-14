#![forbid(unsafe_code)]
//! Non-shipping Axum E2E test harness for `vaelx-axum-auth` and frontend examples.

use std::fmt::{self, Write as _};
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use time::Duration;
use tower_http::cors::CorsLayer;
use tower_http::services::{ServeDir, ServeFile};
use vaelx_auth::{SignInOutcome, hash_password, verify_password};
use vaelx_auth_core::{AuthError, AuthStore, Id, Timestamp, User};
use vaelx_auth_store_sqlite::{SqliteStore, open, open_memory};
pub use vaelx_axum_auth::CsrfPolicy;
use vaelx_axum_auth::{AuthenticatedUser, AxumAuth, AxumAuthMethod, axum_auth_router};
use zeroize::Zeroizing;

/// Configuration for building the E2E Axum server router.
#[derive(Debug, Clone)]
pub struct AppConfig {
    /// Optional SQLite database file path; uses in-memory SQLite when `None`.
    pub db_path: Option<PathBuf>,
    /// Default tenant slug seeded on startup.
    pub tenant: String,
    /// Static directory for serving one of the UI examples (`dist/` or `examples/htmx`).
    pub static_dir: Option<PathBuf>,
    /// Keyed BLAKE3 digest key used for session/API-key hashing.
    pub digest_key: [u8; 32],
    /// Cookie mutation CSRF enforcement policy.
    pub csrf: CsrfPolicy,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            db_path: None,
            tenant: "acme".to_owned(),
            static_dir: None,
            digest_key: [0x42_u8; 32],
            csrf: CsrfPolicy::DoubleSubmit,
        }
    }
}

/// Errors returned while initializing [`build_router`].
#[derive(Debug)]
pub struct AppInitError(pub String);

impl fmt::Display for AppInitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AppInitError {}

/// Builds the Axum router serving `/healthz`, `/readyz`, `/api/auth/*`, `/api/me`,
/// `/htmx/auth/*`, and optional static UI assets.
///
/// # Errors
/// Returns [`AppInitError`] if opening SQLite storage or seeding the default tenant fails.
pub async fn build_router(config: AppConfig) -> Result<Router, AppInitError> {
    let store: SqliteStore = match &config.db_path {
        Some(path) => open(path).await.map_err(|e| AppInitError(e.to_string()))?,
        None => open_memory()
            .await
            .map_err(|e| AppInitError(e.to_string()))?,
    };
    let store: Arc<dyn AuthStore> = Arc::new(store);
    let tenant_id = AxumAuth::tenant_id_for_slug(&config.tenant);
    store
        .create_tenant(tenant_id, &config.tenant, Timestamp::now_utc())
        .await
        .or_else(|err| match err {
            AuthError::Conflict => Ok(()),
            other => Err(AppInitError(format!("create_tenant failed: {other:?}"))),
        })?;

    let auth = AxumAuth::new(store, tenant_id, config.digest_key)
        .cookie_secure(false)
        .csrf(config.csrf)
        .api_keys("vael")
        .auditing(true);

    let cors = CorsLayer::new()
        .allow_origin([
            HeaderValue::from_static("http://127.0.0.1:5173"),
            HeaderValue::from_static("http://localhost:5173"),
            HeaderValue::from_static("http://127.0.0.1:5174"),
            HeaderValue::from_static("http://localhost:5174"),
            HeaderValue::from_static("http://127.0.0.1:5175"),
            HeaderValue::from_static("http://localhost:5175"),
            HeaderValue::from_static("http://127.0.0.1:5176"),
            HeaderValue::from_static("http://localhost:5176"),
        ])
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::DELETE,
            axum::http::Method::OPTIONS,
        ])
        .allow_headers([
            header::CONTENT_TYPE,
            header::AUTHORIZATION,
            header::HeaderName::from_static("x-csrf-token"),
        ])
        .allow_credentials(true);

    let htmx_routes = Router::new()
        .route("/state", get(htmx_state))
        .route("/sign-up", post(htmx_sign_up))
        .route("/sign-in", post(htmx_sign_in))
        .route("/sign-out", post(htmx_sign_out))
        .route("/api-keys", post(htmx_create_key))
        .route("/api-keys/{id}", delete(htmx_revoke_key))
        .with_state(auth.clone());

    let api_router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(healthz))
        .route("/api/me", get(me))
        .with_state(auth.clone())
        .nest("/api/auth", axum_auth_router(auth))
        .nest("/htmx/auth", htmx_routes)
        .layer(cors);

    if let Some(dir) = config.static_dir {
        let index = dir.join("index.html");
        let static_service = ServeDir::new(dir).fallback(ServeFile::new(index));
        Ok(api_router.fallback_service(static_service))
    } else {
        Ok(api_router)
    }
}

async fn healthz() -> Json<Value> {
    Json(json!({ "status": "ok", "backend": "axum" }))
}

async fn me(user: AuthenticatedUser) -> Json<Value> {
    let method = match user.method {
        AxumAuthMethod::Session { .. } => "session",
        AxumAuthMethod::ApiKey { .. } => "api_key",
    };
    Json(json!({
        "user_id": user.id.to_string(),
        "tenant_id": user.tenant_id.to_string(),
        "method": method,
        "scopes": user.scopes,
    }))
}

#[derive(Deserialize)]
struct HtmxCredentials {
    email: String,
    password: String,
}

#[derive(Deserialize)]
struct HtmxKeyForm {
    #[serde(default)]
    scopes: String,
}

fn escape_html(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn extract_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    for raw in headers.get_all(header::COOKIE) {
        let Ok(text) = raw.to_str() else { continue };
        for part in text.split(';') {
            let trimmed = part.trim();
            if let Some(value) = trimmed.strip_prefix(name).and_then(|r| r.strip_prefix('=')) {
                return Some(value);
            }
        }
    }
    None
}

fn cookie_header(auth: &AxumAuth, token: &str, clear: bool) -> HeaderValue {
    let mut text = format!(
        "{}={}; Path=/; SameSite=Lax; HttpOnly",
        auth.session_cookie_name(),
        token
    );
    if clear {
        text.push_str("; Max-Age=0");
    }
    HeaderValue::from_str(&text).unwrap_or_else(|_| HeaderValue::from_static(""))
}

async fn render_panel(
    auth: &AxumAuth,
    user: Option<&AuthenticatedUser>,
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

async fn current_user(auth: &AxumAuth, headers: &HeaderMap) -> Option<AuthenticatedUser> {
    let raw = extract_cookie(headers, auth.session_cookie_name())?;
    auth.authenticate_session_cookie(raw).await.ok().flatten()
}

async fn htmx_state(State(auth): State<AxumAuth>, headers: HeaderMap) -> Html<String> {
    let user = current_user(&auth, &headers).await;
    Html(render_panel(&auth, user.as_ref(), None, None).await)
}

async fn htmx_sign_up(
    State(auth): State<AxumAuth>,
    Form(form): Form<HtmxCredentials>,
) -> Html<String> {
    let Ok(hash) = auth.hash_password(Zeroizing::new(form.password)).await else {
        return Html(
            render_panel(
                &auth,
                None,
                Some("Password validation failed (min 12 chars)."),
                None,
            )
            .await,
        );
    };
    let msg = match auth
        .engine()
        .call()
        .sign_up(auth.tenant_id(), &form.email, &hash, Timestamp::now_utc())
        .await
    {
        Ok(u) => format!("Signed up {}. Now sign in.", u.email),
        Err(err) => format!("Sign up failed: {err:?}"),
    };
    Html(render_panel(&auth, None, Some(&msg), None).await)
}

async fn htmx_sign_in(State(auth): State<AxumAuth>, Form(form): Form<HtmxCredentials>) -> Response {
    let now = Timestamp::now_utc();
    let engine = auth.engine();
    let Ok(attempt) = engine
        .call()
        .begin_sign_in(auth.tenant_id(), &form.email, now)
        .await
    else {
        return Html(render_panel(&auth, None, Some("Invalid credentials."), None).await)
            .into_response();
    };
    let stored = attempt.password_hash().to_owned();
    let rehash = attempt.needs_rehash();
    let raw_pw = Zeroizing::new(form.password);
    let verified = tokio::task::spawn_blocking(move || {
        if !verify_password(raw_pw.as_bytes(), &stored).unwrap_or(false) {
            return Ok((false, None));
        }
        let replacement = if rehash {
            Some(hash_password(raw_pw.as_bytes())?)
        } else {
            None
        };
        Ok::<_, AuthError>((true, replacement))
    })
    .await;

    let (verified_ok, replacement) = match verified {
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
        Ok(vaelx_auth::FinishedSignIn::Session(issued)) => {
            let user = auth
                .authenticate_session_cookie(issued.token().expose())
                .await
                .ok()
                .flatten();
            let html = render_panel(&auth, user.as_ref(), Some("Signed in via Axum."), None).await;
            let mut resp = Html(html).into_response();
            resp.headers_mut().append(
                header::SET_COOKIE,
                cookie_header(&auth, issued.token().expose(), false),
            );
            resp
        }
        _ => Html(render_panel(&auth, None, Some("Invalid credentials."), None).await)
            .into_response(),
    }
}

async fn htmx_sign_out(State(auth): State<AxumAuth>, headers: HeaderMap) -> Response {
    if let Some(raw) = extract_cookie(&headers, auth.session_cookie_name()) {
        let _ = auth
            .engine()
            .call()
            .sign_out(raw, Timestamp::now_utc())
            .await;
    }
    let mut resp = Html(render_panel(&auth, None, Some("Signed out."), None).await).into_response();
    resp.headers_mut()
        .append(header::SET_COOKIE, cookie_header(&auth, "", true));
    resp
}

async fn htmx_create_key(
    State(auth): State<AxumAuth>,
    headers: HeaderMap,
    Form(form): Form<HtmxKeyForm>,
) -> Html<String> {
    let Some(caller) = current_user(&auth, &headers).await else {
        return Html(render_panel(&auth, None, Some("Session required."), None).await);
    };
    let Some(keys) = auth.api_keys_client() else {
        return Html(render_panel(&auth, Some(&caller), Some("API keys disabled."), None).await);
    };
    let scopes: Vec<String> = form
        .scopes
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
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
        Ok(secret) => Html(
            render_panel(
                &auth,
                Some(&caller),
                Some("API key created."),
                Some(secret.expose()),
            )
            .await,
        ),
        Err(err) => Html(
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

async fn htmx_revoke_key(
    State(auth): State<AxumAuth>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(caller) = current_user(&auth, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Html(render_panel(&auth, None, Some("Session required."), None).await),
        )
            .into_response();
    };
    let Some(raw_cookie) = extract_cookie(&headers, auth.session_cookie_name()) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(sess) = auth
        .engine()
        .resolve_session(raw_cookie, Timestamp::now_utc())
        .await
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(key_id) = Id::parse_str(&raw_id) else {
        return Html(render_panel(&auth, Some(&caller), Some("Invalid key ID."), None).await)
            .into_response();
    };
    let msg = match auth.api_keys_client() {
        Some(keys) => match keys.revoke(&sess, key_id, Timestamp::now_utc()).await {
            Ok(()) => "API key revoked.".to_owned(),
            Err(err) => format!("Failed to revoke key: {err:?}"),
        },
        None => "API keys disabled.".to_owned(),
    };
    Html(render_panel(&auth, Some(&caller), Some(&msg), None).await).into_response()
}
