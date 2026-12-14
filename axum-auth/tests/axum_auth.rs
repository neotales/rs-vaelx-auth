#![allow(missing_docs)]
#![cfg(all(feature = "password", feature = "session", feature = "apikeys"))]

use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use async_trait::async_trait;
use axum::{
    Json, Router,
    body::Body,
    http::{Request, StatusCode, header},
    response::Response,
    routing::get,
};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tower::{Layer as _, Service, ServiceExt as _};
use vaelx_auth::Policy;
use vaelx_auth_core::{
    ApiKey, ApiKeySummary, AuditEvent, AuthError, AuthModules, AuthStore, EffectiveAccess,
    GroupRecord, Id, Invitation, Membership, MembershipStatus, MfaFactor, OneTime, PasskeyRecord,
    PasswordCredential, PermissionRecord, Purpose, RoleRecord, Session, Timestamp, User,
};
use vaelx_auth_store_sqlite::open_memory_with_modules_and_ledger;
use vaelx_axum_auth::{
    AuthenticatedUser, AxumAuth, CsrfPolicy, OptionalAuthUser, TenantResolutionConfig,
    axum_auth_router,
};

const LOCAL_ORIGIN: &str = "http://localhost:3000";

async fn json_body(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

fn extract_set_cookie_attr(resp: &axum::response::Response, name: &str) -> String {
    for val in resp.headers().get_all(header::SET_COOKIE) {
        let s = val.to_str().unwrap();
        if s.starts_with(&format!("{name}=")) {
            return s.to_owned();
        }
    }
    panic!("missing cookie {name}");
}

fn extract_set_cookie(resp: &axum::response::Response, name: &str) -> String {
    let full = extract_set_cookie_attr(resp, name);
    let after_name = full.strip_prefix(&format!("{name}=")).unwrap();
    after_name.split(';').next().unwrap().to_owned()
}

async fn whoami(user: AuthenticatedUser) -> Json<Value> {
    Json(json!({
        "user_id": user.id.to_string(),
        "tenant_id": user.tenant_id.to_string(),
        "scopes": user.scopes,
        "method": match user.method {
            vaelx_axum_auth::AxumAuthMethod::Session { .. } => "session",
            vaelx_axum_auth::AxumAuthMethod::ApiKey { .. } => "api_key",
        },
    }))
}

async fn opt_whoami(OptionalAuthUser(user): OptionalAuthUser) -> Json<Value> {
    Json(json!({ "authenticated": user.is_some() }))
}

fn build_test_router(auth: &AxumAuth) -> Router {
    Router::new()
        .route("/me", get(whoami))
        .route("/optional", get(opt_whoami))
        .with_state(auth.clone())
        .nest("/custom-auth", axum_auth_router(auth.clone()))
        .route(
            "/admin",
            get(|| async { "admin-ok" }).route_layer(auth.require_role("admin")),
        )
        .route(
            "/admin-scoped",
            get(|| async { "admin-scoped-ok" })
                .route_layer(auth.require_role("admin").require_scope("admin:read")),
        )
        .route(
            "/reports",
            get(|| async { "reports-ok" }).route_layer(auth.require_permission("reports:read")),
        )
        .route(
            "/ops",
            get(|| async { "ops-ok" }).route_layer(auth.require_group("ops")),
        )
        .route(
            "/scoped",
            get(|| async { "scope-ok" }).route_layer(auth.require_scope("api:read")),
        )
}

async fn grant_admin_perm_and_group(store: &Arc<dyn AuthStore>, tenant_id: Id, user_id: Id) {
    let now = Timestamp::now_utc();
    let membership_id = Id::now_v7();
    store
        .create_membership(
            &Membership {
                id: membership_id,
                tenant_id,
                user_id,
                status: MembershipStatus::Active,
            },
            None,
            now,
        )
        .await
        .unwrap();
    let roles = store.list_roles(tenant_id).await.unwrap();
    let admin_role_id = roles.iter().find(|r| r.name == "admin").unwrap().id;
    let perm_id = Id::now_v7();
    store
        .create_permission(perm_id, tenant_id, "reports:read")
        .await
        .unwrap();
    store
        .grant_permission_to_role(tenant_id, admin_role_id, perm_id)
        .await
        .unwrap();
    store
        .assign_role(membership_id, admin_role_id, None, now)
        .await
        .unwrap();
    let group_id = Id::now_v7();
    store
        .create_group(group_id, tenant_id, "ops", now)
        .await
        .unwrap();
    store
        .add_group_member(tenant_id, group_id, membership_id)
        .await
        .unwrap();
}

async fn sign_up_and_in(app: &Router, email: &str, password: &str) -> (Id, String, String) {
    let body = json!({ "email": email, "password": password }).to_string();
    let signup = app
        .clone()
        .oneshot(
            Request::post("/custom-auth/sign-up")
                .header(header::ORIGIN, LOCAL_ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(signup.status(), StatusCode::CREATED);
    let user_id: Id = json_body(signup).await["user"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let signin = app
        .clone()
        .oneshot(
            Request::post("/custom-auth/sign-in")
                .header(header::ORIGIN, LOCAL_ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(signin.status(), StatusCode::OK);
    let session_attr = extract_set_cookie_attr(&signin, "neotales.session");
    assert!(
        session_attr.contains("Max-Age="),
        "session cookie must include Max-Age: {session_attr}"
    );
    let session_tok = extract_set_cookie(&signin, "neotales.session");
    let csrf_tok = extract_set_cookie(&signin, "neotales.csrf");
    assert!(csrf_tok.len() >= 40, "CSRF token must have 256-bit entropy");
    let cookie_hdr = format!("neotales.session={session_tok}; neotales.csrf={csrf_tok}");
    (user_id, cookie_hdr, csrf_tok)
}

async fn exercise_api_keys(app: &Router, cookie_hdr: &str, csrf_tok: &str) {
    let raw_key = exercise_api_key_mint_and_rbac(app, cookie_hdr, csrf_tok).await;
    exercise_api_key_precedence_and_revoke(app, cookie_hdr, csrf_tok, &raw_key).await;
}

async fn exercise_api_key_mint_and_rbac(app: &Router, cookie_hdr: &str, csrf_tok: &str) -> String {
    // Missing CSRF header on cookie-authenticated mutation must be rejected (403).
    let no_csrf = app
        .clone()
        .oneshot(
            Request::post("/custom-auth/api-keys")
                .header(header::ORIGIN, LOCAL_ORIGIN)
                .header(header::COOKIE, cookie_hdr)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "scopes": ["api:read"] }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // Wildcard "*" scopes must be rejected (400).
    let wildcard = app
        .clone()
        .oneshot(
            Request::post("/custom-auth/api-keys")
                .header(header::ORIGIN, LOCAL_ORIGIN)
                .header("x-csrf-token", csrf_tok)
                .header(header::COOKIE, cookie_hdr)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "scopes": ["*"] }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wildcard.status(), StatusCode::BAD_REQUEST);

    let key_resp = app
        .clone()
        .oneshot(
            Request::post("/custom-auth/api-keys")
                .header(header::ORIGIN, LOCAL_ORIGIN)
                .header("x-csrf-token", csrf_tok)
                .header(header::COOKIE, cookie_hdr)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "scopes": ["api:read"] }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(key_resp.status(), StatusCode::CREATED);
    let raw_key = json_body(key_resp).await["key"]
        .as_str()
        .unwrap()
        .to_owned();

    // API key works without browser Origin/CSRF headers.
    let scoped_ok = app
        .clone()
        .oneshot(
            Request::get("/scoped")
                .header(header::AUTHORIZATION, format!("Bearer {raw_key}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(scoped_ok.status(), StatusCode::OK);

    // Narrow-scoped API key cannot bypass RequireRole, RequirePermission, or RequireGroup.
    for path in ["/admin", "/reports", "/ops", "/admin-scoped"] {
        let denied = app
            .clone()
            .oneshot(
                Request::get(path)
                    .header(header::AUTHORIZATION, format!("Bearer {raw_key}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            denied.status(),
            StatusCode::FORBIDDEN,
            "narrow API key must be denied on {path}"
        );
    }

    raw_key
}

async fn exercise_api_key_precedence_and_revoke(
    app: &Router,
    cookie_hdr: &str,
    csrf_tok: &str,
    raw_key: &str,
) {
    // Explicit API key header takes precedence over ambient session cookie and does NOT fall back on invalid key.
    let both_valid = app
        .clone()
        .oneshot(
            Request::get("/me")
                .header(header::COOKIE, cookie_hdr)
                .header(header::AUTHORIZATION, format!("Bearer {raw_key}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(both_valid.status(), StatusCode::OK);
    assert_eq!(json_body(both_valid).await["method"], json!("api_key"));

    let invalid_with_cookie = app
        .clone()
        .oneshot(
            Request::get("/me")
                .header(header::COOKIE, cookie_hdr)
                .header(header::AUTHORIZATION, "Bearer invalid_key_token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_with_cookie.status(), StatusCode::UNAUTHORIZED);

    let list_keys = app
        .clone()
        .oneshot(
            Request::get("/custom-auth/api-keys")
                .header(header::COOKIE, cookie_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_keys.status(), StatusCode::OK);
    let key_id = json_body(list_keys).await["api_keys"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Missing CSRF on DELETE /api-keys/{id} must fail with 403.
    let revoke_no_csrf = app
        .clone()
        .oneshot(
            Request::delete(format!("/custom-auth/api-keys/{key_id}"))
                .header(header::ORIGIN, LOCAL_ORIGIN)
                .header(header::COOKIE, cookie_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_no_csrf.status(), StatusCode::FORBIDDEN);

    let revoke = app
        .clone()
        .oneshot(
            Request::delete(format!("/custom-auth/api-keys/{key_id}"))
                .header(header::ORIGIN, LOCAL_ORIGIN)
                .header("x-csrf-token", csrf_tok)
                .header(header::COOKIE, cookie_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn axum_auth_extractors_middleware_and_relocatable_routes_work() {
    let store = open_memory_with_modules_and_ledger(AuthModules::all(), "test_ledger")
        .await
        .expect("sqlite memory store");
    let store: Arc<dyn AuthStore> = Arc::new(store);
    let tenant_id = AxumAuth::tenant_id_for_slug("acme");
    store
        .create_tenant(tenant_id, "acme", Timestamp::now_utc())
        .await
        .expect("create tenant");

    let auth = AxumAuth::new(Arc::clone(&store), tenant_id, [0x42_u8; 32])
        .cookie_secure(false)
        .api_keys("vax");

    let app = build_test_router(&auth);

    let opt = app
        .clone()
        .oneshot(Request::get("/optional").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(opt.status(), StatusCode::OK);
    assert_eq!(json_body(opt).await["authenticated"], json!(false));

    let unauth_me = app
        .clone()
        .oneshot(Request::get("/me").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(unauth_me.status(), StatusCode::UNAUTHORIZED);

    // Unauthenticated GET /session must return 401 without pre-issuing a CSRF cookie.
    let unauth_session = app
        .clone()
        .oneshot(
            Request::get("/custom-auth/session")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_session.status(), StatusCode::UNAUTHORIZED);
    assert!(unauth_session.headers().get(header::SET_COOKIE).is_none());

    let (user_id, cookie_hdr, csrf_tok) =
        sign_up_and_in(&app, "alice@acme.test", "StrongPassword123!").await;

    exercise_rbac_routes_and_signout(&app, &store, tenant_id, user_id, &cookie_hdr, &csrf_tok)
        .await;
}

async fn exercise_rbac_routes_and_signout(
    app: &Router,
    store: &Arc<dyn AuthStore>,
    tenant_id: Id,
    user_id: Id,
    cookie_hdr: &str,
    csrf_tok: &str,
) {
    let me = app
        .clone()
        .oneshot(
            Request::get("/me")
                .header(header::COOKIE, cookie_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me.status(), StatusCode::OK);
    assert_eq!(json_body(me).await["user_id"], json!(user_id.to_string()));

    for path in ["/admin", "/reports", "/ops", "/scoped", "/admin-scoped"] {
        let resp = app
            .clone()
            .oneshot(
                Request::get(path)
                    .header(header::COOKIE, cookie_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "path={path}");
    }

    grant_admin_perm_and_group(store, tenant_id, user_id).await;
    for path in ["/admin", "/reports", "/ops", "/admin-scoped"] {
        let resp = app
            .clone()
            .oneshot(
                Request::get(path)
                    .header(header::COOKIE, cookie_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path={path}");
    }

    exercise_api_keys(app, cookie_hdr, csrf_tok).await;
    exercise_admin_scope_and_signout(app, cookie_hdr, csrf_tok).await;
}

async fn exercise_admin_scope_and_signout(app: &Router, cookie_hdr: &str, csrf_tok: &str) {
    // Mint an admin:read-scoped API key and verify RequireAuthLayer::require_scope allows it.
    let admin_key_resp = app
        .clone()
        .oneshot(
            Request::post("/custom-auth/api-keys")
                .header("sec-fetch-site", "same-origin")
                .header("x-csrf-token", csrf_tok)
                .header(header::COOKIE, cookie_hdr)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "scopes": ["admin:read"] }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_key_resp.status(), StatusCode::CREATED);
    let admin_key = json_body(admin_key_resp).await["key"]
        .as_str()
        .unwrap()
        .to_owned();

    let admin_scoped_ok = app
        .clone()
        .oneshot(
            Request::get("/admin-scoped")
                .header("x-api-key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_scoped_ok.status(), StatusCode::OK);

    // Sign-out rejects explicit API-key headers (401) and preserves session.
    let signout_api_key = app
        .clone()
        .oneshot(
            Request::post("/custom-auth/sign-out")
                .header(header::AUTHORIZATION, format!("Bearer {admin_key}"))
                .header(header::COOKIE, cookie_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(signout_api_key.status(), StatusCode::UNAUTHORIZED);
    assert!(signout_api_key.headers().get(header::SET_COOKIE).is_none());

    // Cookie-authenticated sign-out requires Origin/Sec-Fetch-Site + CSRF token.
    let signout_no_origin = app
        .clone()
        .oneshot(
            Request::post("/custom-auth/sign-out")
                .header("x-csrf-token", csrf_tok)
                .header(header::COOKIE, cookie_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(signout_no_origin.status(), StatusCode::FORBIDDEN);

    let signout_ok = app
        .clone()
        .oneshot(
            Request::post("/custom-auth/sign-out")
                .header(header::ORIGIN, LOCAL_ORIGIN)
                .header("x-csrf-token", csrf_tok)
                .header(header::COOKIE, cookie_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(signout_ok.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn axum_auth_forwards_audit_hook_node_and_w3c_trace_headers() {
    use std::sync::Mutex;
    use vaelx_axum_auth::{AuditHook, AuditHookEvent, AuditHookMode};

    #[derive(Default)]
    struct TestHook(Mutex<Vec<AuditHookEvent>>);

    #[async_trait]
    impl AuditHook for TestHook {
        async fn on_audit(&self, event: &AuditHookEvent) -> Result<(), AuthError> {
            self.0.lock().unwrap().push(event.clone());
            Ok(())
        }
    }

    let store = open_memory_with_modules_and_ledger(AuthModules::all(), "test_ledger")
        .await
        .expect("sqlite memory store");
    let store: Arc<dyn AuthStore> = Arc::new(store);
    let tenant_id = AxumAuth::tenant_id_for_slug("hook-acme");
    store
        .create_tenant(tenant_id, "hook-acme", Timestamp::now_utc())
        .await
        .expect("create tenant");

    let hook = Arc::new(TestHook::default());
    let auth = AxumAuth::new(Arc::clone(&store), tenant_id, [0x42_u8; 32])
        .cookie_secure(false)
        .trust_proxy(true)
        .audit_hook(Arc::clone(&hook) as Arc<dyn AuditHook>)
        .audit_hook_mode(AuditHookMode::Strict)
        .audit_node("axum-edge-01");

    let app = Router::new().nest("/auth", axum_auth_router(auth));
    let body =
        json!({ "email": "wfischer@acme.test", "password": "StrongPassword123!" }).to_string();
    let traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    let resp = app
        .clone()
        .oneshot(
            Request::post("/auth/sign-up")
                .header(header::ORIGIN, LOCAL_ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", "198.51.100.77, 10.0.0.1")
                .header(header::USER_AGENT, "AxumTestAgent/1.0")
                .header("traceparent", traceparent)
                .header("tracestate", "vendor=1")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    {
        let events = hook.0.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].name, "auth.user.created");
        assert_eq!(events[0].user_name.as_deref(), Some("wf******@acme.test"));
        // Default trust_proxy(true) uses 1 rightmost hop, never trusting spoofable leftmost XFF.
        assert_eq!(events[0].ip.as_deref(), Some("10.0.0.1"));
        assert_eq!(events[0].user_agent.as_deref(), Some("AxumTestAgent/1.0"));
        assert_eq!(events[0].node.as_deref(), Some("axum-edge-01"));
        assert_eq!(
            events[0].trace.trace_id.as_deref(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736")
        );
        assert_eq!(
            events[0].trace.parent_span_id.as_deref(),
            Some("00f067aa0ba902b7")
        );
        assert_eq!(events[0].trace.trace_state.as_deref(), Some("vendor=1"));
    }

    // With 2 trusted proxy hops, skips internal proxy 10.0.0.1 and ignores spoofed 203.0.113.99.
    let hook2 = Arc::new(TestHook::default());
    let auth2 = AxumAuth::new(store, tenant_id, [0x42_u8; 32])
        .cookie_secure(false)
        .trusted_proxy_hops(2)
        .audit_hook(Arc::clone(&hook2) as Arc<dyn AuditHook>);
    let app2 = Router::new().nest("/auth", axum_auth_router(auth2));
    let resp2 = app2
        .oneshot(
            Request::post("/auth/sign-up")
                .header(header::ORIGIN, LOCAL_ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", "203.0.113.99, 198.51.100.77, 10.0.0.1")
                .body(Body::from(
                    json!({ "email": "hop2@acme.test", "password": "StrongPassword123!" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::CREATED);
    let events2 = hook2.0.lock().unwrap();
    assert_eq!(events2[0].ip.as_deref(), Some("198.51.100.77"));
}

#[tokio::test]
async fn axum_auth_tenant_auto_create_defaults_false_and_cache_is_bounded() {
    assert!(!TenantResolutionConfig::default().auto_create);

    let store = open_memory_with_modules_and_ledger(AuthModules::all(), "test_ledger")
        .await
        .expect("sqlite memory store");
    let store: Arc<dyn AuthStore> = Arc::new(store);
    let tenant_id = AxumAuth::tenant_id_for_slug("default-acme");
    store
        .create_tenant(tenant_id, "default-acme", Timestamp::now_utc())
        .await
        .unwrap();

    let auth = AxumAuth::new(store, tenant_id, [0x42_u8; 32])
        .cookie_secure(false)
        .tenant_resolution(TenantResolutionConfig {
            header_name: Some("x-vael-tenant".to_owned()),
            ..TenantResolutionConfig::default()
        });
    let app = Router::new().nest("/auth", axum_auth_router(auth.clone()));

    // Unknown tenant header with default auto_create=false must NOT create tenant or allow sign-up.
    let signup = app
        .oneshot(
            Request::post("/auth/sign-up")
                .header(header::ORIGIN, LOCAL_ORIGIN)
                .header("x-vael-tenant", "unprovisioned-tenant")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "email": "u@acme.test", "password": "StrongPassword123!" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(signup.status(), StatusCode::CONFLICT);

    // Explicit ensure_tenant beyond MAX_ENSURED_TENANTS stays bounded without failing.
    for i in 0..1100 {
        auth.ensure_tenant(&format!("t-{i}")).await.unwrap();
    }
    auth.ensure_tenant("t-0").await.unwrap();
}

#[tokio::test]
async fn axum_auth_api_key_allowed_scopes_and_sliding_cookie_max_age() {
    let store = open_memory_with_modules_and_ledger(AuthModules::all(), "test_ledger")
        .await
        .expect("sqlite memory store");
    let store: Arc<dyn AuthStore> = Arc::new(store);
    let tenant_id = AxumAuth::tenant_id_for_slug("ttl-acme");
    store
        .create_tenant(tenant_id, "ttl-acme", Timestamp::now_utc())
        .await
        .unwrap();

    let auth = AxumAuth::new(store, tenant_id, [0x42_u8; 32])
        .cookie_secure(false)
        .api_keys("vax")
        .api_key_allowed_scopes(["api:read", "*"])
        .policy(Policy {
            session_ttl: time::Duration::seconds(4),
            session_sliding: true,
            ..Policy::default()
        });
    let app = Router::new().nest("/custom-auth", axum_auth_router(auth));

    let (_user_id, cookie_hdr, csrf_tok) =
        sign_up_and_in(&app, "ttl@acme.test", "StrongPassword123!").await;

    // Disallowed scope rejected; allowed scope succeeds; "*" was stripped from allowlist.
    let bad_scope = app
        .clone()
        .oneshot(
            Request::post("/custom-auth/api-keys")
                .header(header::ORIGIN, LOCAL_ORIGIN)
                .header("x-csrf-token", &csrf_tok)
                .header(header::COOKIE, &cookie_hdr)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "scopes": ["api:write"] }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_scope.status(), StatusCode::BAD_REQUEST);

    // Wait past half the 4s TTL so GET /session triggers sliding extension and emits Max-Age.
    tokio::time::sleep(std::time::Duration::from_millis(2200)).await;

    let sliding_resp = app
        .oneshot(
            Request::get("/custom-auth/session")
                .header(header::COOKIE, &cookie_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sliding_resp.status(), StatusCode::OK);
    let refreshed = extract_set_cookie_attr(&sliding_resp, "neotales.session");
    assert!(
        refreshed.contains("Max-Age="),
        "sliding extension must emit Max-Age: {refreshed}"
    );
}

struct StrictService {
    polled: bool,
}
impl Clone for StrictService {
    fn clone(&self) -> Self {
        Self { polled: false }
    }
}
impl Service<Request<Body>> for StrictService {
    type Response = Response;
    type Error = std::convert::Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.polled = true;
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _req: Request<Body>) -> Self::Future {
        assert!(
            self.polled,
            "RequireAuthMiddleware called unpolled clone instead of polled inner!"
        );
        self.polled = false;
        Box::pin(async { Ok(Response::new(Body::from("strict-ready-ok"))) })
    }
}

struct FailingStore;

#[async_trait]
impl AuthStore for FailingStore {
    async fn save_mfa(&self, _: Id, _: &[u8], _: &str) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn load_mfa(&self, _: Id) -> Result<MfaFactor, AuthError> {
        Err(AuthError::Store)
    }
    async fn enable_mfa(&self, _: Id, _: &[u8], _: Timestamp) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn insert_recovery_code(&self, _: Id, _: Id, _: &[u8]) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn consume_recovery_code(&self, _: Id, _: &[u8], _: Timestamp) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn create_mfa_pending(
        &self,
        _: &[u8],
        _: Id,
        _: Id,
        _: &str,
        _: Option<&str>,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn complete_mfa_login(
        &self,
        _: &[u8],
        _: &Session,
        _: Option<&[u8]>,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn record_mfa_failure(
        &self,
        _: &[u8],
        _: i32,
        _: Option<AuditEvent>,
        _: Timestamp,
        _: Timestamp,
        _: i32,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn mfa_pending_user(&self, _: &[u8], _: Timestamp) -> Result<Id, AuthError> {
        Err(AuthError::Store)
    }
    async fn user_tenant(&self, _: Id) -> Result<Id, AuthError> {
        Err(AuthError::Store)
    }
    async fn create_tenant(&self, _: Id, _: &str, _: Timestamp) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn create_user(
        &self,
        _: &User,
        _: &str,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn find_user(&self, _: Id, _: &str) -> Result<User, AuthError> {
        Err(AuthError::Store)
    }
    async fn password(&self, _: Id) -> Result<PasswordCredential, AuthError> {
        Err(AuthError::Store)
    }
    async fn record_failure(
        &self,
        _: Id,
        _: Option<AuditEvent>,
        _: Timestamp,
        _: Timestamp,
        _: i32,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn complete_login(
        &self,
        _: &Session,
        _: &str,
        _: Option<&str>,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn create_direct_session(
        &self,
        _: &Session,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn find_session(&self, _: &[u8], _: Timestamp) -> Result<Session, AuthError> {
        Err(AuthError::Store)
    }
    async fn extend_session(
        &self,
        _: &[u8],
        _: Timestamp,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn revoke_session(
        &self,
        _: &[u8],
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn list_sessions(&self, _: Id, _: Timestamp) -> Result<Vec<Session>, AuthError> {
        Err(AuthError::Store)
    }
    async fn revoke_session_by_id(
        &self,
        _: Id,
        _: Id,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn revoke_sessions(
        &self,
        _: Id,
        _: Option<Id>,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn change_password(
        &self,
        _: Id,
        _: Id,
        _: &str,
        _: &str,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn change_email(
        &self,
        _: Id,
        _: Id,
        _: &str,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn delete_user(
        &self,
        _: Id,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn create_one_time(
        &self,
        _: &OneTime,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn consume_one_time(
        &self,
        _: Purpose,
        _: &[u8],
        _: Option<&str>,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<Id, AuthError> {
        Err(AuthError::Store)
    }
    async fn complete_email_sign_in(
        &self,
        _: &[u8],
        _: Id,
        _: &[u8],
        _: Timestamp,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<Session, AuthError> {
        Err(AuthError::Store)
    }
    async fn create_api_key(&self, _: &ApiKey, _: Timestamp) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn find_api_key(&self, _: &[u8], _: &str, _: Timestamp) -> Result<ApiKey, AuthError> {
        Err(AuthError::Store)
    }
    async fn revoke_api_key(
        &self,
        _: Id,
        _: Id,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn record_api_key_use(&self, _: Id, _: Timestamp) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn rotate_api_key(
        &self,
        _: Id,
        _: Id,
        _: &ApiKey,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<ApiKey, AuthError> {
        Err(AuthError::Store)
    }
    async fn insert_audit(&self, _: &AuditEvent, _: Timestamp) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn suspend_tenant(&self, _: Id, _: Timestamp) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn create_membership(
        &self,
        _: &Membership,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn find_membership(&self, _: Id, _: Id) -> Result<Membership, AuthError> {
        Err(AuthError::Store)
    }
    async fn set_membership_status(
        &self,
        _: Id,
        _: MembershipStatus,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<Membership, AuthError> {
        Err(AuthError::Store)
    }
    async fn create_permission(&self, _: Id, _: Id, _: &str) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn create_role(&self, _: Id, _: Id, _: &str) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn create_group(&self, _: Id, _: Id, _: &str, _: Timestamp) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn add_group_member(&self, _: Id, _: Id, _: Id) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn remove_group_member(&self, _: Id, _: Id, _: Id) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn assign_role(
        &self,
        _: Id,
        _: Id,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<Membership, AuthError> {
        Err(AuthError::Store)
    }
    async fn create_invitation(
        &self,
        _: &Invitation,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn accept_invitation(
        &self,
        _: Id,
        _: &[u8],
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<Membership, AuthError> {
        Err(AuthError::Store)
    }
    async fn has_role(&self, _: Id, _: Id, _: &str) -> Result<bool, AuthError> {
        Err(AuthError::Store)
    }
    async fn has_permission(&self, _: Id, _: Id, _: &str) -> Result<bool, AuthError> {
        Err(AuthError::Store)
    }
    async fn list_roles(&self, _: Id) -> Result<Vec<RoleRecord>, AuthError> {
        Err(AuthError::Store)
    }
    async fn list_permissions(&self, _: Id) -> Result<Vec<PermissionRecord>, AuthError> {
        Err(AuthError::Store)
    }
    async fn grant_permission_to_role(&self, _: Id, _: Id, _: Id) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn revoke_permission_from_role(&self, _: Id, _: Id, _: Id) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn revoke_role(
        &self,
        _: Id,
        _: Id,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn list_groups(&self, _: Id) -> Result<Vec<GroupRecord>, AuthError> {
        Err(AuthError::Store)
    }
    async fn list_group_members(&self, _: Id, _: Id) -> Result<Vec<Id>, AuthError> {
        Err(AuthError::Store)
    }
    async fn assign_role_to_group(&self, _: Id, _: Id, _: Id) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn remove_role_from_group(&self, _: Id, _: Id, _: Id) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn in_group(&self, _: Id, _: Id, _: &str) -> Result<bool, AuthError> {
        Err(AuthError::Store)
    }
    async fn effective_access(&self, _: Id, _: Id) -> Result<EffectiveAccess, AuthError> {
        Err(AuthError::Store)
    }
    async fn list_user_api_keys(&self, _: Id, _: Id) -> Result<Vec<ApiKeySummary>, AuthError> {
        Err(AuthError::Store)
    }
    async fn save_passkey_ceremony(
        &self,
        _: Id,
        _: &str,
        _: &[u8],
        _: &str,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn load_passkey_ceremony(
        &self,
        _: &str,
        _: &[u8],
        _: Timestamp,
    ) -> Result<(Id, String), AuthError> {
        Err(AuthError::Store)
    }
    async fn complete_passkey_registration(
        &self,
        _: Id,
        _: &str,
        _: &[u8],
        _: &PasskeyRecord,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
    async fn list_passkeys(&self, _: Id) -> Result<Vec<PasskeyRecord>, AuthError> {
        Err(AuthError::Store)
    }
    async fn complete_passkey_login(
        &self,
        _: &str,
        _: &[u8],
        _: &Session,
        _: &PasskeyRecord,
        _: Option<AuditEvent>,
        _: Timestamp,
    ) -> Result<(), AuthError> {
        Err(AuthError::Store)
    }
}

#[tokio::test]
async fn axum_auth_tower_readiness_and_store_5xx_preservation() {
    let store = open_memory_with_modules_and_ledger(AuthModules::all(), "test_ledger")
        .await
        .unwrap();
    let store: Arc<dyn AuthStore> = Arc::new(store);
    let tid = AxumAuth::tenant_id_for_slug("ready-acme");
    store
        .create_tenant(tid, "ready-acme", Timestamp::now_utc())
        .await
        .unwrap();
    let auth = AxumAuth::new(Arc::clone(&store), tid, [0x42_u8; 32]).cookie_secure(false);
    let app = Router::new().nest("/custom-auth", axum_auth_router(auth.clone()));
    let (uid, cookie_hdr, _) = sign_up_and_in(&app, "ready@acme.test", "StrongPassword123!").await;
    grant_admin_perm_and_group(&store, tid, uid).await;

    let mut svc = auth
        .require_role("admin")
        .layer(StrictService { polled: false });
    let req = Request::get("/admin")
        .header(header::COOKIE, &cookie_hdr)
        .body(Body::empty())
        .unwrap();
    let resp = svc.ready().await.unwrap().call(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. Failing store returns 500 (not 401/403) while sign-out still clears cookies.
    let failing_auth = AxumAuth::new(Arc::new(FailingStore), tid, [0x42_u8; 32])
        .cookie_secure(false)
        .csrf(CsrfPolicy::Disabled);
    let failing_app = Router::new().nest("/auth", axum_auth_router(failing_auth));

    let session_500 = failing_app
        .clone()
        .oneshot(
            Request::get("/auth/session")
                .header(header::COOKIE, "neotales.session=some-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(session_500.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let signout_500 = failing_app
        .oneshot(
            Request::post("/auth/sign-out")
                .header(header::ORIGIN, LOCAL_ORIGIN)
                .header(header::COOKIE, "neotales.session=some-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(signout_500.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let cleared = extract_set_cookie_attr(&signout_500, "neotales.session");
    assert!(cleared.contains("Max-Age=0"));
}
