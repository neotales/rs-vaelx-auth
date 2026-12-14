#![allow(missing_docs)]
#![cfg(all(feature = "password", feature = "session", feature = "apikeys"))]

use std::sync::Arc;

use axum::{
    Json, Router,
    body::Body,
    http::{Request, StatusCode, header},
    routing::get,
};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use vaelx_auth_core::{AuthModules, AuthStore, Id, MembershipStatus, Timestamp};
use vaelx_auth_store_sqlite::open_memory_with_modules_and_ledger;
use vaelx_axum_auth::{AuthenticatedUser, AxumAuth, OptionalAuthUser, axum_auth_router};

async fn json_body(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

fn extract_set_cookie(resp: &axum::response::Response, name: &str) -> String {
    for val in resp.headers().get_all(header::SET_COOKIE) {
        let s = val.to_str().unwrap();
        if let Some(rest) = s.strip_prefix(&format!("{name}=")) {
            return rest.split(';').next().unwrap().to_owned();
        }
    }
    panic!("missing cookie {name}");
}

async fn whoami(user: AuthenticatedUser) -> Json<Value> {
    Json(json!({
        "user_id": user.id.to_string(),
        "tenant_id": user.tenant_id.to_string(),
        "scopes": user.scopes,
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
            &vaelx_auth_core::Membership {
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

async fn exercise_api_keys(app: &Router, cookie_hdr: &str) {
    let key_resp = app
        .clone()
        .oneshot(
            Request::post("/custom-auth/api-keys")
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

    let revoke = app
        .clone()
        .oneshot(
            Request::delete(format!("/custom-auth/api-keys/{key_id}"))
                .header(header::COOKIE, cookie_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke.status(), StatusCode::NO_CONTENT);
}

async fn sign_up_and_in(app: &Router, email: &str, password: &str) -> (Id, String) {
    let body = json!({ "email": email, "password": password }).to_string();
    let signup = app
        .clone()
        .oneshot(
            Request::post("/custom-auth/sign-up")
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
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(signin.status(), StatusCode::OK);
    let cookie_hdr = format!(
        "neotales.session={}",
        extract_set_cookie(&signin, "neotales.session")
    );
    (user_id, cookie_hdr)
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

    let (user_id, cookie_hdr) = sign_up_and_in(&app, "alice@acme.test", "StrongPassword123!").await;

    let me = app
        .clone()
        .oneshot(
            Request::get("/me")
                .header(header::COOKIE, &cookie_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me.status(), StatusCode::OK);
    assert_eq!(json_body(me).await["user_id"], json!(user_id.to_string()));

    for path in ["/admin", "/reports", "/ops", "/scoped"] {
        let resp = app
            .clone()
            .oneshot(
                Request::get(path)
                    .header(header::COOKIE, &cookie_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "path={path}");
    }

    grant_admin_perm_and_group(&store, tenant_id, user_id).await;
    for path in ["/admin", "/reports", "/ops"] {
        let resp = app
            .clone()
            .oneshot(
                Request::get(path)
                    .header(header::COOKIE, &cookie_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path={path}");
    }

    exercise_api_keys(&app, &cookie_hdr).await;
}

#[tokio::test]
async fn axum_auth_forwards_audit_hook_node_and_w3c_trace_headers() {
    use std::sync::Mutex;
    use vaelx_axum_auth::{AuditHook, AuditHookEvent, AuditHookMode};

    #[derive(Default)]
    struct TestHook(Mutex<Vec<AuditHookEvent>>);

    #[async_trait::async_trait]
    impl AuditHook for TestHook {
        async fn on_audit(&self, event: &AuditHookEvent) -> Result<(), vaelx_auth_core::AuthError> {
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
    let auth = AxumAuth::new(store, tenant_id, [0x42_u8; 32])
        .cookie_secure(false)
        .trust_proxy(true)
        .audit_hook(Arc::clone(&hook) as Arc<dyn AuditHook>)
        .audit_hook_mode(AuditHookMode::Strict)
        .audit_node("axum-edge-01");

    let app = axum::Router::new().nest("/auth", axum_auth_router(auth));
    let body =
        json!({ "email": "wfischer@acme.test", "password": "StrongPassword123!" }).to_string();
    let traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    let resp = app
        .clone()
        .oneshot(
            Request::post("/auth/sign-up")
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

    let events = hook.0.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].name, "auth.user.created");
    assert_eq!(events[0].user_name.as_deref(), Some("wf******@acme.test"));
    assert_eq!(events[0].ip.as_deref(), Some("198.51.100.77"));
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
