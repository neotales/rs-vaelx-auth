//! End-to-end HTTP integration tests for `vaelx-laravel-auth`.
#![cfg(all(
    feature = "sqlite",
    feature = "password",
    feature = "session",
    feature = "apikeys"
))]

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use laravel::Application;
use laravel::auth::{Access, Authenticate, Authenticated, policy};
use laravel::container::Inject;
use laravel::http::{Json, Request, StatusCode};
use laravel::testing::prelude::*;
use serde_json::json;
use vaelx_laravel_auth::{
    AuthMethod, AuthStore, Id, MembershipStatus, RequireGroup, RequirePermission, RequireRole,
    RequireScope, Timestamp, TokenKind, VaelApiKeyGuard, VaelAuth, VaelAuthConfig, VaelAuthExt,
    VaelGuard, VaelUser, auth_migration_modules,
};
use vaelx_laravel_dbapi::{DbapiConfig, DbapiExt, DbapiManager};

fn test_app_key() -> String {
    format!(
        "base64:{}",
        base64::engine::general_purpose::STANDARD.encode([0x22_u8; 32])
    )
}

const TEST_DIGEST_KEY: [u8; 32] = [0x42_u8; 32];
const LOCAL_ORIGIN: &str = "http://localhost:3000";
const CSRF_TOKEN: &str = "csrf-test-token-123";

struct ReportPolicy;

#[policy]
impl ReportPolicy {
    fn create(user: &VaelUser, is_editor: bool) -> Access {
        if is_editor || user.has_scope("reports:write") {
            Access::allow()
        } else {
            Access::deny("Missing editor role or reports:write scope.")
        }
    }
}

type ProofRecordList = Arc<Mutex<Vec<(String, TokenKind, String)>>>;

fn build_app(on_proof_sink: Option<ProofRecordList>) -> Application {
    let mut cfg = VaelAuthConfig::from_dbapi("acme", TEST_DIGEST_KEY)
        .cookie_secure(false)
        .api_keys("vsp")
        .roles(true)
        .auditing(true);

    if let Some(sink) = on_proof_sink {
        cfg = cfg.on_proof(move |email, kind, secret| {
            sink.lock()
                .unwrap()
                .push((email.to_owned(), kind, secret.expose().to_owned()));
        });
    }

    Application::configure()
        .with_env("APP_KEY", test_app_key())
        .with_env("SESSION_DRIVER", "database")
        .with_dbapi(DbapiConfig::sqlite_memory())
        .with_vael_auth(cfg)
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .get("/protected", |user: Authenticated<VaelUser>| async move {
                        let method = match &user.auth_method {
                            AuthMethod::Session { .. } => "session",
                            AuthMethod::ApiKey { .. } => "api_key",
                            AuthMethod::LaravelSession => "laravel_session",
                        };
                        Json(json!({
                            "user_id": user.id.to_string(),
                            "tenant_id": user.tenant_id.to_string(),
                            "method": method,
                        }))
                    })
                    .middleware(VaelAuth::middleware());

                route
                    .post(
                        "/reports",
                        |auth: Inject<VaelAuth>,
                         user: Authenticated<VaelUser>,
                         req: Request| async move {
                            let is_editor = auth
                                .has_role(user.id, "editor")
                                .await
                                .map_err(|_| laravel::abort_with(500, "rbac check failed"))?;
                            req.authorize(ReportPolicy::create, is_editor).await?;
                            Ok::<_, laravel::Error>(StatusCode::CREATED)
                        },
                    )
                    .middleware(Authenticate::via::<VaelGuard>());
            });

            routing.api(|route| {
                route
                    .get("/keys-only", |user: Authenticated<VaelUser>| async move {
                        Json(json!({
                            "user_id": user.id.to_string(),
                            "scopes": user.scopes,
                        }))
                    })
                    .middleware(Authenticate::via::<VaelApiKeyGuard>());
            });
        })
        .create()
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn vael_auth_replaces_builtin_laravel_auth_end_to_end() {
    let app = build_app(None);
    app.boot().await.expect("boot app");

    // 1. Fail-closed Origin + CSRF checks on state-changing routes.
    app.post("/auth/sign-up")
        .json(json!({
            "email": "alice@example.test",
            "password": "correct horse battery staple"
        }))
        .await
        .assert_status(403);

    app.post("/auth/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .json(json!({
            "email": "alice@example.test",
            "password": "correct horse battery staple"
        }))
        .await
        .assert_status(403);

    // 2. Successful sign-up with valid Origin + double-submit CSRF.
    let signup = app
        .post("/auth/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "email": "alice@example.test",
            "password": "correct horse battery staple"
        }))
        .await;
    signup.assert_status(201);
    let user_id_str = signup.json()["user"]["id"].as_str().unwrap().to_owned();
    let user_id = Id::parse_str(&user_id_str).expect("valid user uuid");

    // 3. Proof-minting routes return 404 when `on_proof` is not configured.
    app.post("/auth/password/reset/request")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "alice@example.test" }))
        .await
        .assert_status(404);

    // 4. Sign-in issues `HttpOnly` cookie and never puts the bearer token in the JSON body.
    let signin = app
        .post("/auth/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "email": "alice@example.test",
            "password": "correct horse battery staple"
        }))
        .await;
    signin.assert_status(200);
    signin.assert_cookie_present("neotales.session");
    let rotated_csrf = signin
        .cookie("neotales.csrf")
        .expect("csrf cookie rotated on sign-in");
    assert_ne!(
        rotated_csrf, CSRF_TOKEN,
        "CSRF token must rotate on sign-in"
    );
    let set_cookie = signin
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|s| s.starts_with("neotales.session="))
        .expect("session set-cookie header");
    assert!(
        set_cookie.contains("HttpOnly") && set_cookie.contains("Max-Age="),
        "session cookie must be HttpOnly with Max-Age: {set_cookie}"
    );
    let session_body = signin.json();
    assert_eq!(session_body["user_id"], user_id_str);
    assert!(session_body.get("token").is_none());

    // 5. `GET /auth/session` returns current session details.
    app.get("/auth/session")
        .with_cookies_from(&signin)
        .await
        .assert_status(200)
        .assert_json_path("user_id", user_id_str.as_str());

    // 6. Protected Laravel `web` route via `VaelGuard`: 401 without cookie, 200 with cookie.
    app.get("/protected").await.assert_status(401);
    app.get("/protected")
        .with_cookies_from(&signin)
        .await
        .assert_status(200)
        .assert_json_path("user_id", user_id_str.as_str())
        .assert_json_path("method", "session");

    // 7. Authorization policy backed by Vael Auth RBAC roles/scopes.
    app.post("/reports")
        .with_cookies_from(&signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", &rotated_csrf)
        .await
        .assert_status(403);

    // Grant membership + editor role via VaelAuth and re-test policy.
    let auth = app.resolve::<VaelAuth>().await;
    let membership = auth
        .engine()
        .create_membership(
            auth.tenant_id(),
            user_id,
            MembershipStatus::Active,
            Timestamp::now_utc(),
        )
        .await
        .expect("membership");
    let editor_id = auth
        .engine()
        .create_role(auth.tenant_id(), "editor")
        .await
        .expect("create editor role");
    auth.store()
        .assign_role(membership.id, editor_id, None, Timestamp::now_utc())
        .await
        .expect("assign editor");
    assert!(
        auth.has_role(user_id, "editor").await.expect("has_role"),
        "assigned role must be visible"
    );

    app.post("/reports")
        .with_cookies_from(&signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", &rotated_csrf)
        .await
        .assert_status(201);

    // 8. API keys work via `VaelApiKeyGuard` and `VaelGuard`.
    let expires_at = (Timestamp::now_utc() + time::Duration::hours(1))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("rfc3339");
    let issued_key = app
        .post("/auth/api-keys")
        .with_cookies_from(&signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", &rotated_csrf)
        .json(json!({
            "user_id": user_id_str,
            "scopes": ["reports:write"],
            "expires_at": expires_at,
        }))
        .await;
    issued_key.assert_status(201);
    let raw_key = issued_key.json()["key"]
        .as_str()
        .expect("raw api key")
        .to_owned();
    assert!(raw_key.starts_with("vsp_"));

    app.get("/api/keys-only").await.assert_status(401);
    app.get("/api/keys-only")
        .header("authorization", format!("Bearer {raw_key}"))
        .await
        .assert_status(200)
        .assert_json_path("user_id", user_id_str.as_str());

    app.get("/protected")
        .header("authorization", format!("Bearer {raw_key}"))
        .await
        .assert_status(200)
        .assert_json_path("method", "api_key");

    // 9. Password change, session revocation, and sign-out invalidate protected access.
    app.post("/auth/password/change")
        .with_cookies_from(&signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", &rotated_csrf)
        .json(json!({
            "current_password": "correct horse battery staple",
            "new_password": "a brand new very strong passphrase"
        }))
        .await
        .assert_status(204);

    app.post("/auth/sign-out")
        .with_cookies_from(&signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", &rotated_csrf)
        .await
        .assert_status(204);

    app.get("/protected")
        .with_cookies_from(&signin)
        .await
        .assert_status(401);
}

#[tokio::test]
async fn proof_routes_work_when_on_proof_callback_is_configured() {
    let proofs = Arc::new(Mutex::new(Vec::new()));
    let app = build_app(Some(Arc::clone(&proofs)));
    app.boot().await.expect("boot app");

    app.post("/auth/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "email": "bob@example.test",
            "password": "initial strong passphrase"
        }))
        .await
        .assert_status(201);

    app.post("/auth/password/reset/request")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "bob@example.test" }))
        .await
        .assert_status(202);

    let captured = proofs.lock().unwrap().clone();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].0, "bob@example.test");
    assert_eq!(captured[0].1, TokenKind::PasswordReset);

    app.post("/auth/password/reset")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "token": captured[0].2,
            "password": "rotated strong passphrase"
        }))
        .await
        .assert_status(204);

    app.post("/auth/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "email": "bob@example.test",
            "password": "rotated strong passphrase"
        }))
        .await
        .assert_status(200);
}

#[tokio::test]
async fn shared_dbapi_and_auth_ledger_tracks_conditional_modules() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("unified_ledger.sqlite");

    let db_cfg = DbapiConfig::sqlite(&db_path);
    let auth_cfg = VaelAuthConfig::from_dbapi("unified", TEST_DIGEST_KEY)
        .cookie_secure(false)
        .api_keys("vsp")
        .roles(true)
        .auditing(true);
    let expected_modules = auth_cfg.resolved_modules();

    let app = Application::configure()
        .with_env("APP_KEY", test_app_key())
        .with_env("SESSION_DRIVER", "database")
        .with_dbapi(db_cfg.clone())
        .with_vael_auth(auth_cfg)
        .create();

    app.boot().await.expect("boot unified app");

    let manager = app.resolve::<DbapiManager>().await;
    let mut registry = db_cfg.build_migration_registry().expect("dbapi registry");
    for module in auth_migration_modules(expected_modules).expect("auth modules") {
        registry.register_mut(module).expect("register auth module");
    }

    let plan = registry.plan(&manager, None).await.expect("unified plan");
    assert!(plan.modules.contains(&(
        "laravel_sessions".to_owned(),
        vaelx_laravel_dbapi::ModulePlanStatus::UpToDate
    )));
    assert!(plan.modules.contains(&(
        "auth_core".to_owned(),
        vaelx_laravel_dbapi::ModulePlanStatus::UpToDate
    )));
    assert!(plan.modules.contains(&(
        "auth_groups".to_owned(),
        vaelx_laravel_dbapi::ModulePlanStatus::UpToDate
    )));
    assert!(plan.modules.contains(&(
        "auth_api_keys".to_owned(),
        vaelx_laravel_dbapi::ModulePlanStatus::UpToDate
    )));
}

fn build_rbac_middleware_app() -> Application {
    let auth_cfg = VaelAuthConfig::from_dbapi("rbac-app", TEST_DIGEST_KEY)
        .cookie_secure(false)
        .mount_admin_routes(true)
        .api_keys("vsp")
        .roles(true)
        .groups(true)
        .auditing(true);

    Application::configure()
        .with_env("APP_KEY", test_app_key())
        .with_env("SESSION_DRIVER", "database")
        .with_dbapi(DbapiConfig::sqlite_memory())
        .with_vael_auth(auth_cfg)
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .get("/gated/group", || async { "group-ok" })
                    .middleware(RequireGroup::new("secops"));
                route
                    .get("/gated/role", || async { "role-ok" })
                    .middleware(RequireRole::new("vault-admin"));
                route
                    .get("/gated/perm", || async { "perm-ok" })
                    .middleware(RequirePermission::new("vault:rotate"));
                route
                    .get("/gated/scope", || async { "scope-ok" })
                    .middleware(RequireScope::new("billing:read"));
            });
        })
        .create()
}

#[tokio::test]
async fn groups_roles_permissions_middleware_and_api_key_rotation_end_to_end() {
    let app = build_rbac_middleware_app();
    app.boot().await.expect("boot rbac app");

    let signup = app
        .post("/auth/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "email": "eve@example.test",
            "password": "very strong secret passphrase"
        }))
        .await;
    signup.assert_status(201);
    let user_id: String = signup.json()["user"]["id"]
        .as_str()
        .expect("user id")
        .to_owned();

    let signin = app
        .post("/auth/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "email": "eve@example.test",
            "password": "very strong secret passphrase"
        }))
        .await;
    signin.assert_status(200);
    let eve_csrf = signin.cookie("neotales.csrf").expect("eve csrf");

    // Unprivileged user cannot hit admin endpoints (403).
    app.post("/auth/memberships")
        .with_cookies_from(&signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", &eve_csrf)
        .json(json!({ "user_id": user_id, "status": "active" }))
        .await
        .assert_status(403);

    let (admin_signin, admin_csrf) = sign_up_and_promote_admin(&app, "admin@example.test").await;

    let membership = app
        .post("/auth/memberships")
        .with_cookies_from(&admin_signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", &admin_csrf)
        .json(json!({ "user_id": user_id, "status": "active" }))
        .await;
    membership.assert_status(201);
    let membership_id = membership.json()["id"]
        .as_str()
        .expect("membership_id")
        .to_owned();

    // Denied before RBAC/group assignment.
    app.get("/gated/group")
        .with_cookies_from(&signin)
        .await
        .assert_status(403);
    app.get("/gated/role")
        .with_cookies_from(&signin)
        .await
        .assert_status(403);
    app.get("/gated/perm")
        .with_cookies_from(&signin)
        .await
        .assert_status(403);

    verify_group_inherited_middleware(&app, &signin, &admin_signin, &admin_csrf, &membership_id)
        .await;
    verify_api_key_list_and_rotation(&app, &signin, &eve_csrf, &user_id).await;
}

async fn sign_up_and_promote_admin(
    app: &Application,
    email: &str,
) -> (laravel::testing::TestResponse, String) {
    let signup = app
        .post("/auth/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "email": email,
            "password": "very strong secret passphrase"
        }))
        .await;
    signup.assert_status(201);
    let admin_uid = Id::parse_str(signup.json()["user"]["id"].as_str().unwrap()).unwrap();

    let auth = app.resolve::<VaelAuth>().await;
    let membership = auth
        .engine()
        .create_membership(
            auth.tenant_id(),
            admin_uid,
            MembershipStatus::Active,
            Timestamp::now_utc(),
        )
        .await
        .expect("admin membership");
    let role_id = auth
        .store()
        .list_roles(auth.tenant_id())
        .await
        .expect("list seeded roles")
        .into_iter()
        .find(|r| r.name == "admin")
        .expect("seeded admin role")
        .id;
    auth.store()
        .assign_role(membership.id, role_id, None, Timestamp::now_utc())
        .await
        .expect("assign admin");

    let admin_signin = app
        .post("/auth/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "email": email,
            "password": "very strong secret passphrase"
        }))
        .await;
    admin_signin.assert_status(200);
    let admin_csrf = admin_signin.cookie("neotales.csrf").expect("admin csrf");
    (admin_signin, admin_csrf)
}

async fn verify_group_inherited_middleware(
    app: &Application,
    signin: &laravel::testing::TestResponse,
    admin_signin: &laravel::testing::TestResponse,
    admin_csrf: &str,
    membership_id: &str,
) {
    let role_id = app
        .post("/auth/roles")
        .with_cookies_from(admin_signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", admin_csrf)
        .json(json!({ "name": "vault-admin" }))
        .await
        .json()["id"]
        .as_str()
        .expect("role_id")
        .to_owned();

    let perm_id = app
        .post("/auth/permissions")
        .with_cookies_from(admin_signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", admin_csrf)
        .json(json!({ "name": "vault:rotate" }))
        .await
        .json()["id"]
        .as_str()
        .expect("perm_id")
        .to_owned();

    app.post(format!("/auth/roles/{role_id}/permissions"))
        .with_cookies_from(admin_signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", admin_csrf)
        .json(json!({ "permission_id": perm_id }))
        .await
        .assert_status(204);

    let group_id = app
        .post("/auth/groups")
        .with_cookies_from(admin_signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", admin_csrf)
        .json(json!({ "name": "secops" }))
        .await
        .json()["id"]
        .as_str()
        .expect("group_id")
        .to_owned();

    app.post(format!("/auth/groups/{group_id}/members"))
        .with_cookies_from(admin_signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", admin_csrf)
        .json(json!({ "membership_id": membership_id }))
        .await
        .assert_status(204);

    app.post(format!("/auth/groups/{group_id}/roles"))
        .with_cookies_from(admin_signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", admin_csrf)
        .json(json!({ "role_id": role_id }))
        .await
        .assert_status(204);

    let access = app.get("/auth/access").with_cookies_from(signin).await;
    access.assert_status(200);
    let body = access.json();
    assert_eq!(body["groups"], json!(["secops"]));
    assert_eq!(body["roles"], json!(["vault-admin"]));
    assert_eq!(body["permissions"], json!(["vault:rotate"]));

    app.get("/gated/group")
        .with_cookies_from(signin)
        .await
        .assert_status(200)
        .assert_see("group-ok");
    app.get("/gated/role")
        .with_cookies_from(signin)
        .await
        .assert_status(200)
        .assert_see("role-ok");
    app.get("/gated/perm")
        .with_cookies_from(signin)
        .await
        .assert_status(200)
        .assert_see("perm-ok");
}

async fn verify_api_key_list_and_rotation(
    app: &Application,
    signin: &laravel::testing::TestResponse,
    csrf_tok: &str,
    user_id: &str,
) {
    let future = (Timestamp::now_utc() + time::Duration::hours(24))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("rfc3339");
    let issued = app
        .post("/auth/api-keys")
        .with_cookies_from(signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", csrf_tok)
        .json(json!({
            "user_id": user_id,
            "scopes": ["billing:read"],
            "expires_at": future
        }))
        .await;
    issued.assert_status(201);
    let old_key = issued.json()["key"].as_str().expect("old key").to_owned();

    // Interactive session cannot bypass strict RequireScope when allow_sessions = false.
    app.get("/gated/scope")
        .with_cookies_from(signin)
        .await
        .assert_status(403);
    app.get("/gated/scope")
        .header("authorization", format!("Bearer {old_key}"))
        .await
        .assert_status(200)
        .assert_see("scope-ok");

    let list_res = app.get("/auth/api-keys").with_cookies_from(signin).await;
    list_res.assert_status(200);
    let key_id = list_res.json()["api_keys"][0]["id"]
        .as_str()
        .expect("key_id")
        .to_owned();

    let rotated = app
        .post(format!("/auth/api-keys/{key_id}/rotate"))
        .with_cookies_from(signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", csrf_tok)
        .json(json!({
            "scopes": ["billing:read", "billing:write"],
            "expires_at": future
        }))
        .await;
    rotated.assert_status(201);
    assert_eq!(
        rotated.json()["scopes"],
        json!(["billing:read"]),
        "key rotation must not escalate beyond prior key scopes"
    );
    let new_key = rotated.json()["key"].as_str().expect("new key").to_owned();
    assert_ne!(old_key, new_key);

    app.get("/gated/scope")
        .header("authorization", format!("Bearer {old_key}"))
        .await
        .assert_status(401);
    app.get("/gated/scope")
        .header("authorization", format!("Bearer {new_key}"))
        .await
        .assert_status(200);
}

#[tokio::test]
async fn relocatable_routes_work_at_root_and_under_custom_group() {
    // 1) Mounted directly at root (`prefix("")`)
    let root_cfg = VaelAuthConfig::sqlite_memory("root-tenant", TEST_DIGEST_KEY)
        .prefix("")
        .cookie_secure(false)
        .allowed_origins([LOCAL_ORIGIN]);
    let root_app = Application::configure()
        .with_env("APP_KEY", test_app_key())
        .with_vael_auth(root_cfg)
        .create();

    root_app
        .post("/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "root@example.com", "password": "RootPassword123!" }))
        .await
        .assert_status(201);

    let root_signin = root_app
        .post("/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "root@example.com", "password": "RootPassword123!" }))
        .await;
    root_signin.assert_status(200);
    root_app
        .get("/session")
        .with_cookies_from(&root_signin)
        .await
        .assert_status(200);

    // 2) Manually mounted behind an arbitrary group (`/id/v2`) using `register_routes`
    let manual_cfg = VaelAuthConfig::sqlite_memory("grouped-tenant", TEST_DIGEST_KEY)
        .mount_routes(false)
        .cookie_secure(false)
        .allowed_origins([LOCAL_ORIGIN]);
    let routes_cfg = manual_cfg.clone();
    let grouped_app = Application::configure()
        .with_env("APP_KEY", test_app_key())
        .with_vael_auth(manual_cfg)
        .with_routing(move |routing, _| {
            let cfg = routes_cfg.clone();
            routing.web(move |route| {
                route.prefix("/id/v2").group(move |r| {
                    vaelx_laravel_auth::register_routes(r, &cfg);
                });
            });
        })
        .create();

    grouped_app
        .post("/id/v2/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "grouped@example.com", "password": "GroupPassword123!" }))
        .await
        .assert_status(201);

    let grouped_signin = grouped_app
        .post("/id/v2/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "grouped@example.com", "password": "GroupPassword123!" }))
        .await;
    grouped_signin.assert_status(200);
    grouped_app
        .get("/id/v2/session")
        .with_cookies_from(&grouped_signin)
        .await
        .assert_status(200);
}

#[tokio::test]
async fn laravel_auth_models_query_via_dbapi() {
    use vaelx_laravel_auth::{VaelAuth, VaelRoleModel, VaelTenantModel, VaelUserModel};
    use vaelx_laravel_dbapi::{DbModel, DbapiConfig, DbapiExt, DbapiManager};

    let cfg = VaelAuthConfig::from_dbapi("models-tenant", TEST_DIGEST_KEY)
        .cookie_secure(false)
        .roles(true)
        .allowed_origins([LOCAL_ORIGIN]);

    let app = Application::configure()
        .with_env("APP_KEY", test_app_key())
        .with_dbapi(DbapiConfig::sqlite_memory())
        .with_vael_auth(cfg)
        .create();

    app.post("/auth/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "model@example.com", "password": "ModelPassword123!" }))
        .await
        .assert_status(201);

    let auth = app.resolve::<VaelAuth>().await;
    let manager = app.resolve::<DbapiManager>().await;
    let pool = manager.default_pool().unwrap();

    let tenant = VaelTenantModel::find_by_name(&*pool, "models-tenant")
        .await
        .unwrap()
        .expect("tenant exists");
    assert_eq!(tenant.id, auth.tenant_id());

    let user = VaelUserModel::find_by_email(&*pool, tenant.id, "model@example.com")
        .await
        .unwrap()
        .expect("user exists");
    assert_eq!(user.email, "model@example.com");

    let role_count = VaelRoleModel::query(&*pool).count().await.unwrap();
    assert_eq!(role_count, 3);
}

#[tokio::test]
async fn laravel_auth_emits_audit_hook_with_trace_context_and_node() {
    use std::sync::{Arc, Mutex};
    use vaelx_laravel_auth::{AuditHook, AuditHookEvent, AuditHookMode};

    #[derive(Default)]
    struct TestHook(Mutex<Vec<AuditHookEvent>>);

    #[async_trait::async_trait]
    impl AuditHook for TestHook {
        async fn on_audit(&self, event: &AuditHookEvent) -> Result<(), vaelx_auth_core::AuthError> {
            self.0.lock().unwrap().push(event.clone());
            Ok(())
        }
    }

    let hook = Arc::new(TestHook::default());
    let cfg = VaelAuthConfig::sqlite_memory("hook-laravel", TEST_DIGEST_KEY)
        .cookie_secure(false)
        .allowed_origins([LOCAL_ORIGIN])
        .audit_hook(Arc::clone(&hook) as Arc<dyn AuditHook>)
        .audit_hook_mode(AuditHookMode::Strict)
        .audit_node("laravel-web-01");

    let app = Application::configure()
        .with_env("APP_KEY", test_app_key())
        .with_vael_auth(cfg)
        .create();

    app.post("/auth/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .header("user-agent", "LaravelTestAgent/2.0")
        .header(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .header("tracestate", "congo=t61rcWkgMzE")
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "wfischer@example.com", "password": "HookPassword123!" }))
        .await
        .assert_status(201);

    let events = hook.0.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].name, "auth.user.created");
    assert_eq!(events[0].user_name.as_deref(), Some("wf******@example.com"));
    assert_eq!(
        events[0].user_agent.as_deref(),
        Some("LaravelTestAgent/2.0")
    );
    assert_eq!(events[0].node.as_deref(), Some("laravel-web-01"));
    assert_eq!(
        events[0].trace.trace_id.as_deref(),
        Some("4bf92f3577b34da6a3ce929d0e0e4736")
    );
    assert_eq!(
        events[0].trace.parent_span_id.as_deref(),
        Some("00f067aa0ba902b7")
    );
    assert_eq!(
        events[0].trace.trace_state.as_deref(),
        Some("congo=t61rcWkgMzE")
    );
}

async fn sign_up_and_in_for_tenant(
    app: &Application,
    tenant_hdr: Option<&str>,
    email: &str,
) -> (Id, laravel::testing::TestResponse, String) {
    let mut up_req = app
        .post("/auth/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN);
    if let Some(slug) = tenant_hdr {
        up_req = up_req.header("x-vael-tenant", slug);
    }
    let signup = up_req
        .json(json!({
            "email": email,
            "password": "very strong secret passphrase"
        }))
        .await;
    signup.assert_status(201);
    let uid = Id::parse_str(signup.json()["user"]["id"].as_str().unwrap()).unwrap();

    let mut in_req = app
        .post("/auth/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN);
    if let Some(slug) = tenant_hdr {
        in_req = in_req.header("x-vael-tenant", slug);
    }
    let signin = in_req
        .json(json!({
            "email": email,
            "password": "very strong secret passphrase"
        }))
        .await;
    signin.assert_status(200);
    let csrf = signin
        .cookie("neotales.csrf")
        .expect("csrf rotated on login");
    (uid, signin, csrf)
}

async fn grant_tenant_rbac(
    auth: &VaelAuth,
    tenant_id: Id,
    user_id: Id,
    role_name: &str,
    perm_name: &str,
    group_name: &str,
) {
    let scoped = auth.for_tenant(tenant_id);
    let now = Timestamp::now_utc();
    let membership = scoped
        .engine()
        .create_membership(tenant_id, user_id, MembershipStatus::Active, now)
        .await
        .expect("membership");
    let role_id = scoped
        .engine()
        .create_role(tenant_id, role_name)
        .await
        .expect("role");
    let perm_id = scoped
        .engine()
        .create_permission(tenant_id, perm_name)
        .await
        .expect("perm");
    scoped
        .store()
        .grant_permission_to_role(tenant_id, role_id, perm_id)
        .await
        .expect("grant perm");
    scoped
        .store()
        .assign_role(membership.id, role_id, None, now)
        .await
        .expect("assign role");
    let group_id = Id::now_v7();
    scoped
        .store()
        .create_group(group_id, tenant_id, group_name, now)
        .await
        .expect("group");
    scoped
        .store()
        .add_group_member(tenant_id, group_id, membership.id)
        .await
        .expect("add group member");
}

#[tokio::test]
async fn security_unauthenticated_api_key_and_admin_routes_rejected() {
    // 1. Default config leaves admin routes unmounted (404).
    let default_app = build_app(None);
    default_app.boot().await.expect("boot default app");
    for path in [
        "/auth/memberships",
        "/auth/roles",
        "/auth/permissions",
        "/auth/groups",
    ] {
        default_app
            .post(path)
            .header("origin", LOCAL_ORIGIN)
            .cookie("neotales.csrf", CSRF_TOKEN)
            .header("x-csrf-token", CSRF_TOKEN)
            .json(json!({ "name": "probe" }))
            .await
            .assert_status(404);
    }

    // 2. When admin routes are enabled, unauthenticated calls with Origin + CSRF are 401.
    let proofs: ProofRecordList = Arc::new(Mutex::new(Vec::new()));
    let proof_sink = Arc::clone(&proofs);
    let cfg = VaelAuthConfig::from_dbapi("crit01", TEST_DIGEST_KEY)
        .cookie_secure(false)
        .mount_admin_routes(true)
        .api_keys("vsp")
        .roles(true)
        .groups(true)
        .on_proof(move |email, kind, secret| {
            proof_sink
                .lock()
                .unwrap()
                .push((email.to_owned(), kind, secret.expose().to_owned()));
        });
    let app = Application::configure()
        .with_env("APP_KEY", test_app_key())
        .with_env("SESSION_DRIVER", "database")
        .with_dbapi(DbapiConfig::sqlite_memory())
        .with_vael_auth(cfg)
        .create();
    app.boot().await.expect("boot crit01");

    // Unauthenticated GET /session must return 401 and must NOT pre-issue CSRF cookie.
    let unauth_session = app.get("/auth/session").await;
    unauth_session.assert_status(401);
    assert!(unauth_session.headers().get("set-cookie").is_none());

    for (path, payload) in [
        (
            "/auth/api-keys",
            json!({ "scopes": ["api:read"], "expires_at": "2099-01-01T00:00:00Z" }),
        ),
        (
            "/auth/memberships",
            json!({ "user_id": Id::now_v7().to_string(), "status": "active" }),
        ),
        (
            "/auth/invitations",
            json!({ "email": "x@acme.test", "expires_at": "2099-01-01T00:00:00Z", "role_ids": [] }),
        ),
        ("/auth/roles", json!({ "name": "evil" })),
        ("/auth/permissions", json!({ "name": "evil:all" })),
        ("/auth/groups", json!({ "name": "evil" })),
    ] {
        app.post(path)
            .header("origin", LOCAL_ORIGIN)
            .cookie("neotales.csrf", CSRF_TOKEN)
            .header("x-csrf-token", CSRF_TOKEN)
            .json(payload)
            .await
            .assert_status(401);
    }

    verify_non_admin_and_cross_user_checks(&app, &proofs).await;
}

async fn verify_non_admin_and_cross_user_checks(app: &Application, proofs: &ProofRecordList) {
    let (member_uid, member_signin, member_csrf) =
        sign_up_and_in_for_tenant(app, None, "member@crit01.test").await;
    let (invitee_uid, invitee_signin, invitee_csrf) =
        sign_up_and_in_for_tenant(app, None, "invitee@crit01.test").await;
    assert_ne!(member_uid, invitee_uid);
    let (admin_signin, admin_csrf) = sign_up_and_promote_admin(app, "admin@crit01.test").await;

    // Cross-user API key minting is rejected (403); caller-bound key minting works (201).
    app.post("/auth/api-keys")
        .with_cookies_from(&member_signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", &member_csrf)
        .json(json!({ "user_id": invitee_uid.to_string(), "scopes": ["api:read"], "expires_at": "2099-01-01T00:00:00Z" }))
        .await
        .assert_status(403);

    // Non-admin user receives 403 on all admin mutations.
    for (path, payload) in [
        (
            "/auth/memberships",
            json!({ "user_id": member_uid.to_string(), "status": "active" }),
        ),
        ("/auth/roles", json!({ "name": "member-created" })),
        ("/auth/permissions", json!({ "name": "member:read" })),
        ("/auth/groups", json!({ "name": "member-group" })),
    ] {
        app.post(path)
            .with_cookies_from(&member_signin)
            .header("origin", LOCAL_ORIGIN)
            .header("x-csrf-token", &member_csrf)
            .json(payload)
            .await
            .assert_status(403);
    }

    // Admin issues two invitations for invitee; non-matching user cannot accept, invitee can.
    let exp = "2099-01-01T00:00:00Z";
    for _ in 0..2 {
        app.post("/auth/invitations")
            .with_cookies_from(&admin_signin)
            .header("origin", LOCAL_ORIGIN)
            .header("x-csrf-token", &admin_csrf)
            .json(json!({ "email": "invitee@crit01.test", "expires_at": exp, "role_ids": [] }))
            .await
            .assert_status(202);
    }
    let tokens: Vec<String> = proofs
        .lock()
        .unwrap()
        .iter()
        .filter(|(em, kind, _)| em == "invitee@crit01.test" && *kind == TokenKind::Invitation)
        .map(|(_, _, tok)| tok.clone())
        .collect();
    assert_eq!(tokens.len(), 2);

    app.post("/auth/invitations/accept")
        .with_cookies_from(&member_signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", &member_csrf)
        .json(json!({ "token": tokens[0] }))
        .await
        .assert_status(403);

    app.post("/auth/invitations/accept")
        .with_cookies_from(&invitee_signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", &invitee_csrf)
        .json(json!({ "token": tokens[1] }))
        .await
        .assert_status(200);
}

#[tokio::test]
async fn security_multi_tenant_rbac_isolation_and_tenant_scoping() {
    use vaelx_laravel_auth::TenantResolutionConfig;
    assert!(!TenantResolutionConfig::default().auto_create);

    let cfg = VaelAuthConfig::from_dbapi("default-acme", TEST_DIGEST_KEY)
        .cookie_secure(false)
        .roles(true)
        .groups(true)
        .tenant_header("x-vael-tenant");
    let app = Application::configure()
        .with_env("APP_KEY", test_app_key())
        .with_env("SESSION_DRIVER", "database")
        .with_dbapi(DbapiConfig::sqlite_memory())
        .with_vael_auth(cfg)
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .get("/mt/role", || async { "role-ok" })
                    .middleware(RequireRole::new("editor"));
                route
                    .get("/mt/perm", || async { "perm-ok" })
                    .middleware(RequirePermission::new("docs:publish"));
                route
                    .get("/mt/group", || async { "group-ok" })
                    .middleware(RequireGroup::new("editorial"));
            });
        })
        .create();
    app.boot().await.expect("boot multi-tenant app");

    // Unprovisioned tenant header returns 409 because auto_create defaults to false.
    app.post("/auth/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .header("x-vael-tenant", "ghost-tenant")
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "ghost@acme.test", "password": "very strong secret passphrase" }))
        .await
        .assert_status(409);

    let auth = app.resolve::<VaelAuth>().await;
    let first_org = auth.ensure_tenant("alpha-org").await.expect("alpha");
    let second_org = auth.ensure_tenant("beta-org").await.expect("beta");
    for i in 0..1100 {
        auth.ensure_tenant(&format!("bound-{i}")).await.unwrap();
    }
    auth.ensure_tenant("bound-0").await.unwrap();

    let (alice_id, alpha_signin, _) =
        sign_up_and_in_for_tenant(&app, Some("alpha-org"), "alice@mt.test").await;
    grant_tenant_rbac(
        &auth,
        first_org,
        alice_id,
        "editor",
        "docs:publish",
        "editorial",
    )
    .await;

    let (bob_id, beta_signin, _) =
        sign_up_and_in_for_tenant(&app, Some("beta-org"), "bob@mt.test").await;
    assert_ne!(alice_id, bob_id);
    assert_ne!(first_org, second_org);

    for path in ["/mt/role", "/mt/perm", "/mt/group"] {
        app.get(path)
            .header("x-vael-tenant", "alpha-org")
            .with_cookies_from(&alpha_signin)
            .await
            .assert_status(200);
        // Cross-tenant access by Tenant A user on Tenant B is denied (401 on middleware/session).
        app.get(path)
            .header("x-vael-tenant", "beta-org")
            .with_cookies_from(&alpha_signin)
            .await
            .assert_status(401);
        // Bob in Tenant B has no roles in Tenant B -> 403 (never reads Alice's Tenant A roles).
        app.get(path)
            .header("x-vael-tenant", "beta-org")
            .with_cookies_from(&beta_signin)
            .await
            .assert_status(403);
    }

    // Tenant scoping enforced consistently on /auth/session and /auth/access handlers.
    app.get("/auth/access")
        .header("x-vael-tenant", "alpha-org")
        .with_cookies_from(&alpha_signin)
        .await
        .assert_status(200)
        .assert_json_path("roles", json!(["editor"]));
    app.get("/auth/session")
        .header("x-vael-tenant", "beta-org")
        .with_cookies_from(&alpha_signin)
        .await
        .assert_status(401);
}

#[derive(Default)]
struct CaptureHook(Mutex<Vec<vaelx_laravel_auth::AuditHookEvent>>);

#[async_trait::async_trait]
impl vaelx_laravel_auth::AuditHook for CaptureHook {
    async fn on_audit(
        &self,
        ev: &vaelx_laravel_auth::AuditHookEvent,
    ) -> Result<(), vaelx_auth_core::AuthError> {
        self.0.lock().unwrap().push(ev.clone());
        Ok(())
    }
}

#[tokio::test]
async fn security_api_key_wildcard_narrow_scope_xff_and_sliding_cookie() {
    use vaelx_laravel_auth::{AuditHook, AuditHookMode, Policy};

    let hook = Arc::new(CaptureHook::default());
    let cfg = VaelAuthConfig::from_dbapi("sec-app", TEST_DIGEST_KEY)
        .cookie_secure(false)
        .api_keys("vsp")
        .api_key_allowed_scopes(["billing:read", "*"])
        .roles(true)
        .groups(true)
        .trusted_proxy_hops(2)
        .audit_hook(Arc::clone(&hook) as Arc<dyn AuditHook>)
        .audit_hook_mode(AuditHookMode::Strict)
        .policy(Policy {
            session_ttl: time::Duration::seconds(4),
            session_sliding: true,
            ..Policy::default()
        });
    let app = Application::configure()
        .with_env("APP_KEY", test_app_key())
        .with_env("SESSION_DRIVER", "database")
        .with_dbapi(DbapiConfig::sqlite_memory())
        .with_vael_auth(cfg)
        .with_middleware(|middleware, _| {
            middleware
                .try_trust_proxies(["127.0.0.1"])
                .expect("trust loopback proxy");
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .get("/sec/role", || async { "ok" })
                    .middleware(RequireRole::new("sec-admin"));
                route
                    .get("/sec/perm", || async { "ok" })
                    .middleware(RequirePermission::new("billing:admin"));
                route
                    .get("/sec/group", || async { "ok" })
                    .middleware(RequireGroup::new("finance"));
                route
                    .get("/sec/scope", || async { "ok" })
                    .middleware(RequireScope::new("billing:read"));
                route
                    .get("/sec/empty-scope", || async { "ok" })
                    .middleware(RequireScope::all(Vec::<String>::new()));
            });
        })
        .create();
    app.boot().await.expect("boot sec-app");

    // Sign up with spoofed XFF header + trusted_proxy_hops=2 -> captures 198.51.100.77.
    app.post("/auth/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .header("x-forwarded-for", "203.0.113.99, 198.51.100.77, 10.0.0.1")
        .json(json!({ "email": "sec@acme.test", "password": "very strong secret passphrase" }))
        .await
        .assert_status(201);
    assert_eq!(
        hook.0.lock().unwrap()[0].ip.as_deref(),
        Some("198.51.100.77")
    );

    let signin = app
        .post("/auth/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "sec@acme.test", "password": "very strong secret passphrase" }))
        .await;
    signin.assert_status(200);
    let uid = Id::parse_str(signin.json()["user_id"].as_str().unwrap()).unwrap();
    let csrf_tok = signin.cookie("neotales.csrf").unwrap();

    let auth = app.resolve::<VaelAuth>().await;
    grant_tenant_rbac(
        &auth,
        auth.tenant_id(),
        uid,
        "sec-admin",
        "billing:admin",
        "finance",
    )
    .await;

    // Wildcard "*" and unallowlisted scope rejected; valid billing:read allowed.
    for bad in [json!(["*"]), json!(["billing:write"])] {
        app.post("/auth/api-keys")
            .with_cookies_from(&signin)
            .header("origin", LOCAL_ORIGIN)
            .header("x-csrf-token", &csrf_tok)
            .json(json!({ "scopes": bad, "expires_at": "2099-01-01T00:00:00Z" }))
            .await
            .assert_status(400);
    }
    let key_resp = app
        .post("/auth/api-keys")
        .with_cookies_from(&signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", &csrf_tok)
        .json(json!({ "scopes": ["billing:read"], "expires_at": "2099-01-01T00:00:00Z" }))
        .await;
    key_resp.assert_status(201);
    let raw_key = key_resp.json()["key"].as_str().unwrap().to_owned();
    verify_narrow_api_key_precedence_and_sliding(&app, &signin, &raw_key).await;
}

async fn verify_narrow_api_key_precedence_and_sliding(
    app: &Application,
    signin: &laravel::testing::TestResponse,
    raw_key: &str,
) {
    // Narrow API key passes RequireScope, denied on RequireRole/RequirePermission/RequireGroup.
    app.get("/sec/scope")
        .header("authorization", format!("Bearer {raw_key}"))
        .await
        .assert_status(200);
    for path in ["/sec/role", "/sec/perm", "/sec/group", "/sec/empty-scope"] {
        app.get(path)
            .header("authorization", format!("Bearer {raw_key}"))
            .await
            .assert_status(403);
    }

    // Trimmed/empty x-api-key matches Axum behavior cleanly.
    app.get("/auth/api-keys/verify")
        .header("x-api-key", format!("  {raw_key}  "))
        .await
        .assert_status(200);
    app.get("/auth/access")
        .with_cookies_from(signin)
        .header("x-api-key", "   ")
        .await
        .assert_status(200);

    // Invalid API key header with valid session cookie MUST NOT fall back to session cookie.
    app.get("/sec/scope")
        .with_cookies_from(signin)
        .header("authorization", "Bearer vsp_invalid_token")
        .await
        .assert_status(401);
    app.get("/auth/access")
        .with_cookies_from(signin)
        .header("authorization", "Bearer vsp_invalid_token")
        .await
        .assert_status(401);

    // Wait past half of 4s TTL and verify sliding extension emits Max-Age.
    tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
    let slid = app.get("/auth/session").with_cookies_from(signin).await;
    slid.assert_status(200);
    let sess_hdr = slid
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|s| s.starts_with("neotales.session="))
        .expect("sliding extension must reissue session cookie");
    assert!(sess_hdr.contains("Max-Age="));
}

#[cfg(feature = "passkey")]
#[tokio::test]
async fn security_passkey_requires_server_config_and_rejects_client_rp() {
    let unconfigured = Application::configure()
        .with_env("APP_KEY", test_app_key())
        .with_dbapi(DbapiConfig::sqlite_memory())
        .with_vael_auth(
            VaelAuthConfig::from_dbapi("pk-unconf", TEST_DIGEST_KEY).cookie_secure(false),
        )
        .create();
    unconfigured.boot().await.expect("boot unconfigured");
    let (_, unconf_signin, unconf_csrf) =
        sign_up_and_in_for_tenant(&unconfigured, None, "u@pk.test").await;
    unconfigured
        .post("/auth/passkey/register/begin")
        .with_cookies_from(&unconf_signin)
        .header("origin", LOCAL_ORIGIN)
        .header("x-csrf-token", &unconf_csrf)
        .json(json!({}))
        .await
        .assert_status(503);

    let configured_origin = "https://app.example.test";
    let cfg = VaelAuthConfig::from_dbapi("pk-conf", TEST_DIGEST_KEY)
        .cookie_secure(false)
        .allowed_origins([configured_origin])
        .passkey("app.example.test", configured_origin);
    let app = Application::configure()
        .with_env("APP_KEY", test_app_key())
        .with_dbapi(DbapiConfig::sqlite_memory())
        .with_vael_auth(cfg)
        .create();
    app.boot().await.expect("boot configured");

    let signup = app
        .post("/auth/sign-up")
        .header("origin", configured_origin)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "alice@pk.test", "password": "very strong secret passphrase" }))
        .await;
    signup.assert_status(201);
    let signin = app
        .post("/auth/sign-in")
        .header("origin", configured_origin)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "alice@pk.test", "password": "very strong secret passphrase" }))
        .await;
    signin.assert_status(200);
    let csrf = signin.cookie("neotales.csrf").unwrap();

    // Client-supplied rp_id/origin is rejected (400).
    app.post("/auth/passkey/register/begin")
        .with_cookies_from(&signin)
        .header("origin", configured_origin)
        .header("x-csrf-token", &csrf)
        .json(json!({ "rp_id": "evil.test", "origin": "https://evil.test" }))
        .await
        .assert_status(400);
    app.post("/auth/passkey/login/begin")
        .header("origin", configured_origin)
        .cookie("neotales.csrf", &csrf)
        .header("x-csrf-token", &csrf)
        .json(json!({ "email": "alice@pk.test", "rp_id": "evil.test", "origin": "https://evil.test" }))
        .await
        .assert_status(400);

    let ok = app
        .post("/auth/passkey/register/begin")
        .with_cookies_from(&signin)
        .header("origin", configured_origin)
        .header("x-csrf-token", &csrf)
        .json(json!({}))
        .await;
    ok.assert_status(200);
    assert!(ok.text().contains("app.example.test"));
}

#[cfg(all(
    feature = "sqlite",
    feature = "postgres",
    feature = "mysql",
    feature = "mssql"
))]
struct DialectExpectedSpec {
    name: &'static str,
    fingerprint: &'static str,
    objects: Vec<String>,
}

#[cfg(all(
    feature = "sqlite",
    feature = "postgres",
    feature = "mysql",
    feature = "mssql"
))]
fn expected_specs_for_dialect(
    dialect: neotales_dbapi::Dialect,
    all: vaelx_auth_core::AuthModules,
) -> Vec<DialectExpectedSpec> {
    match dialect {
        neotales_dbapi::Dialect::Sqlite => vaelx_auth_store_sqlite::schema::module_specs(all)
            .into_iter()
            .map(|s| DialectExpectedSpec {
                name: s.name,
                fingerprint: s.fingerprint,
                objects: s.managed_objects.iter().map(|o| (*o).to_owned()).collect(),
            })
            .collect(),
        neotales_dbapi::Dialect::Postgres => vaelx_auth_store_postgres::schema::module_specs(all)
            .into_iter()
            .map(|s| DialectExpectedSpec {
                name: s.name,
                fingerprint: s.fingerprint,
                objects: s
                    .managed_objects
                    .iter()
                    .map(|(schema, tbl)| format!("{schema}.{tbl}"))
                    .collect(),
            })
            .collect(),
        neotales_dbapi::Dialect::MySql => vaelx_auth_store_mysql::schema::module_specs(all)
            .into_iter()
            .map(|s| DialectExpectedSpec {
                name: s.name,
                fingerprint: s.fingerprint,
                objects: s.managed_objects.iter().map(|o| (*o).to_owned()).collect(),
            })
            .collect(),
        neotales_dbapi::Dialect::Mssql => vaelx_auth_store_mssql::schema::module_specs(all)
            .into_iter()
            .map(|s| DialectExpectedSpec {
                name: s.name,
                fingerprint: s.fingerprint,
                objects: s
                    .managed_objects
                    .iter()
                    .map(|(schema, tbl)| format!("{schema}.{tbl}"))
                    .collect(),
            })
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(all(
    feature = "sqlite",
    feature = "postgres",
    feature = "mysql",
    feature = "mssql"
))]
#[test]
fn migration_modules_for_dialect_matches_all_four_backends() {
    use neotales_dbapi::Dialect;
    use std::collections::BTreeSet;
    use vaelx_laravel_auth::auth_migration_modules_for_dialect;

    let all = vaelx_auth_core::AuthModules::all();
    let mut core_fingerprints = BTreeSet::new();

    for dialect in [
        Dialect::Sqlite,
        Dialect::Postgres,
        Dialect::MySql,
        Dialect::Mssql,
    ] {
        let expected = expected_specs_for_dialect(dialect, all);
        let modules =
            auth_migration_modules_for_dialect(dialect, all).expect("dialect registry build");
        assert_eq!(modules.len(), expected.len());
        core_fingerprints.insert(modules[0].fingerprint().to_owned());
        for (i, m) in modules.iter().enumerate() {
            assert_eq!(m.name(), expected[i].name);
            assert_eq!(m.fingerprint(), expected[i].fingerprint);
            assert_eq!(m.managed_object_names(), expected[i].objects.as_slice());
            assert!(m.supports_dialect(dialect));
        }
    }

    assert_eq!(
        core_fingerprints.len(),
        4,
        "each SQL dialect must retain its distinct auth_core schema fingerprint"
    );
}

struct FailAfterFirstAuditHook(std::sync::atomic::AtomicBool);

#[async_trait::async_trait]
impl vaelx_laravel_auth::AuditHook for FailAfterFirstAuditHook {
    async fn on_audit(
        &self,
        _: &vaelx_laravel_auth::AuditHookEvent,
    ) -> Result<(), vaelx_auth_core::AuthError> {
        if self.0.swap(true, std::sync::atomic::Ordering::SeqCst) {
            Err(vaelx_auth_core::AuthError::AuditDelivery)
        } else {
            Ok(())
        }
    }
}

#[tokio::test]
async fn proof_dispatch_surfaces_strict_audit_delivery_failure_as_500() {
    use vaelx_laravel_auth::{AuditHook, AuditHookMode};

    let hook = Arc::new(FailAfterFirstAuditHook(std::sync::atomic::AtomicBool::new(
        false,
    )));
    let cfg = VaelAuthConfig::from_dbapi("audit-proof", TEST_DIGEST_KEY)
        .cookie_secure(false)
        .auditing(true)
        .audit_hook(hook as Arc<dyn AuditHook>)
        .audit_hook_mode(AuditHookMode::Strict)
        .on_proof(|_, _, _| {});
    let app = Application::configure()
        .with_env("APP_KEY", test_app_key())
        .with_dbapi(DbapiConfig::sqlite_memory())
        .with_vael_auth(cfg)
        .create();
    app.boot().await.expect("boot audit-proof app");

    app.post("/auth/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "proof@acme.test", "password": "very strong secret passphrase" }))
        .await
        .assert_status(201);

    app.post("/auth/email/verify/request")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "proof@acme.test" }))
        .await
        .assert_status(500);

    #[cfg(feature = "email-signin")]
    app.post("/auth/email/sign-in/request")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "proof@acme.test" }))
        .await
        .assert_status(500);
}
