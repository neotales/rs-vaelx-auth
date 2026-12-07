//! End-to-end HTTP integration tests for `vaelx-laravel-auth`.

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
    let set_cookie = signin.header("set-cookie").expect("set-cookie header");
    assert!(
        set_cookie.contains("HttpOnly"),
        "session cookie must be HttpOnly: {set_cookie}"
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
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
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
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .await
        .assert_status(201);

    // 8. API keys work via `VaelApiKeyGuard` and `VaelGuard`.
    let expires_at = (Timestamp::now_utc() + time::Duration::hours(1))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("rfc3339");
    let issued_key = app
        .post("/auth/api-keys")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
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
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "current_password": "correct horse battery staple",
            "new_password": "a brand new very strong passphrase"
        }))
        .await
        .assert_status(204);

    app.post("/auth/sign-out")
        .with_cookies_from(&signin)
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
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

    let membership = app
        .post("/auth/memberships")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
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

    verify_group_inherited_middleware(&app, &signin, &membership_id).await;
    verify_api_key_list_and_rotation(&app, &signin, &user_id).await;
}

async fn verify_group_inherited_middleware(
    app: &Application,
    signin: &laravel::testing::TestResponse,
    membership_id: &str,
) {
    let role_id = app
        .post("/auth/roles")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "name": "vault-admin" }))
        .await
        .json()["id"]
        .as_str()
        .expect("role_id")
        .to_owned();

    let perm_id = app
        .post("/auth/permissions")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "name": "vault:rotate" }))
        .await
        .json()["id"]
        .as_str()
        .expect("perm_id")
        .to_owned();

    app.post(format!("/auth/roles/{role_id}/permissions"))
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "permission_id": perm_id }))
        .await
        .assert_status(204);

    let group_id = app
        .post("/auth/groups")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "name": "secops" }))
        .await
        .json()["id"]
        .as_str()
        .expect("group_id")
        .to_owned();

    app.post(format!("/auth/groups/{group_id}/members"))
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "membership_id": membership_id }))
        .await
        .assert_status(204);

    app.post(format!("/auth/groups/{group_id}/roles"))
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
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
    user_id: &str,
) {
    let future = (Timestamp::now_utc() + time::Duration::hours(24))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("rfc3339");
    let issued = app
        .post("/auth/api-keys")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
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
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "scopes": ["billing:read", "billing:write"],
            "expires_at": future
        }))
        .await;
    rotated.assert_status(201);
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
