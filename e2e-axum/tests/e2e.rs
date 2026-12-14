#![allow(missing_docs)]

use serde_json::Value;
use tokio::net::TcpListener;
use vaelx_auth_e2e_axum::{AppConfig, build_router};

async fn spawn_axum() -> String {
    let router = build_router(AppConfig::default())
        .await
        .expect("build router");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}")
}

fn extract_set_cookie_attr(resp: &reqwest::Response, name: &str) -> String {
    for val in resp.headers().get_all(reqwest::header::SET_COOKIE) {
        let raw = val.to_str().expect("utf-8 cookie");
        if raw.starts_with(&format!("{name}=")) {
            return raw.to_owned();
        }
    }
    panic!("missing Set-Cookie {name}");
}

fn extract_set_cookie_value(resp: &reqwest::Response, name: &str) -> String {
    let full = extract_set_cookie_attr(resp, name);
    let after_name = full.strip_prefix(&format!("{name}=")).unwrap();
    after_name.split(';').next().unwrap().to_owned()
}

#[tokio::test]
async fn axum_e2e_json_flows_work() {
    let base = spawn_axum().await;
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .expect("client");

    let health: Value = client
        .get(format!("{base}/healthz"))
        .send()
        .await
        .expect("healthz")
        .json()
        .await
        .expect("json");
    assert_eq!(health["status"], "ok");
    assert_eq!(health["backend"], "axum");

    let email = "axum-e2e@example.test";
    let password = "CorrectHorseBatteryStaple1!";

    // Origin/Sec-Fetch-Site enforced on sign-up.
    let no_origin = client
        .post(format!("{base}/api/auth/sign-up"))
        .json(&serde_json::json!({ "email": email, "password": password }))
        .send()
        .await
        .expect("sign-up no origin");
    assert_eq!(no_origin.status(), 403);

    let signup = client
        .post(format!("{base}/api/auth/sign-up"))
        .header("origin", &base)
        .json(&serde_json::json!({ "email": email, "password": password }))
        .send()
        .await
        .expect("sign-up");
    assert_eq!(signup.status(), 201);
    let signup_json: Value = signup.json().await.unwrap();
    let user_id = signup_json["user"]["id"].as_str().unwrap().to_owned();

    let signin = client
        .post(format!("{base}/api/auth/sign-in"))
        .header("origin", &base)
        .json(&serde_json::json!({ "email": email, "password": password }))
        .send()
        .await
        .expect("sign-in");
    assert_eq!(signin.status(), 200);
    let sess_attr = extract_set_cookie_attr(&signin, "neotales.session");
    assert!(sess_attr.contains("Max-Age="));
    let csrf_tok = extract_set_cookie_value(&signin, "neotales.csrf");

    let me: Value = client
        .get(format!("{base}/api/me"))
        .send()
        .await
        .expect("me")
        .json()
        .await
        .unwrap();
    assert_eq!(me["user_id"], user_id);
    assert_eq!(me["method"], "session");
    exercise_axum_keys_and_signout(&client, &base, &csrf_tok).await;
}

async fn exercise_axum_keys_and_signout(client: &reqwest::Client, base: &str, csrf_tok: &str) {
    // Cookie mutations require CSRF + Origin and reject wildcard "*".
    let missing_csrf = client
        .post(format!("{base}/api/auth/api-keys"))
        .header("origin", base)
        .json(&serde_json::json!({ "scopes": ["read:profile"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_csrf.status(), 403);

    let wildcard = client
        .post(format!("{base}/api/auth/api-keys"))
        .header("origin", base)
        .header("x-csrf-token", csrf_tok)
        .json(&serde_json::json!({ "scopes": ["*"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(wildcard.status(), 400);

    let create_key = client
        .post(format!("{base}/api/auth/api-keys"))
        .header("origin", base)
        .header("x-csrf-token", csrf_tok)
        .json(&serde_json::json!({ "scopes": ["read:profile"] }))
        .send()
        .await
        .expect("create key");
    assert_eq!(create_key.status(), 201);
    let key_json: Value = create_key.json().await.unwrap();
    let secret = key_json["key"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("vael_"));

    // Explicit invalid Bearer header must NOT fall back to ambient session cookie.
    let bad_bearer = client
        .get(format!("{base}/api/me"))
        .bearer_auth("vael_invalid_key")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_bearer.status(), 401);

    let anon = reqwest::Client::new();
    let bearer_me: Value = anon
        .get(format!("{base}/api/me"))
        .bearer_auth(&secret)
        .send()
        .await
        .expect("bearer me")
        .json()
        .await
        .unwrap();
    assert_eq!(bearer_me["method"], "api_key");

    let list: Value = client
        .get(format!("{base}/api/auth/api-keys"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let key_id = list["api_keys"][0]["id"].as_str().unwrap().to_owned();

    let revoke = client
        .delete(format!("{base}/api/auth/api-keys/{key_id}"))
        .header("origin", base)
        .header("x-csrf-token", csrf_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke.status(), 204);

    let signout = client
        .post(format!("{base}/api/auth/sign-out"))
        .header("origin", base)
        .header("x-csrf-token", csrf_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(signout.status(), 204);

    let unauth = client.get(format!("{base}/api/me")).send().await.unwrap();
    assert_eq!(unauth.status(), 401);
}

#[tokio::test]
async fn axum_e2e_htmx_flow_works() {
    let base = spawn_axum().await;
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .expect("client");
    let email = "axum-htmx@example.test";
    let password = "CorrectHorseBatteryStaple1!";

    let signup_html = client
        .post(format!("{base}/htmx/auth/sign-up"))
        .form(&[("email", email), ("password", password)])
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(signup_html.contains("Signed up"));

    let signin_html = client
        .post(format!("{base}/htmx/auth/sign-in"))
        .form(&[("email", email), ("password", password)])
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(signin_html.contains("data-testid=\"session-user-id\""));
}
