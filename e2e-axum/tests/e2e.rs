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

    let signup = client
        .post(format!("{base}/api/auth/sign-up"))
        .json(&serde_json::json!({ "email": email, "password": password }))
        .send()
        .await
        .expect("sign-up");
    assert_eq!(signup.status(), 201);
    let signup_json: Value = signup.json().await.unwrap();
    let user_id = signup_json["user"]["id"].as_str().unwrap().to_owned();

    let signin = client
        .post(format!("{base}/api/auth/sign-in"))
        .json(&serde_json::json!({ "email": email, "password": password }))
        .send()
        .await
        .expect("sign-in");
    assert_eq!(signin.status(), 200);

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

    let create_key = client
        .post(format!("{base}/api/auth/api-keys"))
        .json(&serde_json::json!({ "user_id": user_id, "scopes": ["read:profile"] }))
        .send()
        .await
        .expect("create key");
    assert_eq!(create_key.status(), 201);
    let key_json: Value = create_key.json().await.unwrap();
    let secret = key_json["key"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("vael_"));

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
        .send()
        .await
        .unwrap();
    assert_eq!(revoke.status(), 204);

    let signout = client
        .post(format!("{base}/api/auth/sign-out"))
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
