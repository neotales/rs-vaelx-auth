#![allow(missing_docs)]

use laravel::http::StatusCode;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use time::Duration;
use vaelx_auth_e2e_laravel::{LaravelE2eConfig, build_app};

#[tokio::test]
async fn laravel_e2e_json_flows_work() {
    let app = build_app(LaravelE2eConfig::default());
    app.boot().await.expect("boot app");

    app.get("/healthz")
        .await
        .assert_status(StatusCode::OK)
        .assert_json_path("backend", "laravel");

    let email = "laravel-e2e@example.test";
    let password = "CorrectHorseBatteryStaple1!";
    let origin = "http://127.0.0.1:4200";

    let sign_up = app
        .post("/api/auth/sign-up")
        .header("origin", origin)
        .json(json!({ "email": email, "password": password }))
        .await;
    sign_up.assert_status(StatusCode::CREATED);
    let user_id = sign_up.json()["user"]["id"].as_str().unwrap().to_owned();

    let sign_in = app
        .post("/api/auth/sign-in")
        .header("origin", origin)
        .json(json!({ "email": email, "password": password }))
        .await;
    sign_in.assert_status(StatusCode::OK);
    sign_in.assert_cookie_present("neotales.session");

    app.get("/api/me")
        .with_cookies_from(&sign_in)
        .await
        .assert_status(StatusCode::OK)
        .assert_json_path("user_id", user_id.as_str())
        .assert_json_path("method", "session");

    let expires_at = (time::OffsetDateTime::now_utc() + Duration::days(30))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let create_key = app
        .post("/api/auth/api-keys")
        .header("origin", origin)
        .with_cookies_from(&sign_in)
        .json(json!({
            "user_id": user_id,
            "scopes": ["read:profile"],
            "expires_at": expires_at,
        }))
        .await;
    create_key.assert_status(StatusCode::CREATED);
    let key_secret = create_key.json()["key"].as_str().unwrap().to_owned();
    assert!(key_secret.starts_with("vael_"));

    app.get("/api/me")
        .header("authorization", format!("Bearer {key_secret}"))
        .await
        .assert_status(StatusCode::OK)
        .assert_json_path("method", "api_key");

    let list_keys = app
        .get("/api/auth/api-keys")
        .with_cookies_from(&sign_in)
        .await;
    list_keys.assert_status(StatusCode::OK);
    let key_id = list_keys.json()["api_keys"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    app.delete(format!("/api/auth/api-keys/{key_id}"))
        .header("origin", origin)
        .with_cookies_from(&sign_in)
        .await
        .assert_status(StatusCode::NO_CONTENT);

    app.post("/api/auth/sign-out")
        .header("origin", origin)
        .with_cookies_from(&sign_in)
        .await
        .assert_status(StatusCode::NO_CONTENT);

    app.get("/api/me")
        .with_cookies_from(&sign_in)
        .await
        .assert_status(StatusCode::UNAUTHORIZED);

    let _keep: Option<Value> = None;
}

#[tokio::test]
async fn laravel_e2e_htmx_flow_works() {
    let app = build_app(LaravelE2eConfig::default());
    app.boot().await.expect("boot app");

    let email = "laravel-htmx@example.test";
    let password = "CorrectHorseBatteryStaple1!";
    let form_body = format!(
        "email={}&password={}",
        url::form_urlencoded::byte_serialize(email.as_bytes()).collect::<String>(),
        url::form_urlencoded::byte_serialize(password.as_bytes()).collect::<String>()
    );

    let signup = app
        .post("/htmx/auth/sign-up")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_body.clone())
        .await;
    signup.assert_status(StatusCode::OK);
    assert!(signup.text().contains("Signed up"));

    let signin = app
        .post("/htmx/auth/sign-in")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_body)
        .await;
    signin.assert_status(StatusCode::OK);
    assert!(signin.text().contains("data-testid=\"session-user-id\""));
}
