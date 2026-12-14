//! End-to-end OIDC / OAuth 2.0 Identity Provider verification suite.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use vaelx_auth_core::{Id, Timestamp};
use vaelx_auth_oidc::{
    AuthorizeRequest, AuthorizeSubject, GrantType, OidcError, OidcProvider, OidcProviderConfig,
    RegisterClientInput, SigningAlgorithm,
};
use vaelx_auth_verify::TokenVerifier;

fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

#[test]
#[allow(clippy::too_many_lines)]
fn full_oidc_pkce_refresh_rotation_revocation_and_stateless_verify() {
    let now = Timestamp::now_utc();
    let tenant_id = Id::now_v7();
    let user_id = Id::now_v7();

    let idp = OidcProvider::new(OidcProviderConfig::new(
        "https://auth.vaelspire.test",
        [7u8; 32],
    ))
    .expect("idp");

    // 1. Discovery & JWKS (defaults to ES384 / P-384)
    let disc = idp.discovery();
    assert_eq!(disc.issuer, "https://auth.vaelspire.test");
    assert_eq!(disc.id_token_signing_alg_values_supported, vec!["ES384"]);
    assert_eq!(disc.code_challenge_methods_supported, vec!["S256"]);

    let jwks = idp.jwks().expect("jwks");
    assert_eq!(jwks.keys.len(), 1);
    assert_eq!(jwks.keys[0].kty, "EC");
    assert_eq!(jwks.keys[0].crv, "P-384");
    assert_eq!(jwks.keys[0].alg.as_deref(), Some("ES384"));
    let verifier = TokenVerifier::from_jwks(&jwks)
        .expect("verifier")
        .require_issuer("https://auth.vaelspire.test")
        .require_audience("vaelsgard");

    // 2. Register Vaelsgard confidential client
    let registered = idp
        .register_client(RegisterClientInput {
            client_id: "vaelsgard".to_owned(),
            name: "Vaelsgard Secrets Vault".to_owned(),
            tenant_id,
            redirect_uris: vec!["https://vault.example.test/callback".to_owned()],
            allowed_scopes: vec![
                "openid".to_owned(),
                "email".to_owned(),
                "profile".to_owned(),
                "offline_access".to_owned(),
                "vault:read".to_owned(),
            ],
            grant_types: vec![
                GrantType::AuthorizationCode,
                GrantType::RefreshToken,
                GrantType::ClientCredentials,
            ],
            confidential: true,
        })
        .expect("register");
    let secret = registered.client_secret.expect("confidential secret");

    // 3. Reject unregistered redirect_uri (no open redirects)
    let bad_redirect = idp.create_authorization_code(
        &AuthorizeRequest {
            client_id: "vaelsgard".to_owned(),
            redirect_uri: "https://evil.example.test/steal".to_owned(),
            scope: "openid email".to_owned(),
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
        },
        AuthorizeSubject {
            user_id,
            tenant_id,
            email: "ada@vaelspire.test".to_owned(),
        },
        now,
    );
    assert_eq!(bad_redirect.unwrap_err(), OidcError::InvalidRequest);

    // 4. Mint single-use Authorization Code with PKCE S256
    let code_verifier = "vaelspire-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz";
    let code = idp
        .create_authorization_code(
            &AuthorizeRequest {
                client_id: "vaelsgard".to_owned(),
                redirect_uri: "https://vault.example.test/callback".to_owned(),
                scope: "openid email offline_access".to_owned(),
                nonce: Some("nonce-123".to_owned()),
                code_challenge: Some(pkce_challenge(code_verifier)),
                code_challenge_method: Some("S256".to_owned()),
            },
            AuthorizeSubject {
                user_id,
                tenant_id,
                email: "ada@vaelspire.test".to_owned(),
            },
            now,
        )
        .expect("auth code");

    // 5. Wrong PKCE verifier rejected
    let wrong_pkce = idp.exchange_authorization_code(
        "vaelsgard",
        Some(secret.as_str()),
        &code,
        "https://vault.example.test/callback",
        Some("wrong-verifier-that-is-at-least-43-characters-long-xxxx"),
        now,
    );
    assert_eq!(wrong_pkce.unwrap_err(), OidcError::InvalidGrant);

    // 6. Correct PKCE exchange issues EdDSA access_token + id_token + refresh_token
    let tokens = idp
        .exchange_authorization_code(
            "vaelsgard",
            Some(secret.as_str()),
            &code,
            "https://vault.example.test/callback",
            Some(code_verifier),
            now,
        )
        .expect("token exchange");

    // Replay of single-use code is rejected
    let replay = idp.exchange_authorization_code(
        "vaelsgard",
        Some(secret.as_str()),
        &code,
        "https://vault.example.test/callback",
        Some(code_verifier),
        now,
    );
    assert_eq!(replay.unwrap_err(), OidcError::InvalidGrant);

    // Stateless verification via vaelx-auth-verify (zero DB/network hop!)
    let id_claims = verifier
        .verify(tokens.id_token.as_deref().expect("id token"), now)
        .expect("verify id token");
    assert_eq!(id_claims.sub, user_id.to_string());
    assert_eq!(id_claims.nonce.as_deref(), Some("nonce-123"));
    assert_eq!(id_claims.email.as_deref(), Some("ada@vaelspire.test"));

    let access_claims = verifier
        .verify(&tokens.access_token, now)
        .expect("verify access token");
    assert_eq!(access_claims.token_use.as_deref(), Some("access"));
    assert!(access_claims.has_scope("openid"));

    // UserInfo & Introspect succeed
    let ui = idp.userinfo(&tokens.access_token, now).expect("userinfo");
    assert_eq!(ui.email.as_deref(), Some("ada@vaelspire.test"));
    let intro = idp
        .introspect(&tokens.access_token, now)
        .expect("introspect");
    assert!(intro.active);

    // 7. Refresh token rotation + reuse detection revokes entire family
    let rt1 = tokens.refresh_token.expect("refresh token");
    let rotated = idp
        .exchange_refresh_token(
            "vaelsgard",
            Some(secret.as_str()),
            &rt1,
            Some("openid"),
            now,
        )
        .expect("rotate refresh token");
    assert_eq!(rotated.scope, "openid");
    let rt2 = rotated.refresh_token.expect("next refresh token");

    // Reusing rt1 triggers family revocation
    assert_eq!(
        idp.exchange_refresh_token("vaelsgard", Some(secret.as_str()), &rt1, None, now)
            .unwrap_err(),
        OidcError::InvalidGrant
    );
    // rt2 from the same compromised family is now revoked too
    assert_eq!(
        idp.exchange_refresh_token("vaelsgard", Some(secret.as_str()), &rt2, None, now)
            .unwrap_err(),
        OidcError::InvalidGrant
    );

    // 8. Access token revocation immediately invalidates UserInfo & Introspect
    idp.revoke(&tokens.access_token, now).expect("revoke");
    assert_eq!(
        idp.userinfo(&tokens.access_token, now).unwrap_err(),
        OidcError::InvalidToken
    );
    assert!(
        !idp.introspect(&tokens.access_token, now)
            .expect("intro")
            .active
    );

    // 9. Key rotation keeps old tokens verifiable while signing new tokens with new kid
    let new_kid = idp.rotate_signing_key().expect("rotate key");
    assert_eq!(idp.jwks().expect("jwks").keys.len(), 2);
    assert_eq!(idp.jwks().expect("jwks").keys[0].kid, new_kid);

    // 10. Non-Human Identity (NHI / AI Agent) client_credentials with scope attenuation
    let m2m = idp
        .exchange_client_credentials("vaelsgard", secret.as_str(), Some("vault:read"), now)
        .expect("m2m");
    assert_eq!(m2m.scope, "vault:read");
    assert!(m2m.id_token.is_none());
    // Escalating outside allowed scopes fails closed
    assert_eq!(
        idp.exchange_client_credentials("vaelsgard", secret.as_str(), Some("vault:admin"), now)
            .unwrap_err(),
        OidcError::InvalidScope
    );
}

#[test]
fn explicit_eddsa_and_cross_algorithm_rotation_to_es384_remain_verifiable() {
    let now = Timestamp::now_utc();
    let idp = OidcProvider::new(
        OidcProviderConfig::new("https://auth.vaelspire.test", [9u8; 32])
            .with_signing_algorithm(SigningAlgorithm::EdDsa),
    )
    .expect("idp");
    assert_eq!(
        idp.discovery().id_token_signing_alg_values_supported,
        vec!["EdDSA"]
    );

    let reg = idp
        .register_client(RegisterClientInput {
            client_id: "vaelsgard".to_owned(),
            name: "Vaelsgard".to_owned(),
            tenant_id: Id::now_v7(),
            redirect_uris: vec![],
            allowed_scopes: vec!["vault:read".to_owned()],
            grant_types: vec![GrantType::ClientCredentials],
            confidential: true,
        })
        .expect("reg");
    let secret = reg.client_secret.expect("secret");

    let eddsa_tok = idp
        .exchange_client_credentials("vaelsgard", secret.as_str(), Some("vault:read"), now)
        .expect("eddsa tok");

    let new_kid = idp
        .rotate_signing_key_with_algorithm(SigningAlgorithm::Es384)
        .expect("rotate to es384");
    assert_eq!(
        idp.discovery().id_token_signing_alg_values_supported,
        vec!["ES384", "EdDSA"]
    );

    let es384_tok = idp
        .exchange_client_credentials("vaelsgard", secret.as_str(), Some("vault:read"), now)
        .expect("es384 tok");
    let jwks = idp.jwks().expect("jwks");
    assert_eq!(jwks.keys[0].kid, new_kid);
    assert_eq!(jwks.keys[0].alg.as_deref(), Some("ES384"));

    let verifier = TokenVerifier::from_jwks(&jwks)
        .expect("verifier")
        .require_issuer("https://auth.vaelspire.test")
        .require_audience("vaelsgard");
    assert_eq!(
        verifier
            .verify(&eddsa_tok.access_token, now)
            .unwrap()
            .client_id
            .as_deref(),
        Some("vaelsgard")
    );
    assert_eq!(
        verifier
            .verify(&es384_tok.access_token, now)
            .unwrap()
            .client_id
            .as_deref(),
        Some("vaelsgard")
    );
}

fn issue_code(
    idp: &OidcProvider,
    client_id: &str,
    scope: &str,
    challenge: &str,
    email: &str,
    now: Timestamp,
) -> String {
    idp.create_authorization_code(
        &AuthorizeRequest {
            client_id: client_id.to_owned(),
            redirect_uri: "https://app.vaelspire.test/cb".to_owned(),
            scope: scope.to_owned(),
            nonce: None,
            code_challenge: Some(challenge.to_owned()),
            code_challenge_method: Some("S256".to_owned()),
        },
        AuthorizeSubject {
            user_id: Id::now_v7(),
            tenant_id: Id::now_v7(),
            email: email.to_owned(),
        },
        now,
    )
    .expect("code")
    .to_string()
}

fn assert_token_email(
    idp: &OidcProvider,
    verifier: &TokenVerifier,
    access_token: &str,
    now: Timestamp,
    expected: Option<&str>,
) {
    assert_eq!(
        verifier.verify(access_token, now).unwrap().email.as_deref(),
        expected
    );
    assert_eq!(
        idp.userinfo(access_token, now).unwrap().email.as_deref(),
        expected
    );
}

#[test]
fn refresh_preserves_original_grant_scope_and_gates_email_claim() {
    let now = Timestamp::now_utc();
    let idp = OidcProvider::new(OidcProviderConfig::new(
        "https://auth.vaelspire.test",
        [4u8; 32],
    ))
    .expect("idp");
    let reg = idp
        .register_client(RegisterClientInput {
            client_id: "spa".to_owned(),
            name: "SPA".to_owned(),
            tenant_id: Id::now_v7(),
            redirect_uris: vec!["https://app.vaelspire.test/cb".to_owned()],
            allowed_scopes: vec![
                "openid".to_owned(),
                "email".to_owned(),
                "profile".to_owned(),
                "offline_access".to_owned(),
            ],
            grant_types: vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
            confidential: false,
        })
        .expect("reg");

    let verifier_bytes = b"pkce-verifier-with-sufficient-entropy-43-bytes-long";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier_bytes));
    let verifier_str = std::str::from_utf8(verifier_bytes).unwrap();
    let v = TokenVerifier::from_jwks(&idp.jwks().unwrap())
        .unwrap()
        .require_issuer("https://auth.vaelspire.test")
        .require_token_use("access");

    let code_no_email = issue_code(
        &idp,
        &reg.client.client_id,
        "openid profile offline_access",
        &challenge,
        "hidden@vaelspire.test",
        now,
    );
    let tok_no_email = idp
        .exchange_authorization_code(
            "spa",
            None,
            &code_no_email,
            "https://app.vaelspire.test/cb",
            Some(verifier_str),
            now,
        )
        .expect("exchange");
    assert_token_email(&idp, &v, &tok_no_email.access_token, now, None);

    let code_full = issue_code(
        &idp,
        &reg.client.client_id,
        "openid email profile offline_access",
        &challenge,
        "ada@vaelspire.test",
        now,
    );
    let initial = idp
        .exchange_authorization_code(
            "spa",
            None,
            &code_full,
            "https://app.vaelspire.test/cb",
            Some(verifier_str),
            now,
        )
        .expect("exchange");
    let rt1 = initial.refresh_token.expect("rt1");
    let narrowed = idp
        .exchange_refresh_token("spa", None, &rt1, Some("openid"), now)
        .expect("narrowed refresh");
    assert_eq!(narrowed.scope, "openid");
    assert_token_email(&idp, &v, &narrowed.access_token, now, None);

    let rt2 = narrowed.refresh_token.expect("rt2");
    let restored = idp
        .exchange_refresh_token("spa", None, &rt2, None, now)
        .expect("omitted scope refresh");
    assert_eq!(restored.scope, "openid email profile offline_access");
    assert_token_email(
        &idp,
        &v,
        &restored.access_token,
        now,
        Some("ada@vaelspire.test"),
    );
}

#[test]
fn many_rotations_within_ttl_keep_verifiable_keys_and_cleanup_expires_old_entries() {
    let t0 = Timestamp::from_unix_timestamp(1_800_000_000).unwrap();
    let cfg = OidcProviderConfig::new("https://auth.vaelspire.test", [5u8; 32]);
    let ttl_skew_end = t0 + cfg.access_token_ttl + time::Duration::seconds(301);
    let rt_end = t0 + cfg.refresh_token_ttl + time::Duration::seconds(1);
    let idp = OidcProvider::new(cfg).expect("idp");
    let reg = idp
        .register_client(RegisterClientInput {
            client_id: "rot".to_owned(),
            name: "Rotator".to_owned(),
            tenant_id: Id::now_v7(),
            redirect_uris: vec!["https://app.vaelspire.test/cb".to_owned()],
            allowed_scopes: vec![
                "openid".to_owned(),
                "offline_access".to_owned(),
                "vault:read".to_owned(),
            ],
            grant_types: vec![
                GrantType::AuthorizationCode,
                GrantType::RefreshToken,
                GrantType::ClientCredentials,
            ],
            confidential: true,
        })
        .expect("reg");
    let secret = reg.client_secret.expect("secret");

    // Mint initial token under key 0, rotate 8 times while signing under each key -> all stay within TTL.
    let first = idp
        .exchange_client_credentials("rot", secret.as_str(), Some("vault:read"), t0)
        .expect("first tok");
    for _ in 0..8 {
        idp.rotate_signing_key().expect("rotate");
        let _ = idp
            .exchange_client_credentials("rot", secret.as_str(), Some("vault:read"), t0)
            .expect("tok");
    }
    let jwks = idp.jwks().expect("jwks");
    assert_eq!(jwks.keys.len(), 9);
    TokenVerifier::from_jwks(&jwks)
        .unwrap()
        .require_issuer("https://auth.vaelspire.test")
        .require_token_use("access")
        .verify(&first.access_token, t0)
        .expect("initial token still verifies after 8 rotations within TTL");

    // Advance fake clock past token TTL + retention skew -> retired keys are pruned cleanly.
    let _ = idp
        .exchange_client_credentials("rot", secret.as_str(), Some("vault:read"), ttl_skew_end)
        .expect("post-expiry tok");
    assert_eq!(idp.jwks().unwrap().keys.len(), 1);

    // Flood auth codes across 12 windows and verify incremental expiry keeps map bounded.
    let verifier_bytes = b"pkce-verifier-with-sufficient-entropy-43-bytes-long";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier_bytes));
    for window in 0..12 {
        let clock = t0 + time::Duration::minutes(window * 10);
        for _ in 0..10 {
            let _ = issue_code(
                &idp,
                "rot",
                "openid offline_access",
                &challenge,
                "user@vaelspire.test",
                clock,
            );
        }
    }
    let (codes, _, _) = idp.state_counts().expect("counts");
    assert!(
        codes <= 20,
        "expired codes must be incrementally pruned, got {codes}"
    );

    // Issue refresh token at t0, advance past refresh TTL and verify it is swept cleanly.
    let code = issue_code(
        &idp,
        "rot",
        "openid offline_access",
        &challenge,
        "user@vaelspire.test",
        t0,
    );
    let tok = idp
        .exchange_authorization_code(
            "rot",
            Some(secret.as_str()),
            &code,
            "https://app.vaelspire.test/cb",
            Some(std::str::from_utf8(verifier_bytes).unwrap()),
            t0,
        )
        .expect("exchange");
    assert!(tok.refresh_token.is_some());
    assert_eq!(idp.state_counts().unwrap().1, 1);

    let _ = idp
        .exchange_client_credentials("rot", secret.as_str(), Some("vault:read"), rt_end)
        .expect("advance past refresh ttl");
    assert_eq!(
        idp.state_counts().unwrap().1,
        0,
        "expired refresh token pruned"
    );
}
