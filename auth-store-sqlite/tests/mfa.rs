//! MFA enrollment storage against a real SQLite database.
#![cfg(feature = "mfa")]

use neotales_dbapi::{DbType, Parameter, Pool, QueryOptions, Value};
use neotales_dbapi_sqlite::{SqliteConfig, SqlitePoolProvider};
use vaelx_auth::{Auth, FinishedSignIn, Policy, SignInOutcome, hash_password, mfa};
use vaelx_auth_core::{AuthError, AuthModules, AuthStore, Id, Timestamp};
use vaelx_auth_store_sqlite::{open, open_memory_with_modules};

#[tokio::test]
#[allow(clippy::too_many_lines)] // One enrollment, challenge, replay, and recovery scenario.
async fn enrollment_confirms_only_the_current_code_and_denies_password_only_login() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_str().unwrap();
    let store = open(path).await.unwrap();
    let pool = SqlitePoolProvider::connect(SqliteConfig::new(path))
        .await
        .unwrap();
    let now = Timestamp::from_unix_timestamp(59).unwrap();
    let tenant = Id::now_v7();
    store.create_tenant(tenant, "mfa", now).await.unwrap();
    let auth = Auth::new(&store, [1; 32], Policy::default());
    let hash = hash_password(b"a sufficient password").unwrap();
    let user = auth
        .sign_up(tenant, "user@example.test", &hash, now)
        .await
        .unwrap();
    let key = [2; 32];
    let secret = b"12345678901234567890";
    let ciphertext = mfa::encrypt_secret(&key, secret, user.id.as_bytes()).unwrap();
    store
        .save_mfa(user.id, &ciphertext, "test-key")
        .await
        .unwrap();
    assert!(store.load_mfa(user.id).await.unwrap().enabled_at.is_none());
    assert_eq!(
        auth.confirm_totp(user.id, "test-key", &key, "000000", now)
            .await,
        Err(AuthError::Unauthorized)
    );
    auth.confirm_totp(user.id, "test-key", &key, "287082", now)
        .await
        .unwrap();
    assert_eq!(store.load_mfa(user.id).await.unwrap().enabled_at, Some(now));
    let attempt = auth.begin_sign_in(tenant, &user.email, now).await.unwrap();
    let FinishedSignIn::PendingToken(pending) = auth
        .finish_sign_in(
            attempt,
            SignInOutcome::Verified {
                replacement_hash: None,
            },
            now,
        )
        .await
        .unwrap()
    else {
        panic!("expected pending login")
    };
    assert!(matches!(
        auth.finish_mfa(pending.expose(), "000000", "test-key", &key, now)
            .await,
        Err(AuthError::Unauthorized)
    ));
    let sessions = pool
        .fetch_scalar_async("SELECT count(*) FROM auth_session", QueryOptions::new())
        .await
        .unwrap();
    assert_eq!(sessions, Value::I64(0));
    let session = auth
        .finish_mfa(pending.expose(), "287082", "test-key", &key, now)
        .await
        .unwrap();
    auth.resolve_session(session.token().expose(), now)
        .await
        .unwrap();
    assert!(
        auth.finish_mfa(pending.expose(), "287082", "test-key", &key, now)
            .await
            .is_err()
    );

    let recovery = auth.issue_recovery_code(user.id).await.unwrap();
    assert_ne!(recovery.expose(), "");
    assert!(!format!("{recovery:?}").contains(recovery.expose()));
    let attempt = auth.begin_sign_in(tenant, &user.email, now).await.unwrap();
    let FinishedSignIn::PendingToken(pending) = auth
        .finish_sign_in(
            attempt,
            SignInOutcome::Verified {
                replacement_hash: None,
            },
            now,
        )
        .await
        .unwrap()
    else {
        panic!("expected pending")
    };
    auth.finish_mfa(pending.expose(), recovery.expose(), "test-key", &key, now)
        .await
        .unwrap();
    let attempt = auth.begin_sign_in(tenant, &user.email, now).await.unwrap();
    let FinishedSignIn::PendingToken(pending) = auth
        .finish_sign_in(
            attempt,
            SignInOutcome::Verified {
                replacement_hash: None,
            },
            now,
        )
        .await
        .unwrap()
    else {
        panic!("expected pending")
    };
    assert!(matches!(
        auth.finish_mfa(pending.expose(), recovery.expose(), "test-key", &key, now)
            .await,
        Err(AuthError::Unauthorized)
    ));
    assert!(
        auth.finish_mfa(
            pending.expose(),
            "287082",
            "test-key",
            &key,
            now + std::time::Duration::from_secs(360)
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn recovery_digest_is_consumed_once_for_its_owner() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let store = open(file.path().to_str().unwrap()).await.unwrap();
    let now = Timestamp::from_unix_timestamp(1_800_000_000).unwrap();
    let tenant = Id::now_v7();
    store.create_tenant(tenant, "mfa", now).await.unwrap();
    let auth = Auth::new(&store, [1; 32], Policy::default());
    let hash = hash_password(b"a sufficient password").unwrap();
    let user = auth
        .sign_up(tenant, "user@example.test", &hash, now)
        .await
        .unwrap();
    let digest = [3; 32];
    store
        .insert_recovery_code(Id::now_v7(), user.id, &digest)
        .await
        .unwrap();
    assert_eq!(
        store
            .consume_recovery_code(Id::now_v7(), &digest, now)
            .await,
        Err(AuthError::Unauthorized)
    );
    store
        .consume_recovery_code(user.id, &digest, now)
        .await
        .unwrap();
    assert_eq!(
        store.consume_recovery_code(user.id, &digest, now).await,
        Err(AuthError::Unauthorized)
    );
}

#[tokio::test]
async fn enroll_does_not_store_plaintext_and_cannot_replace_factor() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let store = open(file.path().to_str().unwrap()).await.unwrap();
    let now = Timestamp::from_unix_timestamp(1_800_000_000).unwrap();
    let tenant = Id::now_v7();
    store.create_tenant(tenant, "mfa", now).await.unwrap();
    let auth = Auth::new(&store, [1; 32], Policy::default());
    let hash = hash_password(b"a sufficient password").unwrap();
    let user = auth
        .sign_up(tenant, "user@example.test", &hash, now)
        .await
        .unwrap();
    let secret = auth
        .enroll_totp(user.id, "test-key", &[2; 32])
        .await
        .unwrap();
    let factor = store.load_mfa(user.id).await.unwrap();
    assert!(
        !factor
            .secret_crypt
            .windows(secret.expose().len())
            .any(|w| w == secret.expose().as_bytes())
    );
    assert!(matches!(
        auth.enroll_totp(user.id, "test-key", &[2; 32]).await,
        Err(AuthError::Conflict)
    ));
}

#[tokio::test]
async fn password_change_invalidates_pending_mfa() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_str().unwrap();
    let store = open(path).await.unwrap();
    let pool = SqlitePoolProvider::connect(SqliteConfig::new(path))
        .await
        .unwrap();
    let now = Timestamp::from_unix_timestamp(59).unwrap();
    let tenant = Id::now_v7();
    store.create_tenant(tenant, "mfa", now).await.unwrap();
    let auth = Auth::new(&store, [1; 32], Policy::default());
    let hash = hash_password(b"a sufficient password").unwrap();
    let user = auth
        .sign_up(tenant, "user@example.test", &hash, now)
        .await
        .unwrap();
    let key = [2; 32];
    let ciphertext =
        mfa::encrypt_secret(&key, b"12345678901234567890", user.id.as_bytes()).unwrap();
    store
        .save_mfa(user.id, &ciphertext, "test-key")
        .await
        .unwrap();
    auth.confirm_totp(user.id, "test-key", &key, "287082", now)
        .await
        .unwrap();
    let attempt = auth.begin_sign_in(tenant, &user.email, now).await.unwrap();
    let FinishedSignIn::PendingToken(pending) = auth
        .finish_sign_in(
            attempt,
            SignInOutcome::Verified {
                replacement_hash: None,
            },
            now,
        )
        .await
        .unwrap()
    else {
        panic!("expected pending")
    };
    let new_hash = hash_password(b"a different sufficient password").unwrap();
    let parameters = [
        Parameter::new(DbType::Text, Value::Text(new_hash)).unwrap(),
        Parameter::new(DbType::Bytes, Value::Bytes(user.id.as_bytes().to_vec())).unwrap(),
    ];
    pool.execute_async(
        "UPDATE auth_password SET password_hash=? WHERE user_id=?",
        QueryOptions::new().bind_all(&parameters),
    )
    .await
    .unwrap();
    assert!(matches!(
        auth.finish_mfa(pending.expose(), "287082", "test-key", &key, now)
            .await,
        Err(AuthError::Unauthorized)
    ));
    let count = pool
        .fetch_scalar_async("SELECT count(*) FROM auth_session", QueryOptions::new())
        .await
        .unwrap();
    assert_eq!(count, Value::I64(0));
}

#[tokio::test]
async fn mfa_works_without_passkeys_and_enforces_attempt_cap_and_rehash() {
    let modules = AuthModules::core_only().with_mfa(true).with_audit(true);
    let store = open_memory_with_modules(modules).await.unwrap();
    assert!(!store.supports_passkeys());
    assert_eq!(
        store.list_passkeys(Id::now_v7()).await,
        Err(AuthError::Unsupported)
    );

    let now = Timestamp::from_unix_timestamp(59).unwrap();
    let tenant = Id::now_v7();
    store
        .create_tenant(tenant, "mfa-no-passkeys", now)
        .await
        .unwrap();
    let auth = Auth::new(&store, [1; 32], Policy::default()).auditing(true);
    let hash = hash_password(b"a sufficient password").unwrap();
    let user = auth
        .sign_up(tenant, "mfa-only@example.test", &hash, now)
        .await
        .unwrap();
    let key = [2; 32];
    let ciphertext =
        mfa::encrypt_secret(&key, b"12345678901234567890", user.id.as_bytes()).unwrap();
    store
        .save_mfa(user.id, &ciphertext, "test-key")
        .await
        .unwrap();
    auth.confirm_totp(user.id, "test-key", &key, "287082", now)
        .await
        .unwrap();

    // Verify 5-attempt cap consumes pending challenge and refuses even the right code afterwards.
    let attempt = auth.begin_sign_in(tenant, &user.email, now).await.unwrap();
    let FinishedSignIn::PendingToken(pending) = auth
        .finish_sign_in(
            attempt,
            SignInOutcome::Verified {
                replacement_hash: None,
            },
            now,
        )
        .await
        .unwrap()
    else {
        panic!("expected pending");
    };
    for _ in 0..5 {
        assert_eq!(
            auth.finish_mfa(pending.expose(), "000000", "test-key", &key, now)
                .await
                .unwrap_err(),
            AuthError::Unauthorized
        );
    }
    // 6th try with valid TOTP fails because pending challenge was invalidated after 5 attempts
    // (and account was locked after 5 failures).
    assert_eq!(
        auth.finish_mfa(pending.expose(), "287082", "test-key", &key, now)
            .await
            .unwrap_err(),
        AuthError::Unauthorized
    );

    // After lockout window expires, rehash upgrade propagates through MFA completion and clears failures.
    let after_lockout = now + time::Duration::minutes(30);
    let attempt = auth
        .begin_sign_in(tenant, &user.email, after_lockout)
        .await
        .unwrap();
    let upgraded_hash = hash_password(b"a sufficient password").unwrap();
    let FinishedSignIn::PendingToken(pending2) = auth
        .finish_sign_in(
            attempt,
            SignInOutcome::Verified {
                replacement_hash: Some(&upgraded_hash),
            },
            after_lockout,
        )
        .await
        .unwrap()
    else {
        panic!("expected pending2");
    };
    let totp = mfa::totp_code(
        b"12345678901234567890",
        u64::try_from(after_lockout.unix_timestamp()).unwrap(),
    );
    auth.finish_mfa(pending2.expose(), &totp, "test-key", &key, after_lockout)
        .await
        .unwrap();
    let stored_cred = store.password(user.id).await.unwrap();
    assert_eq!(stored_cred.password_hash, upgraded_hash);
    assert_eq!(stored_cred.failed_attempts, 0);
    assert!(stored_cred.locked_until.is_none());

    let last_login = store
        .provider()
        .fetch_scalar_async(
            "SELECT last_login_at FROM auth_user WHERE id=?",
            QueryOptions::new().bind(
                Parameter::new(DbType::Bytes, Value::Bytes(user.id.as_bytes().to_vec())).unwrap(),
            ),
        )
        .await
        .unwrap();
    assert!(matches!(last_login, Value::Text(_)));
}
