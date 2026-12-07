//! SQLite contract against a real temporary database file.

mod shared;

use neotales_dbapi::{
    DbType, ErrorKind, Parameter, Pool, PoolPolicy, QueryOptions, SqlitePolicyPool, SqlitePool,
    TelemetryOutcome, Value,
};
use neotales_dbapi_sqlite::{SqliteConfig, SqlitePoolProvider};
use vaelx_auth::{Auth, Policy};
use vaelx_auth_core::{AuthError, AuthStore, Id, Purpose, Timestamp};
use vaelx_auth_store_sqlite::{SqliteStore, migrate_with_pool, open};

async fn scalar_i64(pool: &SqlitePoolProvider, sql: &str, params: &[Parameter]) -> i64 {
    match pool
        .fetch_scalar_async(sql, QueryOptions::new().bind_all(params))
        .await
        .expect("scalar query")
    {
        Value::I64(value) => value,
        other => panic!("unexpected scalar value for `{sql}`: {other:?}"),
    }
}

#[tokio::test]
async fn reset_password_reports_store_when_writer_exceeds_configured_lock_budget() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let provider = SqlitePoolProvider::connect(
        SqliteConfig::new(file.path()).busy_timeout(std::time::Duration::from_millis(20)),
    )
    .await
    .unwrap();
    migrate_with_pool(&provider).await.unwrap();
    let errors = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let observed = std::sync::Arc::clone(&errors);
    let store = SqliteStore::new(SqlitePolicyPool::new(
        provider,
        PoolPolicy {
            telemetry_enabled: true,
            observer: Some(std::sync::Arc::new(move |event| {
                if let TelemetryOutcome::Error(kind) = event.outcome {
                    observed.lock().unwrap().push(kind);
                }
            })),
            ..PoolPolicy::default()
        },
    ));
    let now = Timestamp::from_unix_timestamp(1_800_000_000).unwrap();
    let tenant = Id::now_v7();
    store
        .create_tenant(tenant, "lock-budget", now)
        .await
        .unwrap();
    let auth = Auth::new(&store, [42; 32], Policy::default());
    let hash = shared::hashed(b"synthetic lock-budget fixture");
    let user = auth
        .sign_up(tenant, "budget@example.test", &hash, now)
        .await
        .unwrap();
    let proof = auth
        .issue_proof(tenant, &user.email, Purpose::ResetPassword, now)
        .await
        .unwrap();

    let blocker_pool =
        SqlitePoolProvider::connect(SqliteConfig::new(file.path()).max_connections(1))
            .await
            .unwrap();
    // Hold an exclusive write lock on a separate connection using `BEGIN IMMEDIATE`.
    let mut immediate_session = blocker_pool.acquire_sqlite_async().await.unwrap();
    let immediate_tx = immediate_session.begin_immediate_async().await.unwrap();
    assert_eq!(
        auth.reset_password(proof.expose(), &hash, now).await,
        Err(AuthError::Store)
    );
    assert_eq!(errors.lock().unwrap().as_slice(), &[ErrorKind::Busy]);
    immediate_tx.rollback_async().await.unwrap();
    drop(immediate_session);
    blocker_pool.close();
    blocker_pool.wait_for_cleanup().await.unwrap();

    // Only the controlled, authoritative Busy result is repeated. Unknown outcomes must not
    // enter this path; successful consumption proves the blocked attempt did not spend the proof.
    assert_eq!(
        auth.reset_password(proof.expose(), &hash, now).await,
        Ok(())
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn sqlite_conformance() {
    let file = tempfile::NamedTempFile::new().expect("temporary database");
    let path = file.path().to_str().expect("UTF-8 path");
    // Keep overlapping API calls, but admit one SQLite writer at a time. Security outcomes
    // must not depend on the host completing several disk commits within one busy wait.
    // lock_budget.rs separately checks the default multi-connection policy and finite waits.
    let provider = SqlitePoolProvider::connect(SqliteConfig::new(file.path()).max_connections(1))
        .await
        .expect("provider");
    migrate_with_pool(&provider).await.expect("schema");
    let store = SqliteStore::new(provider);
    // Only stable operation/error categories: never SQL, values, or driver messages.
    let store = SqliteStore::new(SqlitePolicyPool::new(
        store.provider().clone(),
        PoolPolicy {
            telemetry_enabled: true,
            observer: Some(std::sync::Arc::new(|event| {
                if let TelemetryOutcome::Error(kind) = event.outcome {
                    eprintln!(
                        "auth sqlite stage: {:?}, kind: {kind:?}, elapsed_ms: {}",
                        event.operation,
                        event.duration.as_millis()
                    );
                }
            })),
            ..PoolPolicy::default()
        },
    ));
    let pool = SqlitePoolProvider::connect(SqliteConfig::new(path))
        .await
        .expect("inspection pool");
    shared::conformance(&store).await;
    let count = scalar_i64(&pool, "SELECT count(*) FROM auth_audit", &[]).await;
    assert_eq!(
        count, 14,
        "one safe row, three reserved ids, three email sign-in rows, three revoked sessions, three account changes, and one API-key revoke"
    );
    let revoked = scalar_i64(
        &pool,
        "SELECT count(*) FROM auth_audit WHERE action='auth.session.revoked' AND outcome='ok'",
        &[],
    )
    .await;
    assert_eq!(revoked, 3, "each revoke writes one row");
    let key_revoked = scalar_i64(
        &pool,
        "SELECT count(*) FROM auth_audit WHERE action='auth.api_key.revoked' AND outcome='ok'",
        &[],
    )
    .await;
    assert_eq!(key_revoked, 1, "the API-key revoke commits its row");
    let email_issue = scalar_i64(
        &pool,
        "SELECT count(*) FROM auth_audit WHERE action='auth.proof.issued' AND outcome='ok'",
        &[],
    )
    .await;
    assert_eq!(email_issue, 1, "issue writes one audit row");
    let email_denied = scalar_i64(
        &pool,
        "SELECT count(*) FROM auth_audit WHERE action='auth.session.denied' AND outcome='denied'",
        &[],
    )
    .await;
    assert_eq!(email_denied, 1, "a second spend writes one denial row");
    #[cfg(feature = "social")]
    {
        let now = Timestamp::from_unix_timestamp(1_800_000_000).expect("instant");
        let raw_state = shared::social(&store, now).await;
        let states = scalar_i64(&pool, "SELECT count(*) FROM auth_social_state", &[]).await;
        assert!(states >= 5, "each start stores a state");
        let undigested = scalar_i64(
            &pool,
            "SELECT count(*) FROM auth_social_state WHERE length(token_digest) <> 33",
            &[],
        )
        .await;
        assert_eq!(undigested, 0, "a state row is a versioned digest");
        let leaked = scalar_i64(
            &pool,
            "SELECT count(*) FROM auth_social_state WHERE token_digest=?",
            &[Parameter::new(DbType::Bytes, Value::Bytes(raw_state)).unwrap()],
        )
        .await;
        assert_eq!(leaked, 0, "the raw state is never stored");
        let identity = scalar_i64(
            &pool,
            "SELECT count(*) FROM auth_social_identity WHERE subject='subject-1'",
            &[],
        )
        .await;
        assert_eq!(identity, 1, "one subject maps to one account");
        let audited = scalar_i64(
            &pool,
            "SELECT count(*) FROM auth_audit a JOIN auth_user u ON u.id=a.actor_id \
             WHERE u.email='social-created@example.test' AND a.action='auth.session.issued'",
            &[],
        )
        .await;
        assert_eq!(audited, 2, "each social session commits its audit row");
        let quiet = scalar_i64(
            &pool,
            "SELECT count(*) FROM auth_audit a JOIN auth_user u ON u.id=a.actor_id \
             WHERE u.email='social-quiet@example.test'",
            &[],
        )
        .await;
        assert_eq!(quiet, 0, "auditing off writes no row");
    }
    let assigned = scalar_i64(
        &pool,
        "SELECT count(*) FROM auth_membership_role mr JOIN auth_role r ON r.id=mr.role_id WHERE r.name=?",
        &[Parameter::new(DbType::Text, Value::Text(shared::ATOMIC_ROLE.to_owned())).unwrap()],
    )
    .await;
    assert_eq!(
        assigned, 0,
        "a failed audit insert leaves no role assignment"
    );
    // A tenant is created with three role names; the suite adds only `conformance.`
    // names on top, and no permission is seeded.
    let tenants = scalar_i64(&pool, "SELECT count(*) FROM auth_tenant", &[]).await;
    let seeded = scalar_i64(
        &pool,
        "SELECT count(*) FROM (SELECT tenant_id FROM auth_role \
         WHERE name IN ('owner','admin','member') \
         GROUP BY tenant_id HAVING count(DISTINCT name)=3) seeded",
        &[],
    )
    .await;
    assert_eq!(
        seeded, tenants,
        "every tenant was created with the three role names"
    );
    let unseeded = scalar_i64(
        &pool,
        "SELECT count(*) FROM auth_role \
         WHERE name NOT LIKE 'conformance.%' AND name NOT IN ('owner','admin','member')",
        &[],
    )
    .await;
    assert_eq!(unseeded, 0, "a role outside the seed is the caller's");
    let permissions = scalar_i64(
        &pool,
        "SELECT count(*) FROM auth_permission WHERE name NOT LIKE 'conformance.%'",
        &[],
    )
    .await;
    assert_eq!(permissions, 0, "no permission is seeded");
    assert!(
        pool.execute_async("UPDATE auth_audit SET outcome='error'", QueryOptions::new())
            .await
            .is_err()
    );
    assert!(
        pool.execute_async("DELETE FROM auth_audit", QueryOptions::new())
            .await
            .is_err()
    );
    assert!(
        pool.execute_async(
            "INSERT INTO auth_audit(password) VALUES('refused')",
            QueryOptions::new()
        )
        .await
        .is_err()
    );

    // Legacy import is a fixture only. New registrations and resets cannot write bcrypt.
    let now = Timestamp::from_unix_timestamp(1_800_000_000).expect("instant");
    let tenant = Id::now_v7();
    store
        .create_tenant(tenant, "legacy", now)
        .await
        .expect("tenant");
    let auth = Auth::new(&store, [42; 32], Policy::default());
    let password = b"legacy password";
    let user = auth
        .sign_up(
            tenant,
            "legacy@example.test",
            &shared::hashed(password),
            now,
        )
        .await
        .expect("user");
    let legacy = bcrypt::hash(password, 4).expect("legacy fixture");
    let legacy_params = [
        Parameter::new(DbType::Text, Value::Text(legacy)).unwrap(),
        Parameter::new(DbType::Bytes, Value::Bytes(user.id.as_bytes().to_vec())).unwrap(),
    ];
    pool.execute_async(
        "UPDATE auth_password SET password_hash=?,algorithm='bcrypt' WHERE user_id=?",
        QueryOptions::new().bind_all(&legacy_params),
    )
    .await
    .expect("import fixture");
    shared::sign_in(&auth, tenant, &user.email, password, now)
        .await
        .expect("legacy login");
    assert!(
        store
            .password(user.id)
            .await
            .expect("upgraded hash")
            .password_hash
            .starts_with("$argon2id$")
    );
    let user_param =
        [Parameter::new(DbType::Bytes, Value::Bytes(user.id.as_bytes().to_vec())).unwrap()];
    let algorithm = match pool
        .fetch_scalar_async(
            "SELECT algorithm FROM auth_password WHERE user_id=?",
            QueryOptions::new().bind_all(&user_param),
        )
        .await
        .expect("algorithm")
    {
        Value::Text(text) => text,
        other => panic!("unexpected algorithm value: {other:?}"),
    };
    assert_eq!(algorithm, "argon2id");

    // The public proof digest is exactly what the one-time row stores, version byte and all.
    let proof = auth
        .issue_proof(tenant, "legacy@example.test", Purpose::VerifyEmail, now)
        .await
        .expect("verification proof");
    let (keyed, digest_hex) = auth.proof_digest(Purpose::VerifyEmail, proof.expose());
    let stored = match pool
        .fetch_scalar_async(
            "SELECT token_digest FROM auth_one_time WHERE purpose='verify_email' AND user_id=?",
            QueryOptions::new().bind_all(&user_param),
        )
        .await
        .expect("stored proof digest")
    {
        Value::Bytes(bytes) => bytes,
        other => panic!("unexpected proof digest: {other:?}"),
    };
    assert_eq!(stored.len(), 33, "version byte plus 32 bytes");
    assert_eq!(stored[0], 1);
    assert_eq!(&stored[1..], keyed.as_slice());
    assert_eq!(
        digest_hex.len(),
        64,
        "the hex column excludes the version byte"
    );

    // A changed address clears verification. The port does not expose that column, so it
    // is written and read here.
    let verify_params = [
        Parameter::new(
            DbType::Text,
            Value::Text("2027-01-01T00:00:00.000000000Z".to_owned()),
        )
        .unwrap(),
        Parameter::new(DbType::Bytes, Value::Bytes(user.id.as_bytes().to_vec())).unwrap(),
    ];
    pool.execute_async(
        "UPDATE auth_user SET email_verified_at=? WHERE id=?",
        QueryOptions::new().bind_all(&verify_params),
    )
    .await
    .expect("verified instant");
    let session = shared::sign_in(&auth, tenant, &user.email, password, now)
        .await
        .expect("session for the change");
    let presented = auth
        .resolve_session(session.token().expose(), now)
        .await
        .expect("presented session");
    auth.change_email(&presented, "legacy-new@example.test", now)
        .await
        .expect("change the address");
    let unverified = scalar_i64(
        &pool,
        "SELECT email_verified_at IS NULL FROM auth_user WHERE id=?",
        &user_param,
    )
    .await;
    assert_eq!(unverified, 1, "a changed address is unverified");

    shared::session_extension(
        &store,
        Timestamp::from_unix_timestamp(1_800_000_000).unwrap(),
    )
    .await;
    drop(store);
    pool.close();
    pool.wait_for_cleanup().await.unwrap();
    drop(open(path).await.expect("reopen without rerunning DDL"));
}
