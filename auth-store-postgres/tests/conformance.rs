//! PostgreSQL runs the same contract as SQLite; requires Docker and is not ignored.

mod shared;

use std::time::Duration;

use neotales_dbapi::{DbType, Parameter, Pool, QueryOptions, Value};
use neotales_dbapi_postgres::{Config, PoolOptions, PostgresPool, Profile};
use testcontainers::{
    GenericImage, ImageExt,
    core::{IntoContainerPort, WaitFor, wait::LogWaitStrategy},
    runners::AsyncRunner,
};
use vaelx_auth::{Auth, Policy};
use vaelx_auth_core::{AuthStore, Id, Timestamp};
use vaelx_auth_store_postgres::open;

/// A plaintext loopback provider over the disposable container. The provider is only
/// insecure because every host is a numeric loopback address.
fn provider(port: u16) -> PostgresPool {
    let mut config = Config::new();
    config
        .host("127.0.0.1")
        .port(port)
        .user("auth_test")
        .password("test-password")
        .dbname("auth_test");
    PostgresPool::loopback_plaintext_for_tests(
        config,
        PoolOptions::new(
            8,
            // Live tests are not testing deadline policy; a shared or loaded runner can
            // exceed a short budget and surface a sanitized unknown write outcome.
            Profile::normal(Duration::from_secs(60), Duration::from_secs(5)).expect("profile"),
            Duration::from_mins(15),
        )
        .expect("pool options"),
    )
    .expect("loopback provider")
}

async fn scalar_i64(pool: &PostgresPool, sql: &str, params: &[Parameter]) -> i64 {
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
#[allow(clippy::too_many_lines)]
async fn postgres_conformance() {
    let container = GenericImage::new("postgres", "17-alpine")
        .with_wait_for(WaitFor::log(
            LogWaitStrategy::stdout_or_stderr("database system is ready to accept connections")
                .with_times(2),
        ))
        .with_exposed_port(5432.tcp())
        .with_env_var("POSTGRES_PASSWORD", "test-password")
        .with_env_var("POSTGRES_USER", "auth_test")
        .with_env_var("POSTGRES_DB", "auth_test")
        .start()
        .await
        .expect("Postgres container");
    let port = container
        .get_host_port_ipv4(5432.tcp())
        .await
        .expect("mapped port");
    let connection = provider(port);
    let store = open(connection.clone()).await.expect("schema");
    let pool = provider(port);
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
            "SELECT count(*) FROM auth_social_state WHERE octet_length(token_digest) <> 33",
            &[],
        )
        .await;
        assert_eq!(undigested, 0, "a state row is a versioned digest");
        let leaked = scalar_i64(
            &pool,
            "SELECT count(*) FROM auth_social_state WHERE token_digest=$1",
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
        "SELECT count(*) FROM auth_membership_role mr JOIN auth_role r ON r.id=mr.role_id WHERE r.name=$1",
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
        "UPDATE auth_password SET password_hash=$1,algorithm='bcrypt' WHERE user_id=$2",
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
            "SELECT algorithm FROM auth_password WHERE user_id=$1",
            QueryOptions::new().bind_all(&user_param),
        )
        .await
        .expect("algorithm")
    {
        Value::Text(text) => text,
        other => panic!("unexpected algorithm value: {other:?}"),
    };
    assert_eq!(algorithm, "argon2id");

    // A changed address clears verification. The port does not expose that column, so it
    // is written and read here.
    let verify_params = [
        Parameter::new(DbType::I64, Value::I64(1_800_000_000_000_000)).unwrap(),
        Parameter::new(DbType::Bytes, Value::Bytes(user.id.as_bytes().to_vec())).unwrap(),
    ];
    pool.execute_async(
        "UPDATE auth_user SET email_verified_at=$1 WHERE id=$2",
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
    let unverified = match pool
        .fetch_scalar_async(
            "SELECT email_verified_at IS NULL FROM auth_user WHERE id=$1",
            QueryOptions::new().bind_all(&user_param),
        )
        .await
        .expect("verification state")
    {
        Value::Bool(flag) => flag,
        other => panic!("unexpected boolean value: {other:?}"),
    };
    assert!(unverified, "a changed address is unverified");
    shared::session_extension(
        &store,
        Timestamp::from_unix_timestamp(1_800_000_000).unwrap(),
    )
    .await;
    drop(store);
    drop(
        open(provider(port))
            .await
            .expect("reopen without rerunning DDL"),
    );
}
