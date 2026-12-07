#![allow(missing_docs)]

use std::{sync::Arc, time::Duration};

use neotales_dbapi_mysql::{MySqlConfig, MySqlPoolProvider};
use neotales_migration_mysql::MySqlBackend;
use url::Url;
use vaelx_auth::{
    ApiKeys, Auth, FinishedSignIn, IntoFinishedSignIn, Policy, SignInOutcome, hash_password,
    verify_password,
};
use vaelx_auth_core::{AuthError, AuthStore as _, Id, Membership, MembershipStatus, Timestamp};
use vaelx_auth_store_mysql::open;

#[tokio::test]
async fn live_mysql_auth_store_and_inspection_work() {
    let Ok(raw_url) = std::env::var("VAEL_TEST_MYSQL_URL") else {
        eprintln!("skipping live_mysql test: VAEL_TEST_MYSQL_URL unset");
        return;
    };
    let parsed = Url::parse(&raw_url).expect("valid mysql url");
    let host = parsed.host_str().expect("mysql host");
    let port = parsed.port().unwrap_or(3306);
    let user = parsed.username();
    let db = parsed.path().trim_start_matches('/');
    let mut cfg =
        MySqlConfig::plaintext_loopback(host, port, user, db).expect("loopback mysql config");
    if let Some(pw) = parsed.password() {
        cfg = cfg.password(pw);
    }
    let pool = Arc::new(
        MySqlPoolProvider::connect(cfg)
            .await
            .expect("connect mysql"),
    );
    let store = open(Arc::clone(&pool)).await.expect("open mysql store");

    let backend = MySqlBackend::new(db, "auth_schema_history", Duration::from_secs(5))
        .expect("mysql migration backend");
    let history = backend
        .inspect(pool.as_ref(), "auth_core")
        .await
        .expect("inspect auth_core");
    assert!(history.is_some(), "auth_core migration must be recorded");

    let key = [0x33_u8; 32];
    let policy = Policy {
        failure_limit: 3,
        lockout: time::Duration::minutes(15),
        ..Policy::default()
    };
    let auth = Auth::new(&store, key, policy);
    let now = Timestamp::now_utc();
    let tenant_id = Id::now_v7();
    store
        .create_tenant(tenant_id, &format!("mysql-{}", Id::now_v7()), now)
        .await
        .expect("create tenant");

    let hash = hash_password(b"StrongPassword123!").expect("hash");
    let user = auth
        .call()
        .sign_up(tenant_id, "alice@mysql.test", &hash, now)
        .await
        .expect("sign_up");

    trigger_lockout(&auth, tenant_id, "alice@mysql.test", now).await;

    // Sign in after lockout expiry.
    let later = now + time::Duration::minutes(30);
    let attempt = auth
        .call()
        .begin_sign_in(tenant_id, "alice@mysql.test", later)
        .await
        .expect("begin post-lockout");
    assert!(verify_password(b"StrongPassword123!", attempt.password_hash()).unwrap());
    let FinishedSignIn::Session(issued) = auth
        .call()
        .finish_sign_in(
            attempt,
            SignInOutcome::Verified {
                replacement_hash: None,
            },
            later,
        )
        .await
        .expect("finish login")
        .into_finished_sign_in()
    else {
        panic!("expected session");
    };
    let sess = auth
        .resolve_session(issued.token().expose(), later)
        .await
        .expect("resolve session");
    assert_eq!(sess.user_id, user.id);

    exercise_rbac_and_api_keys(&store, &auth, &sess, &user, tenant_id, key, later).await;

    auth.call()
        .sign_out(issued.token().expose(), later)
        .await
        .expect("sign_out");
    assert_eq!(
        auth.resolve_session(issued.token().expose(), later)
            .await
            .err(),
        Some(AuthError::Unauthorized)
    );
}

async fn exercise_rbac_and_api_keys(
    store: &impl vaelx_auth_core::AuthStore,
    auth: &Auth<'_, vaelx_auth_store_mysql::MySqlStore>,
    sess: &vaelx_auth_core::Session,
    user: &vaelx_auth_core::User,
    tenant_id: Id,
    key: [u8; 32],
    later: Timestamp,
) {
    let _ = auth;
    let membership_id = Id::now_v7();
    store
        .create_membership(
            &Membership {
                id: membership_id,
                tenant_id,
                user_id: user.id,
                status: MembershipStatus::Active,
            },
            None,
            later,
        )
        .await
        .expect("membership");
    let role_id = Id::now_v7();
    store
        .create_role(role_id, tenant_id, "auditor")
        .await
        .expect("role");
    let perm_id = Id::now_v7();
    store
        .create_permission(perm_id, tenant_id, "audit:read")
        .await
        .expect("perm");
    store
        .grant_permission_to_role(tenant_id, role_id, perm_id)
        .await
        .expect("grant perm");
    let group_id = Id::now_v7();
    store
        .create_group(group_id, tenant_id, "secops", later)
        .await
        .expect("group");
    store
        .add_group_member(tenant_id, group_id, membership_id)
        .await
        .expect("add group member");
    store
        .assign_role_to_group(tenant_id, group_id, role_id)
        .await
        .expect("assign role to group");

    let access = store
        .effective_access(tenant_id, user.id)
        .await
        .expect("effective_access");
    assert!(access.groups.contains(&"secops".to_owned()));
    assert!(access.roles.contains(&"auditor".to_owned()));
    assert!(access.permissions.contains(&"audit:read".to_owned()));

    let keys = ApiKeys::new(store, key, Some("myk")).expect("api keys");
    let secret = keys
        .issue(
            user,
            vec!["audit:read".to_owned()],
            later + time::Duration::days(1),
            later,
        )
        .await
        .expect("issue key");
    let found = keys
        .lookup(secret.expose(), later)
        .await
        .expect("lookup key");
    keys.revoke(sess, found.id, later)
        .await
        .expect("revoke key");
    assert_eq!(
        keys.lookup(secret.expose(), later).await.err(),
        Some(AuthError::Unauthorized)
    );
}

async fn trigger_lockout(
    auth: &Auth<'_, vaelx_auth_store_mysql::MySqlStore>,
    tenant_id: Id,
    email: &str,
    now: Timestamp,
) {
    for i in 0..3 {
        let attempt = auth
            .call()
            .begin_sign_in(tenant_id, email, now)
            .await
            .unwrap_or_else(|e| panic!("begin failed attempt {i}: {e:?}"));
        let res = auth
            .call()
            .finish_sign_in(attempt, SignInOutcome::Failed, now)
            .await;
        assert_eq!(res.err(), Some(AuthError::Unauthorized), "attempt {i}");
    }
    let locked = auth.call().begin_sign_in(tenant_id, email, now).await;
    assert_eq!(locked.err(), Some(AuthError::Unauthorized));
}
