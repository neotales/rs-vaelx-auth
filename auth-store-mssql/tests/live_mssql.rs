#![allow(missing_docs)]

use std::sync::Arc;

use neotales_dbapi_mssql::{MssqlConfig, MssqlPoolProvider, MssqlTls};
use url::Url;
use vaelx_auth::{
    ApiKeys, Auth, FinishedSignIn, IntoFinishedSignIn, Policy, SignInOutcome, hash_password,
    verify_password,
};
use vaelx_auth_core::{AuthError, AuthStore as _, Id, Membership, MembershipStatus, Timestamp};
use vaelx_auth_store_mssql::open;

#[tokio::test]
async fn live_mssql_auth_store_works() {
    let Ok(raw_url) = std::env::var("VAEL_TEST_MSSQL_URL") else {
        eprintln!("skipping live_mssql test: VAEL_TEST_MSSQL_URL unset");
        return;
    };
    let parsed = Url::parse(&raw_url).expect("valid mssql url");
    let host = parsed.host_str().expect("mssql host");
    let port = parsed.port().unwrap_or(1433);
    let user = parsed.username();
    let password = parsed.password().unwrap_or_default();
    let db = parsed.path().trim_start_matches('/');
    let cfg = MssqlConfig::new(host, port, user, password, db).tls(MssqlTls::Insecure);
    let pool = Arc::new(
        MssqlPoolProvider::connect(cfg)
            .await
            .expect("connect mssql"),
    );
    let store = open(pool).await.expect("open mssql store");

    let key = [0x44_u8; 32];
    let policy = Policy {
        failure_limit: 3,
        lockout: time::Duration::minutes(15),
        ..Policy::default()
    };
    let auth = Auth::new(&store, key, policy);
    let now = Timestamp::now_utc();
    let tenant_id = Id::now_v7();
    store
        .create_tenant(tenant_id, &format!("mssql-{}", Id::now_v7()), now)
        .await
        .expect("create tenant");

    let hash = hash_password(b"StrongPassword123!").expect("hash");
    let user = auth
        .call()
        .sign_up(tenant_id, "bob@mssql.test", &hash, now)
        .await
        .expect("sign_up");

    for i in 0..3 {
        let attempt = auth
            .call()
            .begin_sign_in(tenant_id, "bob@mssql.test", now)
            .await
            .expect("begin failed attempt");
        let res = auth
            .call()
            .finish_sign_in(attempt, SignInOutcome::Failed, now)
            .await;
        assert_eq!(res.err(), Some(AuthError::Unauthorized), "attempt {i}");
    }
    let cred = store.password(user.id).await.expect("password row");
    assert!(
        cred.locked_until.is_some(),
        "expected locked_until after 3 failures, got cred={cred:?} (failed_attempts={}, now={now:?})",
        cred.failed_attempts
    );
    assert_eq!(
        auth.call()
            .begin_sign_in(tenant_id, "bob@mssql.test", now)
            .await
            .err(),
        Some(AuthError::Unauthorized)
    );

    let later = now + time::Duration::minutes(30);
    let attempt = auth
        .call()
        .begin_sign_in(tenant_id, "bob@mssql.test", later)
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

    exercise_rbac_and_api_keys(&store, &sess, &user, tenant_id, key, later).await;

    auth.call()
        .sign_out(issued.token().expose(), later)
        .await
        .expect("sign_out");
}

async fn exercise_rbac_and_api_keys(
    store: &impl vaelx_auth_core::AuthStore,
    sess: &vaelx_auth_core::Session,
    user: &vaelx_auth_core::User,
    tenant_id: Id,
    key: [u8; 32],
    later: Timestamp,
) {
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
        .create_role(role_id, tenant_id, "operator")
        .await
        .expect("role");
    let perm_id = Id::now_v7();
    store
        .create_permission(perm_id, tenant_id, "ops:write")
        .await
        .expect("perm");
    store
        .grant_permission_to_role(tenant_id, role_id, perm_id)
        .await
        .expect("grant perm");
    let group_id = Id::now_v7();
    store
        .create_group(group_id, tenant_id, "platform", later)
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
    assert!(access.groups.contains(&"platform".to_owned()));
    assert!(access.roles.contains(&"operator".to_owned()));
    assert!(access.permissions.contains(&"ops:write".to_owned()));

    let keys = ApiKeys::new(store, key, Some("msk")).expect("api keys");
    let secret = keys
        .issue(
            user,
            vec!["ops:write".to_owned()],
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
