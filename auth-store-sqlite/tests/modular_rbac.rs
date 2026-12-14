//! Tests for modular conditional migrations, group-inherited RBAC, and API key metadata.

use neotales_dbapi::{DbType, Parameter, Pool, QueryOptions, Value};
use neotales_dbapi_sqlite::{SqliteConfig, SqlitePoolProvider};
use vaelx_auth::{ApiKeys, Auth, Policy, hash_password};
use vaelx_auth_core::{
    AuthError, AuthModules, AuthStore, Id, Membership, MembershipStatus, Timestamp, User,
};
use vaelx_auth_store_sqlite::{
    SqliteStore, migrate_with_modules, open_memory, open_memory_with_modules,
};

async fn table_exists(provider: &SqlitePoolProvider, name: &str) -> bool {
    let param = Parameter::new(DbType::Text, Value::Text(name.to_owned())).expect("param");
    let row = provider
        .fetch_scalar_async(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            QueryOptions::new().bind(param),
        )
        .await
        .expect("query sqlite_master");
    row == Value::I64(1)
}

#[tokio::test]
async fn conditional_auth_modules_upgrade_incrementally_and_disable_non_destructively() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("modular_auth.sqlite");
    let provider = SqlitePoolProvider::connect(SqliteConfig::new(&path).max_connections(1))
        .await
        .expect("connect sqlite");

    // Step 1: start with auth_core only.
    let core_mods = AuthModules::core_only();
    migrate_with_modules(&provider, core_mods)
        .await
        .expect("migrate core_only");

    assert!(table_exists(&provider, "auth_tenant").await);
    assert!(table_exists(&provider, "auth_user").await);
    assert!(table_exists(&provider, "auth_session").await);
    assert!(!table_exists(&provider, "auth_role").await);
    assert!(!table_exists(&provider, "auth_group").await);
    assert!(!table_exists(&provider, "auth_group_role").await);
    assert!(!table_exists(&provider, "auth_api_key").await);

    let store_core = SqliteStore::with_modules(provider.clone(), core_mods);
    let tenant_id = Id::now_v7();
    let now = Timestamp::now_utc();
    store_core
        .create_tenant(tenant_id, "core-only", now)
        .await
        .expect("create_tenant works without auth_role table");
    assert_eq!(
        store_core.create_role(Id::now_v7(), tenant_id, "dev").await,
        Err(AuthError::Unsupported)
    );
    assert_eq!(
        store_core
            .create_group(Id::now_v7(), tenant_id, "ops", now)
            .await,
        Err(AuthError::Unsupported)
    );
    assert!(
        !store_core
            .has_role(tenant_id, Id::now_v7(), "admin")
            .await
            .expect("has_role false when rbac disabled")
    );

    // Step 2: enable rbac + groups + api_keys on the same DB without drift.
    let expanded = core_mods
        .with_rbac(true)
        .with_groups(true)
        .with_api_keys(true);
    migrate_with_modules(&provider, expanded)
        .await
        .expect("upgrade to rbac + groups + api_keys");

    assert!(table_exists(&provider, "auth_role").await);
    assert!(table_exists(&provider, "auth_group").await);
    assert!(table_exists(&provider, "auth_group_role").await);
    assert!(table_exists(&provider, "auth_api_key").await);

    let store_expanded = SqliteStore::with_modules(provider.clone(), expanded);
    let seeded_roles = store_expanded
        .list_roles(tenant_id)
        .await
        .expect("seeded roles for existing tenant");
    assert_eq!(
        seeded_roles
            .iter()
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>(),
        vec!["admin", "member", "owner"]
    );
    let original_admin_id = seeded_roles[0].id;
    let grp_id = Id::now_v7();
    store_expanded
        .create_group(grp_id, tenant_id, "secops", now)
        .await
        .expect("create group after module upgrade");

    // Step 3: disable groups -> migration succeeds and preserves auth_group data, while group writes return Unsupported.
    let no_groups = expanded.with_groups(false);
    migrate_with_modules(&provider, no_groups)
        .await
        .expect("re-run with groups disabled succeeds non-destructively");
    assert!(table_exists(&provider, "auth_group").await);
    let store_no_groups = SqliteStore::with_modules(provider.clone(), no_groups);
    assert_eq!(
        store_no_groups
            .create_group(Id::now_v7(), tenant_id, "blocked", now)
            .await,
        Err(AuthError::Unsupported)
    );
    let roles_after_rerun = store_no_groups
        .list_roles(tenant_id)
        .await
        .expect("roles preserved");
    assert_eq!(roles_after_rerun[0].id, original_admin_id);
    assert_eq!(
        store_expanded
            .list_groups(tenant_id)
            .await
            .expect("group row preserved")
            .len(),
        1
    );

    // Enabling groups without rbac fails validation cleanly.
    let invalid = AuthModules::core_only().with_groups(true);
    assert!(migrate_with_modules(&provider, invalid).await.is_err());
}

async fn setup_tenant_and_user(store: &SqliteStore, now: Timestamp) -> (Id, Id, Id, Id, User) {
    let tenant_a = Id::now_v7();
    let tenant_b = Id::now_v7();
    store
        .create_tenant(tenant_a, "tenant-a", now)
        .await
        .expect("tenant a");
    store
        .create_tenant(tenant_b, "tenant-b", now)
        .await
        .expect("tenant b");

    let user_id = Id::now_v7();
    let membership_id = Id::now_v7();
    let user = User {
        id: user_id,
        tenant_id: tenant_a,
        email: "alice@tenant-a.test".into(),
    };
    let hash = hash_password(b"correct horse battery staple!").expect("hash");
    store
        .create_user(&user, &hash, None, now)
        .await
        .expect("create user");
    store
        .create_membership(
            &Membership {
                id: membership_id,
                tenant_id: tenant_a,
                user_id,
                status: MembershipStatus::Active,
            },
            None,
            now,
        )
        .await
        .expect("create active membership");
    (tenant_a, tenant_b, user_id, membership_id, user)
}

#[tokio::test]
async fn group_inherited_rbac_and_effective_access_work_end_to_end() {
    let store = open_memory().await.expect("open memory store");
    let now = Timestamp::now_utc();
    let digest_key = [0x55_u8; 32];
    let auth = Auth::new(&store, digest_key, Policy::default());
    let (tenant_a, tenant_b, user_id, membership_id, _) = setup_tenant_and_user(&store, now).await;

    let editor_role = auth
        .create_role(tenant_a, "editor")
        .await
        .expect("editor role");
    let admin_role = auth
        .create_role(tenant_a, "sec-admin")
        .await
        .expect("sec-admin");
    let write_perm = auth
        .create_permission(tenant_a, "docs:write")
        .await
        .expect("write perm");
    let rotate_perm = auth
        .create_permission(tenant_a, "keys:rotate")
        .await
        .expect("rotate perm");
    auth.grant_permission_to_role(tenant_a, editor_role, write_perm)
        .await
        .expect("grant docs:write");
    auth.grant_permission_to_role(tenant_a, admin_role, rotate_perm)
        .await
        .expect("grant keys:rotate");
    auth.assign_role(membership_id, editor_role, now)
        .await
        .expect("assign direct role");

    let eng_group = auth
        .create_group(tenant_a, "engineering", now)
        .await
        .expect("create group");
    auth.add_group_member(tenant_a, eng_group, membership_id)
        .await
        .expect("add member to group");
    auth.assign_role_to_group(tenant_a, eng_group, admin_role)
        .await
        .expect("assign role to group");

    assert_rbac_grants_and_revocations(
        &store,
        &auth,
        tenant_a,
        tenant_b,
        user_id,
        membership_id,
        editor_role,
        admin_role,
        eng_group,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn assert_rbac_grants_and_revocations(
    store: &SqliteStore,
    auth: &Auth<'_, SqliteStore>,
    tenant_a: Id,
    tenant_b: Id,
    user_id: Id,
    membership_id: Id,
    editor_role: Id,
    admin_role: Id,
    eng_group: Id,
) {
    assert!(
        auth.in_group(tenant_a, user_id, "engineering")
            .await
            .expect("in_group")
    );
    assert!(
        store
            .has_role(tenant_a, user_id, "editor")
            .await
            .expect("direct role")
    );
    assert!(
        store
            .has_role(tenant_a, user_id, "sec-admin")
            .await
            .expect("group role")
    );
    assert!(
        store
            .has_permission(tenant_a, user_id, "docs:write")
            .await
            .expect("direct perm")
    );
    assert!(
        store
            .has_permission(tenant_a, user_id, "keys:rotate")
            .await
            .expect("group perm")
    );

    let access = auth
        .effective_access(tenant_a, user_id)
        .await
        .expect("effective_access");
    assert_eq!(access.groups, vec!["engineering"]);
    assert_eq!(access.roles, vec!["editor", "sec-admin"]);
    assert_eq!(access.permissions, vec!["docs:write", "keys:rotate"]);
    assert_eq!(
        auth.list_group_members(tenant_a, eng_group)
            .await
            .expect("group members"),
        vec![membership_id]
    );

    let foreign_perm = auth
        .create_permission(tenant_b, "foreign:perm")
        .await
        .expect("foreign perm");
    assert_eq!(
        auth.grant_permission_to_role(tenant_a, editor_role, foreign_perm)
            .await,
        Err(AuthError::NotFound)
    );

    auth.remove_role_from_group(tenant_a, eng_group, admin_role)
        .await
        .expect("remove role from group");
    assert!(
        !store
            .has_role(tenant_a, user_id, "sec-admin")
            .await
            .expect("dropped role")
    );
    assert!(
        !store
            .has_permission(tenant_a, user_id, "keys:rotate")
            .await
            .expect("dropped perm")
    );
    assert!(
        store
            .has_role(tenant_a, user_id, "editor")
            .await
            .expect("direct stays")
    );
}

#[tokio::test]
async fn api_key_listing_and_core_only_module_rejection_work() {
    let store = open_memory().await.expect("open memory store");
    let now = Timestamp::now_utc();
    let digest_key = [0x55_u8; 32];
    let (tenant_a, _, user_id, _, user) = setup_tenant_and_user(&store, now).await;

    let keys = ApiKeys::new(&store, digest_key, Some("vsp")).expect("keys");
    let secret = keys
        .issue(
            &user,
            vec!["keys:rotate".into()],
            now + time::Duration::hours(24),
            now,
        )
        .await
        .expect("issue key");
    let listed = keys.list(&user).await.expect("list keys");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].prefix, "vsp");
    assert_eq!(listed[0].scopes, vec!["keys:rotate"]);

    let looked = keys.lookup(secret.expose(), now).await.expect("lookup");
    assert_eq!(looked.id, listed[0].id);

    let core_store = open_memory_with_modules(AuthModules::core_only())
        .await
        .expect("core only");
    assert_eq!(
        core_store.list_user_api_keys(tenant_a, user_id).await,
        Err(AuthError::Unsupported)
    );
}

#[tokio::test]
async fn duplicate_membership_conflicts_and_invitation_reconciles() {
    let store = open_memory().await.expect("open memory store");
    let now = Timestamp::now_utc();
    let (tenant_a, _, user_id, _, user) = setup_tenant_and_user(&store, now).await;

    assert_eq!(
        store
            .create_membership(
                &Membership {
                    id: Id::now_v7(),
                    tenant_id: tenant_a,
                    user_id,
                    status: MembershipStatus::Active,
                },
                None,
                now,
            )
            .await,
        Err(AuthError::Conflict)
    );

    let role_id = Id::now_v7();
    store
        .create_role(role_id, tenant_a, "billing")
        .await
        .expect("role");
    let invite_digest = [0x44_u8; 32];
    store
        .create_invitation(
            &vaelx_auth_core::Invitation {
                id: Id::now_v7(),
                tenant_id: tenant_a,
                email: user.email.clone(),
                token_digest: invite_digest.to_vec(),
                role_ids: vec![role_id],
                expires_at: now + time::Duration::hours(1),
            },
            None,
            now,
        )
        .await
        .expect("create invite");
    let reconciled = store
        .accept_invitation(Id::now_v7(), &invite_digest, None, now)
        .await
        .expect("accept invitation reconciles existing membership");
    assert_eq!(reconciled.user_id, user_id);
    assert!(
        store
            .has_role(tenant_a, user_id, "billing")
            .await
            .expect("role assigned via reconciled membership")
    );
}

#[cfg(feature = "social")]
#[tokio::test]
async fn social_only_user_and_tenant_scoping_work() {
    let store = open_memory().await.expect("open memory store");
    let now = Timestamp::now_utc();
    let tenant_a = Id::now_v7();
    let tenant_b = Id::now_v7();
    store.create_tenant(tenant_a, "soc-a", now).await.unwrap();
    store.create_tenant(tenant_b, "soc-b", now).await.unwrap();

    // Same (provider, subject) in two distinct tenants resolves to isolated users.
    store
        .create_social_state(
            b"state-a",
            tenant_a,
            "github",
            now + time::Duration::minutes(5),
            now,
        )
        .await
        .unwrap();
    let sess_a = store
        .complete_social_sign_in(
            b"state-a",
            tenant_a,
            "github",
            "sub-123",
            "sam@example.test",
            false,
            Id::now_v7(),
            b"sess-a",
            now + time::Duration::hours(1),
            None,
            now,
        )
        .await
        .unwrap();
    store
        .create_social_state(
            b"state-b",
            tenant_b,
            "github",
            now + time::Duration::minutes(5),
            now,
        )
        .await
        .unwrap();
    let sess_b = store
        .complete_social_sign_in(
            b"state-b",
            tenant_b,
            "github",
            "sub-123",
            "sam@example.test",
            true,
            Id::now_v7(),
            b"sess-b",
            now + time::Duration::hours(1),
            None,
            now,
        )
        .await
        .unwrap();
    assert_ne!(sess_a.user_id, sess_b.user_id);

    verify_social_user_one_time_flows(&store, sess_a.user_id, now).await;

    // Deleting user clears social identity so re-sign-up in tenant_a succeeds with a fresh user ID.
    store.delete_user(sess_a.user_id, None, now).await.unwrap();
    store
        .create_social_state(
            b"state-a2",
            tenant_a,
            "github",
            now + time::Duration::minutes(5),
            now,
        )
        .await
        .unwrap();
    let resigned = store
        .complete_social_sign_in(
            b"state-a2",
            tenant_a,
            "github",
            "sub-123",
            "sam@example.test",
            true,
            Id::now_v7(),
            b"sess-a2",
            now + time::Duration::hours(1),
            None,
            now,
        )
        .await
        .unwrap();
    assert_ne!(resigned.user_id, sess_a.user_id);
}

#[cfg(feature = "social")]
async fn verify_social_user_one_time_flows(store: &SqliteStore, user_id: Id, now: Timestamp) {
    store
        .create_one_time(
            &vaelx_auth_core::OneTime {
                id: Id::now_v7(),
                user_id,
                purpose: vaelx_auth_core::Purpose::VerifyEmail,
                token_digest: b"verify-social".to_vec(),
                expires_at: now + time::Duration::minutes(5),
            },
            None,
            now,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .consume_one_time(
                vaelx_auth_core::Purpose::VerifyEmail,
                b"verify-social",
                None,
                None,
                now
            )
            .await
            .unwrap(),
        user_id
    );
    store
        .create_one_time(
            &vaelx_auth_core::OneTime {
                id: Id::now_v7(),
                user_id,
                purpose: vaelx_auth_core::Purpose::EmailOtp,
                token_digest: b"otp-social".to_vec(),
                expires_at: now + time::Duration::minutes(5),
            },
            None,
            now,
        )
        .await
        .unwrap();
    let otp_session = store
        .complete_email_sign_in(
            b"otp-social",
            Id::now_v7(),
            b"sess-otp",
            now + time::Duration::hours(1),
            None,
            now,
        )
        .await
        .unwrap();
    assert_eq!(otp_session.user_id, user_id);

    let reset_hash = hash_password(b"new social password 123").unwrap();
    store
        .create_one_time(
            &vaelx_auth_core::OneTime {
                id: Id::now_v7(),
                user_id,
                purpose: vaelx_auth_core::Purpose::ResetPassword,
                token_digest: b"reset-social".to_vec(),
                expires_at: now + time::Duration::minutes(5),
            },
            None,
            now,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .consume_one_time(
                vaelx_auth_core::Purpose::ResetPassword,
                b"reset-social",
                Some(&reset_hash),
                None,
                now,
            )
            .await
            .unwrap(),
        user_id
    );
    assert_eq!(
        store.password(user_id).await.unwrap().password_hash,
        reset_hash
    );
}

#[tokio::test]
async fn v1_to_v2_migration_upgrade_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let v1_path = dir.path().join("v1_to_v2.sqlite");
    let pool = SqlitePoolProvider::connect(SqliteConfig::new(&v1_path).max_connections(1))
        .await
        .unwrap();
    let backend =
        neotales_migration_sqlite::SqliteBackend::new("auth_schema_history", 5_000).unwrap();
    for spec in vaelx_auth_store_sqlite::schema::module_specs(AuthModules::all()) {
        let v1 = neotales_migration::Migration::new(1, spec.name, spec.sql, None).unwrap();
        let col = neotales_migration::Migrations::new(vec![v1]).unwrap();
        backend
            .up_with_pool(
                &pool,
                spec.name,
                &col,
                spec.fingerprint,
                spec.managed_objects,
            )
            .await
            .unwrap();
    }
    migrate_with_modules(&pool, AuthModules::all())
        .await
        .expect("v1 -> v2 migration upgrade must succeed without fingerprint mismatch");
    let challenge_cols = pool
        .fetch_scalar_async(
            "SELECT count(*) FROM pragma_table_info('auth_webauthn_challenge') WHERE name IN ('attempt_count','replacement_password_hash')",
            QueryOptions::new(),
        )
        .await
        .unwrap();
    assert_eq!(challenge_cols, Value::I64(2));
}

#[tokio::test]
async fn api_key_rotation_attenuates_scopes_atomically() {
    let store = open_memory().await.expect("open memory store");
    let now = Timestamp::now_utc();
    let (_, _, _, _, user) = setup_tenant_and_user(&store, now).await;
    let keys = ApiKeys::new(&store, [0x22_u8; 32], Some("vsp")).unwrap();
    let auth = Auth::new(&store, [0x22_u8; 32], Policy::default());
    let issued = auth
        .issue_direct_session(user.tenant_id, user.id, now)
        .await
        .unwrap();
    let session = auth
        .resolve_session(issued.token().expose(), now)
        .await
        .unwrap();
    let raw_secret = keys
        .issue(
            &user,
            vec!["billing:read".into(), "docs:read".into()],
            now + time::Duration::hours(2),
            now,
        )
        .await
        .unwrap();
    let listed = keys.list(&user).await.unwrap();
    let old_id = listed[0].id;

    // Non-overlapping escalation fails without revoking old key.
    assert_eq!(
        keys.rotate(
            &session,
            &user,
            old_id,
            vec!["admin:write".into()],
            now + time::Duration::hours(2),
            now,
        )
        .await
        .unwrap_err(),
        AuthError::Invalid
    );
    assert_eq!(
        keys.lookup(raw_secret.expose(), now).await.unwrap().id,
        old_id
    );

    // Partial overlap attenuates silently to intersection, revokes old key, and keeps new key working.
    let (rotated_key, rotated_secret) = keys
        .rotate(
            &session,
            &user,
            old_id,
            vec!["billing:read".into(), "admin:write".into()],
            now + time::Duration::hours(4),
            now,
        )
        .await
        .unwrap();
    assert_eq!(rotated_key.scopes, vec!["billing:read".to_owned()]);
    assert_eq!(
        keys.lookup(raw_secret.expose(), now).await.unwrap_err(),
        AuthError::Unauthorized
    );
    let looked = keys.lookup(rotated_secret.expose(), now).await.unwrap();
    assert_eq!(looked.scopes, vec!["billing:read".to_owned()]);
}
