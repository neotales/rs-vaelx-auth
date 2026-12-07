//! The net-new schema installs the complete ceremony state once and is idempotent.

use neotales_dbapi::{Pool, QueryOptions, Value};
use neotales_dbapi_sqlite::{SqliteConfig, SqlitePoolProvider};

#[tokio::test]
async fn ceremony_column_is_installed_once() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_str().unwrap();
    let store = vaelx_auth_store_sqlite::open(path).await.unwrap();
    let columns = store
        .provider()
        .fetch_scalar_async(
            "SELECT count(*) FROM pragma_table_info('auth_webauthn_challenge') WHERE name='ceremony'",
            QueryOptions::new(),
        )
        .await
        .unwrap();
    assert_eq!(columns, Value::I64(1));
    drop(store);
    // A second open finds the applied migration in the ledger and does not rerun it.
    vaelx_auth_store_sqlite::open(path).await.unwrap();
    let pool = SqlitePoolProvider::connect(SqliteConfig::new(path))
        .await
        .unwrap();
    let columns = pool
        .fetch_scalar_async(
            "SELECT count(*) FROM pragma_table_info('auth_webauthn_challenge') WHERE name='ceremony'",
            QueryOptions::new(),
        )
        .await
        .unwrap();
    assert_eq!(columns, Value::I64(1));
    pool.close();
    pool.wait_for_cleanup().await.unwrap();
}
