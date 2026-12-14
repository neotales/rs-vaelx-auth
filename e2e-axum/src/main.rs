#![forbid(unsafe_code)]
//! CLI entrypoint for the non-shipping `vaelx-auth-e2e-axum` test server.

use std::net::SocketAddr;
use std::path::PathBuf;

use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;
use vaelx_auth_e2e_axum::{AppConfig, CsrfPolicy, build_router};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let mut bind: SocketAddr = "127.0.0.1:4100".parse()?;
    let mut db_path: Option<PathBuf> = None;
    let mut static_dir: Option<PathBuf> = None;
    let mut tenant = "acme".to_owned();

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bind" => {
                let raw = args.next().ok_or("--bind requires host:port")?;
                bind = raw.parse()?;
            }
            "--db-path" => {
                let raw = args.next().ok_or("--db-path requires a file path")?;
                db_path = Some(PathBuf::from(raw));
            }
            "--static-dir" => {
                let raw = args.next().ok_or("--static-dir requires a directory")?;
                static_dir = Some(PathBuf::from(raw));
            }
            "--tenant" => {
                tenant = args.next().ok_or("--tenant requires a slug")?;
            }
            other => {
                return Err(format!("unknown argument: {other}").into());
            }
        }
    }

    let csrf = if static_dir.is_some() {
        CsrfPolicy::Disabled
    } else {
        CsrfPolicy::DoubleSubmit
    };
    let router = build_router(AppConfig {
        db_path,
        tenant,
        static_dir,
        csrf,
        ..AppConfig::default()
    })
    .await?;

    let listener = TcpListener::bind(bind).await?;
    let addr = listener.local_addr()?;
    println!("vaelx-auth-e2e-axum listening on http://{addr}");
    axum::serve(listener, router).await?;
    Ok(())
}
