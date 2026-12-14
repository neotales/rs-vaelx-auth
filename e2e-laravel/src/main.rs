#![forbid(unsafe_code)]
//! CLI entrypoint for the non-shipping `vaelx-auth-e2e-laravel` test server.

use std::net::SocketAddr;
use std::path::PathBuf;

use tracing_subscriber::EnvFilter;
use vaelx_auth_e2e_laravel::{CsrfPolicy, LaravelE2eConfig, build_app};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let mut bind: SocketAddr = "127.0.0.1:4200".parse()?;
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
    let app = build_app(LaravelE2eConfig {
        db_path,
        tenant,
        app_url: format!("http://{bind}"),
        static_dir,
        csrf,
        ..LaravelE2eConfig::default()
    });
    println!("vaelx-auth-e2e-laravel listening on http://{bind}");
    app.serve(bind).await?;
    Ok(())
}
