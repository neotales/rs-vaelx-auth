<div align="center">

<picture>
  <img src="https://github.com/neotales/brand/raw/main/assets/logo.png" alt="Neotales" width="160">
</picture>

# vaelx-auth-e2e-axum

**Non-shipping Axum HTTP and HTMX end-to-end test harness for `vaelx-axum-auth`.**

</div>

`vaelx-auth-e2e-axum` (`publish = false`) runs an in-process Axum test server mounting `vaelx-axum-auth` JSON endpoints, HTMX HTML fragment handlers, health checks (`/healthz`, `/readyz`), and optional static UI assets for browser testing.

## 🧪 Usage

Run the automated Rust HTTP and HTMX test suite:

```sh
cargo test -p vaelx-auth-e2e-axum --locked --all-targets
```

Run the server locally with optional flags (`--bind`, `--db-path`, `--static-dir`, `--tenant`):

```sh
cargo run -p vaelx-auth-e2e-axum -- --bind 127.0.0.1:4100 --tenant acme
```

When `--static-dir` is supplied, the server enables CORS origins for the example frontend ports and relaxes double-submit CSRF so unaltered frontend SPA demos can exercise sign-up, sign-in, and API-key flows directly; otherwise `CsrfPolicy::DoubleSubmit` is active by default.

## 📄 License

Licensed under the [MIT License](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md).

By [x0craft](https://github.com/x0craft).
