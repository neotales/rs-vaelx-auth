<div align="center">

<picture>
  <img src="https://github.com/neotales/brand/raw/main/assets/logo.png" alt="Neotales" width="160">
</picture>

# vaelx-auth-e2e-laravel

**Non-shipping Laravel Rust end-to-end test harness for `vaelx-laravel-auth`.**

</div>

`vaelx-auth-e2e-laravel` (`publish = false`) boots a `laravel::Application` wired with `vaelx-laravel-auth`, `vaelx-laravel-dbapi`, an in-memory proof recorder (`/api/test/proofs`), `/api/me` (`VaelGuard`), HTMX fragment routes, and optional static frontend serving.

## 🧪 Usage

Run the automated Laravel Rust HTTP and HTMX test suite:

```sh
cargo test -p vaelx-auth-e2e-laravel --locked --all-targets
```

Run the server locally with optional flags (`--bind`, `--db-path`, `--static-dir`, `--tenant`):

```sh
cargo run -p vaelx-auth-e2e-laravel -- --bind 127.0.0.1:4200 --tenant acme
```

When `--static-dir` is supplied, the binary configures `CsrfPolicy::Disabled` for static frontend UI testing; otherwise `CsrfPolicy::DoubleSubmit` is enforced by default.

## 📄 License

Licensed under the [MIT License](https://github.com/neotales/rs-vaelx-auth/blob/dev/LICENSE.md).

By [x0craft](https://github.com/x0craft).
