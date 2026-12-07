# HTMX Example

Declarative HTML-over-the-wire auth panel using vendored `htmx.min.js` and `/htmx/auth/*` endpoints on `vaelx-auth-e2e-axum` or `vaelx-auth-e2e-laravel`.

## Run locally

```sh
cargo run -p vaelx-auth-e2e-axum -- --bind 127.0.0.1:4100 --static-dir examples/htmx
```
