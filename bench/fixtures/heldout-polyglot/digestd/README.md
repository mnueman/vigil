# digestd

Rust worker that batches each tenant's pending notifications into a signed
daily digest file under `NOTIFY_DIGEST_DIR`.

```sh
cargo build --release
NOTIFY_DB=notify.db NOTIFY_DIGEST_DIR=./digests NOTIFY_DIGEST_KEY=... cargo run
cargo test
```

Each digest is written as `<tenant>-<day>.json` with a `<tenant>-<day>.sig`
HMAC-SHA256 sidecar.
