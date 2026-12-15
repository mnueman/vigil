# heldout-polyglot

A small notifications platform used as a benchmark fixture. Three services:

* `notify-api/` — Python 3.12 + FastAPI. Owns the notification store (SQLite),
  renders message templates and exposes the REST API.
* `gateway/` — Node 20 + TypeScript + Express. Public edge: authenticates
  callers, applies per-tenant rate limits and proxies to `notify-api`.
* `digestd/` — Rust. A worker that batches a tenant's pending notifications
  into a signed daily digest file.

```
notify-api/   FastAPI service + tests
gateway/      Express service (TypeScript)
digestd/      Rust worker
.github/workflows/ci.yml
```

Each service is independently buildable; see each directory's README.
