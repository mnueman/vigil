# ledger

Multi-tenant invoicing API for AcornBill. One binary serves:

* the public REST API (`:8080`) used by the dashboard and API clients,
* hosted invoice pages (`/p/{token}`) that customers open from invoice emails,
* the Paystream payment webhook (`/hooks/paystream`),
* an internal admin listener (`127.0.0.1:9090`) for support tooling,
* a background worker that delivers webhooks, sends overdue notices and
  cleans up the PDF cache.

## Authentication

API requests carry an HS256 access token from the accounts service, either as
`Authorization: Bearer <token>` or in the `ledger_session` cookie set by
`POST /v1/session`. The tenant comes from the `tid` claim; the member's role is
read from the database on every request.

Roles, from least to most privileged: `viewer`, `member`, `admin`, `owner`.

## Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `DATABASE_URL` | | required |
| `LEDGER_JWT_SECRET` | | required, at least 32 bytes |
| `LEDGER_JWT_ISSUER` | `https://accounts.acornbill.com` | |
| `LEDGER_JWT_AUDIENCE` | `ledger-api` | |
| `LEDGER_ADMIN_TOKEN` | | required, at least 32 characters |
| `LEDGER_PUBLIC_URL` | | required, used for hosted invoice links |
| `LEDGER_DATA_DIR` | `/var/lib/ledger` | attachments and PDF cache |
| `LEDGER_CORS_ORIGINS` | | comma-separated dashboard origins |
| `LEDGER_PDF_BIN` | `wkhtmltopdf` | |
| `PAYSTREAM_API_URL` / `PAYSTREAM_API_KEY` | | refunds |
| `PAYSTREAM_WEBHOOK_SECRET` | | required in production |
| `LEDGER_ENV` | `production` | `development` relaxes some checks |

## Development

```sh
make check   # vet, tests, gofmt
make build   # bin/ledger
make run     # runs with LEDGER_ENV=development
```

Migrations in `internal/store/migrations` are applied at startup.
