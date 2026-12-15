# notes

Small multi-user notes service with attachments.

* `cmd/notes` - HTTP server (Go 1.22+ ServeMux patterns)
* `internal/auth` - HS256 bearer-token verification issued by the login service
* `internal/store` - SQLite persistence
* `internal/api` - HTTP handlers
* `internal/webhook` - operator-configured event notifications

Configuration is via environment variables: `NOTES_DB`, `NOTES_FILES`, `NOTES_ADDR`, `NOTES_JWT_SECRET`, `NOTES_WEBHOOK_URL`.
