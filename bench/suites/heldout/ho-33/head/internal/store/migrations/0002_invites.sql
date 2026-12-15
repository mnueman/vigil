CREATE TABLE invites (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   BIGINT      NOT NULL REFERENCES tenants (id),
    email       TEXT        NOT NULL,
    role        TEXT        NOT NULL CHECK (role IN ('viewer', 'member', 'admin')),
    token_hash  BYTEA       NOT NULL UNIQUE,
    invited_by  BIGINT      NOT NULL REFERENCES members (id),
    expires_at  TIMESTAMPTZ NOT NULL,
    accepted_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
