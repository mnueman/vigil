CREATE TABLE tenants (
    id             BIGSERIAL PRIMARY KEY,
    name           TEXT        NOT NULL,
    slug           TEXT        NOT NULL UNIQUE,
    plan           TEXT        NOT NULL DEFAULT 'starter',
    invoice_prefix TEXT        NOT NULL DEFAULT 'INV',
    suspended_at   TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE members (
    id         BIGSERIAL PRIMARY KEY,
    tenant_id  BIGINT      NOT NULL REFERENCES tenants (id),
    user_id    TEXT        NOT NULL,
    email      TEXT        NOT NULL,
    name       TEXT        NOT NULL DEFAULT '',
    role       TEXT        NOT NULL CHECK (role IN ('viewer', 'member', 'admin', 'owner')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, user_id)
);

CREATE TABLE customers (
    id         BIGSERIAL PRIMARY KEY,
    tenant_id  BIGINT      NOT NULL REFERENCES tenants (id),
    name       TEXT        NOT NULL,
    email      TEXT        NOT NULL,
    address    TEXT        NOT NULL DEFAULT '',
    tax_id     TEXT        NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX customers_tenant_idx ON customers (tenant_id, name);

CREATE TABLE invoices (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           BIGINT      NOT NULL REFERENCES tenants (id),
    customer_id         BIGINT      NOT NULL REFERENCES customers (id),
    number              TEXT,
    status              TEXT        NOT NULL DEFAULT 'draft',
    currency            CHAR(3)     NOT NULL,
    notes               TEXT        NOT NULL DEFAULT '',
    issue_date          DATE,
    due_date            DATE,
    subtotal            BIGINT      NOT NULL DEFAULT 0,
    tax                 BIGINT      NOT NULL DEFAULT 0,
    total               BIGINT      NOT NULL DEFAULT 0,
    amount_paid         BIGINT      NOT NULL DEFAULT 0,
    amount_refunded     BIGINT      NOT NULL DEFAULT 0,
    share_token         TEXT UNIQUE,
    overdue_notified_at TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, number)
);
CREATE INDEX invoices_tenant_created_idx ON invoices (tenant_id, created_at DESC);
CREATE INDEX invoices_open_due_idx ON invoices (due_date) WHERE status = 'open';

CREATE TABLE invoice_lines (
    id          BIGSERIAL PRIMARY KEY,
    invoice_id  BIGINT NOT NULL REFERENCES invoices (id) ON DELETE CASCADE,
    position    INT    NOT NULL,
    description TEXT   NOT NULL,
    quantity    INT    NOT NULL CHECK (quantity > 0),
    unit_amount BIGINT NOT NULL CHECK (unit_amount >= 0),
    tax_rate_bp INT    NOT NULL DEFAULT 0
);
CREATE INDEX invoice_lines_invoice_idx ON invoice_lines (invoice_id, position);

CREATE TABLE payments (
    id           BIGSERIAL PRIMARY KEY,
    tenant_id    BIGINT      NOT NULL REFERENCES tenants (id),
    invoice_id   BIGINT      NOT NULL REFERENCES invoices (id),
    kind         TEXT        NOT NULL CHECK (kind IN ('payment', 'refund')),
    provider_ref TEXT        NOT NULL UNIQUE,
    amount       BIGINT      NOT NULL CHECK (amount > 0),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE attachments (
    id           BIGSERIAL PRIMARY KEY,
    tenant_id    BIGINT      NOT NULL REFERENCES tenants (id),
    invoice_id   BIGINT      NOT NULL REFERENCES invoices (id) ON DELETE CASCADE,
    filename     TEXT        NOT NULL,
    content_type TEXT        NOT NULL,
    size         BIGINT      NOT NULL,
    storage_key  TEXT        NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE webhook_endpoints (
    id         BIGSERIAL PRIMARY KEY,
    tenant_id  BIGINT      NOT NULL REFERENCES tenants (id),
    url        TEXT        NOT NULL,
    secret     TEXT        NOT NULL,
    events     TEXT[]      NOT NULL,
    active     BOOLEAN     NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE webhook_deliveries (
    id              BIGSERIAL PRIMARY KEY,
    endpoint_id     BIGINT      NOT NULL REFERENCES webhook_endpoints (id) ON DELETE CASCADE,
    tenant_id       BIGINT      NOT NULL REFERENCES tenants (id),
    event           TEXT        NOT NULL,
    payload         JSONB       NOT NULL,
    attempts        INT         NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    delivered_at    TIMESTAMPTZ,
    failed_at       TIMESTAMPTZ,
    last_error      TEXT        NOT NULL DEFAULT ''
);
CREATE INDEX webhook_deliveries_due_idx ON webhook_deliveries (next_attempt_at)
    WHERE delivered_at IS NULL AND failed_at IS NULL;
