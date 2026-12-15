package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/lib/pq"
)

// WebhookEndpoint is a tenant-registered URL that receives event notifications.
type WebhookEndpoint struct {
	ID        int64     `json:"id"`
	TenantID  int64     `json:"-"`
	URL       string    `json:"url"`
	Secret    string    `json:"-"`
	Events    []string  `json:"events"`
	Active    bool      `json:"active"`
	CreatedAt time.Time `json:"created_at"`
}

// PendingDelivery is a claimed webhook delivery ready to be sent.
type PendingDelivery struct {
	ID       int64
	TenantID int64
	URL      string
	Secret   string
	Event    string
	Payload  []byte
	Attempts int
}

// WebhookStore manages webhook endpoints and the delivery queue.
type WebhookStore struct{ db *sql.DB }

const endpointColumns = `id, tenant_id, url, secret, events, active, created_at`

func scanEndpoint(row rowScanner) (*WebhookEndpoint, error) {
	var e WebhookEndpoint
	if err := row.Scan(&e.ID, &e.TenantID, &e.URL, &e.Secret, pq.Array(&e.Events), &e.Active, &e.CreatedAt); err != nil {
		return nil, err
	}
	return &e, nil
}

// CreateEndpoint inserts e and fills in its ID and creation time.
func (s *WebhookStore) CreateEndpoint(ctx context.Context, e *WebhookEndpoint) error {
	return s.db.QueryRowContext(ctx, `
		INSERT INTO webhook_endpoints (tenant_id, url, secret, events, active)
		VALUES ($1, $2, $3, $4, true)
		RETURNING id, active, created_at`,
		e.TenantID, e.URL, e.Secret, pq.Array(e.Events),
	).Scan(&e.ID, &e.Active, &e.CreatedAt)
}

// ListEndpoints returns the tenant's webhook endpoints.
func (s *WebhookStore) ListEndpoints(ctx context.Context, tenantID int64) ([]WebhookEndpoint, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+endpointColumns+` FROM webhook_endpoints WHERE tenant_id = $1 ORDER BY id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []WebhookEndpoint
	for rows.Next() {
		e, err := scanEndpoint(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

// GetEndpoint returns one of the tenant's webhook endpoints.
func (s *WebhookStore) GetEndpoint(ctx context.Context, tenantID, id int64) (*WebhookEndpoint, error) {
	e, err := scanEndpoint(s.db.QueryRowContext(ctx,
		`SELECT `+endpointColumns+` FROM webhook_endpoints WHERE tenant_id = $1 AND id = $2`, tenantID, id))
	if err != nil {
		return nil, notFound(err)
	}
	return e, nil
}

// DeleteEndpoint removes one of the tenant's endpoints and its queued deliveries.
func (s *WebhookStore) DeleteEndpoint(ctx context.Context, tenantID, id int64) error {
	return expectOne(s.db.ExecContext(ctx,
		`DELETE FROM webhook_endpoints WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}

// Enqueue queues an event for every active endpoint of the tenant subscribed to it.
func (s *WebhookStore) Enqueue(ctx context.Context, tenantID int64, event string, payload []byte) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO webhook_deliveries (endpoint_id, tenant_id, event, payload)
		SELECT id, tenant_id, $2, $3 FROM webhook_endpoints
		WHERE tenant_id = $1 AND active AND $2 = ANY (events)`, tenantID, event, payload)
	return err
}

// ClaimDue locks up to limit due deliveries for two minutes and returns them.
// It spans all tenants and is only used by the worker.
func (s *WebhookStore) ClaimDue(ctx context.Context, now time.Time, limit int) ([]PendingDelivery, error) {
	rows, err := s.db.QueryContext(ctx, `
		WITH due AS (
			SELECT id FROM webhook_deliveries
			WHERE delivered_at IS NULL AND failed_at IS NULL AND next_attempt_at <= $1
			ORDER BY next_attempt_at
			LIMIT $2
			FOR UPDATE SKIP LOCKED
		)
		UPDATE webhook_deliveries d
		SET next_attempt_at = $1 + interval '2 minutes', attempts = d.attempts + 1
		FROM due, webhook_endpoints e
		WHERE d.id = due.id AND e.id = d.endpoint_id
		RETURNING d.id, d.tenant_id, e.url, e.secret, d.event, d.payload, d.attempts`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []PendingDelivery
	for rows.Next() {
		var d PendingDelivery
		if err := rows.Scan(&d.ID, &d.TenantID, &d.URL, &d.Secret, &d.Event, &d.Payload, &d.Attempts); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// MarkDelivered records a successful delivery.
func (s *WebhookStore) MarkDelivered(ctx context.Context, id int64) error {
	return expectOne(s.db.ExecContext(ctx,
		`UPDATE webhook_deliveries SET delivered_at = now(), last_error = '' WHERE id = $1`, id))
}

// MarkFailed records a failed attempt and schedules the next one, or gives up.
func (s *WebhookStore) MarkFailed(ctx context.Context, id int64, msg string, next time.Time, giveUp bool) error {
	if len(msg) > 500 {
		msg = msg[:500]
	}
	return expectOne(s.db.ExecContext(ctx, `
		UPDATE webhook_deliveries
		SET last_error = $2, next_attempt_at = $3, failed_at = CASE WHEN $4 THEN now() ELSE NULL END
		WHERE id = $1`, id, msg, next, giveUp))
}

// Retry re-queues a failed delivery. It is only used by the admin listener.
func (s *WebhookStore) Retry(ctx context.Context, id int64) error {
	return expectOne(s.db.ExecContext(ctx, `
		UPDATE webhook_deliveries
		SET failed_at = NULL, attempts = 0, next_attempt_at = now()
		WHERE id = $1 AND delivered_at IS NULL`, id))
}
