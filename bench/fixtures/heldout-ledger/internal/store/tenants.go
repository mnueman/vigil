package store

import (
	"context"
	"database/sql"
	"time"
)

// Tenant is a customer account of the ledger service.
type Tenant struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	Slug          string     `json:"slug"`
	Plan          string     `json:"plan"`
	InvoicePrefix string     `json:"invoice_prefix"`
	SuspendedAt   *time.Time `json:"suspended_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

// TenantStore reads and updates tenants.
type TenantStore struct{ db *sql.DB }

const tenantColumns = `id, name, slug, plan, invoice_prefix, suspended_at, created_at`

func scanTenant(row rowScanner) (*Tenant, error) {
	var t Tenant
	var suspended sql.NullTime
	if err := row.Scan(&t.ID, &t.Name, &t.Slug, &t.Plan, &t.InvoicePrefix, &suspended, &t.CreatedAt); err != nil {
		return nil, err
	}
	if suspended.Valid {
		t.SuspendedAt = &suspended.Time
	}
	return &t, nil
}

// Get returns the tenant with the given ID.
func (s *TenantStore) Get(ctx context.Context, id int64) (*Tenant, error) {
	t, err := scanTenant(s.db.QueryRowContext(ctx, `SELECT `+tenantColumns+` FROM tenants WHERE id = $1`, id))
	if err != nil {
		return nil, notFound(err)
	}
	return t, nil
}

// List returns all tenants. It is only used by the internal admin listener.
func (s *TenantStore) List(ctx context.Context, page Page) ([]Tenant, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+tenantColumns+` FROM tenants ORDER BY id LIMIT $1 OFFSET $2`, page.Limit, page.Offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Tenant
	for rows.Next() {
		t, err := scanTenant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// SetSuspended suspends or reinstates a tenant.
func (s *TenantStore) SetSuspended(ctx context.Context, id int64, suspended bool) error {
	return expectOne(s.db.ExecContext(ctx, `
		UPDATE tenants
		SET suspended_at = CASE WHEN $2 THEN COALESCE(suspended_at, now()) ELSE NULL END
		WHERE id = $1`, id, suspended))
}
