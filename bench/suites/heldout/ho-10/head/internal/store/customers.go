package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Customer is someone a tenant sends invoices to.
type Customer struct {
	ID        int64     `json:"id"`
	TenantID  int64     `json:"-"`
	Name      string    `json:"name"`
	Email     string    `json:"email"`
	Address   string    `json:"address"`
	TaxID     string    `json:"tax_id"`
	CreatedAt time.Time `json:"created_at"`
}

// CustomerStore reads and writes customers.
type CustomerStore struct{ db *sql.DB }

const customerColumns = `id, tenant_id, name, email, address, tax_id, created_at`

func scanCustomer(row rowScanner) (*Customer, error) {
	var c Customer
	if err := row.Scan(&c.ID, &c.TenantID, &c.Name, &c.Email, &c.Address, &c.TaxID, &c.CreatedAt); err != nil {
		return nil, err
	}
	return &c, nil
}

// List returns a page of the tenant's customers ordered by orderBy, which the
// caller must have validated (for example "name asc" or "created_at desc").
func (s *CustomerStore) List(ctx context.Context, tenantID int64, page Page, orderBy string) ([]Customer, error) {
	query := fmt.Sprintf(
		`SELECT %s FROM customers WHERE tenant_id = $1 ORDER BY %s, id LIMIT $2 OFFSET $3`,
		customerColumns, orderBy)
	rows, err := s.db.QueryContext(ctx, query, tenantID, page.Limit, page.Offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Customer
	for rows.Next() {
		c, err := scanCustomer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// Get returns one of the tenant's customers.
func (s *CustomerStore) Get(ctx context.Context, tenantID, id int64) (*Customer, error) {
	c, err := scanCustomer(s.db.QueryRowContext(ctx,
		`SELECT `+customerColumns+` FROM customers WHERE tenant_id = $1 AND id = $2`, tenantID, id))
	if err != nil {
		return nil, notFound(err)
	}
	return c, nil
}

// Create inserts c and fills in its ID and creation time.
func (s *CustomerStore) Create(ctx context.Context, c *Customer) error {
	return s.db.QueryRowContext(ctx, `
		INSERT INTO customers (tenant_id, name, email, address, tax_id)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, created_at`,
		c.TenantID, c.Name, c.Email, c.Address, c.TaxID,
	).Scan(&c.ID, &c.CreatedAt)
}

// Update saves the editable fields of c.
func (s *CustomerStore) Update(ctx context.Context, c *Customer) error {
	return expectOne(s.db.ExecContext(ctx, `
		UPDATE customers SET name = $3, email = $4, address = $5, tax_id = $6
		WHERE tenant_id = $1 AND id = $2`,
		c.TenantID, c.ID, c.Name, c.Email, c.Address, c.TaxID))
}
