package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/acornbill/ledger/internal/billing"
)

// InvoiceStore reads and writes invoices, their lines and their payments.
type InvoiceStore struct{ db *sql.DB }

// InvoiceFilter narrows an invoice listing.
type InvoiceFilter struct {
	Status     string
	CustomerID int64
	Page
}

const invoiceColumns = `id, tenant_id, customer_id, COALESCE(number, ''), status, currency, notes,
	issue_date, due_date, subtotal, tax, total, amount_paid, amount_refunded,
	COALESCE(share_token, ''), created_at, updated_at`

func scanInvoice(row rowScanner) (*billing.Invoice, error) {
	var inv billing.Invoice
	var status string
	var issue, due sql.NullTime
	err := row.Scan(&inv.ID, &inv.TenantID, &inv.CustomerID, &inv.Number, &status, &inv.Currency, &inv.Notes,
		&issue, &due, &inv.Subtotal, &inv.Tax, &inv.Total, &inv.AmountPaid, &inv.AmountRefunded,
		&inv.ShareToken, &inv.CreatedAt, &inv.UpdatedAt)
	if err != nil {
		return nil, err
	}
	inv.Status = billing.Status(status)
	if issue.Valid {
		inv.IssueDate = &issue.Time
	}
	if due.Valid {
		inv.DueDate = &due.Time
	}
	return &inv, nil
}

// Get returns one of the tenant's invoices together with its lines.
func (s *InvoiceStore) Get(ctx context.Context, tenantID, id int64) (*billing.Invoice, error) {
	inv, err := scanInvoice(s.db.QueryRowContext(ctx,
		`SELECT `+invoiceColumns+` FROM invoices WHERE tenant_id = $1 AND id = $2`, tenantID, id))
	if err != nil {
		return nil, notFound(err)
	}
	if inv.Lines, err = s.lines(ctx, inv.ID); err != nil {
		return nil, err
	}
	return inv, nil
}

// GetByShareToken returns a finalized invoice by its public share token.
func (s *InvoiceStore) GetByShareToken(ctx context.Context, token string) (*billing.Invoice, error) {
	inv, err := scanInvoice(s.db.QueryRowContext(ctx,
		`SELECT `+invoiceColumns+` FROM invoices WHERE share_token = $1 AND status IN ('open', 'paid')`, token))
	if err != nil {
		return nil, notFound(err)
	}
	if inv.Lines, err = s.lines(ctx, inv.ID); err != nil {
		return nil, err
	}
	return inv, nil
}

func (s *InvoiceStore) lines(ctx context.Context, invoiceID int64) ([]billing.Line, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, position, description, quantity, unit_amount, tax_rate_bp
		FROM invoice_lines WHERE invoice_id = $1 ORDER BY position`, invoiceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []billing.Line
	for rows.Next() {
		var l billing.Line
		if err := rows.Scan(&l.ID, &l.Position, &l.Description, &l.Quantity, &l.UnitAmount, &l.TaxRateBP); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// List returns a page of the tenant's invoices, newest first. Lines are not loaded.
func (s *InvoiceStore) List(ctx context.Context, tenantID int64, f InvoiceFilter) ([]billing.Invoice, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+invoiceColumns+`
		FROM invoices
		WHERE tenant_id = $1
		  AND ($2::text = '' OR status = $2)
		  AND ($3::bigint = 0 OR customer_id = $3)
		ORDER BY created_at DESC, id DESC
		LIMIT $4 OFFSET $5`,
		tenantID, f.Status, f.CustomerID, f.Limit, f.Offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []billing.Invoice
	for rows.Next() {
		inv, err := scanInvoice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *inv)
	}
	return out, rows.Err()
}

// CreateDraft stores a new draft invoice and its lines.
func (s *InvoiceStore) CreateDraft(ctx context.Context, inv *billing.Invoice) error {
	inv.Status = billing.StatusDraft
	inv.Recalculate()
	return withTx(ctx, s.db, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `
			INSERT INTO invoices (tenant_id, customer_id, status, currency, notes, subtotal, tax, total)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			RETURNING id, created_at, updated_at`,
			inv.TenantID, inv.CustomerID, string(inv.Status), inv.Currency, inv.Notes,
			inv.Subtotal, inv.Tax, inv.Total,
		).Scan(&inv.ID, &inv.CreatedAt, &inv.UpdatedAt)
		if err != nil {
			return err
		}
		for i := range inv.Lines {
			l := &inv.Lines[i]
			l.Position = i + 1
			if err := tx.QueryRowContext(ctx, `
				INSERT INTO invoice_lines (invoice_id, position, description, quantity, unit_amount, tax_rate_bp)
				VALUES ($1, $2, $3, $4, $5, $6)
				RETURNING id`,
				inv.ID, l.Position, l.Description, l.Quantity, l.UnitAmount, l.TaxRateBP,
			).Scan(&l.ID); err != nil {
				return err
			}
		}
		return nil
	})
}

// UpdateLine replaces a line of a draft invoice and recomputes the invoice totals.
func (s *InvoiceStore) UpdateLine(ctx context.Context, tenantID, invoiceID, lineID int64, l billing.Line) error {
	return withTx(ctx, s.db, func(tx *sql.Tx) error {
		err := expectOne(tx.ExecContext(ctx, `
			UPDATE invoice_lines
			SET description = $2, quantity = $3, unit_amount = $4, tax_rate_bp = $5
			WHERE id = $1`,
			lineID, l.Description, l.Quantity, l.UnitAmount, l.TaxRateBP))
		if err != nil {
			return err
		}
		return expectOne(tx.ExecContext(ctx, `
			UPDATE invoices i
			SET subtotal = t.subtotal, tax = t.tax, total = t.subtotal + t.tax, updated_at = now()
			FROM (
				SELECT COALESCE(sum(quantity::bigint * unit_amount), 0) AS subtotal,
				       COALESCE(sum((quantity::bigint * unit_amount * tax_rate_bp + 5000) / 10000), 0) AS tax
				FROM invoice_lines
				WHERE invoice_id = $2
			) t
			WHERE i.tenant_id = $1 AND i.id = $2 AND i.status = 'draft'`, tenantID, invoiceID))
	})
}

// Finalize moves a draft to open, assigning its number, dates and share token.
func (s *InvoiceStore) Finalize(ctx context.Context, tenantID, id int64, shareToken string, issue, due time.Time) error {
	return withTx(ctx, s.db, func(tx *sql.Tx) error {
		var prefix string
		if err := tx.QueryRowContext(ctx,
			`SELECT invoice_prefix FROM tenants WHERE id = $1 FOR UPDATE`, tenantID,
		).Scan(&prefix); err != nil {
			return notFound(err)
		}
		var seq int64
		if err := tx.QueryRowContext(ctx,
			`SELECT count(*) + 1 FROM invoices WHERE tenant_id = $1 AND number IS NOT NULL`, tenantID,
		).Scan(&seq); err != nil {
			return err
		}
		err := expectOne(tx.ExecContext(ctx, `
			UPDATE invoices
			SET status = 'open', number = $3, share_token = $4, issue_date = $5, due_date = $6, updated_at = now()
			WHERE tenant_id = $1 AND id = $2 AND status = 'draft'`,
			tenantID, id, fmt.Sprintf("%s-%05d", prefix, seq), shareToken, issue, due))
		if errors.Is(err, ErrNotFound) {
			return ErrConflict
		}
		return err
	})
}

// Void marks an open invoice without payments as void.
func (s *InvoiceStore) Void(ctx context.Context, tenantID, id int64) error {
	err := expectOne(s.db.ExecContext(ctx, `
		UPDATE invoices SET status = 'void', updated_at = now()
		WHERE tenant_id = $1 AND id = $2 AND status = 'open' AND amount_paid = 0`, tenantID, id))
	if errors.Is(err, ErrNotFound) {
		return ErrConflict
	}
	return err
}

// ApplyPayment records a provider payment against an invoice exactly once and
// reports whether it was new.
func (s *InvoiceStore) ApplyPayment(ctx context.Context, tenantID, invoiceID, amount int64, providerRef string) (bool, error) {
	applied := false
	err := withTx(ctx, s.db, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			INSERT INTO payments (tenant_id, invoice_id, kind, provider_ref, amount)
			SELECT tenant_id, id, 'payment', $3, $4 FROM invoices
			WHERE tenant_id = $1 AND id = $2 AND status = 'open'
			ON CONFLICT (provider_ref) DO NOTHING`, tenantID, invoiceID, providerRef, amount)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		applied = true
		_, err = tx.ExecContext(ctx, `
			UPDATE invoices
			SET amount_paid = amount_paid + $3,
			    status = CASE WHEN amount_paid + $3 >= total THEN 'paid' ELSE status END,
			    updated_at = now()
			WHERE tenant_id = $1 AND id = $2`, tenantID, invoiceID, amount)
		return err
	})
	return applied, err
}

// LatestPaymentRef returns the provider reference of the invoice's most recent payment.
func (s *InvoiceStore) LatestPaymentRef(ctx context.Context, tenantID, invoiceID int64) (string, error) {
	var ref string
	err := s.db.QueryRowContext(ctx, `
		SELECT provider_ref FROM payments
		WHERE tenant_id = $1 AND invoice_id = $2 AND kind = 'payment'
		ORDER BY created_at DESC, id DESC
		LIMIT 1`, tenantID, invoiceID).Scan(&ref)
	return ref, notFound(err)
}

// RecordRefund stores a completed refund. The update refuses to refund more than was paid.
func (s *InvoiceStore) RecordRefund(ctx context.Context, tenantID, invoiceID, amount int64, providerRef string) error {
	return withTx(ctx, s.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO payments (tenant_id, invoice_id, kind, provider_ref, amount)
			VALUES ($1, $2, 'refund', $3, $4)`, tenantID, invoiceID, providerRef, amount); err != nil {
			return err
		}
		err := expectOne(tx.ExecContext(ctx, `
			UPDATE invoices SET amount_refunded = amount_refunded + $3, updated_at = now()
			WHERE tenant_id = $1 AND id = $2 AND amount_refunded + $3 <= amount_paid`,
			tenantID, invoiceID, amount))
		if errors.Is(err, ErrNotFound) {
			return ErrConflict
		}
		return err
	})
}

// ListOverdue returns open invoices past their due date that have not been
// announced yet. It spans all tenants and is only used by the worker.
func (s *InvoiceStore) ListOverdue(ctx context.Context, asOf time.Time, limit int) ([]billing.Invoice, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+invoiceColumns+`
		FROM invoices
		WHERE status = 'open' AND due_date < $1 AND overdue_notified_at IS NULL
		ORDER BY due_date
		LIMIT $2`, asOf, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []billing.Invoice
	for rows.Next() {
		inv, err := scanInvoice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *inv)
	}
	return out, rows.Err()
}

// MarkOverdueNotified records that the overdue event for an invoice was queued.
func (s *InvoiceStore) MarkOverdueNotified(ctx context.Context, tenantID, id int64) error {
	return expectOne(s.db.ExecContext(ctx,
		`UPDATE invoices SET overdue_notified_at = now() WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}
