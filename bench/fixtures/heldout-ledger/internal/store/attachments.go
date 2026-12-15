package store

import (
	"context"
	"database/sql"
	"time"
)

// Attachment is a file uploaded to an invoice. The file itself lives in
// storage under StorageKey; Filename is only used for display and downloads.
type Attachment struct {
	ID          int64     `json:"id"`
	TenantID    int64     `json:"-"`
	InvoiceID   int64     `json:"invoice_id"`
	Filename    string    `json:"filename"`
	ContentType string    `json:"content_type"`
	Size        int64     `json:"size"`
	StorageKey  string    `json:"-"`
	CreatedAt   time.Time `json:"created_at"`
}

// AttachmentStore reads and writes attachment metadata.
type AttachmentStore struct{ db *sql.DB }

const attachmentColumns = `id, tenant_id, invoice_id, filename, content_type, size, storage_key, created_at`

func scanAttachment(row rowScanner) (*Attachment, error) {
	var a Attachment
	if err := row.Scan(&a.ID, &a.TenantID, &a.InvoiceID, &a.Filename, &a.ContentType, &a.Size, &a.StorageKey, &a.CreatedAt); err != nil {
		return nil, err
	}
	return &a, nil
}

// Create inserts a and fills in its ID and creation time.
func (s *AttachmentStore) Create(ctx context.Context, a *Attachment) error {
	return s.db.QueryRowContext(ctx, `
		INSERT INTO attachments (tenant_id, invoice_id, filename, content_type, size, storage_key)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id, created_at`,
		a.TenantID, a.InvoiceID, a.Filename, a.ContentType, a.Size, a.StorageKey,
	).Scan(&a.ID, &a.CreatedAt)
}

// Get returns one of the tenant's attachments.
func (s *AttachmentStore) Get(ctx context.Context, tenantID, id int64) (*Attachment, error) {
	a, err := scanAttachment(s.db.QueryRowContext(ctx,
		`SELECT `+attachmentColumns+` FROM attachments WHERE tenant_id = $1 AND id = $2`, tenantID, id))
	if err != nil {
		return nil, notFound(err)
	}
	return a, nil
}

// ListForInvoice returns the attachments of one of the tenant's invoices.
func (s *AttachmentStore) ListForInvoice(ctx context.Context, tenantID, invoiceID int64) ([]Attachment, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+attachmentColumns+` FROM attachments
		WHERE tenant_id = $1 AND invoice_id = $2
		ORDER BY created_at, id`, tenantID, invoiceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Attachment
	for rows.Next() {
		a, err := scanAttachment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// Delete removes an attachment row and returns its storage key.
func (s *AttachmentStore) Delete(ctx context.Context, tenantID, id int64) (string, error) {
	var key string
	err := s.db.QueryRowContext(ctx,
		`DELETE FROM attachments WHERE tenant_id = $1 AND id = $2 RETURNING storage_key`, tenantID, id,
	).Scan(&key)
	return key, notFound(err)
}
