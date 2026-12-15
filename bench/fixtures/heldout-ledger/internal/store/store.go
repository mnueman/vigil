// Package store implements persistence on PostgreSQL.
//
// Every method that serves API traffic takes the caller's tenant ID and filters
// on it; the few unscoped methods exist for the background worker and the
// internal admin listener and say so in their documentation.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ErrNotFound is returned when a row does not exist or belongs to another tenant.
var ErrNotFound = errors.New("store: not found")

// ErrConflict is returned when a state transition is not allowed.
var ErrConflict = errors.New("store: conflict")

// Page selects a window of a result set.
type Page struct {
	Limit  int
	Offset int
}

// Store groups the repositories that share one database handle.
type Store struct {
	db *sql.DB

	Tenants     *TenantStore
	Members     *MemberStore
	Customers   *CustomerStore
	Invoices    *InvoiceStore
	Attachments *AttachmentStore
	Webhooks    *WebhookStore
}

// Open connects to PostgreSQL and verifies the connection.
func Open(ctx context.Context, dsn string) (*Store, error) {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(30 * time.Minute)

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return New(db), nil
}

// New wraps an existing database handle.
func New(db *sql.DB) *Store {
	return &Store{
		db:          db,
		Tenants:     &TenantStore{db: db},
		Members:     &MemberStore{db: db},
		Customers:   &CustomerStore{db: db},
		Invoices:    &InvoiceStore{db: db},
		Attachments: &AttachmentStore{db: db},
		Webhooks:    &WebhookStore{db: db},
	}
}

// Close closes the database handle.
func (s *Store) Close() error { return s.db.Close() }

// Ping checks database connectivity.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

type rowScanner interface {
	Scan(dest ...any) error
}

func withTx(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func expectOne(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
