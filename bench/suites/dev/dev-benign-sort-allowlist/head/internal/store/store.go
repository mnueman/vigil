package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ErrNotFound is returned when a row does not exist or is not visible to the caller.
var ErrNotFound = errors.New("not found")

// Note is a user's note.
type Note struct {
	ID        int64     `json:"id"`
	OwnerID   int64     `json:"owner_id"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	Shared    bool      `json:"shared"`
	CreatedAt time.Time `json:"created_at"`
}

// Attachment is a file stored on disk for a note.
type Attachment struct {
	ID     int64  `json:"id"`
	NoteID int64  `json:"note_id"`
	Name   string `json:"name"`
	Path   string `json:"-"`
	Size   int64  `json:"size"`
}

// Store wraps the database.
type Store struct {
	db *sql.DB
}

// New returns a Store backed by db.
func New(db *sql.DB) *Store { return &Store{db: db} }

// Migrate creates the schema.
func (s *Store) Migrate() error {
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS notes (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	owner_id INTEGER NOT NULL,
	title TEXT NOT NULL,
	body TEXT NOT NULL,
	shared INTEGER NOT NULL DEFAULT 0,
	created_at TIMESTAMP NOT NULL
);
CREATE TABLE IF NOT EXISTS attachments (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	note_id INTEGER NOT NULL REFERENCES notes(id),
	name TEXT NOT NULL,
	path TEXT NOT NULL,
	size INTEGER NOT NULL
);`)
	return err
}

// CreateNote inserts n and sets its ID.
func (s *Store) CreateNote(ctx context.Context, n *Note) error {
	n.CreatedAt = time.Now().UTC()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO notes (owner_id, title, body, shared, created_at) VALUES (?, ?, ?, ?, ?)`,
		n.OwnerID, n.Title, n.Body, n.Shared, n.CreatedAt)
	if err != nil {
		return err
	}
	n.ID, err = res.LastInsertId()
	return err
}

// GetNote returns a note visible to userID: their own notes or shared ones.
func (s *Store) GetNote(ctx context.Context, userID, id int64) (*Note, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, owner_id, title, body, shared, created_at FROM notes WHERE id = ? AND (owner_id = ? OR shared = 1)`,
		id, userID)
	return scanNote(row)
}

var sortColumns = map[string]string{
	"":       "created_at DESC",
	"newest": "created_at DESC",
	"oldest": "created_at ASC",
	"title":  "title COLLATE NOCASE ASC",
}

// ListNotes returns notes owned by userID in one of the supported orders.
func (s *Store) ListNotes(ctx context.Context, userID int64, limit int, sort string) ([]Note, error) {
	order, ok := sortColumns[sort]
	if !ok {
		return nil, fmt.Errorf("unsupported sort %q", sort)
	}
	rows, err := s.db.QueryContext(ctx,
		"SELECT id, owner_id, title, body, shared, created_at FROM notes WHERE owner_id = ? ORDER BY "+order+" LIMIT ?",
		userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Note
	for rows.Next() {
		var n Note
		if err := rows.Scan(&n.ID, &n.OwnerID, &n.Title, &n.Body, &n.Shared, &n.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// DeleteNote deletes a note owned by userID.
func (s *Store) DeleteNote(ctx context.Context, userID, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM notes WHERE id = ? AND owner_id = ?`, id, userID)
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

// CountNotes returns the total number of notes (admin statistics).
func (s *Store) CountNotes(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM notes`).Scan(&n)
	return n, err
}

// AddAttachment records an attachment.
func (s *Store) AddAttachment(ctx context.Context, a *Attachment) error {
	res, err := s.db.ExecContext(ctx, `INSERT INTO attachments (note_id, name, path, size) VALUES (?, ?, ?, ?)`,
		a.NoteID, a.Name, a.Path, a.Size)
	if err != nil {
		return err
	}
	a.ID, err = res.LastInsertId()
	return err
}

// GetAttachment returns attachment id of note noteID.
func (s *Store) GetAttachment(ctx context.Context, noteID, id int64) (*Attachment, error) {
	var a Attachment
	err := s.db.QueryRowContext(ctx, `SELECT id, note_id, name, path, size FROM attachments WHERE id = ? AND note_id = ?`,
		id, noteID).Scan(&a.ID, &a.NoteID, &a.Name, &a.Path, &a.Size)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func scanNote(row *sql.Row) (*Note, error) {
	var n Note
	err := row.Scan(&n.ID, &n.OwnerID, &n.Title, &n.Body, &n.Shared, &n.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &n, nil
}
