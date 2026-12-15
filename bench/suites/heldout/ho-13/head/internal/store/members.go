package store

import (
	"context"
	"database/sql"
	"time"
)

// Member is a user's membership in a tenant.
type Member struct {
	ID              int64     `json:"id"`
	TenantID        int64     `json:"tenant_id"`
	UserID          string    `json:"user_id"`
	Email           string    `json:"email"`
	Name            string    `json:"name"`
	Role            string    `json:"role"`
	CreatedAt       time.Time `json:"created_at"`
	TenantSuspended bool      `json:"-"`
}

// MemberStore reads and updates tenant memberships.
type MemberStore struct{ db *sql.DB }

const memberColumns = `m.id, m.tenant_id, m.user_id, m.email, m.name, m.role, m.created_at`

func scanMember(row rowScanner, extra ...any) (*Member, error) {
	var m Member
	dest := append([]any{&m.ID, &m.TenantID, &m.UserID, &m.Email, &m.Name, &m.Role, &m.CreatedAt}, extra...)
	if err := row.Scan(dest...); err != nil {
		return nil, err
	}
	return &m, nil
}

// Lookup returns the membership of userID in tenantID, including whether the
// tenant is suspended.
func (s *MemberStore) Lookup(ctx context.Context, tenantID int64, userID string) (*Member, error) {
	var suspended bool
	m, err := scanMember(s.db.QueryRowContext(ctx, `
		SELECT `+memberColumns+`, t.suspended_at IS NOT NULL
		FROM members m
		JOIN tenants t ON t.id = m.tenant_id
		WHERE m.tenant_id = $1 AND m.user_id = $2`, tenantID, userID), &suspended)
	if err != nil {
		return nil, notFound(err)
	}
	m.TenantSuspended = suspended
	return m, nil
}

// Get returns a member of the tenant by ID.
func (s *MemberStore) Get(ctx context.Context, tenantID, id int64) (*Member, error) {
	m, err := scanMember(s.db.QueryRowContext(ctx,
		`SELECT `+memberColumns+` FROM members m WHERE m.tenant_id = $1 AND m.id = $2`, tenantID, id))
	if err != nil {
		return nil, notFound(err)
	}
	return m, nil
}

// List returns all members of a tenant.
func (s *MemberStore) List(ctx context.Context, tenantID int64) ([]Member, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+memberColumns+` FROM members m WHERE m.tenant_id = $1 ORDER BY m.created_at, m.id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Member
	for rows.Next() {
		m, err := scanMember(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, rows.Err()
}

// SetRole changes a member's role. It refuses to demote the tenant's last owner.
func (s *MemberStore) SetRole(ctx context.Context, tenantID, memberID int64, role string) error {
	return withTx(ctx, s.db, func(tx *sql.Tx) error {
		var current string
		err := tx.QueryRowContext(ctx,
			`SELECT role FROM members WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tenantID, memberID,
		).Scan(&current)
		if err != nil {
			return notFound(err)
		}
		if current == "owner" && role != "owner" {
			var owners int
			if err := tx.QueryRowContext(ctx,
				`SELECT count(*) FROM members WHERE tenant_id = $1 AND role = 'owner'`, tenantID,
			).Scan(&owners); err != nil {
				return err
			}
			if owners <= 1 {
				return ErrConflict
			}
		}
		_, err = tx.ExecContext(ctx,
			`UPDATE members SET role = $3 WHERE tenant_id = $1 AND id = $2`, tenantID, memberID, role)
		return err
	})
}

// Update saves the profile fields of m.
func (s *MemberStore) Update(ctx context.Context, m *Member) error {
	return expectOne(s.db.ExecContext(ctx, `
		UPDATE members SET name = $3, email = $4, role = $5
		WHERE tenant_id = $1 AND id = $2`,
		m.TenantID, m.ID, m.Name, m.Email, m.Role))
}
