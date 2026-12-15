package store

import (
	"context"
	"database/sql"
	"time"
)

// Invite is a pending invitation for someone to join a tenant.
type Invite struct {
	ID        int64     `json:"id"`
	TenantID  int64     `json:"-"`
	Email     string    `json:"email"`
	Role      string    `json:"role"`
	InvitedBy int64     `json:"invited_by"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

// CreateInvite stores inv with the hash of its token.
func (s *MemberStore) CreateInvite(ctx context.Context, inv *Invite, tokenHash []byte) error {
	return s.db.QueryRowContext(ctx, `
		INSERT INTO invites (tenant_id, email, role, token_hash, invited_by, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id, created_at`,
		inv.TenantID, inv.Email, inv.Role, tokenHash, inv.InvitedBy, inv.ExpiresAt,
	).Scan(&inv.ID, &inv.CreatedAt)
}

// AcceptInvite consumes the unexpired invite with the given token hash and adds
// userID to the invite's tenant with the invited role.
func (s *MemberStore) AcceptInvite(ctx context.Context, tokenHash []byte, userID, email string) (*Member, error) {
	var m Member
	err := withTx(ctx, s.db, func(tx *sql.Tx) error {
		var inviteID int64
		err := tx.QueryRowContext(ctx, `
			SELECT id, tenant_id, role FROM invites
			WHERE token_hash = $1 AND accepted_at IS NULL AND expires_at > now()
			FOR UPDATE`, tokenHash,
		).Scan(&inviteID, &m.TenantID, &m.Role)
		if err != nil {
			return notFound(err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE invites SET accepted_at = now() WHERE id = $1`, inviteID); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `
			INSERT INTO members (tenant_id, user_id, email, role)
			VALUES ($1, $2, $3, $4)
			RETURNING id, user_id, email, name, created_at`,
			m.TenantID, userID, email, m.Role,
		).Scan(&m.ID, &m.UserID, &m.Email, &m.Name, &m.CreatedAt)
	})
	if err != nil {
		return nil, err
	}
	return &m, nil
}
