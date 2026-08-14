package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	appauth "postlane/internal/application/auth"
	domainidentity "postlane/internal/domain/identity"
)

type SessionRepository struct{ pool *pgxpool.Pool }

func NewSessionRepository(pool *pgxpool.Pool) *SessionRepository {
	return &SessionRepository{pool: pool}
}

func (r *SessionRepository) CreateSession(ctx context.Context, session appauth.SessionRecord) error {
	_, err := r.pool.Exec(ctx, `
        INSERT INTO web_sessions (account_id, token_hash, user_agent, remote_ip, created_at, last_seen_at, expires_at)
        VALUES ($1::uuid, $2, $3, NULLIF($4, '')::inet, $5, $5, $6)
    `, session.Account.ID, session.TokenHash, session.UserAgent, session.RemoteIP, session.CreatedAt, session.ExpiresAt)
	if err != nil {
		return fmt.Errorf("insert web session: %w", err)
	}
	return nil
}

func (r *SessionRepository) FindSessionByTokenHash(ctx context.Context, tokenHash []byte, now time.Time) (appauth.SessionRecord, error) {
	var result appauth.SessionRecord
	var role, status string
	err := r.pool.QueryRow(ctx, `
        SELECT
            s.id::text,
            s.token_hash,
            s.user_agent,
            COALESCE(host(s.remote_ip), ''),
            s.created_at,
            s.expires_at,
            a.id::text,
            a.username,
            a.display_name,
            a.role,
            a.status,
            a.created_at,
            a.updated_at
        FROM web_sessions s
        JOIN accounts a ON a.id = s.account_id
        WHERE s.token_hash = $1
          AND s.revoked_at IS NULL
          AND s.expires_at > $2
    `, tokenHash, now).Scan(
		&result.ID,
		&result.TokenHash,
		&result.UserAgent,
		&result.RemoteIP,
		&result.CreatedAt,
		&result.ExpiresAt,
		&result.Account.ID,
		&result.Account.Username,
		&result.Account.DisplayName,
		&role,
		&status,
		&result.Account.CreatedAt,
		&result.Account.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return appauth.SessionRecord{}, appauth.ErrSessionNotFound
	}
	if err != nil {
		return appauth.SessionRecord{}, fmt.Errorf("find web session: %w", err)
	}
	result.Account.Role = domainidentity.Role(role)
	result.Account.Status = domainidentity.Status(status)
	_, _ = r.pool.Exec(ctx, `UPDATE web_sessions SET last_seen_at = $2 WHERE id = $1::uuid AND last_seen_at < $2 - interval '5 minutes'`, result.ID, now)
	return result, nil
}

func (r *SessionRepository) RevokeSessionByTokenHash(ctx context.Context, tokenHash []byte) error {
	tag, err := r.pool.Exec(ctx, `
        UPDATE web_sessions
        SET revoked_at = now()
        WHERE token_hash = $1 AND revoked_at IS NULL
    `, tokenHash)
	if err != nil {
		return fmt.Errorf("revoke web session: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return appauth.ErrSessionNotFound
	}
	return nil
}

func (r *SessionRepository) RevokeSessionsByAccountID(ctx context.Context, accountID string) error {
	_, err := r.pool.Exec(ctx, `
        UPDATE web_sessions
        SET revoked_at = now()
        WHERE account_id = $1::uuid AND revoked_at IS NULL
    `, accountID)
	if err != nil {
		return fmt.Errorf("revoke account web sessions: %w", err)
	}
	return nil
}

func (r *SessionRepository) DeleteExpiredSessions(ctx context.Context, now time.Time) error {
	_, err := r.pool.Exec(ctx, `
        DELETE FROM web_sessions
        WHERE expires_at <= $1 OR (revoked_at IS NOT NULL AND revoked_at < $1 - interval '7 days')
    `, now)
	if err != nil {
		return fmt.Errorf("delete expired web sessions: %w", err)
	}
	return nil
}
