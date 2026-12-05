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

var _ appauth.SessionRepository = (*SessionRepository)(nil)

const maxActiveSessionsPerAccount = 100

func NewSessionRepository(pool *pgxpool.Pool) *SessionRepository {
	return &SessionRepository{pool: pool}
}

func (r *SessionRepository) CreateSession(ctx context.Context, session appauth.SessionRecord, authenticatedPasswordHash string, secondFactorVerified bool) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin web session creation: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Serialize session creation per account so concurrent successful logins
	// cannot race above the active-session cap. The lock is held only around two
	// small statements and also makes password/status updates win cleanly at the
	// account row boundary. The same lock is also shared with MFA enablement.
	var lockedAccount string
	if err := tx.QueryRow(ctx, `
		SELECT a.id::text
		FROM accounts a
		WHERE a.id = $1::uuid
		  AND a.status = 'active'
		  AND a.password_hash = $2
		FOR UPDATE
	`, session.Account.ID, authenticatedPasswordHash).Scan(&lockedAccount); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// The account was disabled or its password changed after the caller
			// verified credentials. Never create a post-reset session from stale
			// authentication state.
			return appauth.ErrInvalidCredentials
		}
		return fmt.Errorf("lock authenticated account for web session: %w", err)
	}

	// The MFA state must be read by a statement that starts after the row lock
	// is held. A subquery in the locking statement above would keep that
	// statement's snapshot and miss an MFA enablement that committed while this
	// transaction waited for the lock.
	if !secondFactorVerified {
		var mfaEnabled bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM account_mfa WHERE account_id = $1::uuid AND enabled_at IS NOT NULL)
		`, session.Account.ID).Scan(&mfaEnabled); err != nil {
			return fmt.Errorf("check account MFA state: %w", err)
		}
		if mfaEnabled {
			return appauth.ErrInvalidCredentials
		}
	}

	if _, err := tx.Exec(ctx, `
        INSERT INTO web_sessions (account_id, token_hash, user_agent, remote_ip, created_at, last_seen_at, expires_at)
        VALUES ($1::uuid, $2, $3, NULLIF($4, '')::inet, $5, $5, $6)
    `, session.Account.ID, session.TokenHash, session.UserAgent, session.RemoteIP, session.CreatedAt, session.ExpiresAt); err != nil {
		return fmt.Errorf("insert web session: %w", err)
	}

	// A successful-credential attacker or buggy client should not be able to
	// grow active session state forever. Delete the oldest excess sessions
	// immediately; normal revoked/expired retention is still handled by the
	// bounded housekeeping worker.
	if _, err := tx.Exec(ctx, `
		DELETE FROM web_sessions
		WHERE id IN (
			SELECT id
			FROM web_sessions
			WHERE account_id = $1::uuid
			  AND revoked_at IS NULL
			  AND expires_at > $2
			ORDER BY last_seen_at DESC, created_at DESC, id DESC
			OFFSET $3
		)
	`, session.Account.ID, session.CreatedAt, maxActiveSessionsPerAccount); err != nil {
		return fmt.Errorf("prune excess web sessions: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit web session creation: %w", err)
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
            s.last_seen_at,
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
		&result.LastSeenAt,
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

func (r *SessionRepository) ListSessionsByAccountID(ctx context.Context, accountID string, now time.Time) ([]appauth.SessionRecord, error) {
	rows, err := r.pool.Query(ctx, `
        SELECT id::text, user_agent, COALESCE(host(remote_ip), ''), created_at, last_seen_at, expires_at
        FROM web_sessions
        WHERE account_id = $1::uuid
          AND revoked_at IS NULL
          AND expires_at > $2
        ORDER BY last_seen_at DESC, created_at DESC
        LIMIT 100
    `, accountID, now)
	if err != nil {
		return nil, fmt.Errorf("list web sessions: %w", err)
	}
	defer rows.Close()
	var out []appauth.SessionRecord
	for rows.Next() {
		var session appauth.SessionRecord
		if err := rows.Scan(&session.ID, &session.UserAgent, &session.RemoteIP, &session.CreatedAt, &session.LastSeenAt, &session.ExpiresAt); err != nil {
			return nil, fmt.Errorf("scan web session: %w", err)
		}
		out = append(out, session)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate web sessions: %w", err)
	}
	return out, nil
}

func (r *SessionRepository) RevokeSessionByIDAndAccountID(ctx context.Context, accountID, sessionID string) error {
	tag, err := r.pool.Exec(ctx, `
        UPDATE web_sessions
        SET revoked_at = now()
        WHERE id = $2::uuid AND account_id = $1::uuid AND revoked_at IS NULL
    `, accountID, sessionID)
	if err != nil {
		return fmt.Errorf("revoke account web session: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return appauth.ErrSessionNotFound
	}
	return nil
}
