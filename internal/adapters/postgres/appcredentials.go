package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	appauth "postlane/internal/application/auth"
)

type AppCredentialRepository struct{ pool *pgxpool.Pool }

var _ appauth.AppCredentialRepository = (*AppCredentialRepository)(nil)

func NewAppCredentialRepository(pool *pgxpool.Pool) *AppCredentialRepository {
	return &AppCredentialRepository{pool: pool}
}

func (r *AppCredentialRepository) Create(ctx context.Context, accountID, keyID, label string, secretHash []byte, now time.Time) (appauth.AppCredential, error) {
	credential := appauth.AppCredential{KeyID: keyID, Label: label, CreatedAt: now}
	err := r.pool.QueryRow(ctx, `
		INSERT INTO app_credentials (account_id, key_id, label, secret_hash, created_at)
		VALUES ($1::uuid, $2, $3, $4, $5)
		RETURNING id::text
	`, accountID, keyID, label, secretHash, now).Scan(&credential.ID)
	if err != nil {
		return appauth.AppCredential{}, fmt.Errorf("insert application credential: %w", err)
	}
	return credential, nil
}

func (r *AppCredentialRepository) FindActive(ctx context.Context, keyID string) (appauth.AppCredentialRecord, error) {
	var record appauth.AppCredentialRecord
	var ttlSeconds int64
	err := r.pool.QueryRow(ctx, `
		SELECT c.id::text, c.account_id::text, a.username, c.secret_hash, COALESCE(a.message_ttl_seconds, 0)
		FROM app_credentials c
		JOIN accounts a ON a.id = c.account_id
		WHERE c.key_id = $1 AND c.revoked_at IS NULL
		  AND a.kind = 'application' AND a.status = 'active'
	`, keyID).Scan(&record.ID, &record.AccountID, &record.Username, &record.SecretHash, &ttlSeconds)
	if errors.Is(err, pgx.ErrNoRows) {
		return appauth.AppCredentialRecord{}, appauth.ErrAppCredentialNotFound
	}
	if err != nil {
		return appauth.AppCredentialRecord{}, fmt.Errorf("find application credential: %w", err)
	}
	record.MessageTTL = time.Duration(ttlSeconds) * time.Second
	return record, nil
}

// MarkUsed is throttled to once a minute so a busy backend does not turn every
// authentication into a row update.
func (r *AppCredentialRepository) MarkUsed(ctx context.Context, id string, now time.Time) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE app_credentials SET last_used_at = $2
		WHERE id = $1::uuid AND (last_used_at IS NULL OR last_used_at < $2 - interval '1 minute')
	`, id, now)
	if err != nil {
		return fmt.Errorf("record application credential use: %w", err)
	}
	return nil
}

func (r *AppCredentialRepository) Revoke(ctx context.Context, accountID, keyID string, now time.Time) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE app_credentials SET revoked_at = $3
		WHERE account_id = $1::uuid AND key_id = $2 AND revoked_at IS NULL
	`, accountID, keyID, now)
	if err != nil {
		return fmt.Errorf("revoke application credential: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return appauth.ErrAppCredentialNotFound
	}
	return nil
}

func (r *AppCredentialRepository) List(ctx context.Context, accountID string) ([]appauth.AppCredential, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id::text, key_id, label, created_at, last_used_at, revoked_at
		FROM app_credentials WHERE account_id = $1::uuid ORDER BY created_at, id
	`, accountID)
	if err != nil {
		return nil, fmt.Errorf("list application credentials: %w", err)
	}
	defer rows.Close()
	var result []appauth.AppCredential
	for rows.Next() {
		var c appauth.AppCredential
		if err := rows.Scan(&c.ID, &c.KeyID, &c.Label, &c.CreatedAt, &c.LastUsedAt, &c.RevokedAt); err != nil {
			return nil, fmt.Errorf("scan application credential: %w", err)
		}
		result = append(result, c)
	}
	return result, rows.Err()
}
