package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"postlane/internal/application/mfa"
)

type MFARepository struct{ pool *pgxpool.Pool }

var _ mfa.Repository = (*MFARepository)(nil)

func NewMFARepository(pool *pgxpool.Pool) *MFARepository { return &MFARepository{pool: pool} }

func (r *MFARepository) Find(ctx context.Context, accountID string) (mfa.Record, error) {
	var record mfa.Record
	var enabledAt *time.Time
	err := r.pool.QueryRow(ctx, `
		SELECT m.totp_secret_ciphertext, m.created_at, m.enabled_at,
		       (SELECT count(*) FROM account_mfa_recovery_codes rc WHERE rc.account_id = m.account_id)
		FROM account_mfa m
		WHERE m.account_id = $1::uuid
	`, accountID).Scan(&record.EncryptedSecret, &record.CreatedAt, &enabledAt, &record.RecoveryLeft)
	if errors.Is(err, pgx.ErrNoRows) {
		return mfa.Record{}, mfa.ErrNotEnabled
	}
	if err != nil {
		return mfa.Record{}, fmt.Errorf("find account MFA: %w", err)
	}
	record.EnabledAt = enabledAt
	record.Enabled = enabledAt != nil
	return record, nil
}

func (r *MFARepository) SavePending(ctx context.Context, accountID string, encryptedSecret []byte, now time.Time) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin MFA setup: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `
		INSERT INTO account_mfa (account_id, totp_secret_ciphertext, created_at, updated_at, enabled_at)
		VALUES ($1::uuid, $2, $3, $3, NULL)
		ON CONFLICT (account_id) DO UPDATE
		SET totp_secret_ciphertext = EXCLUDED.totp_secret_ciphertext,
		    created_at = EXCLUDED.created_at,
		    updated_at = EXCLUDED.updated_at
		WHERE account_mfa.enabled_at IS NULL
	`, accountID, encryptedSecret, now)
	if err != nil {
		return fmt.Errorf("store pending MFA secret: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return mfa.ErrAlreadyEnabled
	}
	if _, err := tx.Exec(ctx, `DELETE FROM account_mfa_recovery_codes WHERE account_id = $1::uuid`, accountID); err != nil {
		return fmt.Errorf("clear old MFA recovery codes: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit MFA setup: %w", err)
	}
	return nil
}

func (r *MFARepository) Enable(ctx context.Context, accountID, keepSessionID string, verifiedSecret []byte, verifiedStep int64, recoveryHashes [][]byte, now time.Time) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin enable MFA: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Serialize with login session creation. Once this lock is acquired, a
	// password-only login cannot slip in after MFA becomes enabled.
	if err := lockAccountTx(ctx, tx, accountID); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `
		UPDATE account_mfa
		SET enabled_at = $2, updated_at = $2, last_used_step = $4
		WHERE account_id = $1::uuid
		  AND enabled_at IS NULL
		  AND totp_secret_ciphertext = $3
	`, accountID, now, verifiedSecret, verifiedStep)
	if err != nil {
		return fmt.Errorf("enable account MFA: %w", err)
	}
	if tag.RowsAffected() != 1 {
		// The pending setup was replaced, confirmed or removed after the code
		// was verified; the verified code no longer proves anything.
		return mfa.ErrSetupChanged
	}
	if _, err := tx.Exec(ctx, `DELETE FROM account_mfa_recovery_codes WHERE account_id = $1::uuid`, accountID); err != nil {
		return fmt.Errorf("clear MFA recovery codes: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE accounts SET credential_version = credential_version + 1 WHERE id = $1::uuid`, accountID); err != nil {
		return fmt.Errorf("bump credential version: %w", err)
	}
	if keepSessionID == "" {
		if _, err := tx.Exec(ctx, `UPDATE web_sessions SET revoked_at = $2 WHERE account_id = $1::uuid AND revoked_at IS NULL`, accountID, now); err != nil {
			return fmt.Errorf("revoke pre-MFA web sessions: %w", err)
		}
	} else {
		if _, err := tx.Exec(ctx, `UPDATE web_sessions SET revoked_at = $3 WHERE account_id = $1::uuid AND id <> $2::uuid AND revoked_at IS NULL`, accountID, keepSessionID, now); err != nil {
			return fmt.Errorf("revoke pre-MFA web sessions: %w", err)
		}
	}
	for _, hash := range recoveryHashes {
		if _, err := tx.Exec(ctx, `
			INSERT INTO account_mfa_recovery_codes (account_id, code_hash, created_at)
			VALUES ($1::uuid, $2, $3)
		`, accountID, hash, now); err != nil {
			return fmt.Errorf("insert MFA recovery code: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit enable MFA: %w", err)
	}
	return nil
}

func (r *MFARepository) Disable(ctx context.Context, accountID string, now time.Time) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin disable MFA: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockAccountTx(ctx, tx, accountID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM account_mfa WHERE account_id = $1::uuid`, accountID); err != nil {
		return fmt.Errorf("disable account MFA: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE web_sessions SET revoked_at = $2 WHERE account_id = $1::uuid AND revoked_at IS NULL`, accountID, now); err != nil {
		return fmt.Errorf("revoke sessions after MFA disable: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit disable MFA: %w", err)
	}
	return nil
}

// lockAccountTx takes the account row lock shared with session creation and
// SMTP submission validation.
func lockAccountTx(ctx context.Context, tx pgx.Tx, accountID string) error {
	var locked string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM accounts WHERE id = $1::uuid FOR UPDATE`, accountID).Scan(&locked); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return mfa.ErrNotEnabled
		}
		return fmt.Errorf("lock account for MFA change: %w", err)
	}
	return nil
}

func (r *MFARepository) ReplaceRecoveryCodes(ctx context.Context, accountID string, recoveryHashes [][]byte, now time.Time) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin replace recovery codes: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockAccountTx(ctx, tx, accountID); err != nil {
		return err
	}
	var enabled bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM account_mfa WHERE account_id = $1::uuid AND enabled_at IS NOT NULL)`, accountID).Scan(&enabled); err != nil {
		return fmt.Errorf("check MFA enabled: %w", err)
	}
	if !enabled {
		return mfa.ErrNotEnabled
	}
	if _, err := tx.Exec(ctx, `DELETE FROM account_mfa_recovery_codes WHERE account_id = $1::uuid`, accountID); err != nil {
		return fmt.Errorf("clear MFA recovery codes: %w", err)
	}
	for _, hash := range recoveryHashes {
		if _, err := tx.Exec(ctx, `INSERT INTO account_mfa_recovery_codes (account_id, code_hash, created_at) VALUES ($1::uuid, $2, $3)`, accountID, hash, now); err != nil {
			return fmt.Errorf("insert MFA recovery code: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit replace recovery codes: %w", err)
	}
	return nil
}

func (r *MFARepository) ConsumeRecoveryCode(ctx context.Context, accountID string, hash []byte, _ time.Time) (bool, error) {
	tag, err := r.pool.Exec(ctx, `
		DELETE FROM account_mfa_recovery_codes
		WHERE account_id = $1::uuid AND code_hash = $2
	`, accountID, hash)
	if err != nil {
		return false, fmt.Errorf("consume MFA recovery code: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

func (r *MFARepository) AcceptTOTPStep(ctx context.Context, accountID string, step int64) (bool, error) {
	tag, err := r.pool.Exec(ctx, `
		UPDATE account_mfa SET last_used_step = $2
		WHERE account_id = $1::uuid AND enabled_at IS NOT NULL AND last_used_step < $2
	`, accountID, step)
	if err != nil {
		return false, fmt.Errorf("record TOTP step: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}
