package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"postlane/internal/application/transportsecurity"
)

type TransportSecurityRepository struct{ pool *pgxpool.Pool }

var _ transportsecurity.MTASTSCache = (*TransportSecurityRepository)(nil)

func NewTransportSecurityRepository(pool *pgxpool.Pool) *TransportSecurityRepository {
	return &TransportSecurityRepository{pool: pool}
}

func (r *TransportSecurityRepository) GetMTASTSPolicy(ctx context.Context, domain string, now time.Time) (transportsecurity.MTASTSPolicy, error) {
	var policy transportsecurity.MTASTSPolicy
	err := r.pool.QueryRow(ctx, `
		SELECT policy_domain, policy_id, mode, mx_patterns, fetched_at, expires_at
		FROM mta_sts_policies
		WHERE policy_domain = $1 AND expires_at > $2
	`, domain, now).Scan(&policy.Domain, &policy.ID, &policy.Mode, &policy.MX, &policy.FetchedAt, &policy.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return transportsecurity.MTASTSPolicy{}, transportsecurity.ErrPolicyNotFound
	}
	if err != nil {
		return transportsecurity.MTASTSPolicy{}, fmt.Errorf("load MTA-STS policy cache: %w", err)
	}
	return policy, nil
}

func (r *TransportSecurityRepository) PutMTASTSPolicy(ctx context.Context, policy transportsecurity.MTASTSPolicy) error {
	_, err := r.pool.Exec(ctx, `
		INSERT INTO mta_sts_policies (policy_domain, policy_id, mode, mx_patterns, fetched_at, expires_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, now())
		ON CONFLICT (policy_domain) DO UPDATE SET
			policy_id = EXCLUDED.policy_id,
			mode = EXCLUDED.mode,
			mx_patterns = EXCLUDED.mx_patterns,
			fetched_at = EXCLUDED.fetched_at,
			expires_at = EXCLUDED.expires_at,
			updated_at = now()
	`, policy.Domain, policy.ID, policy.Mode, policy.MX, policy.FetchedAt, policy.ExpiresAt)
	if err != nil {
		return fmt.Errorf("store MTA-STS policy cache: %w", err)
	}
	return nil
}
