package postgres

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"postlane/internal/application/housekeeping"
)

type HousekeepingRepository struct{ pool *pgxpool.Pool }

var _ housekeeping.Repository = (*HousekeepingRepository)(nil)

func NewHousekeepingRepository(pool *pgxpool.Pool) *HousekeepingRepository {
	return &HousekeepingRepository{pool: pool}
}

func (r *HousekeepingRepository) PurgeTrashBefore(ctx context.Context, before time.Time, limit int) (int, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin trash retention purge: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	type candidate struct{ mailboxID, accountID, messageID string }
	rows, err := tx.Query(ctx, `
		SELECT id::text, account_id::text, message_id::text
		FROM mailbox_messages
		WHERE folder = 'trash' AND deleted_at IS NOT NULL AND deleted_at < $1
		ORDER BY deleted_at, id
		FOR UPDATE SKIP LOCKED
		LIMIT $2
	`, before, limit)
	if err != nil {
		return 0, fmt.Errorf("select expired trash: %w", err)
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.mailboxID, &c.accountID, &c.messageID); err != nil {
			rows.Close()
			return 0, fmt.Errorf("scan expired trash: %w", err)
		}
		candidates = append(candidates, c)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, fmt.Errorf("iterate expired trash: %w", err)
	}
	rows.Close()
	for _, c := range candidates {
		if _, err := tx.Exec(ctx, `DELETE FROM mailbox_messages WHERE id = $1::uuid`, c.mailboxID); err != nil {
			return 0, fmt.Errorf("delete expired trash projection: %w", err)
		}
	}
	// Lock quota counters in deterministic account/message order. A physical
	// message may have multiple Trash projections for the same account; release
	// that account/message charge only once after deleting the selected rows.
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].accountID == candidates[j].accountID {
			return candidates[i].messageID < candidates[j].messageID
		}
		return candidates[i].accountID < candidates[j].accountID
	})
	var previousAccount, previousMessage string
	for _, c := range candidates {
		if c.accountID == previousAccount && c.messageID == previousMessage {
			continue
		}
		if err := releaseMailboxReferenceTx(ctx, tx, c.accountID, c.messageID); err != nil {
			return 0, err
		}
		previousAccount, previousMessage = c.accountID, c.messageID
	}
	messageIDs := make([]string, 0, len(candidates))
	for _, c := range candidates {
		messageIDs = append(messageIDs, c.messageID)
	}
	for _, messageID := range uniqueSortedStrings(messageIDs) {
		if err := deleteOrphanMessageTx(ctx, tx, messageID); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("commit trash retention purge: %w", err)
	}
	return len(candidates), nil
}

func (r *HousekeepingRepository) PurgeTerminalDeliveryJobsBefore(ctx context.Context, before time.Time, limit int) (int, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin delivery history purge: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	type candidate struct{ jobID, messageID string }
	rows, err := tx.Query(ctx, `
		SELECT id::text, message_id::text
		FROM delivery_jobs
		WHERE status IN ('delivered', 'failed', 'expired')
		  AND COALESCE(delivered_at, failed_at, updated_at) < $1
		ORDER BY COALESCE(delivered_at, failed_at, updated_at), id
		FOR UPDATE SKIP LOCKED
		LIMIT $2
	`, before, limit)
	if err != nil {
		return 0, fmt.Errorf("select old delivery jobs: %w", err)
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.jobID, &c.messageID); err != nil {
			rows.Close()
			return 0, fmt.Errorf("scan old delivery job: %w", err)
		}
		candidates = append(candidates, c)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, fmt.Errorf("iterate old delivery jobs: %w", err)
	}
	rows.Close()
	for _, c := range candidates {
		if _, err := tx.Exec(ctx, `DELETE FROM delivery_jobs WHERE id = $1::uuid`, c.jobID); err != nil {
			return 0, fmt.Errorf("delete old delivery job: %w", err)
		}
	}
	messageIDs := make([]string, 0, len(candidates))
	for _, c := range candidates {
		messageIDs = append(messageIDs, c.messageID)
	}
	for _, messageID := range uniqueSortedStrings(messageIDs) {
		if err := deleteOrphanMessageTx(ctx, tx, messageID); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("commit delivery history purge: %w", err)
	}
	return len(candidates), nil
}

func (r *HousekeepingRepository) PurgeExpiredSessions(ctx context.Context, now time.Time, limit int) (int, error) {
	tag, err := r.pool.Exec(ctx, `
		DELETE FROM web_sessions
		WHERE id IN (
			SELECT id FROM web_sessions
			WHERE expires_at <= $1 OR (revoked_at IS NOT NULL AND revoked_at < $1 - interval '7 days')
			ORDER BY COALESCE(revoked_at, expires_at), id
			LIMIT $2
		)
	`, now, limit)
	if err != nil {
		return 0, fmt.Errorf("purge expired sessions: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

func (r *HousekeepingRepository) PurgeExpiredMTASTSPolicies(ctx context.Context, now time.Time, limit int) (int, error) {
	tag, err := r.pool.Exec(ctx, `
		DELETE FROM mta_sts_policies
		WHERE policy_domain IN (
			SELECT policy_domain
			FROM mta_sts_policies
			WHERE expires_at <= $1
			ORDER BY expires_at, policy_domain
			LIMIT $2
		)
	`, now, limit)
	if err != nil {
		return 0, fmt.Errorf("purge expired MTA-STS policies: %w", err)
	}
	return int(tag.RowsAffected()), nil
}
