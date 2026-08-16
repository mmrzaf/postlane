package postgres

import (
	"context"
	"fmt"
	"sort"

	"github.com/jackc/pgx/v5"

	appstorage "postlane/internal/application/storage"
)

func reserveMessageStorageTx(ctx context.Context, tx pgx.Tx, accountIDs []string, messageBytes int64, limits appstorage.Limits) error {
	if messageBytes < 0 {
		return fmt.Errorf("invalid negative message storage size")
	}
	accountIDs = uniqueSortedStrings(accountIDs)

	// Keep one lock order for every path that changes accounting: mailbox rows
	// first (sorted), global row last. Permanent deletion releases mailbox usage
	// before global usage, so reversing this order here would allow a delivery
	// and deletion for the same account to deadlock each other.
	for _, accountID := range accountIDs {
		if _, err := tx.Exec(ctx, `
			INSERT INTO mailbox_usage (account_id, logical_bytes)
			VALUES ($1::uuid, 0)
			ON CONFLICT (account_id) DO NOTHING
		`, accountID); err != nil {
			return fmt.Errorf("ensure mailbox storage counter: %w", err)
		}
		var current int64
		if err := tx.QueryRow(ctx, `
			SELECT logical_bytes
			FROM mailbox_usage
			WHERE account_id = $1::uuid
			FOR UPDATE
		`, accountID).Scan(&current); err != nil {
			return fmt.Errorf("lock mailbox storage counter: %w", err)
		}
		if limits.MailboxQuotaBytes > 0 && messageBytes > limits.MailboxQuotaBytes-current {
			return appstorage.ErrMailboxQuotaExceeded
		}
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO mail_storage_usage (singleton, logical_bytes)
		VALUES (TRUE, 0)
		ON CONFLICT (singleton) DO NOTHING
	`); err != nil {
		return fmt.Errorf("ensure system storage counter: %w", err)
	}
	var systemBytes int64
	if err := tx.QueryRow(ctx, `
		SELECT logical_bytes
		FROM mail_storage_usage
		WHERE singleton = TRUE
		FOR UPDATE
	`).Scan(&systemBytes); err != nil {
		return fmt.Errorf("lock system storage counter: %w", err)
	}
	if limits.SystemMaxBytes > 0 && messageBytes > limits.SystemMaxBytes-systemBytes {
		return appstorage.ErrSystemStorageExceeded
	}

	for _, accountID := range accountIDs {
		if _, err := tx.Exec(ctx, `
			UPDATE mailbox_usage
			SET logical_bytes = logical_bytes + $2, updated_at = now()
			WHERE account_id = $1::uuid
		`, accountID, messageBytes); err != nil {
			return fmt.Errorf("reserve mailbox storage: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `
		UPDATE mail_storage_usage
		SET logical_bytes = logical_bytes + $1, updated_at = now()
		WHERE singleton = TRUE
	`, messageBytes); err != nil {
		return fmt.Errorf("reserve system mail storage: %w", err)
	}
	return nil
}

// releaseMailboxReferenceTx updates the account counter after mailbox rows for
// accountID/messageID have been removed. A message is charged at most once per
// account even when it appears in multiple folders (for example a self-send).
func releaseMailboxReferenceTx(ctx context.Context, tx pgx.Tx, accountID, messageID string) error {
	// Serialize final-reference decisions per account before checking the
	// mailbox rows. A self-send can put one message in multiple folders for the
	// same account; two concurrent permanent deletes must not both observe the
	// other still-uncommitted row and leave the account quota charged forever.
	if _, err := tx.Exec(ctx, `
		INSERT INTO mailbox_usage (account_id, logical_bytes)
		VALUES ($1::uuid, 0)
		ON CONFLICT (account_id) DO NOTHING
	`, accountID); err != nil {
		return fmt.Errorf("ensure mailbox storage counter: %w", err)
	}
	var current int64
	if err := tx.QueryRow(ctx, `
		SELECT logical_bytes
		FROM mailbox_usage
		WHERE account_id = $1::uuid
		FOR UPDATE
	`, accountID).Scan(&current); err != nil {
		return fmt.Errorf("lock mailbox storage counter: %w", err)
	}

	var stillReferenced bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM mailbox_messages
			WHERE account_id = $1::uuid AND message_id = $2::uuid
		)
	`, accountID, messageID).Scan(&stillReferenced); err != nil {
		return fmt.Errorf("check remaining mailbox references: %w", err)
	}
	if stillReferenced {
		return nil
	}
	var messageBytes int64
	if err := tx.QueryRow(ctx, `SELECT storage_bytes FROM messages WHERE id = $1::uuid`, messageID).Scan(&messageBytes); err != nil {
		if err == pgx.ErrNoRows {
			return nil
		}
		return fmt.Errorf("load message storage size: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE mailbox_usage
		SET logical_bytes = GREATEST(0, logical_bytes - $2), updated_at = now()
		WHERE account_id = $1::uuid
	`, accountID, messageBytes); err != nil {
		return fmt.Errorf("release mailbox storage: %w", err)
	}
	return nil
}

// deleteOrphanMessageTx removes the underlying message only when no mailbox or
// delivery-queue row still needs it. This preserves queued/retryable outbound
// mail while allowing permanently deleted local mail to actually free storage.
func deleteOrphanMessageTx(ctx context.Context, tx pgx.Tx, messageID string) error {
	// Serialize the final-orphan decision per message. Without this lock, two
	// accounts deleting their last references concurrently can each observe the
	// other's still-uncommitted mailbox row and both leave the message orphaned.
	var messageBytes int64
	if err := tx.QueryRow(ctx, `
		SELECT storage_bytes
		FROM messages
		WHERE id = $1::uuid
		FOR UPDATE
	`, messageID).Scan(&messageBytes); err != nil {
		if err == pgx.ErrNoRows {
			return nil
		}
		return fmt.Errorf("lock message for orphan cleanup: %w", err)
	}

	tag, err := tx.Exec(ctx, `
		DELETE FROM messages m
		WHERE m.id = $1::uuid
		  AND NOT EXISTS (SELECT 1 FROM mailbox_messages mm WHERE mm.message_id = m.id)
		  AND NOT EXISTS (SELECT 1 FROM delivery_jobs dj WHERE dj.message_id = m.id)
	`, messageID)
	if err != nil {
		return fmt.Errorf("delete orphaned message: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `
		UPDATE mail_storage_usage
		SET logical_bytes = GREATEST(0, logical_bytes - $1), updated_at = now()
		WHERE singleton = TRUE
	`, messageBytes); err != nil {
		return fmt.Errorf("release system mail storage: %w", err)
	}
	return nil
}

func uniqueSortedStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
