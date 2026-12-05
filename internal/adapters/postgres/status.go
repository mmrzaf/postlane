package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	appdelivery "postlane/internal/application/delivery"
	domaindelivery "postlane/internal/domain/delivery"
)

var _ appdelivery.StatusRepository = (*DeliveryRepository)(nil)

func (r *DeliveryRepository) MessageStatus(ctx context.Context, accountID, traceID string) (appdelivery.MessageStatus, error) {
	return r.messageStatus(ctx, "trace_id", accountID, traceID)
}

func (r *DeliveryRepository) MessageStatusByMessageID(ctx context.Context, accountID, internetMessageID string) (appdelivery.MessageStatus, error) {
	return r.messageStatus(ctx, "internet_message_id", accountID, internetMessageID)
}

// messageStatus reads one outbound message the account itself submitted. column
// is a fixed identifier chosen by the two callers above, never user input.
func (r *DeliveryRepository) messageStatus(ctx context.Context, column, accountID, key string) (appdelivery.MessageStatus, error) {
	var status appdelivery.MessageStatus
	err := r.pool.QueryRow(ctx, `
		SELECT id::text, trace_id, COALESCE(sent_at, received_at)
		FROM messages
		WHERE `+column+` = $1 AND direction = 'outbound' AND submitted_by_account_id = $2::uuid
	`, key, accountID).Scan(&status.MessageID, &status.TraceID, &status.SubmittedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return appdelivery.MessageStatus{}, appdelivery.ErrMessageNotFound
	}
	if err != nil {
		return appdelivery.MessageStatus{}, fmt.Errorf("find message status: %w", err)
	}
	rows, err := r.pool.Query(ctx, `
		SELECT e.address, j.status, COALESCE(j.attempt_count, 0), COALESCE(j.last_smtp_code, 0),
		       COALESCE(j.last_error, ''), j.next_attempt_at, j.updated_at,
		       EXISTS (
		           SELECT 1 FROM mailbox_messages mm
		           WHERE mm.message_id = e.message_id AND lower(mm.envelope_recipient) = lower(e.address)
		       )
		FROM message_recipients e
		LEFT JOIN delivery_jobs j ON j.message_id = e.message_id AND lower(j.recipient) = lower(e.address)
		WHERE e.message_id = $1::uuid AND e.recipient_type = 'envelope'
		ORDER BY e.created_at, e.id
	`, status.MessageID)
	if err != nil {
		return appdelivery.MessageStatus{}, fmt.Errorf("query recipient status: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var recipient appdelivery.RecipientStatus
		var jobStatus *string
		var next, updated *time.Time
		var local bool
		if err := rows.Scan(&recipient.Address, &jobStatus, &recipient.Attempts, &recipient.LastSMTPCode, &recipient.LastResponse, &next, &updated, &local); err != nil {
			return appdelivery.MessageStatus{}, fmt.Errorf("scan recipient status: %w", err)
		}
		switch {
		case jobStatus == nil && local:
			// Local delivery is a durable fact: a mailbox copy exists for this recipient.
			recipient.State = appdelivery.StateDeliveredLocally
			recipient.UpdatedAt = status.SubmittedAt
		case jobStatus == nil:
			// No job and no mailbox copy: retention removed the delivery history.
			recipient.State = appdelivery.StateUnknown
		default:
			recipient.State = appdelivery.StateFromJobStatus(domaindelivery.JobStatus(*jobStatus))
			if updated != nil {
				recipient.UpdatedAt = *updated
			}
			if recipient.State == appdelivery.StateQueued || recipient.State == appdelivery.StateDeferred {
				recipient.NextAttemptAt = next
			}
		}
		status.Recipients = append(status.Recipients, recipient)
	}
	if err := rows.Err(); err != nil {
		return appdelivery.MessageStatus{}, fmt.Errorf("iterate recipient status: %w", err)
	}
	return status, nil
}
