package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	appdelivery "postlane/internal/application/delivery"
	appstorage "postlane/internal/application/storage"
	domaindelivery "postlane/internal/domain/delivery"
	"postlane/internal/domain/textutil"
)

var _ appdelivery.Repository = (*DeliveryRepository)(nil)

type DeliveryRepository struct {
	pool   *pgxpool.Pool
	limits appstorage.Limits
}

func NewDeliveryRepository(pool *pgxpool.Pool, limits appstorage.Limits) *DeliveryRepository {
	return &DeliveryRepository{pool: pool, limits: limits}
}

func (r *DeliveryRepository) RecoverExpired(ctx context.Context, now time.Time) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE delivery_jobs
		SET status = 'deferred',
		    next_attempt_at = $1,
		    locked_by = NULL,
		    lease_expires_at = NULL,
		    last_error = CASE WHEN last_error = '' THEN 'delivery worker lease expired' ELSE last_error END,
		    updated_at = $1
		WHERE status = 'processing' AND lease_expires_at <= $1
	`, now)
	if err != nil {
		return fmt.Errorf("recover expired jobs: %w", err)
	}
	return nil
}

func (r *DeliveryRepository) ClaimDue(ctx context.Context, workerID string, now time.Time, limit int, lease time.Duration) ([]domaindelivery.Job, error) {
	rows, err := r.pool.Query(ctx, `
		WITH candidates AS (
			SELECT id
			FROM delivery_jobs
			WHERE status IN ('pending', 'deferred')
			  AND next_attempt_at <= $2
			ORDER BY priority, next_attempt_at, created_at, id
			FOR UPDATE SKIP LOCKED
			LIMIT $3
		)
		UPDATE delivery_jobs j
		SET status = 'processing',
		    attempt_count = j.attempt_count + 1,
		    locked_by = $1,
		    lease_expires_at = $2 + $4::interval,
		    updated_at = $2
		FROM candidates c
		WHERE j.id = c.id
		RETURNING j.id::text, j.message_id::text, j.recipient, j.attempt_count, j.retry_generation,
			CASE WHEN j.retry_generation = 0 THEN j.created_at ELSE COALESCE((
				SELECT min(a.finished_at) FROM delivery_attempts a
				WHERE a.job_id = j.id AND a.retry_generation = j.retry_generation
			), $2) END,
			j.expires_at
	`, workerID, now, limit, postgresInterval(lease))
	if err != nil {
		return nil, fmt.Errorf("claim delivery jobs: %w", err)
	}
	defer rows.Close()
	var jobs []domaindelivery.Job
	for rows.Next() {
		var job domaindelivery.Job
		var expiresAt *time.Time
		if err := rows.Scan(&job.ID, &job.MessageID, &job.Recipient, &job.Attempt, &job.RetryGeneration, &job.QueuedSince, &expiresAt); err != nil {
			return nil, fmt.Errorf("scan delivery job: %w", err)
		}
		if expiresAt != nil {
			job.ExpiresAt = *expiresAt
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate claimed jobs: %w", err)
	}
	return jobs, nil
}

func (r *DeliveryRepository) RenewLease(ctx context.Context, job domaindelivery.Job, workerID string, now, leaseUntil time.Time) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE delivery_jobs
		SET lease_expires_at = $4, updated_at = $3
		WHERE id = $1::uuid
		  AND attempt_count = $2
		  AND status = 'processing'
		  AND locked_by = $5
	`, job.ID, job.Attempt, now, leaseUntil, workerID)
	if err != nil {
		return fmt.Errorf("renew delivery lease: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return appdelivery.ErrJobNotFound
	}
	return nil
}

func (r *DeliveryRepository) LoadMessage(ctx context.Context, messageID string) (domaindelivery.Message, error) {
	var message domaindelivery.Message
	err := r.pool.QueryRow(ctx, `
		SELECT
			m.id::text, m.trace_id, COALESCE(m.internet_message_id, ''),
			COALESCE(m.submitted_by_account_id::text, ''), m.envelope_sender,
			m.raw_message, m.subject, m.from_header, m.created_at,
			COALESCE(a.kind = 'application', FALSE)
		FROM messages m
		LEFT JOIN accounts a ON a.id = m.submitted_by_account_id
		WHERE m.id = $1::uuid AND m.direction = 'outbound'
	`, messageID).Scan(
		&message.ID, &message.TraceID, &message.InternetMessageID, &message.SubmitterAccountID,
		&message.EnvelopeSender, &message.Raw, &message.Subject, &message.FromHeader, &message.CreatedAt,
		&message.SuppressBounce,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return domaindelivery.Message{}, appdelivery.ErrJobNotFound
	}
	if err != nil {
		return domaindelivery.Message{}, fmt.Errorf("load outbound message: %w", err)
	}
	return message, nil
}

func (r *DeliveryRepository) FinishDelivered(ctx context.Context, job domaindelivery.Job, result domaindelivery.Result, finishedAt time.Time) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin finish delivery: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := updateJobTx(ctx, tx, job, "delivered", result, nil, finishedAt); err != nil {
		return err
	}
	if err := insertAttemptTx(ctx, tx, job, result, finishedAt); err != nil {
		return err
	}
	return commitDeliveryTx(ctx, tx)
}

func (r *DeliveryRepository) FinishDeferred(ctx context.Context, job domaindelivery.Job, result domaindelivery.Result, nextAttempt, finishedAt time.Time) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin defer delivery: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := updateJobTx(ctx, tx, job, "deferred", result, &nextAttempt, finishedAt); err != nil {
		return err
	}
	if err := insertAttemptTx(ctx, tx, job, result, finishedAt); err != nil {
		return err
	}
	return commitDeliveryTx(ctx, tx)
}

func (r *DeliveryRepository) ExpireDue(ctx context.Context, now time.Time) (int, error) {
	tag, err := r.pool.Exec(ctx, `
		UPDATE delivery_jobs
		SET status = 'expired',
		    failed_at = $1,
		    last_error = CASE WHEN last_error = '' THEN 'message expired before it could be delivered' ELSE last_error || '; message expired before it could be delivered' END,
		    updated_at = $1
		WHERE status IN ('pending', 'deferred') AND expires_at IS NOT NULL AND expires_at <= $1
	`, now)
	if err != nil {
		return 0, fmt.Errorf("expire delivery jobs: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

func (r *DeliveryRepository) FinishExpired(ctx context.Context, job domaindelivery.Job, result domaindelivery.Result, finishedAt time.Time) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin expire delivery: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := updateJobTx(ctx, tx, job, "expired", result, nil, finishedAt); err != nil {
		return err
	}
	if err := insertAttemptTx(ctx, tx, job, result, finishedAt); err != nil {
		return err
	}
	return commitDeliveryTx(ctx, tx)
}

func (r *DeliveryRepository) FinishFailed(ctx context.Context, job domaindelivery.Job, result domaindelivery.Result, finishedAt time.Time) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin fail delivery: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := updateJobTx(ctx, tx, job, "failed", result, nil, finishedAt); err != nil {
		return err
	}
	if err := insertAttemptTx(ctx, tx, job, result, finishedAt); err != nil {
		return err
	}
	return commitDeliveryTx(ctx, tx)
}

func (r *DeliveryRepository) FinishFailedWithBounce(ctx context.Context, job domaindelivery.Job, result domaindelivery.Result, bounce appdelivery.LocalBounce, finishedAt time.Time) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin fail delivery: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := updateJobTx(ctx, tx, job, "failed", result, nil, finishedAt); err != nil {
		return err
	}
	if err := insertAttemptTx(ctx, tx, job, result, finishedAt); err != nil {
		return err
	}

	if strings.TrimSpace(bounce.AccountID) == "" || strings.TrimSpace(bounce.EnvelopeRecipient) == "" {
		return errors.New("local bounce account and recipient are required")
	}
	storageBytes := appstorage.EstimateMessageBytes(len(bounce.RawMessage), 0, len(bounce.TextBody), 0, nil)
	var bounceMessageID string
	err = tx.QueryRow(ctx, `
		INSERT INTO messages (
			trace_id, direction, internet_message_id, envelope_sender, from_header,
			subject, text_body, html_body, raw_message, size_bytes, storage_bytes, received_at
		)
		VALUES ($1, 'system', NULL, '', $2, $3, $4, '', $5, $6, $7, $8)
		RETURNING id::text
	`, bounce.TraceID, bounce.FromHeader, bounce.Subject, bounce.TextBody, bounce.RawMessage, int64(len(bounce.RawMessage)), storageBytes, bounce.CreatedAt).Scan(&bounceMessageID)
	if err != nil {
		return fmt.Errorf("insert local bounce message: %w", err)
	}
	if err := insertRecipientTx(ctx, tx, bounceMessageID, "envelope", bounce.EnvelopeRecipient); err != nil {
		return err
	}
	if err := insertRecipientTx(ctx, tx, bounceMessageID, "to", bounce.EnvelopeRecipient); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO mailbox_messages (account_id, message_id, folder, envelope_recipient, is_read)
		VALUES ($1::uuid, $2::uuid, 'inbox', $3, FALSE)
	`, bounce.AccountID, bounceMessageID, bounce.EnvelopeRecipient); err != nil {
		return fmt.Errorf("deliver local bounce to mailbox: %w", err)
	}
	limits := r.limits
	limits.MailboxQuotaBytes = r.limits.SystemMailboxQuotaBytes()
	if err := reserveMessageStorageTx(ctx, tx, []string{bounce.AccountID}, storageBytes, limits); err != nil {
		return err
	}
	return commitDeliveryTx(ctx, tx)
}

func updateJobTx(ctx context.Context, tx pgx.Tx, job domaindelivery.Job, status string, result domaindelivery.Result, nextAttempt *time.Time, finishedAt time.Time) error {
	var next any
	if nextAttempt != nil {
		next = *nextAttempt
	}
	var smtpCode any
	if result.SMTPCode != 0 {
		smtpCode = result.SMTPCode
	}
	errorText := ""
	if result.Err != nil {
		errorText = result.Err.Error()
	}
	lastError := errorText
	if status != "delivered" && strings.TrimSpace(result.Response) != "" {
		lastError = result.Response
	}
	tag, err := tx.Exec(ctx, `
		UPDATE delivery_jobs
		SET status = $3,
		    next_attempt_at = COALESCE($4::timestamptz, next_attempt_at),
		    locked_by = NULL,
		    lease_expires_at = NULL,
		    last_smtp_code = $5,
		    last_error = $6,
		    delivered_at = CASE WHEN $3 = 'delivered' THEN $7 ELSE delivered_at END,
		    failed_at = CASE WHEN $3 IN ('failed', 'expired') THEN $7 ELSE failed_at END,
		    updated_at = $7
		WHERE id = $1::uuid AND status = 'processing' AND attempt_count = $2
	`, job.ID, job.Attempt, status, next, smtpCode, textutil.StorableText(lastError, 4000), finishedAt)
	if err != nil {
		return fmt.Errorf("update delivery job: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return appdelivery.ErrJobNotFound
	}
	return nil
}

func insertAttemptTx(ctx context.Context, tx pgx.Tx, job domaindelivery.Job, result domaindelivery.Result, finishedAt time.Time) error {
	var smtpCode any
	if result.SMTPCode != 0 {
		smtpCode = result.SMTPCode
	}
	errorText := ""
	if result.Err != nil {
		errorText = result.Err.Error()
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO delivery_attempts (
			job_id, retry_generation, attempt_number, outcome, remote_host, smtp_code, response, error_text, finished_at
		)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9)
	`, job.ID, job.RetryGeneration, job.Attempt, string(result.Outcome), textutil.StorableText(result.RemoteHost, 998), smtpCode, textutil.StorableText(result.Response, 4000), textutil.StorableText(errorText, 4000), finishedAt); err != nil {
		return fmt.Errorf("insert delivery attempt: %w", err)
	}
	return nil
}

func commitDeliveryTx(ctx context.Context, tx pgx.Tx) error {
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit delivery state: %w", err)
	}
	return nil
}

func postgresInterval(value time.Duration) string {
	return fmt.Sprintf("%f seconds", value.Seconds())
}
