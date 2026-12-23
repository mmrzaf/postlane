package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"postlane/internal/application/operations"
)

type OperationsRepository struct{ pool *pgxpool.Pool }

var _ operations.Repository = (*OperationsRepository)(nil)

func NewOperationsRepository(pool *pgxpool.Pool) *OperationsRepository {
	return &OperationsRepository{pool: pool}
}

func (r *OperationsRepository) Ping(ctx context.Context) error {
	if err := r.pool.Ping(ctx); err != nil {
		return fmt.Errorf("ping PostgreSQL: %w", err)
	}
	return nil
}

func (r *OperationsRepository) Summary(ctx context.Context, now time.Time) (operations.Summary, error) {
	var s operations.Summary
	err := r.pool.QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM accounts),
			(SELECT count(*) FROM accounts WHERE status='active'),
			(SELECT count(*) FROM accounts WHERE status='disabled'),
			(SELECT count(*) FROM addresses),
			(SELECT count(*) FROM addresses WHERE enabled),
			(SELECT count(*) FROM web_sessions WHERE revoked_at IS NULL AND expires_at > $1),
			(SELECT count(*) FROM messages),
			(SELECT count(*) FROM messages WHERE direction='inbound'),
			(SELECT count(*) FROM messages WHERE direction='outbound'),
			(SELECT count(*) FROM messages WHERE direction='system'),
			(SELECT count(*) FROM mailbox_messages WHERE folder='spam'),
			(SELECT count(*) FROM attachments),
			(SELECT count(*) FROM delivery_jobs WHERE status='pending'),
			(SELECT count(*) FROM delivery_jobs WHERE status='processing'),
			(SELECT count(*) FROM delivery_jobs WHERE status='deferred'),
			(SELECT count(*) FROM delivery_jobs WHERE status='delivered'),
			(SELECT count(*) FROM delivery_jobs WHERE status='failed'),
			(SELECT count(*) FROM delivery_jobs WHERE status='expired'),
			COALESCE((SELECT extract(epoch FROM $1 - min(next_attempt_at)) FROM delivery_jobs WHERE status IN ('pending','deferred') AND next_attempt_at <= $1 AND priority = 0), 0),
			COALESCE((SELECT extract(epoch FROM $1 - min(next_attempt_at)) FROM delivery_jobs WHERE status IN ('pending','deferred') AND next_attempt_at <= $1 AND priority = 1), 0),
			pg_database_size(current_database()),
			COALESCE((SELECT logical_bytes FROM mail_storage_usage WHERE singleton = TRUE), 0),
			COALESCE((SELECT sum(size_bytes) FROM messages), 0),
			COALESCE((SELECT sum(size_bytes) FROM attachments), 0),
			(SELECT count(*) FROM message_security WHERE created_at >= $1 - interval '24 hours'),
			(SELECT count(*) FROM message_security WHERE created_at >= $1 - interval '24 hours' AND verdict='spam'),
			(SELECT count(*) FROM message_security WHERE created_at >= $1 - interval '24 hours' AND spf_result='fail'),
			(SELECT count(*) FROM message_security WHERE created_at >= $1 - interval '24 hours' AND dkim_result='fail'),
			(SELECT count(*) FROM message_security WHERE created_at >= $1 - interval '24 hours' AND dmarc_result='fail'),
			(SELECT count(*) FROM message_security WHERE created_at >= $1 - interval '24 hours' AND dmarc_result='pass'),
			(SELECT count(*) FROM message_security WHERE created_at >= $1 - interval '24 hours' AND (spf_result='temperror' OR dkim_result='temperror' OR dmarc_result='temperror'))
	`, now).Scan(
		&s.AccountsTotal, &s.AccountsActive, &s.AccountsDisabled,
		&s.AddressesTotal, &s.AddressesEnabled, &s.SessionsActive,
		&s.MessagesTotal, &s.MessagesInbound, &s.MessagesOutbound, &s.MessagesSystem,
		&s.SpamMessages, &s.AttachmentsTotal,
		&s.QueuePending, &s.QueueProcessing, &s.QueueDeferred, &s.QueueDelivered, &s.QueueFailed, &s.QueueExpired,
		&s.OldestDueTransactionalSeconds, &s.OldestDueStandardSeconds,
		&s.DatabaseBytes, &s.LogicalMailStorageBytes, &s.RawMessageBytes, &s.AttachmentBytes,
		&s.SecurityLast24h.Evaluated, &s.SecurityLast24h.Spam, &s.SecurityLast24h.SPFFail,
		&s.SecurityLast24h.DKIMFail, &s.SecurityLast24h.DMARCFail, &s.SecurityLast24h.DMARCPass,
		&s.SecurityLast24h.AuthErrors,
	)
	if err != nil {
		return operations.Summary{}, fmt.Errorf("query operations summary: %w", err)
	}
	return s, nil
}

func (r *OperationsRepository) ListQueue(ctx context.Context, filter operations.QueueFilter) ([]operations.QueueJob, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT
			j.id::text, j.message_id::text, m.trace_id, m.envelope_sender, j.recipient,
			m.subject, j.status, j.attempt_count, j.retry_generation, j.next_attempt_at,
			COALESCE(j.last_smtp_code, 0), j.last_error, j.created_at, j.updated_at,
			j.delivered_at, j.failed_at
		FROM delivery_jobs j
		JOIN messages m ON m.id = j.message_id
		WHERE ($1 = '' OR j.status = $1)
		ORDER BY
			CASE WHEN j.status IN ('pending','deferred','processing') THEN 0 ELSE 1 END,
			j.updated_at DESC, j.id
		LIMIT $2
	`, filter.Status, filter.Limit)
	if err != nil {
		return nil, fmt.Errorf("query delivery queue: %w", err)
	}
	defer rows.Close()
	var out []operations.QueueJob
	for rows.Next() {
		var job operations.QueueJob
		if err := rows.Scan(
			&job.ID, &job.MessageID, &job.TraceID, &job.Sender, &job.Recipient,
			&job.Subject, &job.Status, &job.AttemptCount, &job.RetryGeneration, &job.NextAttemptAt,
			&job.LastSMTPCode, &job.LastError, &job.CreatedAt, &job.UpdatedAt,
			&job.DeliveredAt, &job.FailedAt,
		); err != nil {
			return nil, fmt.Errorf("scan delivery queue: %w", err)
		}
		out = append(out, job)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate delivery queue: %w", err)
	}
	return out, nil
}

func (r *OperationsRepository) QueueJob(ctx context.Context, id string) (operations.JobDetail, error) {
	var detail operations.JobDetail
	err := r.pool.QueryRow(ctx, `
		SELECT
			j.id::text, j.message_id::text, m.trace_id, m.envelope_sender, j.recipient,
			m.subject, j.status, j.attempt_count, j.retry_generation, j.next_attempt_at,
			COALESCE(j.last_smtp_code, 0), j.last_error, j.created_at, j.updated_at,
			j.delivered_at, j.failed_at
		FROM delivery_jobs j
		JOIN messages m ON m.id = j.message_id
		WHERE j.id = $1::uuid
	`, id).Scan(
		&detail.Job.ID, &detail.Job.MessageID, &detail.Job.TraceID, &detail.Job.Sender, &detail.Job.Recipient,
		&detail.Job.Subject, &detail.Job.Status, &detail.Job.AttemptCount, &detail.Job.RetryGeneration, &detail.Job.NextAttemptAt,
		&detail.Job.LastSMTPCode, &detail.Job.LastError, &detail.Job.CreatedAt, &detail.Job.UpdatedAt,
		&detail.Job.DeliveredAt, &detail.Job.FailedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return operations.JobDetail{}, operations.ErrJobNotFound
	}
	if err != nil {
		return operations.JobDetail{}, fmt.Errorf("query delivery job: %w", err)
	}

	rows, err := r.pool.Query(ctx, `
		SELECT retry_generation, attempt_number, outcome, remote_host,
		       COALESCE(smtp_code, 0), response, error_text, finished_at
		FROM delivery_attempts
		WHERE job_id = $1::uuid
		ORDER BY retry_generation DESC, attempt_number DESC
		LIMIT 100
	`, id)
	if err != nil {
		return operations.JobDetail{}, fmt.Errorf("query delivery attempts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var attempt operations.DeliveryAttempt
		if err := rows.Scan(&attempt.Generation, &attempt.AttemptNumber, &attempt.Outcome, &attempt.RemoteHost, &attempt.SMTPCode, &attempt.Response, &attempt.ErrorText, &attempt.FinishedAt); err != nil {
			return operations.JobDetail{}, fmt.Errorf("scan delivery attempt: %w", err)
		}
		detail.Attempts = append(detail.Attempts, attempt)
	}
	if err := rows.Err(); err != nil {
		return operations.JobDetail{}, fmt.Errorf("iterate delivery attempts: %w", err)
	}
	return detail, nil
}

func (r *OperationsRepository) RetryQueueJob(ctx context.Context, id string, now time.Time) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin manual delivery retry: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var status string
	var expired bool
	if err := tx.QueryRow(ctx, `
		SELECT status, COALESCE(expires_at <= $2, FALSE) FROM delivery_jobs WHERE id=$1::uuid FOR UPDATE
	`, id, now).Scan(&status, &expired); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return operations.ErrJobNotFound
		}
		return fmt.Errorf("lock delivery job for retry: %w", err)
	}
	if status == "processing" {
		return operations.ErrJobBusy
	}
	if status != "failed" && status != "deferred" {
		return operations.ErrJobNotRetryable
	}
	if expired {
		return operations.ErrJobExpired
	}
	if _, err := tx.Exec(ctx, `
		UPDATE delivery_jobs
		SET status='pending', attempt_count=0, retry_generation=retry_generation+1,
		    next_attempt_at=$2, locked_by=NULL, lease_expires_at=NULL,
		    last_smtp_code=NULL, last_error='', delivered_at=NULL, failed_at=NULL, updated_at=$2
		WHERE id=$1::uuid
	`, id, now); err != nil {
		return fmt.Errorf("reset delivery job for retry: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit manual delivery retry: %w", err)
	}
	return nil
}
