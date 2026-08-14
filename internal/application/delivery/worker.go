package delivery

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	domaindelivery "postlane/internal/domain/delivery"
)

type WorkerConfig struct {
	Domain       string
	Concurrency  int
	BatchSize    int
	PollInterval time.Duration
	Lease        time.Duration
	MaxAttempts  int
	MaxAge       time.Duration
}

type Worker struct {
	cfg       WorkerConfig
	repo      Repository
	transport Transport
	bounces   BounceBuilder
	logger    *slog.Logger
	workerID  string
	now       func() time.Time
}

func NewWorker(cfg WorkerConfig, repo Repository, transport Transport, bounces BounceBuilder, logger *slog.Logger) (*Worker, error) {
	if repo == nil || transport == nil || bounces == nil || logger == nil {
		return nil, errors.New("delivery worker dependencies are required")
	}
	cfg.Domain = strings.ToLower(strings.TrimSpace(cfg.Domain))
	if cfg.Domain == "" {
		return nil, errors.New("delivery domain is required")
	}
	if cfg.Concurrency <= 0 || cfg.Concurrency > 256 {
		return nil, errors.New("delivery concurrency must be between 1 and 256")
	}
	if cfg.BatchSize <= 0 || cfg.BatchSize > 1000 {
		return nil, errors.New("delivery batch size must be between 1 and 1000")
	}
	if cfg.PollInterval < 100*time.Millisecond || cfg.PollInterval > time.Minute {
		return nil, errors.New("delivery poll interval must be between 100ms and 1m")
	}
	if cfg.Lease < time.Minute || cfg.Lease > time.Hour {
		return nil, errors.New("delivery lease must be between 1m and 1h")
	}
	if cfg.MaxAttempts < 1 || cfg.MaxAttempts > 1000 {
		return nil, errors.New("delivery max attempts must be between 1 and 1000")
	}
	if cfg.MaxAge < 24*time.Hour || cfg.MaxAge > 14*24*time.Hour {
		return nil, errors.New("delivery max age must be between 24h and 336h")
	}
	workerID, err := randomWorkerID()
	if err != nil {
		return nil, fmt.Errorf("generate delivery worker id: %w", err)
	}
	return &Worker{
		cfg: cfg, repo: repo, transport: transport, bounces: bounces, logger: logger,
		workerID: workerID, now: func() time.Time { return time.Now().UTC() },
	}, nil
}

func (w *Worker) Run(ctx context.Context) error {
	lastRecovery := w.now()
	if err := w.repo.RecoverExpired(ctx, lastRecovery); err != nil {
		return fmt.Errorf("recover expired delivery jobs: %w", err)
	}
	recoveryEvery := w.cfg.Lease / 2
	if recoveryEvery > time.Minute {
		recoveryEvery = time.Minute
	}
	ticker := time.NewTicker(w.cfg.PollInterval)
	defer ticker.Stop()

	for {
		now := w.now()
		if now.Sub(lastRecovery) >= recoveryEvery {
			if err := w.repo.RecoverExpired(ctx, now); err != nil {
				w.logger.Error("recover expired delivery jobs", "error", err)
			} else {
				lastRecovery = now
			}
		}
		worked, err := w.runBatch(ctx)
		if err != nil {
			w.logger.Error("delivery batch failed", "error", err)
		}
		if ctx.Err() != nil {
			return nil
		}
		if worked {
			continue
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (w *Worker) runBatch(ctx context.Context) (bool, error) {
	claimLimit := w.cfg.BatchSize
	if claimLimit > w.cfg.Concurrency {
		claimLimit = w.cfg.Concurrency
	}
	jobs, err := w.repo.ClaimDue(ctx, w.workerID, w.now(), claimLimit, w.cfg.Lease)
	if err != nil {
		return false, fmt.Errorf("claim delivery jobs: %w", err)
	}
	if len(jobs) == 0 {
		return false, nil
	}

	sem := make(chan struct{}, w.cfg.Concurrency)
	var wg sync.WaitGroup
	for _, job := range jobs {
		job := job
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return true, nil
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			w.processSafely(ctx, job)
		}()
	}
	wg.Wait()
	return true, nil
}

func (w *Worker) processSafely(ctx context.Context, job domaindelivery.Job) {
	defer func() {
		if recovered := recover(); recovered != nil {
			w.logger.Error("panic while processing delivery job", "job_id", job.ID, "message_id", job.MessageID, "panic", recovered)
		}
	}()
	w.process(ctx, job)
}

func (w *Worker) process(ctx context.Context, job domaindelivery.Job) {
	// Lease ownership covers the complete claimed-job lifecycle, including the
	// database read before the network attempt. Otherwise a slow database read
	// could outlive the original lease and let another worker reclaim the job.
	deliveryCtx, cancel := context.WithCancel(ctx)
	// Always stop the heartbeat, including panic paths. The outer job boundary
	// recovers panics and intentionally leaves the job leased until expiry so
	// normal RecoverExpired logic can make it retryable again.
	defer cancel()
	leaseErr := make(chan error, 1)
	go func() {
		err := w.maintainLease(deliveryCtx, job)
		if err != nil {
			cancel()
		}
		leaseErr <- err
	}()

	message, err := w.repo.LoadMessage(deliveryCtx, job.MessageID)
	if err != nil {
		cancel()
		renewErr := <-leaseErr
		if renewErr != nil {
			err = fmt.Errorf("load outbound message (lease renewal also failed: %v): %w", renewErr, err)
		}
		w.logger.Error("load outbound message", "job_id", job.ID, "message_id", job.MessageID, "error", err)
		result := domaindelivery.Result{Outcome: domaindelivery.OutcomeTemporary, Err: err, Response: "load outbound message"}
		w.finish(ctx, job, domaindelivery.Message{ID: job.MessageID}, result)
		return
	}

	result := w.transport.Deliver(deliveryCtx, job, message)
	cancel()
	if err := <-leaseErr; err != nil {
		w.logger.Error("delivery lease renewal failed", "job_id", job.ID, "error", err)
		if result.Outcome != domaindelivery.OutcomeDelivered {
			result = domaindelivery.Result{
				Outcome:  domaindelivery.OutcomeTemporary,
				Response: "delivery lease renewal failed",
				Err:      err,
			}
		}
	}
	w.finish(ctx, job, message, result)
}

func (w *Worker) maintainLease(ctx context.Context, job domaindelivery.Job) error {
	interval := w.cfg.Lease / 3
	if interval < 10*time.Second {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			now := w.now()
			if err := w.repo.RenewLease(ctx, job, w.workerID, now, now.Add(w.cfg.Lease)); err != nil {
				return err
			}
		}
	}
}

func (w *Worker) finish(ctx context.Context, job domaindelivery.Job, message domaindelivery.Message, result domaindelivery.Result) {
	now := w.now()
	if result.Outcome == "" {
		result.Outcome = domaindelivery.OutcomeTemporary
	}
	if result.Err != nil && strings.TrimSpace(result.Response) == "" {
		result.Response = result.Err.Error()
	}

	switch result.Outcome {
	case domaindelivery.OutcomeDelivered:
		if err := w.repo.FinishDelivered(ctx, job, result, now); err != nil {
			w.logger.Error("record successful delivery", "job_id", job.ID, "error", err)
			return
		}
		w.logger.Info("message delivered", "job_id", job.ID, "message_id", job.MessageID, "recipient", job.Recipient, "remote_host", result.RemoteHost, "smtp_code", result.SMTPCode)

	case domaindelivery.OutcomePermanent:
		w.failWithBounce(ctx, job, message, result, now)

	default:
		queueExpired := !job.CreatedAt.IsZero() && now.Sub(job.CreatedAt) >= w.cfg.MaxAge
		if job.Attempt >= w.cfg.MaxAttempts || queueExpired {
			result.Outcome = domaindelivery.OutcomePermanent
			reason := "delivery retry limit reached"
			if queueExpired {
				reason = "delivery retry lifetime reached"
			}
			if strings.TrimSpace(result.Response) == "" {
				result.Response = reason
			} else {
				result.Response += "; " + reason
			}
			w.failWithBounce(ctx, job, message, result, now)
			return
		}
		next := now.Add(retryDelay(job.Attempt))
		if err := w.repo.FinishDeferred(ctx, job, result, next, now); err != nil {
			w.logger.Error("defer delivery", "job_id", job.ID, "error", err)
			return
		}
		w.logger.Warn("message delivery deferred", "job_id", job.ID, "recipient", job.Recipient, "attempt", job.Attempt, "next_attempt", next, "error", result.Response)
	}
}

func (w *Worker) failWithBounce(ctx context.Context, job domaindelivery.Job, message domaindelivery.Message, result domaindelivery.Result, now time.Time) {
	// A null reverse-path exists specifically so delivery-status notifications
	// and other automatic responses cannot themselves trigger another bounce.
	if strings.TrimSpace(message.EnvelopeSender) == "" {
		if err := w.repo.FinishFailed(ctx, job, result, now); err != nil {
			w.logger.Error("record permanent delivery failure for null reverse-path", "job_id", job.ID, "error", err)
			return
		}
		w.logger.Warn("message delivery failed permanently without bounce", "job_id", job.ID, "recipient", job.Recipient, "attempt", job.Attempt, "smtp_code", result.SMTPCode, "response", result.Response)
		return
	}
	bounce, err := w.bounces.BuildFailure(domaindelivery.BounceInput{
		Domain:             w.cfg.Domain,
		Recipient:          message.EnvelopeSender,
		OriginalSender:     message.EnvelopeSender,
		OriginalSubject:    message.Subject,
		OriginalMessageID:  message.InternetMessageID,
		FailedRecipient:    job.Recipient,
		SMTPCode:           result.SMTPCode,
		RemoteResponse:     result.Response,
		FailureDescription: errorString(result.Err),
		OccurredAt:         now,
	})
	if err != nil {
		w.logger.Error("build delivery failure notification", "job_id", job.ID, "error", err)
		// Keep the job retryable when we cannot atomically create the failure
		// notification. Losing a DSN is worse than another delivery attempt.
		deferResult := result
		deferResult.Outcome = domaindelivery.OutcomeTemporary
		deferResult.Response = "could not build delivery failure notification: " + err.Error()
		if deferErr := w.repo.FinishDeferred(ctx, job, deferResult, now.Add(time.Hour), now); deferErr != nil {
			w.logger.Error("defer delivery after bounce build failure", "job_id", job.ID, "error", deferErr)
		}
		return
	}
	traceID, err := randomTraceID()
	if err != nil {
		w.logger.Error("generate bounce trace id", "job_id", job.ID, "error", err)
		if deferErr := w.repo.FinishDeferred(ctx, job, result, now.Add(time.Hour), now); deferErr != nil {
			w.logger.Error("defer delivery after bounce trace failure", "job_id", job.ID, "error", deferErr)
		}
		return
	}
	local := LocalBounce{
		TraceID:           traceID,
		AccountID:         message.SubmitterAccountID,
		EnvelopeRecipient: message.EnvelopeSender,
		FromHeader:        bounce.FromHeader,
		Subject:           bounce.Subject,
		TextBody:          bounce.TextBody,
		RawMessage:        bounce.RawMessage,
		CreatedAt:         now,
	}
	if err := w.repo.FinishFailedWithBounce(ctx, job, result, local, now); err != nil {
		w.logger.Error("record permanent delivery failure", "job_id", job.ID, "error", err)
		return
	}
	w.logger.Warn("message delivery failed permanently", "job_id", job.ID, "recipient", job.Recipient, "attempt", job.Attempt, "smtp_code", result.SMTPCode, "response", result.Response)
}

func retryDelay(attempt int) time.Duration {
	schedule := []time.Duration{
		30 * time.Minute,
		time.Hour,
		2 * time.Hour,
		4 * time.Hour,
		6 * time.Hour,
	}
	if attempt <= 0 {
		return schedule[0]
	}
	if attempt > len(schedule) {
		return schedule[len(schedule)-1]
	}
	return schedule[attempt-1]
}

func randomWorkerID() (string, error) {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "worker_" + hex.EncodeToString(raw), nil
}

func randomTraceID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "msg_" + hex.EncodeToString(raw), nil
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
