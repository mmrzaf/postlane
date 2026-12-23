package delivery

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	appstorage "postlane/internal/application/storage"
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
	cfg         WorkerConfig
	repo        Repository
	transport   Transport
	bounces     BounceBuilder
	logger      *slog.Logger
	workerID    string
	now         func() time.Time
	retryJitter func(time.Duration) time.Duration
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
		workerID: workerID, now: func() time.Time { return time.Now().UTC() }, retryJitter: jitterRetryDelay,
	}, nil
}

// Run claims due jobs whenever a delivery slot is free. Slots are independent,
// so a few connections stuck on a dead remote host never delay jobs that were
// submitted later, which matters most for time-sensitive messages.
func (w *Worker) Run(ctx context.Context) error {
	lastRecovery := w.now()
	if err := w.repo.RecoverExpired(ctx, lastRecovery); err != nil {
		return fmt.Errorf("recover expired delivery jobs: %w", err)
	}
	recoveryEvery := w.cfg.Lease / 2
	if recoveryEvery > time.Minute {
		recoveryEvery = time.Minute
	}
	var lastExpiry time.Time
	ticker := time.NewTicker(w.cfg.PollInterval)
	defer ticker.Stop()

	slots := make(chan struct{}, w.cfg.Concurrency)
	released := make(chan struct{}, 1)
	var inflight sync.WaitGroup
	defer inflight.Wait()

	for {
		now := w.now()
		if now.Sub(lastRecovery) >= recoveryEvery {
			if err := w.repo.RecoverExpired(ctx, now); err != nil {
				w.logger.Error("recover expired delivery jobs", "error", err)
			} else {
				lastRecovery = now
			}
		}
		// Expiry needs poll-interval precision, not one UPDATE per freed slot.
		if ctx.Err() == nil && now.Sub(lastExpiry) >= w.cfg.PollInterval {
			lastExpiry = now
			if expired, err := w.repo.ExpireDue(ctx, now); err != nil {
				w.logger.Error("expire delivery jobs", "error", err)
			} else if expired > 0 {
				w.logger.Warn("queued messages expired before delivery", "count", expired)
			}
		}

		claimed := 0
		if free := cap(slots) - len(slots); free > 0 {
			limit := min(free, w.cfg.BatchSize)
			jobs, err := w.repo.ClaimDue(ctx, w.workerID, w.now(), limit, w.cfg.Lease)
			if err != nil {
				w.logger.Error("claim delivery jobs", "error", err)
			}
			claimed = len(jobs)
			for _, job := range jobs {
				slots <- struct{}{} // never blocks: at most `free` jobs were claimed
				inflight.Add(1)
				go func() {
					defer inflight.Done()
					defer func() {
						<-slots
						select {
						case released <- struct{}{}:
						default:
						}
					}()
					w.processSafely(ctx, job)
				}()
			}
		}
		if ctx.Err() != nil {
			return nil
		}
		if claimed > 0 && len(slots) < cap(slots) {
			continue // more capacity and probably more due work
		}
		select {
		case <-ctx.Done():
			return nil
		case <-released:
		case <-ticker.C:
		}
	}
}

func (w *Worker) processSafely(ctx context.Context, job domaindelivery.Job) {
	defer func() {
		if recovered := recover(); recovered != nil {
			w.logger.Error("panic while processing delivery job", "job_id", job.ID, "message_id", job.MessageID, "panic", recovered, "stack", string(debug.Stack()))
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
	leaseUntil := w.now().Add(w.cfg.Lease)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			now := w.now()
			err := w.repo.RenewLease(ctx, job, w.workerID, now, now.Add(w.cfg.Lease))
			switch {
			case err == nil:
				leaseUntil = now.Add(w.cfg.Lease)
			case ctx.Err() != nil:
				return nil
			case errors.Is(err, ErrJobNotFound) || !now.Add(interval).Before(leaseUntil):
				return err
			default:
				// The lease still holds past the next attempt. Cutting off a
				// message in transfer now would risk sending it twice.
				w.logger.Warn("delivery lease renewal failed; will retry", "job_id", job.ID, "error", err)
			}
		}
	}
}

const finishTimeout = 15 * time.Second

func (w *Worker) finish(ctx context.Context, job domaindelivery.Job, message domaindelivery.Message, result domaindelivery.Result) {
	// The outcome of a remote attempt must be recorded even when the worker is
	// shutting down. Otherwise a delivered message keeps its lease, expires, and
	// is sent a second time after the restart.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTimeout)
	defer cancel()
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
		queueExpired := !job.QueuedSince.IsZero() && now.Sub(job.QueuedSince) >= w.cfg.MaxAge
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
		next := now.Add(w.retryJitter(retryBaseDelay(job.Attempt)))
		if !job.ExpiresAt.IsZero() && !next.Before(job.ExpiresAt) {
			// The next retry would land after the message stopped being useful.
			result.Response = strings.TrimSpace(result.Response + "; message expired before it could be delivered")
			if err := w.repo.FinishExpired(ctx, job, result, now); err != nil {
				w.logger.Error("record expired delivery", "job_id", job.ID, "error", err)
				return
			}
			w.logger.Warn("message expired before delivery", "job_id", job.ID, "recipient", job.Recipient, "attempt", job.Attempt)
			return
		}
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
	if strings.TrimSpace(message.EnvelopeSender) == "" || message.SuppressBounce {
		if err := w.repo.FinishFailed(ctx, job, result, now); err != nil {
			w.logger.Error("record permanent delivery failure without bounce", "job_id", job.ID, "error", err)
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
		w.logger.Error("delivery failure notification could not be built; recording remote permanent failure without DSN", "job_id", job.ID, "error", err)
		if finishErr := w.repo.FinishFailed(ctx, job, result, now); finishErr != nil {
			w.logger.Error("record permanent delivery failure after DSN build failure", "job_id", job.ID, "error", finishErr)
		}
		return
	}
	traceID, err := randomTraceID()
	if err != nil {
		w.logger.Error("delivery failure notification trace could not be generated; recording remote permanent failure without DSN", "job_id", job.ID, "error", err)
		if finishErr := w.repo.FinishFailed(ctx, job, result, now); finishErr != nil {
			w.logger.Error("record permanent delivery failure after DSN trace failure", "job_id", job.ID, "error", finishErr)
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
		if errors.Is(err, appstorage.ErrMailboxQuotaExceeded) || errors.Is(err, appstorage.ErrSystemStorageExceeded) {
			w.logger.Error("local delivery failure notification dropped due to storage limit", "job_id", job.ID, "error", err)
		} else {
			w.logger.Error("local delivery failure notification could not be stored; recording remote permanent failure without DSN", "job_id", job.ID, "error", err)
		}
		// The remote destination has already rejected this message permanently.
		// Any local DSN problem is independent and must not turn that response
		// into another outbound attempt. If this fallback database write also
		// fails, lease recovery is the unavoidable at-least-once boundary.
		if finishErr := w.repo.FinishFailed(ctx, job, result, now); finishErr != nil {
			w.logger.Error("record permanent delivery failure without local notification", "job_id", job.ID, "error", finishErr)
		}
		return
	}
	w.logger.Warn("message delivery failed permanently", "job_id", job.ID, "recipient", job.Recipient, "attempt", job.Attempt, "smtp_code", result.SMTPCode, "response", result.Response)
}

func retryBaseDelay(attempt int) time.Duration {
	// Fast initial retries matter for interactive and transactional mail while
	// the later steps back off enough to be polite to a struggling destination.
	schedule := []time.Duration{
		time.Minute,
		5 * time.Minute,
		15 * time.Minute,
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

func jitterRetryDelay(base time.Duration) time.Duration {
	if base <= 0 {
		return base
	}
	var entropy [1]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return base
	}
	// Spread retries uniformly across +/-10 percent. This prevents a remote
	// outage from making many independently queued messages retry in lockstep.
	span := base / 10
	offset := time.Duration((int64(2*span)*int64(entropy[0]))/255) - span
	return base + offset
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
