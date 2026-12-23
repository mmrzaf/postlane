package operations

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"postlane/internal/domain/identifier"
)

var (
	ErrJobNotFound     = errors.New("delivery job not found")
	ErrJobBusy         = errors.New("delivery job is currently processing")
	ErrJobNotRetryable = errors.New("delivery job is not retryable")
	// ErrJobExpired refuses a retry the queue would drop at once.
	ErrJobExpired    = errors.New("the message is past the lifetime its sender set, so it is not worth delivering any more")
	ErrInvalidStatus = errors.New("invalid delivery status")
)

type Service struct {
	repo          Repository
	metrics       RuntimeMetrics
	logs          LogSource
	started       time.Time
	now           func() time.Time
	cacheMu       sync.Mutex
	cachedSummary Summary
	cachedAt      time.Time
	readyMu       sync.Mutex
	readyAt       time.Time
	readyErr      error
}

func NewService(repo Repository, metrics RuntimeMetrics, logs LogSource, started time.Time) (*Service, error) {
	if repo == nil {
		return nil, errors.New("operations repository is required")
	}
	if metrics == nil {
		return nil, errors.New("runtime metrics are required")
	}
	if logs == nil {
		return nil, errors.New("runtime log source is required")
	}
	if started.IsZero() {
		started = time.Now().UTC()
	}
	return &Service{repo: repo, metrics: metrics, logs: logs, started: started.UTC(), now: func() time.Time { return time.Now().UTC() }}, nil
}

func (s *Service) Summary(ctx context.Context) (Summary, error) {
	now := s.now()
	// /metrics and the admin dashboard can arrive concurrently. The summary
	// query intentionally aggregates a lot of operational state, including
	// database size; a short cache prevents monitoring itself becoming load.
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if !s.cachedAt.IsZero() && now.Sub(s.cachedAt) < 10*time.Second {
		summary := s.cachedSummary
		summary.GeneratedAt = now
		summary.Uptime = now.Sub(s.started)
		return summary, nil
	}
	summary, err := s.repo.Summary(ctx, now)
	if err != nil {
		return Summary{}, fmt.Errorf("operations summary: %w", err)
	}
	summary.GeneratedAt = now
	summary.StartedAt = s.started
	summary.Uptime = now.Sub(s.started)
	s.cachedSummary = summary
	s.cachedAt = now
	return summary, nil
}

func (s *Service) RuntimeCounters() map[string]uint64 { return s.metrics.Snapshot() }

func (s *Service) RecentLogs(limit int) []LogEntry {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	return s.logs.Recent(limit)
}

func (s *Service) ListQueue(ctx context.Context, filter QueueFilter) ([]QueueJob, error) {
	filter.Status = strings.ToLower(strings.TrimSpace(filter.Status))
	if filter.Status != "" {
		switch filter.Status {
		case "pending", "processing", "deferred", "delivered", "failed", "expired":
		default:
			return nil, fmt.Errorf("%w %q", ErrInvalidStatus, filter.Status)
		}
	}
	if filter.Limit <= 0 {
		filter.Limit = 100
	}
	if filter.Limit > 500 {
		filter.Limit = 500
	}
	jobs, err := s.repo.ListQueue(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("list delivery queue: %w", err)
	}
	return jobs, nil
}

func (s *Service) QueueJob(ctx context.Context, id string) (JobDetail, error) {
	id = strings.TrimSpace(id)
	if !identifier.ValidUUID(id) {
		return JobDetail{}, ErrJobNotFound
	}
	job, err := s.repo.QueueJob(ctx, id)
	if err != nil {
		return JobDetail{}, err
	}
	return job, nil
}

func (s *Service) RetryQueueJob(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if !identifier.ValidUUID(id) {
		return ErrJobNotFound
	}
	if err := s.repo.RetryQueueJob(ctx, id, s.now()); err != nil {
		return err
	}
	return nil
}

func (s *Service) Ready(ctx context.Context) error {
	// Readiness is commonly scraped by both an orchestrator and an external
	// load balancer. Coalesce those probes so an accidentally public /readyz
	// endpoint cannot become an unbounded PostgreSQL ping amplifier. Keep the
	// TTL deliberately short so real database failures still surface quickly.
	const cacheTTL = 2 * time.Second
	now := s.now()

	s.readyMu.Lock()
	defer s.readyMu.Unlock()
	if !s.readyAt.IsZero() && now.Sub(s.readyAt) < cacheTTL {
		return s.readyErr
	}

	err := s.repo.Ping(ctx)
	if err != nil {
		err = fmt.Errorf("database readiness: %w", err)
	}
	// Do not let one caller's canceled/deadline-exceeded context poison the
	// shared readiness cache for otherwise healthy callers.
	if ctx.Err() == nil {
		s.readyAt = now
		s.readyErr = err
	}
	return err
}
