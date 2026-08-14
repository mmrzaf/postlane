package operations

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrJobNotFound     = errors.New("delivery job not found")
	ErrJobBusy         = errors.New("delivery job is currently processing")
	ErrJobNotRetryable = errors.New("delivery job is not retryable")
)

type Service struct {
	repo    Repository
	metrics RuntimeMetrics
	logs    LogSource
	started time.Time
	now     func() time.Time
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
	summary, err := s.repo.Summary(ctx, now)
	if err != nil {
		return Summary{}, fmt.Errorf("operations summary: %w", err)
	}
	summary.GeneratedAt = now
	summary.StartedAt = s.started
	summary.Uptime = now.Sub(s.started)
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
		case "pending", "processing", "deferred", "delivered", "failed":
		default:
			return nil, fmt.Errorf("invalid delivery status %q", filter.Status)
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
	if id == "" {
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
	if id == "" {
		return ErrJobNotFound
	}
	if err := s.repo.RetryQueueJob(ctx, id, s.now()); err != nil {
		return err
	}
	return nil
}

func (s *Service) Ready(ctx context.Context) error {
	if err := s.repo.Ping(ctx); err != nil {
		return fmt.Errorf("database readiness: %w", err)
	}
	return nil
}
