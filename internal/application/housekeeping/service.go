package housekeeping

import (
	"context"
	"errors"
	"log/slog"
	"time"
)

const batchTimeout = 30 * time.Second

type Repository interface {
	PurgeTrashBefore(ctx context.Context, before time.Time, limit int) (int, error)
	PurgeTerminalDeliveryJobsBefore(ctx context.Context, before time.Time, limit int) (int, error)
	PurgeExpiredSessions(ctx context.Context, now time.Time, limit int) (int, error)
	PurgeExpiredMTASTSPolicies(ctx context.Context, now time.Time, limit int) (int, error)
}

type Config struct {
	TrashRetention           time.Duration
	DeliveryHistoryRetention time.Duration
	Interval                 time.Duration
	BatchSize                int
	MaxBatchesPerRun         int
}

type Service struct {
	repo   Repository
	cfg    Config
	logger *slog.Logger
	now    func() time.Time
}

func NewService(repo Repository, cfg Config, logger *slog.Logger) (*Service, error) {
	if repo == nil || logger == nil {
		return nil, errors.New("housekeeping repository and logger are required")
	}
	if cfg.TrashRetention < 0 || cfg.DeliveryHistoryRetention < 0 {
		return nil, errors.New("housekeeping retention values cannot be negative")
	}
	if cfg.Interval < time.Minute {
		return nil, errors.New("housekeeping interval must be at least one minute")
	}
	if cfg.BatchSize <= 0 || cfg.BatchSize > 10_000 {
		return nil, errors.New("housekeeping batch size must be between 1 and 10000")
	}
	if cfg.MaxBatchesPerRun <= 0 {
		cfg.MaxBatchesPerRun = 10
	}
	return &Service{repo: repo, cfg: cfg, logger: logger, now: func() time.Time { return time.Now().UTC() }}, nil
}

func (s *Service) Run(ctx context.Context) error {
	// Avoid startup contention with migrations and listener initialization.
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil
	case <-timer.C:
		s.sweep(ctx)
	}

	ticker := time.NewTicker(s.cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			s.sweep(ctx)
		}
	}
}

func (s *Service) sweep(ctx context.Context) {
	now := s.now()
	if s.cfg.TrashRetention > 0 {
		s.runBatches(ctx, "trash", func(ctx context.Context) (int, error) {
			return s.repo.PurgeTrashBefore(ctx, now.Add(-s.cfg.TrashRetention), s.cfg.BatchSize)
		})
	}
	if s.cfg.DeliveryHistoryRetention > 0 {
		s.runBatches(ctx, "delivery_history", func(ctx context.Context) (int, error) {
			return s.repo.PurgeTerminalDeliveryJobsBefore(ctx, now.Add(-s.cfg.DeliveryHistoryRetention), s.cfg.BatchSize)
		})
	}
	s.runBatches(ctx, "expired_sessions", func(ctx context.Context) (int, error) {
		return s.repo.PurgeExpiredSessions(ctx, now, s.cfg.BatchSize)
	})
	s.runBatches(ctx, "expired_mta_sts_policies", func(ctx context.Context) (int, error) {
		return s.repo.PurgeExpiredMTASTSPolicies(ctx, now, s.cfg.BatchSize)
	})
}

func (s *Service) runBatches(ctx context.Context, kind string, purge func(context.Context) (int, error)) {
	total := 0
	for i := 0; i < s.cfg.MaxBatchesPerRun; i++ {
		if ctx.Err() != nil {
			return
		}
		batchCtx, cancel := context.WithTimeout(ctx, batchTimeout)
		count, err := purge(batchCtx)
		cancel()
		if err != nil {
			s.logger.Error("housekeeping purge failed", "kind", kind, "error", err)
			return
		}
		total += count
		if count < s.cfg.BatchSize {
			break
		}
	}
	if total > 0 {
		s.logger.Info("housekeeping purge completed", "kind", kind, "rows", total)
	}
}
