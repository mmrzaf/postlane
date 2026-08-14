package operations

import (
	"context"
	"time"
)

type Repository interface {
	Summary(ctx context.Context, now time.Time) (Summary, error)
	ListQueue(ctx context.Context, filter QueueFilter) ([]QueueJob, error)
	QueueJob(ctx context.Context, id string) (JobDetail, error)
	RetryQueueJob(ctx context.Context, id string, now time.Time) error
	Ping(ctx context.Context) error
}

type RuntimeMetrics interface {
	Snapshot() map[string]uint64
}

type LogSource interface {
	Recent(limit int) []LogEntry
}
