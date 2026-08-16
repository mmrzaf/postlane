package operations

import (
	"context"
	"errors"
	"testing"
	"time"
)

type operationsRepoFake struct {
	summary   Summary
	jobs      []QueueJob
	detail    JobDetail
	pingErr   error
	pingCalls int
	retryID   string
	retryAt   time.Time
	filter    QueueFilter
}

func (f *operationsRepoFake) Summary(context.Context, time.Time) (Summary, error) {
	return f.summary, nil
}
func (f *operationsRepoFake) ListQueue(_ context.Context, filter QueueFilter) ([]QueueJob, error) {
	f.filter = filter
	return f.jobs, nil
}
func (f *operationsRepoFake) QueueJob(context.Context, string) (JobDetail, error) {
	return f.detail, nil
}
func (f *operationsRepoFake) RetryQueueJob(_ context.Context, id string, now time.Time) error {
	f.retryID = id
	f.retryAt = now
	return nil
}
func (f *operationsRepoFake) Ping(context.Context) error {
	f.pingCalls++
	return f.pingErr
}

type metricsFake map[string]uint64

func (m metricsFake) Snapshot() map[string]uint64 {
	out := map[string]uint64{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

type logsFake []LogEntry

func (l logsFake) Recent(limit int) []LogEntry {
	if limit > len(l) {
		limit = len(l)
	}
	return append([]LogEntry(nil), l[:limit]...)
}

func TestServiceNormalizesOperationalInputs(t *testing.T) {
	t.Parallel()
	started := time.Date(2026, 8, 14, 10, 0, 0, 0, time.UTC)
	now := started.Add(2 * time.Hour)
	repo := &operationsRepoFake{}
	service, err := NewService(repo, metricsFake{"requests": 3}, logsFake{{Message: "one"}}, started)
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return now }

	summary, err := service.Summary(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if summary.Uptime != 2*time.Hour || !summary.StartedAt.Equal(started) || !summary.GeneratedAt.Equal(now) {
		t.Fatalf("summary timing=%#v", summary)
	}
	if _, err := service.ListQueue(context.Background(), QueueFilter{Status: " BOGUS "}); err == nil {
		t.Fatal("invalid queue status accepted")
	}
	if _, err := service.ListQueue(context.Background(), QueueFilter{Status: " Pending ", Limit: 9999}); err != nil {
		t.Fatal(err)
	}
	if repo.filter.Status != "pending" || repo.filter.Limit != 500 {
		t.Fatalf("filter=%#v", repo.filter)
	}
	if err := service.RetryQueueJob(context.Background(), "not-a-uuid"); !errors.Is(err, ErrJobNotFound) {
		t.Fatalf("malformed retry id err=%v", err)
	}
	if err := service.RetryQueueJob(context.Background(), " 550e8400-e29b-41d4-a716-446655440000 "); err != nil {
		t.Fatal(err)
	}
	if repo.retryID != "550e8400-e29b-41d4-a716-446655440000" || !repo.retryAt.Equal(now) {
		t.Fatalf("retry=%q %v", repo.retryID, repo.retryAt)
	}
}

func TestServiceReadinessAndLogLimit(t *testing.T) {
	t.Parallel()
	boom := errors.New("db down")
	repo := &operationsRepoFake{pingErr: boom}
	service, err := NewService(repo, metricsFake{}, logsFake{{Message: "one"}, {Message: "two"}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 16, 0, 0, 0, 0, time.UTC)
	service.now = func() time.Time { return now }
	if err := service.Ready(context.Background()); !errors.Is(err, boom) {
		t.Fatalf("Ready=%v", err)
	}
	if err := service.Ready(context.Background()); !errors.Is(err, boom) {
		t.Fatalf("cached Ready=%v", err)
	}
	if repo.pingCalls != 1 {
		t.Fatalf("readiness pings=%d, want 1 inside cache window", repo.pingCalls)
	}
	now = now.Add(3 * time.Second)
	if err := service.Ready(context.Background()); !errors.Is(err, boom) {
		t.Fatalf("refreshed Ready=%v", err)
	}
	if repo.pingCalls != 2 {
		t.Fatalf("readiness pings=%d, want refresh after cache expiry", repo.pingCalls)
	}
	if got := service.RecentLogs(1); len(got) != 1 || got[0].Message != "one" {
		t.Fatalf("logs=%#v", got)
	}
}
