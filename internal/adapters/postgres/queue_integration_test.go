//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	mailpostgres "postlane/internal/adapters/postgres"
	"postlane/internal/application/operations"
	appstorage "postlane/internal/application/storage"
	domaindelivery "postlane/internal/domain/delivery"
	"postlane/internal/platform/config"
	"postlane/internal/platform/database"
)

func openQueueTestPool(t *testing.T) (*pgxpool.Pool, context.Context) {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Fatal("TEST_DATABASE_URL is required for integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	pool, err := database.Open(ctx, config.DatabaseConfig{URL: url, MaxConns: 12, MaxConnLifetime: time.Hour, MaxConnIdleTime: time.Minute, HealthCheckPeriod: time.Minute}, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := database.NewMigrator(logger).Apply(ctx, pool); err != nil {
		t.Fatal(err)
	}
	truncateAll(t, ctx, pool)
	return pool, ctx
}

// Failure injection for the delivery queue: concurrent workers, a worker that
// dies holding a lease, and expiry.
func TestDeliveryQueueClaimsAreExclusiveAndRecoverFromWorkerDeath(t *testing.T) {
	pool, ctx := openQueueTestPool(t)
	if _, err := pool.Exec(ctx, `TRUNCATE delivery_jobs CASCADE`); err != nil {
		t.Fatal(err)
	}

	var messageID string
	raw := "From: a@example.com\r\n\r\nx\r\n"
	if err := pool.QueryRow(ctx, `
		INSERT INTO messages (trace_id, direction, raw_message, size_bytes, storage_bytes, received_at)
		VALUES ('queue-test', 'outbound', $1, $2, $2, now())
		RETURNING id::text
	`, raw, len(raw)).Scan(&messageID); err != nil {
		t.Fatal(err)
	}
	const jobs = 300
	for i := 0; i < jobs; i++ {
		priority := 1
		if i%10 == 0 {
			priority = 0
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO delivery_jobs (message_id, recipient, status, next_attempt_at, priority)
			VALUES ($1::uuid, $2, 'pending', now() - interval '1 minute', $3)
		`, messageID, fmt.Sprintf("r%03d@example.net", i), priority); err != nil {
			t.Fatal(err)
		}
	}
	repo := mailpostgres.NewDeliveryRepository(pool, appstorage.Limits{})
	now := time.Now().UTC()

	// 10 workers claim concurrently until the queue is drained.
	var mu sync.Mutex
	claimed := map[string]string{}
	var wg sync.WaitGroup
	for w := 0; w < 10; w++ {
		worker := fmt.Sprintf("worker-%d", w)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				got, err := repo.ClaimDue(ctx, worker, now, 7, time.Minute)
				if err != nil {
					t.Errorf("%s ClaimDue: %v", worker, err)
					return
				}
				if len(got) == 0 {
					return
				}
				mu.Lock()
				for _, job := range got {
					if previous, dup := claimed[job.ID]; dup {
						t.Errorf("job %s claimed by %s and %s", job.ID, previous, worker)
					}
					claimed[job.ID] = worker
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(claimed) != jobs {
		t.Fatalf("claimed %d of %d jobs", len(claimed), jobs)
	}

	// Priority: a fresh batch must hand out transactional jobs first.
	if _, err := pool.Exec(ctx, `DELETE FROM delivery_jobs`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		priority := 1
		if i >= 15 {
			priority = 0
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO delivery_jobs (message_id, recipient, status, next_attempt_at, priority)
			VALUES ($1::uuid, $2, 'pending', now() - interval '1 hour' + ($3 * interval '1 second'), $4)
		`, messageID, fmt.Sprintf("p%02d@example.net", i), i, priority); err != nil {
			t.Fatal(err)
		}
	}
	first, err := repo.ClaimDue(ctx, "prio", now, 5, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var recipients []string
	for _, job := range first {
		recipients = append(recipients, job.Recipient)
	}
	sort.Strings(recipients)
	want := []string{"p15@example.net", "p16@example.net", "p17@example.net", "p18@example.net", "p19@example.net"}
	for i := range want {
		if len(recipients) != 5 || recipients[i] != want[i] {
			t.Fatalf("first batch = %v; transactional jobs (p15..p19) must come first even though they are newer", recipients)
		}
	}

	// A worker that dies keeps its lease until it lapses; recovery then makes
	// the job claimable again, and nobody else can take it before that.
	if got, err := repo.ClaimDue(ctx, "other", now, 100, time.Minute); err != nil || len(got) != 15 {
		t.Fatalf("second worker claimed %d jobs, %v; want only the 15 unclaimed ones", len(got), err)
	}
	if err := repo.RecoverExpired(ctx, now.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	if got, err := repo.ClaimDue(ctx, "early", now.Add(30*time.Second), 100, time.Minute); err != nil || len(got) != 0 {
		t.Fatalf("job taken from a worker whose lease is still valid: %d, %v", len(got), err)
	}
	later := now.Add(2 * time.Minute)
	if err := repo.RecoverExpired(ctx, later); err != nil {
		t.Fatal(err)
	}
	if got, err := repo.ClaimDue(ctx, "rescuer", later, 100, time.Minute); err != nil || len(got) != 20 {
		t.Fatalf("after lease expiry %d jobs were reclaimable, %v; want all 20", len(got), err)
	}

	// Expiry: an application message past its lifetime ends as expired without a bounce.
	if _, err := pool.Exec(ctx, `DELETE FROM delivery_jobs`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO delivery_jobs (message_id, recipient, status, next_attempt_at, priority, expires_at)
		VALUES ($1::uuid, 'late@example.net', 'deferred', now(), 0, now() - interval '1 second'),
		       ($1::uuid, 'fresh@example.net', 'deferred', now() + interval '1 hour', 0, now() + interval '1 hour')
	`, messageID); err != nil {
		t.Fatal(err)
	}
	if n, err := repo.ExpireDue(ctx, time.Now().UTC()); err != nil || n != 1 {
		t.Fatalf("ExpireDue = %d, %v; want 1", n, err)
	}
	var expired, bounces int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM delivery_jobs WHERE status = 'expired'`).Scan(&expired); err != nil || expired != 1 {
		t.Fatalf("expired jobs = %d, %v", expired, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM messages WHERE direction = 'system'`).Scan(&bounces); err != nil || bounces != 0 {
		t.Fatalf("expiry generated %d bounce messages, %v; want none", bounces, err)
	}
}

// A retry an operator asks for gets a full delivery lifetime, however old the
// message is; one the queue would drop at once is refused.
func TestManualRetryStartsANewDeliveryLifetime(t *testing.T) {
	pool, ctx := openQueueTestPool(t)
	raw := "From: a@example.com\r\n\r\nx\r\n"
	now := time.Now().UTC().Truncate(time.Microsecond)
	old := now.Add(-30 * 24 * time.Hour)
	var messageID string
	if err := pool.QueryRow(ctx, `
		INSERT INTO messages (trace_id, direction, raw_message, size_bytes, storage_bytes, received_at)
		VALUES ('retry-test', 'outbound', $1, $2, $2, $3) RETURNING id::text
	`, raw, len(raw), old).Scan(&messageID); err != nil {
		t.Fatal(err)
	}
	insert := func(recipient string, expiresAt *time.Time) (id string) {
		if err := pool.QueryRow(ctx, `
			INSERT INTO delivery_jobs (message_id, recipient, status, attempt_count, failed_at, created_at, expires_at)
			VALUES ($1::uuid, $2, 'failed', 9, $3, $3, $4) RETURNING id::text
		`, messageID, recipient, old, expiresAt).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	queue := mailpostgres.NewDeliveryRepository(pool, appstorage.Limits{})
	admin := mailpostgres.NewOperationsRepository(pool)

	jobID := insert("r1@example.net", nil)
	if err := admin.RetryQueueJob(ctx, jobID, now); err != nil {
		t.Fatal(err)
	}
	claim := func(at time.Time) domaindelivery.Job {
		t.Helper()
		jobs, err := queue.ClaimDue(ctx, "worker", at, 10, time.Minute)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("claimed %v, %v", jobs, err)
		}
		return jobs[0]
	}
	job := claim(now)
	if !job.QueuedSince.Equal(now) {
		t.Fatalf("first attempt after the retry counts from %v, want %v", job.QueuedSince, now)
	}
	finished := now.Add(time.Second)
	if err := queue.FinishDeferred(ctx, job, domaindelivery.Result{Outcome: domaindelivery.OutcomeTemporary, Response: "later"}, now.Add(time.Minute), finished); err != nil {
		t.Fatal(err)
	}
	if job = claim(now.Add(time.Hour)); !job.QueuedSince.Equal(finished) {
		t.Fatalf("second attempt counts from %v, want the first attempt at %v", job.QueuedSince, finished)
	}

	past := now.Add(-time.Hour)
	if err := admin.RetryQueueJob(ctx, insert("r2@example.net", &past), now); !errors.Is(err, operations.ErrJobExpired) {
		t.Fatalf("retry of an expired message: %v", err)
	}
}
