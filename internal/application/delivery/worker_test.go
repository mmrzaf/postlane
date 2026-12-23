package delivery

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	domaindelivery "postlane/internal/domain/delivery"
)

type deliveryRepoFake struct {
	message   domaindelivery.Message
	delivered bool
	deferred  bool
	failed    bool
	expired   bool
	// requireLiveContext makes Finish* fail on a cancelled context, as a real database call would.
	requireLiveContext bool
	next               time.Time
	bounce             LocalBounce
	result             domaindelivery.Result
}

func (r *deliveryRepoFake) ExpireDue(context.Context, time.Time) (int, error) { return 0, nil }
func (r *deliveryRepoFake) FinishExpired(_ context.Context, _ domaindelivery.Job, result domaindelivery.Result, _ time.Time) error {
	r.expired = true
	r.result = result
	return nil
}
func (r *deliveryRepoFake) RecoverExpired(context.Context, time.Time) error { return nil }
func (r *deliveryRepoFake) ClaimDue(context.Context, string, time.Time, int, time.Duration) ([]domaindelivery.Job, error) {
	return nil, nil
}
func (r *deliveryRepoFake) RenewLease(context.Context, domaindelivery.Job, string, time.Time, time.Time) error {
	return nil
}
func (r *deliveryRepoFake) LoadMessage(context.Context, string) (domaindelivery.Message, error) {
	return r.message, nil
}
func (r *deliveryRepoFake) FinishDelivered(ctx context.Context, _ domaindelivery.Job, result domaindelivery.Result, _ time.Time) error {
	if r.requireLiveContext && ctx.Err() != nil {
		return ctx.Err()
	}
	r.delivered = true
	r.result = result
	return nil
}
func (r *deliveryRepoFake) FinishDeferred(_ context.Context, _ domaindelivery.Job, result domaindelivery.Result, next, _ time.Time) error {
	r.deferred = true
	r.result = result
	r.next = next
	return nil
}
func (r *deliveryRepoFake) FinishFailed(_ context.Context, _ domaindelivery.Job, result domaindelivery.Result, _ time.Time) error {
	r.failed = true
	r.result = result
	return nil
}
func (r *deliveryRepoFake) FinishFailedWithBounce(_ context.Context, _ domaindelivery.Job, result domaindelivery.Result, bounce LocalBounce, _ time.Time) error {
	r.failed = true
	r.result = result
	r.bounce = bounce
	return nil
}

func TestPermanentFailureWithNullReversePathDoesNotCreateBounce(t *testing.T) {
	now := time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC)
	repo := &deliveryRepoFake{message: domaindelivery.Message{ID: "m1", SubmitterAccountID: "a1", EnvelopeSender: ""}}
	result := domaindelivery.Result{Outcome: domaindelivery.OutcomePermanent, SMTPCode: 550, Response: "user unknown"}
	w := newDeliveryWorkerForTest(t, repo, result, 10, now)
	w.process(context.Background(), domaindelivery.Job{ID: "j1", MessageID: "m1", Recipient: "missing@example.net", Attempt: 1})
	if !repo.failed || repo.deferred || repo.delivered {
		t.Fatalf("states deferred=%v delivered=%v failed=%v", repo.deferred, repo.delivered, repo.failed)
	}
	if repo.bounce.AccountID != "" || len(repo.bounce.RawMessage) != 0 {
		t.Fatalf("unexpected bounce=%+v", repo.bounce)
	}
}

func TestPermanentFailureForSuppressedSubmitterDoesNotCreateBounce(t *testing.T) {
	now := time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC)
	repo := &deliveryRepoFake{message: domaindelivery.Message{ID: "m1", SubmitterAccountID: "app1", EnvelopeSender: "noreply@example.com", SuppressBounce: true}}
	result := domaindelivery.Result{Outcome: domaindelivery.OutcomePermanent, SMTPCode: 550, Response: "user unknown"}
	w := newDeliveryWorkerForTest(t, repo, result, 10, now)
	w.process(context.Background(), domaindelivery.Job{ID: "j1", MessageID: "m1", Recipient: "missing@example.net", Attempt: 1})
	if !repo.failed || repo.bounce.AccountID != "" {
		t.Fatalf("failed=%v bounce=%+v; want a failed job without a bounce", repo.failed, repo.bounce)
	}
}

type deliveryTransportFake struct{ result domaindelivery.Result }

func (t deliveryTransportFake) Deliver(context.Context, domaindelivery.Job, domaindelivery.Message) domaindelivery.Result {
	return t.result
}

type bounceBuilderFake struct{ err error }

func (b bounceBuilderFake) BuildFailure(input domaindelivery.BounceInput) (domaindelivery.BuiltBounce, error) {
	if b.err != nil {
		return domaindelivery.BuiltBounce{}, b.err
	}
	return domaindelivery.BuiltBounce{FromHeader: "mailer-daemon@example.com", Subject: "Delivery failed", TextBody: input.FailedRecipient, RawMessage: []byte("From: mailer-daemon@example.com\r\n\r\nfailed\r\n")}, nil
}

func newDeliveryWorkerForTest(t *testing.T, repo *deliveryRepoFake, result domaindelivery.Result, max int, now time.Time) *Worker {
	t.Helper()
	w, err := NewWorker(WorkerConfig{Domain: "example.com", Concurrency: 1, BatchSize: 10, PollInterval: time.Second, Lease: time.Minute, MaxAttempts: max, MaxAge: 5 * 24 * time.Hour}, repo, deliveryTransportFake{result: result}, bounceBuilderFake{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	w.now = func() time.Time { return now }
	w.retryJitter = func(base time.Duration) time.Duration { return base }
	return w
}

func TestTemporaryFailureDefersWithBackoff(t *testing.T) {
	now := time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC)
	repo := &deliveryRepoFake{message: domaindelivery.Message{ID: "m1", SubmitterAccountID: "a1", EnvelopeSender: "me@example.com"}}
	result := domaindelivery.Result{Outcome: domaindelivery.OutcomeTemporary, SMTPCode: 451, Response: "try later", Err: errors.New("temporary")}
	w := newDeliveryWorkerForTest(t, repo, result, 10, now)
	w.process(context.Background(), domaindelivery.Job{ID: "j1", MessageID: "m1", Recipient: "bob@example.net", Attempt: 1})
	if !repo.deferred || repo.delivered || repo.failed {
		t.Fatalf("states deferred=%v delivered=%v failed=%v", repo.deferred, repo.delivered, repo.failed)
	}
	if want := now.Add(time.Minute); !repo.next.Equal(want) {
		t.Fatalf("next=%v want=%v", repo.next, want)
	}
}

func TestPermanentFailureCreatesLocalBounce(t *testing.T) {
	now := time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC)
	repo := &deliveryRepoFake{message: domaindelivery.Message{ID: "m1", InternetMessageID: "<m@example.com>", SubmitterAccountID: "a1", EnvelopeSender: "me@example.com", Subject: "hello"}}
	result := domaindelivery.Result{Outcome: domaindelivery.OutcomePermanent, SMTPCode: 550, Response: "user unknown"}
	w := newDeliveryWorkerForTest(t, repo, result, 10, now)
	w.process(context.Background(), domaindelivery.Job{ID: "j1", MessageID: "m1", Recipient: "missing@example.net", Attempt: 1})
	if !repo.failed || repo.deferred || repo.delivered {
		t.Fatalf("states deferred=%v delivered=%v failed=%v", repo.deferred, repo.delivered, repo.failed)
	}
	if repo.bounce.AccountID != "a1" || repo.bounce.EnvelopeRecipient != "me@example.com" {
		t.Fatalf("bounce=%+v", repo.bounce)
	}
	if len(repo.bounce.RawMessage) == 0 {
		t.Fatal("empty bounce")
	}
}

func TestRetryLimitTurnsTemporaryFailurePermanent(t *testing.T) {
	now := time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC)
	repo := &deliveryRepoFake{message: domaindelivery.Message{ID: "m1", SubmitterAccountID: "a1", EnvelopeSender: "me@example.com"}}
	result := domaindelivery.Result{Outcome: domaindelivery.OutcomeTemporary, Response: "still unavailable"}
	w := newDeliveryWorkerForTest(t, repo, result, 3, now)
	w.process(context.Background(), domaindelivery.Job{ID: "j1", MessageID: "m1", Recipient: "bob@example.net", Attempt: 3})
	if !repo.failed {
		t.Fatal("expected permanent failure at retry limit")
	}
	if repo.result.Outcome != domaindelivery.OutcomePermanent {
		t.Fatalf("outcome=%s", repo.result.Outcome)
	}
}

func TestQueueAgeLimitTurnsTemporaryFailurePermanent(t *testing.T) {
	now := time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC)
	repo := &deliveryRepoFake{message: domaindelivery.Message{ID: "m1", SubmitterAccountID: "a1", EnvelopeSender: "me@example.com"}}
	result := domaindelivery.Result{Outcome: domaindelivery.OutcomeTemporary, Response: "still unavailable"}
	w := newDeliveryWorkerForTest(t, repo, result, 30, now)
	w.process(context.Background(), domaindelivery.Job{ID: "j1", MessageID: "m1", Recipient: "bob@example.net", Attempt: 2, QueuedSince: now.Add(-5 * 24 * time.Hour)})
	if !repo.failed {
		t.Fatal("expected permanent failure at queue age limit")
	}
	if repo.result.Outcome != domaindelivery.OutcomePermanent || !strings.Contains(repo.result.Response, "retry lifetime") {
		t.Fatalf("result=%+v", repo.result)
	}
}

type panicTransport struct{}

func (panicTransport) Deliver(context.Context, domaindelivery.Job, domaindelivery.Message) domaindelivery.Result {
	panic("transport exploded")
}

func TestProcessSafelyRecoversTransportPanic(t *testing.T) {
	repo := &deliveryRepoFake{message: domaindelivery.Message{ID: "m1", SubmitterAccountID: "a1", EnvelopeSender: "me@example.com"}}
	w, err := NewWorker(WorkerConfig{Domain: "example.com", Concurrency: 1, BatchSize: 1, PollInterval: time.Second, Lease: time.Minute, MaxAttempts: 10, MaxAge: 5 * 24 * time.Hour}, repo, panicTransport{}, bounceBuilderFake{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	w.processSafely(context.Background(), domaindelivery.Job{ID: "j1", MessageID: "m1", Recipient: "bob@example.net", Attempt: 1})
	if repo.delivered || repo.deferred || repo.failed {
		t.Fatalf("panic path should leave job leased for recovery, got delivered=%v deferred=%v failed=%v", repo.delivered, repo.deferred, repo.failed)
	}
}

func TestRetryBaseDelayUsesFastEarlySchedule(t *testing.T) {
	want := []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour, 6 * time.Hour}
	for i, expected := range want {
		if got := retryBaseDelay(i + 1); got != expected {
			t.Fatalf("attempt %d delay=%v want=%v", i+1, got, expected)
		}
	}
	if got := retryBaseDelay(99); got != 6*time.Hour {
		t.Fatalf("capped delay=%v", got)
	}
}

func TestJitterRetryDelayStaysWithinTenPercent(t *testing.T) {
	base := time.Hour
	for i := 0; i < 100; i++ {
		got := jitterRetryDelay(base)
		if got < 54*time.Minute || got > 66*time.Minute {
			t.Fatalf("jittered delay=%v outside expected range", got)
		}
	}
}

func TestPermanentFailureBounceBuildErrorDoesNotRetryRemoteDelivery(t *testing.T) {
	now := time.Date(2026, 8, 16, 0, 0, 0, 0, time.UTC)
	repo := &deliveryRepoFake{message: domaindelivery.Message{ID: "m1", SubmitterAccountID: "a1", EnvelopeSender: "me@example.com"}}
	result := domaindelivery.Result{Outcome: domaindelivery.OutcomePermanent, SMTPCode: 550, Response: "user unknown"}
	w, err := NewWorker(WorkerConfig{Domain: "example.com", Concurrency: 1, BatchSize: 1, PollInterval: time.Second, Lease: time.Minute, MaxAttempts: 10, MaxAge: 5 * 24 * time.Hour}, repo, deliveryTransportFake{result: result}, bounceBuilderFake{err: errors.New("builder failed")}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	w.now = func() time.Time { return now }
	w.retryJitter = func(base time.Duration) time.Duration { return base }

	w.process(context.Background(), domaindelivery.Job{ID: "j1", MessageID: "m1", Recipient: "missing@example.net", Attempt: 1})
	if !repo.failed || repo.deferred || repo.delivered {
		t.Fatalf("states deferred=%v delivered=%v failed=%v", repo.deferred, repo.delivered, repo.failed)
	}
	if repo.result.Outcome != domaindelivery.OutcomePermanent {
		t.Fatalf("outcome=%s", repo.result.Outcome)
	}
}

func TestRetryThatWouldOutliveTheMessageExpiresWithoutBounce(t *testing.T) {
	now := time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC)
	repo := &deliveryRepoFake{message: domaindelivery.Message{ID: "m1", SubmitterAccountID: "a1", EnvelopeSender: "app@example.com"}}
	result := domaindelivery.Result{Outcome: domaindelivery.OutcomeTemporary, SMTPCode: 451, Response: "try later"}
	w := newDeliveryWorkerForTest(t, repo, result, 10, now)
	// The first retry is a minute away, but the message is only good for 30 s.
	w.process(context.Background(), domaindelivery.Job{ID: "j1", MessageID: "m1", Recipient: "bob@example.net", Attempt: 1, ExpiresAt: now.Add(30 * time.Second)})
	if !repo.expired || repo.deferred || repo.failed || repo.bounce.AccountID != "" {
		t.Fatalf("expired=%v deferred=%v failed=%v bounce=%+v", repo.expired, repo.deferred, repo.failed, repo.bounce)
	}
	if !strings.Contains(repo.result.Response, "expired") {
		t.Fatalf("response %q does not say why", repo.result.Response)
	}
}

func TestRetryWithinTheMessageLifetimeStillDefers(t *testing.T) {
	now := time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC)
	repo := &deliveryRepoFake{message: domaindelivery.Message{ID: "m1", SubmitterAccountID: "a1", EnvelopeSender: "app@example.com"}}
	result := domaindelivery.Result{Outcome: domaindelivery.OutcomeTemporary, SMTPCode: 451, Response: "try later"}
	w := newDeliveryWorkerForTest(t, repo, result, 10, now)
	w.process(context.Background(), domaindelivery.Job{ID: "j1", MessageID: "m1", Recipient: "bob@example.net", Attempt: 1, ExpiresAt: now.Add(10 * time.Minute)})
	if !repo.deferred || repo.expired {
		t.Fatalf("deferred=%v expired=%v", repo.deferred, repo.expired)
	}
}

func TestOutcomeIsRecordedAfterShutdownBegins(t *testing.T) {
	now := time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC)
	repo := &deliveryRepoFake{message: domaindelivery.Message{ID: "m1", SubmitterAccountID: "a1", EnvelopeSender: "me@example.com"}, requireLiveContext: true}
	result := domaindelivery.Result{Outcome: domaindelivery.OutcomeDelivered, SMTPCode: 250, Response: "ok"}
	w := newDeliveryWorkerForTest(t, repo, result, 10, now)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the process is shutting down
	w.finish(ctx, domaindelivery.Job{ID: "j1", MessageID: "m1", Recipient: "bob@example.net", Attempt: 1}, repo.message, result)
	if !repo.delivered {
		t.Fatal("a delivered message was not recorded because the worker context was cancelled; it would be sent again after restart")
	}
}

// queueRepo serves a fixed queue to Run and records deliveries concurrently.
type queueRepo struct {
	deliveryRepoFake
	mu        sync.Mutex
	queue     []domaindelivery.Job
	delivered map[string]bool
}

func (r *queueRepo) ClaimDue(_ context.Context, _ string, _ time.Time, limit int, _ time.Duration) ([]domaindelivery.Job, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := min(limit, len(r.queue))
	jobs := r.queue[:n]
	r.queue = r.queue[n:]
	return jobs, nil
}

func (r *queueRepo) FinishDelivered(_ context.Context, job domaindelivery.Job, _ domaindelivery.Result, _ time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.delivered[job.ID] = true
	return nil
}

func (r *queueRepo) isDelivered(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.delivered[id]
}

type stuckThenFastTransport struct{ release chan struct{} }

func (t stuckThenFastTransport) Deliver(ctx context.Context, job domaindelivery.Job, _ domaindelivery.Message) domaindelivery.Result {
	if job.ID == "slow" {
		select {
		case <-t.release:
		case <-ctx.Done():
		}
	}
	return domaindelivery.Result{Outcome: domaindelivery.OutcomeDelivered, SMTPCode: 250, Response: "ok"}
}

// A job stuck on a dead remote host must not hold back jobs claimed after it.
func TestStuckDeliveryDoesNotBlockLaterJobs(t *testing.T) {
	repo := &queueRepo{
		deliveryRepoFake: deliveryRepoFake{message: domaindelivery.Message{ID: "m", SubmitterAccountID: "a1", EnvelopeSender: "me@example.com"}},
		queue:            []domaindelivery.Job{{ID: "slow", MessageID: "m", Recipient: "a@example.net", Attempt: 1}},
		delivered:        map[string]bool{},
	}
	transport := stuckThenFastTransport{release: make(chan struct{})}
	w, err := NewWorker(WorkerConfig{Domain: "example.com", Concurrency: 2, BatchSize: 1, PollInterval: 100 * time.Millisecond, Lease: time.Minute, MaxAttempts: 10, MaxAge: 5 * 24 * time.Hour}, repo, transport, bounceBuilderFake{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = w.Run(ctx); close(done) }()

	time.Sleep(300 * time.Millisecond) // the slow job is now holding one slot
	repo.mu.Lock()
	repo.queue = append(repo.queue, domaindelivery.Job{ID: "otp", MessageID: "m", Recipient: "b@example.net", Attempt: 1})
	repo.mu.Unlock()

	deadline := time.Now().Add(5 * time.Second)
	for !repo.isDelivered("otp") {
		if time.Now().After(deadline) {
			t.Fatal("a later job waited behind a stuck delivery")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if repo.isDelivered("slow") {
		t.Fatal("slow job should still be in flight")
	}
	close(transport.release)
	cancel()
	<-done
	if !repo.isDelivered("slow") {
		t.Fatal("in-flight job was dropped at shutdown instead of being recorded")
	}
}

// leaseRepo answers lease renewals from a script; after it, renewals succeed.
type leaseRepo struct {
	deliveryRepoFake
	answers []error
	renewed int
}

func (r *leaseRepo) RenewLease(context.Context, domaindelivery.Job, string, time.Time, time.Time) error {
	r.renewed++
	if r.renewed <= len(r.answers) {
		return r.answers[r.renewed-1]
	}
	return nil
}

func TestLeaseSurvivesABriefOutageButNotItsOwnEnd(t *testing.T) {
	outage := errors.New("connection refused")
	for name, tc := range map[string]struct {
		answers []error
		lost    error
	}{
		"one failed renewal":           {[]error{outage}, nil},
		"failures until the lease end": {[]error{nil, outage, outage, outage}, outage},
		"job taken by another worker":  {[]error{ErrJobNotFound}, ErrJobNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				repo := &leaseRepo{answers: tc.answers}
				worker := newDeliveryWorkerForTest(t, &repo.deliveryRepoFake, domaindelivery.Result{}, 3, time.Now())
				worker.repo, worker.now = repo, time.Now
				worker.cfg.Lease = time.Minute
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
				defer cancel()
				started := time.Now()
				if err := worker.maintainLease(ctx, domaindelivery.Job{ID: "job"}); !errors.Is(err, tc.lost) {
					t.Fatalf("maintainLease = %v, want %v", err, tc.lost)
				}
				if held := time.Since(started); tc.lost == nil && held < 10*time.Minute {
					t.Fatalf("gave the lease up after %v", held)
				}
			})
		})
	}
}
