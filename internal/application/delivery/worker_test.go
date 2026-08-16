package delivery

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	domaindelivery "postlane/internal/domain/delivery"
)

type deliveryRepoFake struct {
	message   domaindelivery.Message
	delivered bool
	deferred  bool
	failed    bool
	next      time.Time
	bounce    LocalBounce
	result    domaindelivery.Result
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
func (r *deliveryRepoFake) FinishDelivered(_ context.Context, _ domaindelivery.Job, result domaindelivery.Result, _ time.Time) error {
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
	w.process(context.Background(), domaindelivery.Job{ID: "j1", MessageID: "m1", Recipient: "bob@example.net", Attempt: 2, CreatedAt: now.Add(-5 * 24 * time.Hour)})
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
