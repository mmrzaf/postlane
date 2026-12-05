package delivery

import (
	"context"
	"time"

	domaindelivery "postlane/internal/domain/delivery"
)

type Repository interface {
	RecoverExpired(ctx context.Context, now time.Time) error
	ClaimDue(ctx context.Context, workerID string, now time.Time, limit int, lease time.Duration) ([]domaindelivery.Job, error)
	RenewLease(ctx context.Context, job domaindelivery.Job, workerID string, now, leaseUntil time.Time) error
	LoadMessage(ctx context.Context, messageID string) (domaindelivery.Message, error)
	FinishDelivered(ctx context.Context, job domaindelivery.Job, result domaindelivery.Result, finishedAt time.Time) error
	FinishDeferred(ctx context.Context, job domaindelivery.Job, result domaindelivery.Result, nextAttempt time.Time, finishedAt time.Time) error
	// ExpireDue ends queued jobs whose expiry has passed and reports how many.
	ExpireDue(ctx context.Context, now time.Time) (int, error)
	FinishExpired(ctx context.Context, job domaindelivery.Job, result domaindelivery.Result, finishedAt time.Time) error
	FinishFailed(ctx context.Context, job domaindelivery.Job, result domaindelivery.Result, finishedAt time.Time) error
	FinishFailedWithBounce(ctx context.Context, job domaindelivery.Job, result domaindelivery.Result, bounce LocalBounce, finishedAt time.Time) error
}

type Transport interface {
	Deliver(ctx context.Context, job domaindelivery.Job, message domaindelivery.Message) domaindelivery.Result
}

type BounceBuilder interface {
	BuildFailure(input domaindelivery.BounceInput) (domaindelivery.BuiltBounce, error)
}

type LocalBounce struct {
	TraceID           string
	AccountID         string
	EnvelopeRecipient string
	FromHeader        string
	Subject           string
	TextBody          string
	RawMessage        []byte
	CreatedAt         time.Time
}
