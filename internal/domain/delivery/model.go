package delivery

import "time"

type JobStatus string

const (
	StatusPending    JobStatus = "pending"
	StatusProcessing JobStatus = "processing"
	StatusDeferred   JobStatus = "deferred"
	StatusDelivered  JobStatus = "delivered"
	StatusFailed     JobStatus = "failed"
	// StatusExpired means the message outlived its usefulness (an application
	// account TTL) before it was delivered. No bounce is generated.
	StatusExpired JobStatus = "expired"
)

// Queue priorities: lower is claimed first. Transactional mail (one-time codes,
// receipts) must not wait behind bulk traffic.
const (
	PriorityTransactional = 0
	PriorityStandard      = 1
)

type Outcome string

const (
	OutcomeDelivered Outcome = "delivered"
	OutcomeTemporary Outcome = "temporary_failure"
	OutcomePermanent Outcome = "permanent_failure"
)

type Job struct {
	ID              string
	MessageID       string
	Recipient       string
	EnvelopeSender  string
	Attempt         int
	RetryGeneration int
	// QueuedSince is when automatic delivery of this retry generation began: the
	// submission, or the first attempt after an operator asked for a retry.
	QueuedSince time.Time
	// ExpiresAt is zero when the job never expires.
	ExpiresAt time.Time
}

type Message struct {
	ID                 string
	TraceID            string
	InternetMessageID  string
	SubmitterAccountID string
	EnvelopeSender     string
	Raw                []byte
	Subject            string
	FromHeader         string
	CreatedAt          time.Time
	// SuppressBounce is set when the submitter has no mailbox to receive a
	// failure notification (an application account); its backend reads the
	// status API instead.
	SuppressBounce bool
}

type Result struct {
	Outcome    Outcome
	RemoteHost string
	SMTPCode   int
	Response   string
	Err        error
}

type BounceInput struct {
	Domain             string
	Recipient          string
	OriginalSender     string
	OriginalSubject    string
	OriginalMessageID  string
	FailedRecipient    string
	SMTPCode           int
	RemoteResponse     string
	FailureDescription string
	OccurredAt         time.Time
}

type BuiltBounce struct {
	FromHeader string
	Subject    string
	TextBody   string
	RawMessage []byte
}
