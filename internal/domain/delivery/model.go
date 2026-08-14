package delivery

import "time"

type JobStatus string

const (
	StatusPending    JobStatus = "pending"
	StatusProcessing JobStatus = "processing"
	StatusDeferred   JobStatus = "deferred"
	StatusDelivered  JobStatus = "delivered"
	StatusFailed     JobStatus = "failed"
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
	CreatedAt       time.Time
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
