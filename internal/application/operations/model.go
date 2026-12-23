package operations

import "time"

type Summary struct {
	GeneratedAt time.Time
	StartedAt   time.Time
	Uptime      time.Duration

	AccountsTotal    int64
	AccountsActive   int64
	AccountsDisabled int64
	AddressesTotal   int64
	AddressesEnabled int64
	SessionsActive   int64

	MessagesTotal    int64
	MessagesInbound  int64
	MessagesOutbound int64
	MessagesSystem   int64
	SpamMessages     int64
	AttachmentsTotal int64

	QueuePending    int64
	QueueProcessing int64
	QueueDeferred   int64
	QueueDelivered  int64
	QueueFailed     int64
	QueueExpired    int64
	// How long the longest-waiting runnable job has been due. Zero means nothing
	// is waiting. A growing transactional value is the signal that OTP-style mail is late.
	OldestDueTransactionalSeconds float64
	OldestDueStandardSeconds      float64

	DatabaseBytes           int64
	LogicalMailStorageBytes int64
	RawMessageBytes         int64
	AttachmentBytes         int64

	SecurityLast24h SecuritySummary
}

type SecuritySummary struct {
	Evaluated  int64
	Spam       int64
	SPFFail    int64
	DKIMFail   int64
	DMARCFail  int64
	DMARCPass  int64
	AuthErrors int64
}

type QueueFilter struct {
	Status string
	Limit  int
}

type QueueJob struct {
	ID              string
	MessageID       string
	TraceID         string
	Sender          string
	Recipient       string
	Subject         string
	Status          string
	AttemptCount    int
	RetryGeneration int
	NextAttemptAt   time.Time
	LastSMTPCode    int
	LastError       string
	CreatedAt       time.Time
	UpdatedAt       time.Time
	DeliveredAt     *time.Time
	FailedAt        *time.Time
}

type DeliveryAttempt struct {
	Generation    int
	AttemptNumber int
	Outcome       string
	RemoteHost    string
	SMTPCode      int
	Response      string
	ErrorText     string
	FinishedAt    time.Time
}

type JobDetail struct {
	Job      QueueJob
	Attempts []DeliveryAttempt
}

// OldestDueSeconds is the longer of the two waits.
func (s Summary) OldestDueSeconds() float64 {
	return max(s.OldestDueTransactionalSeconds, s.OldestDueStandardSeconds)
}

func (s Summary) GaugeMetrics() map[string]float64 {
	return map[string]float64{
		"accounts_total":                            float64(s.AccountsTotal),
		"accounts_active":                           float64(s.AccountsActive),
		"accounts_disabled":                         float64(s.AccountsDisabled),
		"addresses_total":                           float64(s.AddressesTotal),
		"addresses_enabled":                         float64(s.AddressesEnabled),
		"sessions_active":                           float64(s.SessionsActive),
		"messages_total":                            float64(s.MessagesTotal),
		"messages_inbound":                          float64(s.MessagesInbound),
		"messages_outbound":                         float64(s.MessagesOutbound),
		"messages_system":                           float64(s.MessagesSystem),
		"messages_spam":                             float64(s.SpamMessages),
		"attachments_total":                         float64(s.AttachmentsTotal),
		"delivery_queue_pending":                    float64(s.QueuePending),
		"delivery_queue_processing":                 float64(s.QueueProcessing),
		"delivery_queue_deferred":                   float64(s.QueueDeferred),
		"delivery_queue_delivered":                  float64(s.QueueDelivered),
		"delivery_queue_failed":                     float64(s.QueueFailed),
		"delivery_queue_expired":                    float64(s.QueueExpired),
		"delivery_oldest_due_transactional_seconds": s.OldestDueTransactionalSeconds,
		"delivery_oldest_due_standard_seconds":      s.OldestDueStandardSeconds,
		"database_bytes":                            float64(s.DatabaseBytes),
		"logical_mail_storage_bytes":                float64(s.LogicalMailStorageBytes),
		"raw_message_bytes":                         float64(s.RawMessageBytes),
		"attachment_bytes":                          float64(s.AttachmentBytes),
		"security_evaluated_24h":                    float64(s.SecurityLast24h.Evaluated),
		"security_spam_24h":                         float64(s.SecurityLast24h.Spam),
		"security_spf_fail_24h":                     float64(s.SecurityLast24h.SPFFail),
		"security_dkim_fail_24h":                    float64(s.SecurityLast24h.DKIMFail),
		"security_dmarc_fail_24h":                   float64(s.SecurityLast24h.DMARCFail),
		"security_dmarc_pass_24h":                   float64(s.SecurityLast24h.DMARCPass),
	}
}

type LogEntry struct {
	Time       time.Time
	Level      string
	Message    string
	Attributes []LogAttribute
}

type LogAttribute struct {
	Key   string
	Value string
}
