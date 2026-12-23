package submission

import (
	"time"

	"postlane/internal/application/mailtrace"
	"postlane/internal/application/routing"
	"postlane/internal/domain/mail"
)

// SenderIdentity is an address an account may send from.
type SenderIdentity struct {
	ID        string
	Address   string
	LocalPart string
	Default   bool
	// SenderName is the account's own name for this address, empty when it
	// uses the account's display name.
	SenderName string
	// Name is what From shows: SenderName, else the account's display name.
	Name string
}

// FromHeader renders the identity as an RFC 5322 mailbox, with the name
// encoded as RFC 2047 when it is not ASCII.
func (s SenderIdentity) FromHeader() string {
	return mail.Mailbox{Name: s.Name, Address: s.Address}.Header()
}

type AttachmentInput struct {
	Filename    string
	ContentType string
	Content     []byte
}

type ComposeInput struct {
	AccountID string
	From      string
	To        []string
	CC        []string
	BCC       []string
	Subject   string
	TextBody  string
	// HTMLBody, when set, is TextBody laid out for mail clients that show HTML.
	// It must say the same: the sender's and local copies show the text.
	HTMLBody    string
	Attachments []AttachmentInput
	InReplyTo   string
	References  string
	// SubmissionKey is an opaque value issued with the compose form. Sending the
	// same form twice (double click, reload, back button) carries the same key, so
	// the second request is recognised instead of sending the message again.
	SubmissionKey string
}

type RawInput struct {
	AccountID string
	// Application selects the application-account sending budget, queue
	// priority and mailbox behaviour.
	Application bool
	// MessageTTL, when positive, is how long the queued message stays worth
	// delivering (the application account's setting).
	MessageTTL time.Duration
	// CredentialVersion is the account credential version verified at SMTP AUTH.
	// Storage re-checks it so a reset or MFA enablement ends open sessions.
	CredentialVersion *int64
	// AppCredentialID, when set, is the application credential that must still
	// be active; CredentialVersion is then ignored.
	AppCredentialID string
	EnvelopeSender  string
	Recipients      []string
	RawMessage      []byte
	// TransportReceived describes the SMTP session for the Received header. The
	// service fills in the trace id, so the header names the queued message.
	TransportReceived *mailtrace.Received
}

type StoredMessage struct {
	TraceID                    string
	SubmitterAccountID         string
	SubmitterCredentialVersion *int64
	SubmitterAppCredentialID   string
	SenderAddressID            string
	EnvelopeSender             string
	Parsed                     mail.Parsed
	RawMessage                 []byte
	EnvelopeRecipients         []string
	ExternalRecipients         []string
	LocalDeliveries            []routing.MailboxDelivery
	HiddenRecipients           []string
	SubmittedAt                time.Time
	// SkipSentCopy is set for accounts without a mailbox anyone reads.
	SkipSentCopy bool
	// Priority and ExpiresAt come from the submitting account, never from the
	// message.
	Priority  int
	ExpiresAt *time.Time
	// Fingerprint identifies the submission for idempotency. Empty for mail
	// Postlane itself composed.
	Fingerprint []byte
}

type SubmitResult struct {
	MessageID string
	// SentCopyID is the submitter's own copy in Sent; empty when there is none.
	SentCopyID     string
	TraceID        string
	RecipientCount int
	// Duplicate is true when the submitting account had already submitted a
	// message with this Message-ID; nothing new was queued.
	Duplicate bool
}
