package submission

import (
	"time"

	"postlane/internal/application/mailtrace"

	"postlane/internal/application/routing"
	"postlane/internal/domain/mail"
)

type SenderIdentity struct {
	Address   string
	LocalPart string
	Default   bool
}

type AttachmentInput struct {
	Filename    string
	ContentType string
	Content     []byte
}

type ComposeInput struct {
	AccountID   string
	From        string
	To          []string
	CC          []string
	BCC         []string
	Subject     string
	TextBody    string
	Attachments []AttachmentInput
	InReplyTo   string
	References  string
}

type RawInput struct {
	AccountID         string
	EnvelopeSender    string
	Recipients        []string
	RawMessage        []byte
	TransportReceived *mailtrace.Received
}

type StoredMessage struct {
	TraceID            string
	SubmitterAccountID string
	SenderAddressID    string
	EnvelopeSender     string
	Parsed             mail.Parsed
	RawMessage         []byte
	EnvelopeRecipients []string
	ExternalRecipients []string
	LocalDeliveries    []routing.MailboxDelivery
	HiddenRecipients   []string
	SubmittedAt        time.Time
}

type SubmitResult struct {
	MessageID      string
	TraceID        string
	RecipientCount int
}
