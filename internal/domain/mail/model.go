package mail

import "time"

type RecipientType string

const (
	RecipientTo  RecipientType = "to"
	RecipientCC  RecipientType = "cc"
	RecipientBCC RecipientType = "bcc"
)

type Recipient struct {
	Type    RecipientType
	Address string
}

type Attachment struct {
	Filename    string
	ContentType string
	ContentID   string
	Disposition string
	Content     []byte
}

type Parsed struct {
	InternetMessageID string
	// InReplyTo and References hold bracketed msg-ids (RFC 5322 3.6.4); References
	// is space-separated, oldest first, and bounded to its most recent entries.
	InReplyTo  string
	References string
	// Authors are the mailboxes of the From field. It is empty when the message
	// does not have exactly one From field with a readable address.
	Authors []Mailbox
	// FromHeader and ReplyToHeader are readable text that ParseReceivedMailboxes
	// reads back to the same mailboxes, or the decoded field when it names none.
	FromHeader    string
	ReplyToHeader string
	Subject       string
	Date          *time.Time
	Recipients    []Recipient
	TextBody      string
	HTMLBody      string
	// DerivedText is readable text taken from HTMLBody when the message has no
	// text part. It serves previews, search and reply quoting.
	DerivedText string
	Attachments []Attachment
}

type BuildAttachment struct {
	Filename    string
	ContentType string
	Content     []byte
}

type BuildInput struct {
	From     string
	To       []string
	CC       []string
	Subject  string
	TextBody string
	// HTMLBody, when set, is sent beside TextBody as an alternative.
	HTMLBody      string
	Attachments   []BuildAttachment
	MessageID     string
	DateHeader    string
	InReplyTo     string
	References    string
	AutoSubmitted string
}
