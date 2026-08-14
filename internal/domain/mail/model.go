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
	FromHeader        string
	ReplyToHeader     string
	Subject           string
	Date              *time.Time
	Recipients        []Recipient
	TextBody          string
	HTMLBody          string
	Attachments       []Attachment
}

type BuildAttachment struct {
	Filename    string
	ContentType string
	Content     []byte
}

type BuildInput struct {
	From          string
	To            []string
	CC            []string
	Subject       string
	TextBody      string
	Attachments   []BuildAttachment
	MessageID     string
	DateHeader    string
	InReplyTo     string
	References    string
	AutoSubmitted string
}
