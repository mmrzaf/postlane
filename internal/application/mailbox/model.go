package mailbox

import "time"

type Folder string

const (
	FolderInbox   Folder = "inbox"
	FolderSent    Folder = "sent"
	FolderSpam    Folder = "spam"
	FolderTrash   Folder = "trash"
	FolderArchive Folder = "archive"
)

func (f Folder) Valid() bool {
	switch f {
	case FolderInbox, FolderSent, FolderSpam, FolderTrash, FolderArchive:
		return true
	default:
		return false
	}
}

func (f Folder) UserMovable() bool {
	switch f {
	case FolderInbox, FolderSpam, FolderTrash, FolderArchive:
		return true
	default:
		return false
	}
}

type ListOptions struct {
	Folder Folder
	Query  string
	Limit  int
	Offset int
}

type MessageSummary struct {
	MailboxID     string
	MessageID     string
	Correspondent string
	Subject       string
	Preview       string
	Folder        Folder
	IsRead        bool
	IsStarred     bool
	HasHTML       bool
	HasAttachment bool
	ReceivedAt    time.Time
}

type Page struct {
	Messages []MessageSummary
	Total    int
	Limit    int
	Offset   int
}

type Recipient struct {
	Type    string
	Address string
}

type Attachment struct {
	ID          string
	Filename    string
	ContentType string
	SizeBytes   int64
	Content     []byte
}

type AttachmentMeta struct {
	ID          string
	Filename    string
	ContentType string
	SizeBytes   int64
}

type MessageDetail struct {
	MailboxID         string
	MessageID         string
	TraceID           string
	InternetMessageID string
	EnvelopeSender    string
	EnvelopeRecipient string
	From              string
	ReplyTo           string
	Subject           string
	TextBody          string
	HTMLBody          string
	Folder            Folder
	IsRead            bool
	IsStarred         bool
	ReceivedAt        time.Time
	MessageDate       *time.Time
	Recipients        []Recipient
	Attachments       []AttachmentMeta
}

type FolderCounts map[Folder]int
