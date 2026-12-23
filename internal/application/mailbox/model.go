package mailbox

import (
	"time"

	"postlane/internal/domain/authentication"
)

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

// View is a list of messages: one folder, or a selection across folders.
type View string

const (
	// ViewAll lists every folder, Spam and Trash included.
	ViewAll View = "all"
	// ViewStarred lists starred messages outside Spam and Trash.
	ViewStarred View = "starred"
)

// Folder is the folder the view lists, or "" when it spans several.
func (v View) Folder() Folder {
	if folder := Folder(v); folder.Valid() {
		return folder
	}
	return ""
}

func (v View) Valid() bool {
	return v == ViewAll || v == ViewStarred || v.Folder() != ""
}

type ListOptions struct {
	View  View
	Query string
	// Search is Query parsed; the service fills it in.
	Search Search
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
	ContentID   string
	Filename    string
	ContentType string
	SizeBytes   int64
}

type MessageDetail struct {
	MailboxID         string
	MessageID         string
	TraceID           string
	InternetMessageID string
	InReplyTo         string
	References        string
	EnvelopeSender    string
	EnvelopeRecipient string
	From              string
	ReplyTo           string
	Subject           string
	TextBody          string
	HTMLBody          string
	DerivedText       string
	// ThreadKey names the conversation; empty when the message carries no ids.
	ThreadKey string
	Folder    Folder
	// PreviousFolder is the folder the message last left, where Restore
	// returns it; empty when it never moved.
	PreviousFolder Folder
	IsRead         bool
	IsStarred      bool
	ReceivedAt     time.Time
	MessageDate    *time.Time
	Recipients     []Recipient
	Attachments    []AttachmentMeta
	// Check is what the server found out about the sender when the message
	// arrived; nil for mail that was sent from here.
	Check *SenderCheck
}

// SenderCheck holds the authentication results of a received message.
type SenderCheck struct {
	// Domain is the one in the From header, which DMARC speaks for.
	Domain string
	SPF    authentication.Result
	DKIM   authentication.Result
	DMARC  authentication.Result
	// Reasons are the signals that counted toward Spam.
	Reasons []string
}

// RestoreFolder is where Restore sends the message from Trash.
func (d MessageDetail) RestoreFolder() Folder {
	if d.PreviousFolder == "" || d.PreviousFolder == FolderTrash {
		return FolderInbox
	}
	return d.PreviousFolder
}

// ReadableText is the message as plain text: the sender's text part, or text
// derived from the HTML part when there is none.
func (d MessageDetail) ReadableText() string {
	if d.TextBody != "" {
		return d.TextBody
	}
	return d.DerivedText
}

// FolderCounts holds the number of unread messages per folder.
type FolderCounts map[Folder]int

// Moved is a message after a move: the projection's id, which a merge can
// change, and the folder it is now in.
type Moved struct {
	ID     string
	Folder Folder
}

// MovedIDs lists the ids of moved messages, for Undo.
func MovedIDs(moved []Moved) []string {
	ids := make([]string, len(moved))
	for i, m := range moved {
		ids[i] = m.ID
	}
	return ids
}

// CommonFolder is the folder every moved message is now in, or "" when they
// went to different folders or nothing moved.
func CommonFolder(moved []Moved) Folder {
	if len(moved) == 0 {
		return ""
	}
	for _, m := range moved[1:] {
		if m.Folder != moved[0].Folder {
			return ""
		}
	}
	return moved[0].Folder
}
