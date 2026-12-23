package mailbox

import (
	"context"
	"time"
)

// Repository stores mailbox projections. Batch methods ignore ids the account
// does not hold, so a stale selection never touches another account's mail.
type Repository interface {
	ListMessages(ctx context.Context, accountID string, opts ListOptions) (Page, error)
	GetMessage(ctx context.Context, accountID, mailboxID string) (MessageDetail, error)
	// Conversation lists the account's messages that share threadKey, oldest
	// first, one entry per physical message, leaving out Spam and Trash.
	Conversation(ctx context.Context, accountID, threadKey string, limit int) ([]MessageSummary, error)
	// Original returns the message as it was received or sent, with the headers
	// this server added. A positive limit cuts it after that many bytes.
	Original(ctx context.Context, accountID, mailboxID string, limit int) ([]byte, error)
	// Correspondents returns address headers from the account's own mail:
	// recipients it wrote to, then senders it heard from, latest first.
	Correspondents(ctx context.Context, accountID string, limit int) ([]string, error)
	GetAttachment(ctx context.Context, accountID, attachmentID string) (Attachment, error)
	// NewSince counts unread mail that reached Inbox after t.
	NewSince(ctx context.Context, accountID string, t time.Time) (int, error)
	FolderCounts(ctx context.Context, accountID string) (FolderCounts, error)
	SetRead(ctx context.Context, accountID string, mailboxIDs []string, read bool) error
	SetStarred(ctx context.Context, accountID, mailboxID string, starred bool) error
	// MoveMessages and RestoreMessages report each moved message as it exists
	// afterwards; a move can merge into an existing projection.
	MoveMessages(ctx context.Context, accountID string, mailboxIDs []string, folder Folder) ([]Moved, error)
	RestoreMessages(ctx context.Context, accountID string, mailboxIDs []string, from Folder) ([]Moved, error)
	DeleteForever(ctx context.Context, accountID string, mailboxIDs []string) (int, error)
	EmptyTrash(ctx context.Context, accountID string, limit int) (deleted int, more bool, err error)
	StorageUsage(ctx context.Context, accountID string) (int64, error)
}
