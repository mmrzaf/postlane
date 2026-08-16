package mailbox

import "context"

type Repository interface {
	ListMessages(ctx context.Context, accountID string, opts ListOptions) (Page, error)
	GetMessage(ctx context.Context, accountID, mailboxID string) (MessageDetail, error)
	GetAttachment(ctx context.Context, accountID, attachmentID string) (Attachment, error)
	FolderCounts(ctx context.Context, accountID string) (FolderCounts, error)
	SetRead(ctx context.Context, accountID, mailboxID string, read bool) error
	SetStarred(ctx context.Context, accountID, mailboxID string, starred bool) error
	MoveMessage(ctx context.Context, accountID, mailboxID string, folder Folder) error
	DeleteMessage(ctx context.Context, accountID, mailboxID string) (permanent bool, err error)
	EmptyTrash(ctx context.Context, accountID string, limit int) (deleted int, more bool, err error)
	StorageUsage(ctx context.Context, accountID string) (int64, error)
}
