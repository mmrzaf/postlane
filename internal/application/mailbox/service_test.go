package mailbox

import (
	"context"
	"errors"
	"testing"
)

type fakeRepo struct {
	detail MessageDetail
	moved  Folder
	read   *bool
}

func (r *fakeRepo) ListMessages(context.Context, string, ListOptions) (Page, error) {
	return Page{}, nil
}
func (r *fakeRepo) GetMessage(_ context.Context, accountID, mailboxID string) (MessageDetail, error) {
	if accountID != "a1" || mailboxID != "550e8400-e29b-41d4-a716-446655440000" {
		return MessageDetail{}, ErrMessageNotFound
	}
	return r.detail, nil
}
func (r *fakeRepo) GetAttachment(context.Context, string, string) (Attachment, error) {
	return Attachment{}, ErrAttachmentNotFound
}
func (r *fakeRepo) FolderCounts(context.Context, string) (FolderCounts, error) {
	return FolderCounts{}, nil
}
func (r *fakeRepo) SetRead(_ context.Context, accountID, mailboxID string, value bool) error {
	if accountID != "a1" || mailboxID != "550e8400-e29b-41d4-a716-446655440000" {
		return ErrMessageNotFound
	}
	r.read = &value
	return nil
}
func (r *fakeRepo) SetStarred(context.Context, string, string, bool) error { return nil }
func (r *fakeRepo) MoveMessage(_ context.Context, accountID, mailboxID string, folder Folder) error {
	if accountID != "a1" || mailboxID != "550e8400-e29b-41d4-a716-446655440000" {
		return ErrMessageNotFound
	}
	r.moved = folder
	return nil
}
func (r *fakeRepo) DeleteMessage(_ context.Context, accountID, mailboxID string) (bool, error) {
	if accountID != "a1" || mailboxID != "550e8400-e29b-41d4-a716-446655440000" {
		return false, ErrMessageNotFound
	}
	r.moved = FolderTrash
	return false, nil
}
func (r *fakeRepo) EmptyTrash(context.Context, string, int) (int, bool, error) { return 0, false, nil }
func (r *fakeRepo) StorageUsage(context.Context, string) (int64, error)        { return 0, nil }

func TestOpenMarksOnlyAccountScopedCopyRead(t *testing.T) {
	t.Parallel()
	repo := &fakeRepo{detail: MessageDetail{MailboxID: "550e8400-e29b-41d4-a716-446655440000", IsRead: false}}
	service, _ := NewService(repo)
	detail, err := service.Open(context.Background(), "a1", "550e8400-e29b-41d4-a716-446655440000")
	if err != nil {
		t.Fatal(err)
	}
	if !detail.IsRead || repo.read == nil || !*repo.read {
		t.Fatalf("message was not marked read")
	}
	if _, err := service.Open(context.Background(), "other", "550e8400-e29b-41d4-a716-446655440000"); !errors.Is(err, ErrMessageNotFound) {
		t.Fatalf("cross-account open err=%v", err)
	}
}
func TestMoveRejectsSentAndDeleteUsesTrash(t *testing.T) {
	t.Parallel()
	repo := &fakeRepo{}
	service, _ := NewService(repo)
	if err := service.Move(context.Background(), "a1", "550e8400-e29b-41d4-a716-446655440000", FolderSent); !errors.Is(err, ErrInvalidFolder) {
		t.Fatalf("move to sent err=%v", err)
	}
	if _, err := service.Delete(context.Background(), "a1", "550e8400-e29b-41d4-a716-446655440000"); err != nil {
		t.Fatal(err)
	}
	if repo.moved != FolderTrash {
		t.Fatalf("delete moved to %q", repo.moved)
	}
}
