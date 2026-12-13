package mailbox

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
)

const ownedID = "550e8400-e29b-41d4-a716-446655440000"

type fakeRepo struct {
	detail       MessageDetail
	conversation []MessageSummary
	moved        Folder
	restoredFrom Folder
	ids          []string
	read         *bool
}

func (r *fakeRepo) ListMessages(context.Context, string, ListOptions) (Page, error) {
	return Page{}, nil
}
func (r *fakeRepo) GetMessage(_ context.Context, accountID, mailboxID string) (MessageDetail, error) {
	if accountID != "a1" || mailboxID != ownedID {
		return MessageDetail{}, ErrMessageNotFound
	}
	return r.detail, nil
}
func (r *fakeRepo) Conversation(context.Context, string, string, int) ([]MessageSummary, error) {
	return r.conversation, nil
}
func (r *fakeRepo) GetAttachment(context.Context, string, string) (Attachment, error) {
	return Attachment{}, ErrAttachmentNotFound
}
func (r *fakeRepo) FolderCounts(context.Context, string) (FolderCounts, error) {
	return FolderCounts{}, nil
}
func (r *fakeRepo) SetRead(_ context.Context, _ string, ids []string, value bool) error {
	r.ids, r.read = ids, &value
	return nil
}
func (r *fakeRepo) SetStarred(context.Context, string, string, bool) error { return nil }
func (r *fakeRepo) MoveMessages(_ context.Context, _ string, ids []string, folder Folder) ([]Moved, error) {
	r.ids, r.moved = ids, folder
	return movedTo(ids, folder), nil
}
func (r *fakeRepo) RestoreMessages(_ context.Context, _ string, ids []string, from Folder) ([]Moved, error) {
	r.ids, r.restoredFrom = ids, from
	return movedTo(ids, FolderInbox), nil
}

func movedTo(ids []string, folder Folder) []Moved {
	moved := make([]Moved, len(ids))
	for i, id := range ids {
		moved[i] = Moved{ID: id, Folder: folder}
	}
	return moved
}
func (r *fakeRepo) DeleteForever(_ context.Context, _ string, ids []string) (int, error) {
	r.ids = ids
	return len(ids), nil
}
func (r *fakeRepo) EmptyTrash(context.Context, string, int) (int, bool, error) { return 0, false, nil }
func (r *fakeRepo) StorageUsage(context.Context, string) (int64, error)        { return 0, nil }

func TestOpenMarksOnlyAccountScopedCopyRead(t *testing.T) {
	t.Parallel()
	repo := &fakeRepo{detail: MessageDetail{MailboxID: ownedID, IsRead: false}}
	service, _ := NewService(repo)
	detail, err := service.Open(context.Background(), "a1", ownedID)
	if err != nil {
		t.Fatal(err)
	}
	if !detail.IsRead || repo.read == nil || !*repo.read || !slices.Equal(repo.ids, []string{ownedID}) {
		t.Fatalf("message was not marked read")
	}
	if _, err := service.Open(context.Background(), "other", ownedID); !errors.Is(err, ErrMessageNotFound) {
		t.Fatalf("cross-account open err=%v", err)
	}
}

func TestMoveOnlyToUserFoldersAndRestoreReachesAnyFolder(t *testing.T) {
	t.Parallel()
	repo := &fakeRepo{}
	service, _ := NewService(repo)
	if _, err := service.Move(context.Background(), "a1", []string{ownedID}, FolderSent); !errors.Is(err, ErrInvalidFolder) {
		t.Fatalf("move to sent err=%v", err)
	}
	if _, err := service.Move(context.Background(), "a1", []string{ownedID}, FolderTrash); err != nil || repo.moved != FolderTrash {
		t.Fatalf("move to trash err=%v folder=%q", err, repo.moved)
	}
	if _, err := service.Restore(context.Background(), "a1", []string{ownedID}, FolderTrash); err != nil || repo.restoredFrom != FolderTrash {
		t.Fatalf("restore err=%v from=%q", err, repo.restoredFrom)
	}
	if _, err := service.Restore(context.Background(), "a1", []string{ownedID}, "drafts"); !errors.Is(err, ErrInvalidFolder) {
		t.Fatalf("restore from unknown folder err=%v", err)
	}
}

func TestSelectionDropsMalformedIDsAndIsBounded(t *testing.T) {
	t.Parallel()
	repo := &fakeRepo{}
	service, _ := NewService(repo)
	if _, err := service.Move(context.Background(), "a1", []string{"x", " " + ownedID + " "}, FolderArchive); err != nil || !slices.Equal(repo.ids, []string{ownedID}) {
		t.Fatalf("ids=%v err=%v", repo.ids, err)
	}
	if _, err := service.Move(context.Background(), "a1", []string{"not-a-uuid"}, FolderArchive); !errors.Is(err, ErrNothingSelected) {
		t.Fatalf("empty selection err=%v", err)
	}
	many := make([]string, MaxSelection+1)
	for i := range many {
		many[i] = fmt.Sprintf("550e8400-e29b-41d4-a716-%012d", i)
	}
	if _, err := service.DeleteForever(context.Background(), "a1", many); !errors.Is(err, ErrTooManySelected) {
		t.Fatalf("oversized selection err=%v", err)
	}
}

func TestConversationNeedsTwoMessages(t *testing.T) {
	t.Parallel()
	repo := &fakeRepo{conversation: []MessageSummary{{MessageID: "m1"}, {MessageID: "m2"}}}
	service, _ := NewService(repo)
	all, err := service.Conversation(context.Background(), "a1", MessageDetail{MessageID: "m2", ThreadKey: "<root@x>"})
	if err != nil || len(all) != 2 {
		t.Fatalf("all=%v err=%v", all, err)
	}
	repo.conversation = repo.conversation[:1]
	if alone, _ := service.Conversation(context.Background(), "a1", MessageDetail{MessageID: "m1", ThreadKey: "<root@x>"}); alone != nil {
		t.Fatalf("single message has conversation %v", alone)
	}
	if none, _ := service.Conversation(context.Background(), "a1", MessageDetail{MessageID: "m2"}); none != nil {
		t.Fatalf("message without thread key has conversation %v", none)
	}
}

func TestCommonFolderNamesOneDestinationOnly(t *testing.T) {
	same := []Moved{{ID: "a", Folder: FolderArchive}, {ID: "b", Folder: FolderArchive}}
	if got := CommonFolder(same); got != FolderArchive {
		t.Fatalf("CommonFolder(same) = %q", got)
	}
	mixed := append(same, Moved{ID: "c", Folder: FolderInbox})
	if got := CommonFolder(mixed); got != "" {
		t.Fatalf("CommonFolder(mixed) = %q, want none", got)
	}
	if got := CommonFolder(nil); got != "" {
		t.Fatalf("CommonFolder(nil) = %q", got)
	}
	if ids := MovedIDs(mixed); len(ids) != 3 || ids[2] != "c" {
		t.Fatalf("MovedIDs = %v", ids)
	}
}
