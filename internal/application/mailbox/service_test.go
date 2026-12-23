package mailbox

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const ownedID = "550e8400-e29b-41d4-a716-446655440000"

type fakeRepo struct {
	detail       MessageDetail
	conversation []MessageSummary
	moved        Folder
	restoredFrom Folder
	ids          []string
	read         *bool
	listed       ListOptions
	original     []byte
	people       []string
}

func (r *fakeRepo) ListMessages(_ context.Context, _ string, opts ListOptions) (Page, error) {
	r.listed = opts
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
func (r *fakeRepo) Original(_ context.Context, _, _ string, limit int) ([]byte, error) {
	if limit > 0 && len(r.original) > limit {
		return r.original[:limit], nil
	}
	return r.original, nil
}
func (r *fakeRepo) Correspondents(context.Context, string, int) ([]string, error) {
	return r.people, nil
}
func (r *fakeRepo) GetAttachment(context.Context, string, string) (Attachment, error) {
	return Attachment{}, ErrAttachmentNotFound
}
func (r *fakeRepo) FolderCounts(context.Context, string) (FolderCounts, error) {
	return FolderCounts{}, nil
}
func (r *fakeRepo) NewSince(context.Context, string, time.Time) (int, error) { return 0, nil }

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

func TestListAcceptsViewsAndParsesTheQuery(t *testing.T) {
	t.Parallel()
	repo := &fakeRepo{}
	service, err := NewService(repo)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.List(context.Background(), "a1", ListOptions{View: ViewAll, Query: " from:jane plan "}); err != nil {
		t.Fatal(err)
	}
	if repo.listed.Search.Text != "plan" || len(repo.listed.Search.From) != 1 {
		t.Fatalf("search = %+v", repo.listed.Search)
	}
	if _, err := service.List(context.Background(), "a1", ListOptions{}); err != nil || repo.listed.View != "inbox" {
		t.Fatalf("default view = %q, %v", repo.listed.View, err)
	}
	if _, err := service.List(context.Background(), "a1", ListOptions{View: "drafts"}); !errors.Is(err, ErrInvalidFolder) {
		t.Fatalf("unknown view: %v", err)
	}
}

func TestHeadersEndAtTheBody(t *testing.T) {
	t.Parallel()
	long := "X-Long: " + strings.Repeat("a", 900) + "\r\n"
	for name, tc := range map[string]struct{ raw, want string }{
		"whole":     {"A: 1\r\nB: 2\r\n\r\nbody\r\n", "A: 1\r\nB: 2\r\n"},
		"no body":   {"A: 1\r\n", "A: 1\r\n"},
		"too large": {strings.Repeat(long, 100), strings.Repeat(long, maxHeaderBytes/len(long))},
	} {
		service, err := NewService(&fakeRepo{original: []byte(tc.raw)})
		if err != nil {
			t.Fatal(err)
		}
		got, err := service.Headers(context.Background(), "a1", ownedID)
		if err != nil || string(got) != tc.want {
			t.Errorf("%s: got %d bytes, want %d; %v", name, len(got), len(tc.want), err)
		}
	}
}

func TestUnsubscribeIsOfferedOnlyForReceivedMailThatIsNotSpam(t *testing.T) {
	t.Parallel()
	service, err := NewService(&fakeRepo{original: []byte("From: news@example.net\r\nnot a field\r\nList-Unsubscribe: <mailto:leave@example.net>\r\n\r\nx")})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		detail MessageDetail
		want   string
	}{
		"received": {MessageDetail{Folder: FolderInbox, Check: &SenderCheck{}}, "leave@example.net"},
		"spam":     {MessageDetail{Folder: FolderSpam, Check: &SenderCheck{}}, ""},
		"own mail": {MessageDetail{Folder: FolderSent}, ""},
	} {
		tc.detail.MailboxID = ownedID
		got, err := service.Unsubscribe(context.Background(), "a1", tc.detail)
		if err != nil || got.Address != tc.want {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

func TestCorrespondentsAreUniqueNamedAndReachable(t *testing.T) {
	t.Parallel()
	service, err := NewService(&fakeRepo{people: []string{
		"jane@example.net", "Sam <sam@example.net>, bob@example.net", "unreadable",
		`"Doe, Jane" <JANE@example.net>`, "Shop <no-reply@example.net>", "MAILER-DAEMON@example.net",
	}})
	if err != nil {
		t.Fatal(err)
	}
	people, err := service.Correspondents(context.Background(), "a1")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, person := range people {
		got = append(got, person.String())
	}
	want := []string{`"Doe, Jane" <jane@example.net>`, "Sam <sam@example.net>", "bob@example.net"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}
