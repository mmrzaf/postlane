package mailbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"postlane/internal/domain/identifier"
	domainmail "postlane/internal/domain/mail"
	"postlane/internal/domain/textutil"
)

var (
	ErrMessageNotFound    = errors.New("mailbox message not found")
	ErrAttachmentNotFound = errors.New("attachment not found")
	ErrInvalidFolder      = errors.New("invalid mailbox folder")
	ErrInvalidQuery       = errors.New("invalid search query")
	ErrNothingSelected    = errors.New("no messages selected")
	ErrTooManySelected    = errors.New("too many messages selected")
)

// MaxSelection bounds one batch action. It matches the largest list page.
const MaxSelection = 100

// conversationLimit bounds the conversation shown beside a message.
const conversationLimit = 50

type Service struct{ repo Repository }

func NewService(repo Repository) (*Service, error) {
	if repo == nil {
		return nil, errors.New("mailbox repository is required")
	}
	return &Service{repo: repo}, nil
}

func (s *Service) List(ctx context.Context, accountID string, opts ListOptions) (Page, error) {
	if strings.TrimSpace(accountID) == "" {
		return Page{}, ErrMessageNotFound
	}
	if opts.View == "" {
		opts.View = View(FolderInbox)
	}
	if !opts.View.Valid() {
		return Page{}, ErrInvalidFolder
	}
	opts.Query = strings.TrimSpace(opts.Query)
	// PostgreSQL text holds neither invalid UTF-8 nor NUL, so no message matches.
	if len(opts.Query) > 500 || textutil.ValidText(opts.Query) != opts.Query {
		return Page{}, ErrInvalidQuery
	}
	opts.Search = ParseSearch(opts.Query)
	if opts.Limit <= 0 {
		opts.Limit = 50
	}
	if opts.Limit > 100 {
		opts.Limit = 100
	}
	if opts.Offset < 0 {
		opts.Offset = 0
	}
	page, err := s.repo.ListMessages(ctx, accountID, opts)
	if err != nil {
		return Page{}, fmt.Errorf("list mailbox messages: %w", err)
	}
	return page, nil
}

func (s *Service) Open(ctx context.Context, accountID, mailboxID string) (MessageDetail, error) {
	if !identifier.ValidUUID(mailboxID) {
		return MessageDetail{}, ErrMessageNotFound
	}
	detail, err := s.repo.GetMessage(ctx, accountID, mailboxID)
	if err != nil {
		return MessageDetail{}, err
	}
	if !detail.IsRead {
		if err := s.repo.SetRead(ctx, accountID, []string{mailboxID}, true); err != nil {
			return MessageDetail{}, fmt.Errorf("mark message read: %w", err)
		}
		detail.IsRead = true
	}
	return detail, nil
}

func (s *Service) Attachment(ctx context.Context, accountID, attachmentID string) (Attachment, error) {
	if !identifier.ValidUUID(attachmentID) {
		return Attachment{}, ErrAttachmentNotFound
	}
	attachment, err := s.repo.GetAttachment(ctx, accountID, attachmentID)
	if err != nil {
		return Attachment{}, err
	}
	return attachment, nil
}

func (s *Service) Counts(ctx context.Context, accountID string) (FolderCounts, error) {
	counts, err := s.repo.FolderCounts(ctx, accountID)
	if err != nil {
		return nil, fmt.Errorf("count mailbox folders: %w", err)
	}
	return counts, nil
}

// NewSince counts the unread messages that reached Inbox after t.
func (s *Service) NewSince(ctx context.Context, accountID string, t time.Time) (int, error) {
	return s.repo.NewSince(ctx, accountID, t)
}

// Conversation lists the messages of detail's conversation, oldest first and
// including detail itself, or nothing when detail stands alone.
func (s *Service) Conversation(ctx context.Context, accountID string, detail MessageDetail) ([]MessageSummary, error) {
	if detail.ThreadKey == "" {
		return nil, nil
	}
	messages, err := s.repo.Conversation(ctx, accountID, detail.ThreadKey, conversationLimit)
	if err != nil {
		return nil, fmt.Errorf("list conversation: %w", err)
	}
	if len(messages) < 2 {
		return nil, nil
	}
	return messages, nil
}

// maxHeaderBytes bounds the header block shown for a message and searched for
// how to unsubscribe.
const maxHeaderBytes = 64 * 1024

// Original returns the complete message for download.
func (s *Service) Original(ctx context.Context, accountID, mailboxID string) ([]byte, error) {
	return s.original(ctx, accountID, mailboxID, 0)
}

// Headers returns the message's header block, cut at maxHeaderBytes.
func (s *Service) Headers(ctx context.Context, accountID, mailboxID string) ([]byte, error) {
	raw, err := s.original(ctx, accountID, mailboxID, maxHeaderBytes)
	if err != nil {
		return nil, err
	}
	if end := bytes.Index(raw, []byte("\r\n\r\n")); end >= 0 {
		return raw[:end+2], nil
	}
	return raw[:bytes.LastIndexByte(raw, '\n')+1], nil
}

func (s *Service) original(ctx context.Context, accountID, mailboxID string, limit int) ([]byte, error) {
	if !identifier.ValidUUID(mailboxID) {
		return nil, ErrMessageNotFound
	}
	return s.repo.Original(ctx, accountID, mailboxID, limit)
}

// Unsubscribe reads how to leave the mailing list a received message came
// from. Spam gets none: answering it only confirms that the address is read.
func (s *Service) Unsubscribe(ctx context.Context, accountID string, detail MessageDetail) (domainmail.Unsubscribe, error) {
	if detail.Check == nil || detail.Folder == FolderSpam || detail.Folder == FolderTrash {
		return domainmail.Unsubscribe{}, nil
	}
	headers, err := s.Headers(ctx, accountID, detail.MailboxID)
	if err != nil {
		return domainmail.Unsubscribe{}, err
	}
	header, _, err := domainmail.ReadMessage(append(headers, '\r', '\n'))
	if err != nil && !errors.Is(err, domainmail.ErrMalformedHeader) {
		return domainmail.Unsubscribe{}, nil
	}
	return domainmail.ParseUnsubscribe(header), nil
}

const (
	// maxCorrespondents bounds the suggestions on the compose page.
	maxCorrespondents = 200
	// recentCorrespondence is how much recent mail suggestions are drawn from.
	recentCorrespondence = 1000
)

// Correspondents suggests addresses for a new message: people the account
// wrote to first, then people it heard from. Mailboxes that say they are not
// read are left out.
func (s *Service) Correspondents(ctx context.Context, accountID string) ([]domainmail.Mailbox, error) {
	headers, err := s.repo.Correspondents(ctx, accountID, recentCorrespondence)
	if err != nil {
		return nil, fmt.Errorf("list correspondents: %w", err)
	}
	var people []domainmail.Mailbox
	position := make(map[string]int)
	for _, value := range headers {
		parsed, err := domainmail.ParseReceivedMailboxes(value)
		if err != nil {
			continue
		}
		for _, person := range parsed {
			key := strings.ToLower(person.Address)
			if at, known := position[key]; known {
				// A bare recipient address gets its name from mail it sent.
				if people[at].Name == "" {
					people[at].Name = person.Name
				}
				continue
			}
			if unattended(key) || len(people) == maxCorrespondents {
				continue
			}
			position[key] = len(people)
			people = append(people, person)
		}
	}
	return people, nil
}

func unattended(address string) bool {
	local, _, _ := strings.Cut(address, "@")
	local = strings.NewReplacer("-", "", "_", "", ".", "").Replace(local)
	return strings.Contains(local, "noreply") || strings.Contains(local, "donotreply") || strings.HasPrefix(local, "mailerdaemon")
}

func (s *Service) SetRead(ctx context.Context, accountID string, mailboxIDs []string, read bool) error {
	ids, err := selection(mailboxIDs)
	if err != nil {
		return err
	}
	return s.repo.SetRead(ctx, accountID, ids, read)
}

func (s *Service) SetStarred(ctx context.Context, accountID, mailboxID string, starred bool) error {
	if !identifier.ValidUUID(mailboxID) {
		return ErrMessageNotFound
	}
	return s.repo.SetStarred(ctx, accountID, mailboxID, starred)
}

// Move puts messages in a folder the user may choose and reports the moved
// messages for Undo.
func (s *Service) Move(ctx context.Context, accountID string, mailboxIDs []string, folder Folder) ([]Moved, error) {
	if !folder.UserMovable() {
		return nil, ErrInvalidFolder
	}
	ids, err := selection(mailboxIDs)
	if err != nil {
		return nil, err
	}
	return s.repo.MoveMessages(ctx, accountID, ids, folder)
}

// Restore returns messages that are still in from to the folder each last
// left. It serves Undo after a move and Restore in Trash, and is the only way
// back into Sent.
func (s *Service) Restore(ctx context.Context, accountID string, mailboxIDs []string, from Folder) ([]Moved, error) {
	if !from.Valid() {
		return nil, ErrInvalidFolder
	}
	ids, err := selection(mailboxIDs)
	if err != nil {
		return nil, err
	}
	return s.repo.RestoreMessages(ctx, accountID, ids, from)
}

// DeleteForever permanently deletes the selected messages that are in Trash.
func (s *Service) DeleteForever(ctx context.Context, accountID string, mailboxIDs []string) (int, error) {
	ids, err := selection(mailboxIDs)
	if err != nil {
		return 0, err
	}
	return s.repo.DeleteForever(ctx, accountID, ids)
}

// selection validates the ids of a batch action. Malformed ids cannot name a
// message, so they are dropped like ids of messages that no longer exist.
func selection(mailboxIDs []string) ([]string, error) {
	if len(mailboxIDs) > MaxSelection {
		return nil, ErrTooManySelected
	}
	ids := make([]string, 0, len(mailboxIDs))
	for _, id := range mailboxIDs {
		if id = strings.TrimSpace(id); identifier.ValidUUID(id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil, ErrNothingSelected
	}
	return ids, nil
}

func (s *Service) EmptyTrash(ctx context.Context, accountID string, limit int) (int, bool, error) {
	if strings.TrimSpace(accountID) == "" {
		return 0, false, ErrMessageNotFound
	}
	if limit <= 0 {
		limit = 500
	}
	if limit > 2000 {
		limit = 2000
	}
	return s.repo.EmptyTrash(ctx, accountID, limit)
}

func (s *Service) StorageUsage(ctx context.Context, accountID string) (int64, error) {
	if strings.TrimSpace(accountID) == "" {
		return 0, ErrMessageNotFound
	}
	return s.repo.StorageUsage(ctx, accountID)
}
