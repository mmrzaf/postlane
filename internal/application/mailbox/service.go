package mailbox

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

var (
	ErrMessageNotFound    = errors.New("mailbox message not found")
	ErrAttachmentNotFound = errors.New("attachment not found")
	ErrInvalidFolder      = errors.New("invalid mailbox folder")
	ErrInvalidQuery       = errors.New("invalid search query")
)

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
	if opts.Folder == "" {
		opts.Folder = FolderInbox
	}
	if !opts.Folder.Valid() {
		return Page{}, ErrInvalidFolder
	}
	opts.Query = strings.TrimSpace(opts.Query)
	if len(opts.Query) > 500 {
		return Page{}, ErrInvalidQuery
	}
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
	detail, err := s.repo.GetMessage(ctx, accountID, mailboxID)
	if err != nil {
		return MessageDetail{}, err
	}
	if !detail.IsRead {
		if err := s.repo.SetRead(ctx, accountID, mailboxID, true); err != nil {
			return MessageDetail{}, fmt.Errorf("mark message read: %w", err)
		}
		detail.IsRead = true
	}
	return detail, nil
}

func (s *Service) Attachment(ctx context.Context, accountID, attachmentID string) (Attachment, error) {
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

func (s *Service) SetRead(ctx context.Context, accountID, mailboxID string, read bool) error {
	return s.repo.SetRead(ctx, accountID, mailboxID, read)
}

func (s *Service) SetStarred(ctx context.Context, accountID, mailboxID string, starred bool) error {
	return s.repo.SetStarred(ctx, accountID, mailboxID, starred)
}

func (s *Service) Move(ctx context.Context, accountID, mailboxID string, folder Folder) error {
	if !folder.UserMovable() {
		return ErrInvalidFolder
	}
	return s.repo.MoveMessage(ctx, accountID, mailboxID, folder)
}

func (s *Service) Delete(ctx context.Context, accountID, mailboxID string) error {
	return s.repo.MoveMessage(ctx, accountID, mailboxID, FolderTrash)
}
