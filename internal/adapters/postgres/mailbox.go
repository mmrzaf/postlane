package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"postlane/internal/application/mailbox"
)

type MailboxRepository struct{ pool *pgxpool.Pool }

func NewMailboxRepository(pool *pgxpool.Pool) *MailboxRepository {
	return &MailboxRepository{pool: pool}
}

func (r *MailboxRepository) ListMessages(ctx context.Context, accountID string, opts mailbox.ListOptions) (mailbox.Page, error) {
	query := opts.Query
	var total int
	err := r.pool.QueryRow(ctx, `
        SELECT count(*)
        FROM mailbox_messages mm
        JOIN messages m ON m.id = mm.message_id
        WHERE mm.account_id = $1::uuid
          AND mm.folder = $2
          AND (
            $3 = '' OR
            m.search_vector @@ websearch_to_tsquery('simple', $3) OR
            EXISTS (
                SELECT 1 FROM message_recipients mr
                WHERE mr.message_id = m.id
                  AND (mm.folder = 'sent' OR mr.recipient_type IN ('to', 'cc'))
                  AND mr.address ILIKE '%' || $3 || '%'
            )
          )
    `, accountID, string(opts.Folder), query).Scan(&total)
	if err != nil {
		return mailbox.Page{}, fmt.Errorf("count mailbox messages: %w", err)
	}

	rows, err := r.pool.Query(ctx, `
        SELECT
            mm.id::text,
            m.id::text,
            CASE WHEN mm.folder = 'sent' THEN
              COALESCE((
                SELECT string_agg(mr.address, ', ' ORDER BY mr.created_at, mr.id)
                FROM message_recipients mr
                WHERE mr.message_id = m.id AND mr.recipient_type IN ('to', 'cc')
              ), '(no recipients)')
            ELSE m.from_header END,
            m.subject,
            left(regexp_replace(m.text_body, E'\\s+', ' ', 'g'), 180),
            mm.folder,
            mm.is_read,
            mm.is_starred,
            (m.html_body <> ''),
            EXISTS (SELECT 1 FROM attachments a WHERE a.message_id = m.id),
            m.received_at
        FROM mailbox_messages mm
        JOIN messages m ON m.id = mm.message_id
        WHERE mm.account_id = $1::uuid
          AND mm.folder = $2
          AND (
            $3 = '' OR
            m.search_vector @@ websearch_to_tsquery('simple', $3) OR
            EXISTS (
                SELECT 1 FROM message_recipients mr
                WHERE mr.message_id = m.id
                  AND (mm.folder = 'sent' OR mr.recipient_type IN ('to', 'cc'))
                  AND mr.address ILIKE '%' || $3 || '%'
            )
          )
        ORDER BY m.received_at DESC, mm.id DESC
        LIMIT $4 OFFSET $5
    `, accountID, string(opts.Folder), query, opts.Limit, opts.Offset)
	if err != nil {
		return mailbox.Page{}, fmt.Errorf("query mailbox messages: %w", err)
	}
	defer rows.Close()

	page := mailbox.Page{Total: total, Limit: opts.Limit, Offset: opts.Offset}
	for rows.Next() {
		var item mailbox.MessageSummary
		var folder string
		if err := rows.Scan(
			&item.MailboxID, &item.MessageID, &item.Correspondent, &item.Subject, &item.Preview,
			&folder, &item.IsRead, &item.IsStarred, &item.HasHTML, &item.HasAttachment, &item.ReceivedAt,
		); err != nil {
			return mailbox.Page{}, fmt.Errorf("scan mailbox message: %w", err)
		}
		item.Folder = mailbox.Folder(folder)
		page.Messages = append(page.Messages, item)
	}
	if err := rows.Err(); err != nil {
		return mailbox.Page{}, fmt.Errorf("iterate mailbox messages: %w", err)
	}
	return page, nil
}

func (r *MailboxRepository) GetMessage(ctx context.Context, accountID, mailboxID string) (mailbox.MessageDetail, error) {
	var result mailbox.MessageDetail
	var folder string
	err := r.pool.QueryRow(ctx, `
        SELECT
            mm.id::text,
            m.id::text,
            m.trace_id,
            COALESCE(m.internet_message_id, ''),
            m.envelope_sender,
            COALESCE(mm.envelope_recipient, ''),
            CASE WHEN mm.folder = 'sent' THEN
              COALESCE((
                SELECT string_agg(mr.address, ', ' ORDER BY mr.created_at, mr.id)
                FROM message_recipients mr
                WHERE mr.message_id = m.id AND mr.recipient_type IN ('to', 'cc')
              ), '(no recipients)')
            ELSE m.from_header END,
            m.reply_to_header,
            m.subject,
            m.text_body,
            m.html_body,
            mm.folder,
            mm.is_read,
            mm.is_starred,
            m.received_at,
            m.message_date
        FROM mailbox_messages mm
        JOIN messages m ON m.id = mm.message_id
        WHERE mm.account_id = $1::uuid AND mm.id = $2::uuid
    `, accountID, mailboxID).Scan(
		&result.MailboxID, &result.MessageID, &result.TraceID, &result.InternetMessageID, &result.EnvelopeSender,
		&result.EnvelopeRecipient, &result.From, &result.ReplyTo, &result.Subject, &result.TextBody,
		&result.HTMLBody, &folder, &result.IsRead, &result.IsStarred, &result.ReceivedAt, &result.MessageDate,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return mailbox.MessageDetail{}, mailbox.ErrMessageNotFound
	}
	if err != nil {
		return mailbox.MessageDetail{}, fmt.Errorf("query mailbox message: %w", err)
	}
	result.Folder = mailbox.Folder(folder)

	recipients, err := r.pool.Query(ctx, `
        SELECT recipient_type, address
        FROM message_recipients
        WHERE message_id = $1::uuid
          AND recipient_type <> 'envelope'
          AND ($2 = 'sent' OR recipient_type <> 'bcc')
        ORDER BY created_at, id
    `, result.MessageID, string(result.Folder))
	if err != nil {
		return mailbox.MessageDetail{}, fmt.Errorf("query message recipients: %w", err)
	}
	for recipients.Next() {
		var recipient mailbox.Recipient
		if err := recipients.Scan(&recipient.Type, &recipient.Address); err != nil {
			recipients.Close()
			return mailbox.MessageDetail{}, fmt.Errorf("scan message recipient: %w", err)
		}
		result.Recipients = append(result.Recipients, recipient)
	}
	if err := recipients.Err(); err != nil {
		recipients.Close()
		return mailbox.MessageDetail{}, fmt.Errorf("iterate message recipients: %w", err)
	}
	recipients.Close()

	attachments, err := r.pool.Query(ctx, `
        SELECT id::text, filename, content_type, size_bytes
        FROM attachments
        WHERE message_id = $1::uuid
        ORDER BY created_at, id
    `, result.MessageID)
	if err != nil {
		return mailbox.MessageDetail{}, fmt.Errorf("query message attachments: %w", err)
	}
	defer attachments.Close()
	for attachments.Next() {
		var attachment mailbox.AttachmentMeta
		if err := attachments.Scan(&attachment.ID, &attachment.Filename, &attachment.ContentType, &attachment.SizeBytes); err != nil {
			return mailbox.MessageDetail{}, fmt.Errorf("scan message attachment: %w", err)
		}
		result.Attachments = append(result.Attachments, attachment)
	}
	if err := attachments.Err(); err != nil {
		return mailbox.MessageDetail{}, fmt.Errorf("iterate message attachments: %w", err)
	}
	return result, nil
}

func (r *MailboxRepository) GetAttachment(ctx context.Context, accountID, attachmentID string) (mailbox.Attachment, error) {
	var result mailbox.Attachment
	err := r.pool.QueryRow(ctx, `
        SELECT a.id::text, a.filename, a.content_type, a.size_bytes, a.content
        FROM attachments a
        WHERE a.id = $2::uuid
          AND EXISTS (
            SELECT 1 FROM mailbox_messages mm
            WHERE mm.account_id = $1::uuid AND mm.message_id = a.message_id
          )
    `, accountID, attachmentID).Scan(&result.ID, &result.Filename, &result.ContentType, &result.SizeBytes, &result.Content)
	if errors.Is(err, pgx.ErrNoRows) {
		return mailbox.Attachment{}, mailbox.ErrAttachmentNotFound
	}
	if err != nil {
		return mailbox.Attachment{}, fmt.Errorf("query attachment: %w", err)
	}
	return result, nil
}

func (r *MailboxRepository) FolderCounts(ctx context.Context, accountID string) (mailbox.FolderCounts, error) {
	rows, err := r.pool.Query(ctx, `
        SELECT folder, count(*)
        FROM mailbox_messages
        WHERE account_id = $1::uuid
        GROUP BY folder
    `, accountID)
	if err != nil {
		return nil, fmt.Errorf("query folder counts: %w", err)
	}
	defer rows.Close()
	counts := mailbox.FolderCounts{
		mailbox.FolderInbox: 0, mailbox.FolderSent: 0, mailbox.FolderSpam: 0,
		mailbox.FolderTrash: 0, mailbox.FolderArchive: 0,
	}
	for rows.Next() {
		var folder string
		var count int
		if err := rows.Scan(&folder, &count); err != nil {
			return nil, fmt.Errorf("scan folder count: %w", err)
		}
		counts[mailbox.Folder(folder)] = count
	}
	return counts, rows.Err()
}

func (r *MailboxRepository) SetRead(ctx context.Context, accountID, mailboxID string, read bool) error {
	return r.updateState(ctx, `UPDATE mailbox_messages SET is_read = $3, updated_at = now() WHERE account_id = $1::uuid AND id = $2::uuid`, accountID, mailboxID, read)
}

func (r *MailboxRepository) SetStarred(ctx context.Context, accountID, mailboxID string, starred bool) error {
	return r.updateState(ctx, `UPDATE mailbox_messages SET is_starred = $3, updated_at = now() WHERE account_id = $1::uuid AND id = $2::uuid`, accountID, mailboxID, starred)
}

func (r *MailboxRepository) MoveMessage(ctx context.Context, accountID, mailboxID string, folder mailbox.Folder) error {
	tag, err := r.pool.Exec(ctx, `
        UPDATE mailbox_messages
        SET folder = $3,
            is_spam = ($3 = 'spam'),
            deleted_at = CASE WHEN $3 = 'trash' THEN COALESCE(deleted_at, now()) ELSE NULL END,
            updated_at = now()
        WHERE account_id = $1::uuid AND id = $2::uuid
    `, accountID, mailboxID, string(folder))
	if err != nil {
		return fmt.Errorf("move mailbox message: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return mailbox.ErrMessageNotFound
	}
	return nil
}

func (r *MailboxRepository) updateState(ctx context.Context, sql, accountID, mailboxID string, value bool) error {
	tag, err := r.pool.Exec(ctx, sql, accountID, mailboxID, value)
	if err != nil {
		return fmt.Errorf("update mailbox message: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return mailbox.ErrMessageNotFound
	}
	return nil
}
