package postgres

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"postlane/internal/application/mailbox"
)

type MailboxRepository struct{ pool *pgxpool.Pool }

var _ mailbox.Repository = (*MailboxRepository)(nil)

func NewMailboxRepository(pool *pgxpool.Pool) *MailboxRepository {
	return &MailboxRepository{pool: pool}
}

// listFilter builds the conditions of a list over mailbox_messages mm.
//
// Free text is matched by collecting the matching messages first and then
// intersecting them with the view: written as an OR inside the folder scan, the
// recipient test stops PostgreSQL from using the text index and the search
// probes every message in the folder. Recipients other than To and Cc are found
// only by the account that sent the message, so a search never reveals who else
// was blind-copied. The from:, to: and subject: conditions probe one message
// each and need no index.
func listFilter(accountID string, view mailbox.View, search mailbox.Search) (string, pgx.NamedArgs) {
	args := pgx.NamedArgs{"account_id": accountID}
	var where strings.Builder
	where.WriteString("mm.account_id = @account_id::uuid")
	switch folder := view.Folder(); {
	case folder != "":
		args["folder"] = string(folder)
		where.WriteString(" AND mm.folder = @folder")
	case view == mailbox.ViewStarred:
		where.WriteString(" AND mm.is_starred AND mm.folder NOT IN ('spam', 'trash')")
	}

	const recipientMatches = `strpos(lower(mr.address), lower(@%s)) > 0
              AND (mr.recipient_type IN ('to', 'cc') OR EXISTS (
                SELECT 1 FROM messages own
                WHERE own.id = mr.message_id AND own.submitted_by_account_id = @account_id::uuid
              ))`
	if search.Text != "" {
		args["query"] = search.Text
		where.WriteString(`
          AND mm.message_id IN (
            SELECT s.id FROM messages s
            WHERE s.search_vector @@ websearch_to_tsquery('simple', @query)
            UNION
            SELECT mr.message_id FROM message_recipients mr
            WHERE ` + fmt.Sprintf(recipientMatches, "query") + `
          )`)
	}
	narrow := func(kind string, values []string, condition string) {
		for i, value := range values {
			name := fmt.Sprintf("%s%d", kind, i)
			args[name] = value
			where.WriteString("\n          AND EXISTS (" + fmt.Sprintf(condition, name) + ")")
		}
	}
	narrow("from", search.From, `SELECT 1 FROM messages f WHERE f.id = mm.message_id AND strpos(lower(f.from_header), lower(@%s)) > 0`)
	narrow("subject", search.Subject, `SELECT 1 FROM messages f WHERE f.id = mm.message_id AND strpos(lower(f.subject), lower(@%s)) > 0`)
	narrow("to", search.To, `SELECT 1 FROM message_recipients mr WHERE mr.message_id = mm.message_id AND `+recipientMatches)
	if search.HasAttachment {
		where.WriteString(" AND EXISTS (SELECT 1 FROM attachments a WHERE a.message_id = mm.message_id)")
	}
	return where.String(), args
}

// previewSQL is the start of what a message itself says, on one line: without
// the text it answers, the line that introduces that, and the signature. A
// message that is nothing else is previewed as it is.
const previewSQL = `(
                SELECT left(regexp_replace(COALESCE(NULLIF(btrim(regexp_replace(
                    regexp_replace(start, E'(^|\\n)([^\\n]+:\\s*\\n)?(>[^\\n]*(\\n|$))+', E'\\n', 'g'),
                    E'\\n-- ?\\r?\\n.*$', ''), E' \\r\\n'), ''), start), E'\\s+', ' ', 'g'), 180)
                FROM (SELECT left(CASE WHEN m.text_body <> '' THEN m.text_body ELSE m.derived_text END, 600) AS start) body
            )`

func (r *MailboxRepository) ListMessages(ctx context.Context, accountID string, opts mailbox.ListOptions) (mailbox.Page, error) {
	where, args := listFilter(accountID, opts.View, opts.Search)
	var total int
	if err := r.pool.QueryRow(ctx, "SELECT count(*) FROM mailbox_messages mm WHERE "+where, args).Scan(&total); err != nil {
		return mailbox.Page{}, fmt.Errorf("count mailbox messages: %w", err)
	}

	args["limit"], args["offset"] = opts.Limit, opts.Offset
	// The page is chosen first. In one query PostgreSQL would build the preview
	// of every message it skips, which takes seconds deep in a large folder.
	rows, err := r.pool.Query(ctx, `
        WITH page AS MATERIALIZED (
            SELECT mm.id, mm.message_id, mm.folder, mm.is_read, mm.is_starred, mm.created_at
            FROM mailbox_messages mm
            WHERE `+where+`
            ORDER BY mm.created_at DESC, mm.id DESC
            LIMIT @limit OFFSET @offset
        )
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
            `+previewSQL+`,
            mm.folder,
            mm.is_read,
            mm.is_starred,
            (m.html_body <> ''),
            EXISTS (SELECT 1 FROM attachments a WHERE a.message_id = m.id),
            m.received_at
        FROM page mm
        JOIN messages m ON m.id = mm.message_id
        ORDER BY mm.created_at DESC, mm.id DESC
    `, args)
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
	var folder, previousFolder string
	var checked bool
	var check mailbox.SenderCheck
	err := r.pool.QueryRow(ctx, `
        SELECT
            mm.id::text,
            m.id::text,
            m.trace_id,
            COALESCE(m.internet_message_id, ''),
            m.in_reply_to,
            m.references_header,
            m.thread_key,
            m.envelope_sender,
            COALESCE(mm.envelope_recipient, ''),
            m.from_header,
            m.reply_to_header,
            m.subject,
            m.text_body,
            m.html_body,
            m.derived_text,
            mm.folder,
            COALESCE(mm.previous_folder, ''),
            mm.is_read,
            mm.is_starred,
            m.received_at,
            m.message_date,
            ms.message_id IS NOT NULL,
            COALESCE(ms.dmarc_from_domain, ''),
            COALESCE(ms.spf_result, ''),
            COALESCE(ms.dkim_result, ''),
            COALESCE(ms.dmarc_result, ''),
            COALESCE(ms.spam_reasons, '{}')
        FROM mailbox_messages mm
        JOIN messages m ON m.id = mm.message_id
        LEFT JOIN message_security ms ON ms.message_id = m.id
        WHERE mm.account_id = $1::uuid AND mm.id = $2::uuid
    `, accountID, mailboxID).Scan(
		&result.MailboxID, &result.MessageID, &result.TraceID, &result.InternetMessageID, &result.InReplyTo, &result.References, &result.ThreadKey, &result.EnvelopeSender,
		&result.EnvelopeRecipient, &result.From, &result.ReplyTo, &result.Subject, &result.TextBody,
		&result.HTMLBody, &result.DerivedText, &folder, &previousFolder, &result.IsRead, &result.IsStarred, &result.ReceivedAt, &result.MessageDate,
		&checked, &check.Domain, &check.SPF, &check.DKIM, &check.DMARC, &check.Reasons,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return mailbox.MessageDetail{}, mailbox.ErrMessageNotFound
	}
	if err != nil {
		return mailbox.MessageDetail{}, fmt.Errorf("query mailbox message: %w", err)
	}
	result.Folder = mailbox.Folder(folder)
	result.PreviousFolder = mailbox.Folder(previousFolder)
	if checked {
		result.Check = &check
	}

	recipients, err := r.pool.Query(ctx, `
        SELECT recipient_type, address
        FROM message_recipients
        WHERE message_id = $1::uuid
          AND recipient_type <> 'envelope'
          AND (recipient_type <> 'bcc' OR EXISTS (
                SELECT 1 FROM messages m
                WHERE m.id = message_recipients.message_id AND m.submitted_by_account_id = $2::uuid
          ))
        ORDER BY created_at, id
    `, result.MessageID, accountID)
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
        SELECT id::text, content_id, filename, content_type, size_bytes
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
		if err := attachments.Scan(&attachment.ID, &attachment.ContentID, &attachment.Filename, &attachment.ContentType, &attachment.SizeBytes); err != nil {
			return mailbox.MessageDetail{}, fmt.Errorf("scan message attachment: %w", err)
		}
		result.Attachments = append(result.Attachments, attachment)
	}
	if err := attachments.Err(); err != nil {
		return mailbox.MessageDetail{}, fmt.Errorf("iterate message attachments: %w", err)
	}
	return result, nil
}

func (r *MailboxRepository) Conversation(ctx context.Context, accountID, threadKey string, limit int) ([]mailbox.MessageSummary, error) {
	// One row per physical message: self-sent mail has a Sent and an Inbox
	// projection, and the Sent one is preferred.
	rows, err := r.pool.Query(ctx, `
        SELECT mailbox_id, message_id, from_header, subject, preview, folder, is_read, received_at
        FROM (
            SELECT DISTINCT ON (m.id)
                mm.id::text AS mailbox_id, m.id::text AS message_id, m.from_header, m.subject,
                `+previewSQL+` AS preview, mm.folder, mm.is_read, m.received_at
            FROM messages m
            JOIN mailbox_messages mm ON mm.message_id = m.id
            WHERE m.thread_key = $2
              AND mm.account_id = $1::uuid
              AND mm.folder NOT IN ('spam', 'trash')
            ORDER BY m.id, (mm.folder = 'sent') DESC, mm.id
        ) conversation
        ORDER BY received_at DESC, message_id
        LIMIT $3
    `, accountID, threadKey, limit)
	if err != nil {
		return nil, fmt.Errorf("query conversation: %w", err)
	}
	defer rows.Close()
	var items []mailbox.MessageSummary
	for rows.Next() {
		var item mailbox.MessageSummary
		var folder string
		if err := rows.Scan(&item.MailboxID, &item.MessageID, &item.Correspondent, &item.Subject, &item.Preview, &folder, &item.IsRead, &item.ReceivedAt); err != nil {
			return nil, fmt.Errorf("scan conversation message: %w", err)
		}
		item.Folder = mailbox.Folder(folder)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate conversation: %w", err)
	}
	slices.Reverse(items)
	return items, nil
}

func (r *MailboxRepository) Original(ctx context.Context, accountID, mailboxID string, limit int) ([]byte, error) {
	var original []byte
	err := r.pool.QueryRow(ctx, `
        SELECT convert_to(m.transport_headers, 'UTF8') ||
               CASE WHEN $3::int > 0 THEN substring(m.raw_message FROM 1 FOR $3::int) ELSE m.raw_message END
        FROM mailbox_messages mm
        JOIN messages m ON m.id = mm.message_id
        WHERE mm.account_id = $1::uuid AND mm.id = $2::uuid
    `, accountID, mailboxID, limit).Scan(&original)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, mailbox.ErrMessageNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("query original message: %w", err)
	}
	return original, nil
}

func (r *MailboxRepository) Correspondents(ctx context.Context, accountID string, limit int) ([]string, error) {
	rows, err := r.pool.Query(ctx, `
        (
            SELECT mr.address
            FROM mailbox_messages mm
            JOIN message_recipients mr ON mr.message_id = mm.message_id
            WHERE mm.account_id = $1::uuid AND mm.folder = 'sent' AND mr.recipient_type IN ('to', 'cc', 'bcc')
            ORDER BY mm.created_at DESC, mm.id DESC, mr.created_at, mr.id
            LIMIT $2
        )
        UNION ALL
        (
            SELECT m.from_header
            FROM mailbox_messages mm
            JOIN messages m ON m.id = mm.message_id
            WHERE mm.account_id = $1::uuid AND mm.folder IN ('inbox', 'archive')
            ORDER BY mm.created_at DESC, mm.id DESC
            LIMIT $2
        )
    `, accountID, limit)
	if err != nil {
		return nil, fmt.Errorf("query correspondents: %w", err)
	}
	values, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("collect correspondents: %w", err)
	}
	return values, nil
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

// FolderCounts counts unread messages per folder. Only unread rows are read,
// through a partial index, so the cost follows unread mail, not mailbox size.
func (r *MailboxRepository) FolderCounts(ctx context.Context, accountID string) (mailbox.FolderCounts, error) {
	rows, err := r.pool.Query(ctx, `
        SELECT folder, count(*)
        FROM mailbox_messages
        WHERE account_id = $1::uuid AND NOT is_read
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

// NewSince counts unread mail that reached Inbox after t.
func (r *MailboxRepository) NewSince(ctx context.Context, accountID string, t time.Time) (int, error) {
	var count int
	if err := r.pool.QueryRow(ctx, `
        SELECT count(*) FROM mailbox_messages
        WHERE account_id = $1::uuid AND folder = 'inbox' AND NOT is_read AND created_at > $2
    `, accountID, t).Scan(&count); err != nil {
		return 0, fmt.Errorf("count new messages: %w", err)
	}
	return count, nil
}

// SetRead marks projections read or unread; ids the account does not hold
// are ignored.
func (r *MailboxRepository) SetRead(ctx context.Context, accountID string, mailboxIDs []string, read bool) error {
	if _, err := r.pool.Exec(ctx, `
		UPDATE mailbox_messages SET is_read = $3, updated_at = now()
		WHERE account_id = $1::uuid AND id = ANY($2::uuid[]) AND is_read <> $3
	`, accountID, mailboxIDs, read); err != nil {
		return fmt.Errorf("update read state: %w", err)
	}
	return nil
}

func (r *MailboxRepository) SetStarred(ctx context.Context, accountID, mailboxID string, starred bool) error {
	tag, err := r.pool.Exec(ctx, `UPDATE mailbox_messages SET is_starred = $3, updated_at = now() WHERE account_id = $1::uuid AND id = $2::uuid`, accountID, mailboxID, starred)
	if err != nil {
		return fmt.Errorf("update starred state: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return mailbox.ErrMessageNotFound
	}
	return nil
}

func (r *MailboxRepository) MoveMessages(ctx context.Context, accountID string, mailboxIDs []string, folder mailbox.Folder) ([]mailbox.Moved, error) {
	return r.moveEach(ctx, accountID, mailboxIDs, func(current, _ string) (string, bool) {
		return string(folder), current != string(folder)
	})
}

// RestoreMessages returns projections that are still in from to the folder
// they last left, or to Inbox when that is unknown.
func (r *MailboxRepository) RestoreMessages(ctx context.Context, accountID string, mailboxIDs []string, from mailbox.Folder) ([]mailbox.Moved, error) {
	return r.moveEach(ctx, accountID, mailboxIDs, func(current, previous string) (string, bool) {
		if current != string(from) {
			return "", false
		}
		if previous == "" || previous == current {
			previous = string(mailbox.FolderInbox)
		}
		return previous, true
	})
}

// moveEach moves projections in one transaction, locking them in id order so
// concurrent batches cannot deadlock. target picks the destination from the
// current and previous folder, or skips the projection. It returns the ids of
// the moved projections as they exist afterwards.
func (r *MailboxRepository) moveEach(ctx context.Context, accountID string, mailboxIDs []string, target func(current, previous string) (string, bool)) ([]mailbox.Moved, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin mailbox move: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var moved []mailbox.Moved
	for _, mailboxID := range uniqueSortedStrings(mailboxIDs) {
		survivor, ok, err := moveMailboxProjectionTx(ctx, tx, accountID, mailboxID, target)
		if errors.Is(err, mailbox.ErrMessageNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if ok {
			moved = append(moved, survivor)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit mailbox move: %w", err)
	}
	return moved, nil
}

// moveMailboxProjectionTx moves one mailbox projection without tripping the
// unique (account,message,folder) constraint. Self-sent mail can legitimately
// have Sent and Inbox projections for the same physical message; if one is
// already in the destination folder, user-visible state merges into it and
// only the redundant source row is removed, so the surviving id is returned.
// The account still references the same physical message, so storage
// accounting is unchanged.
func moveMailboxProjectionTx(ctx context.Context, tx pgx.Tx, accountID, mailboxID string, target func(current, previous string) (string, bool)) (mailbox.Moved, bool, error) {
	var messageID, currentFolder, previousFolder string
	var isRead, isStarred bool
	var deliveryAddressID, envelopeRecipient, senderAddressID string
	err := tx.QueryRow(ctx, `
		SELECT message_id::text, folder, COALESCE(previous_folder, ''), is_read, is_starred,
		       COALESCE(delivery_address_id::text, ''), COALESCE(envelope_recipient, ''), COALESCE(sender_address_id::text, '')
		FROM mailbox_messages
		WHERE account_id = $1::uuid AND id = $2::uuid
		FOR UPDATE
	`, accountID, mailboxID).Scan(&messageID, &currentFolder, &previousFolder, &isRead, &isStarred, &deliveryAddressID, &envelopeRecipient, &senderAddressID)
	if errors.Is(err, pgx.ErrNoRows) {
		return mailbox.Moved{}, false, mailbox.ErrMessageNotFound
	}
	if err != nil {
		return mailbox.Moved{}, false, fmt.Errorf("lock mailbox message for move: %w", err)
	}
	folder, ok := target(currentFolder, previousFolder)
	if !ok {
		return mailbox.Moved{}, false, nil
	}

	// Serialize folder transitions for all projections of one physical message.
	// Without this lock, two concurrent moves from different folders can both
	// observe an empty destination and race into the unique
	// (account_id,message_id,folder) constraint.
	var lockedMessage int
	if err := tx.QueryRow(ctx, `SELECT 1 FROM messages WHERE id = $1::uuid FOR UPDATE`, messageID).Scan(&lockedMessage); err != nil {
		return mailbox.Moved{}, false, fmt.Errorf("lock message for mailbox move: %w", err)
	}

	var targetID string
	err = tx.QueryRow(ctx, `
		SELECT id::text
		FROM mailbox_messages
		WHERE account_id = $1::uuid AND message_id = $2::uuid AND folder = $3 AND id <> $4::uuid
		FOR UPDATE
	`, accountID, messageID, folder, mailboxID).Scan(&targetID)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if _, err := tx.Exec(ctx, `
			UPDATE mailbox_messages
			SET folder = $3,
			    previous_folder = folder,
			    is_spam = ($3 = 'spam'),
			    deleted_at = CASE WHEN $3 = 'trash' THEN COALESCE(deleted_at, now()) ELSE NULL END,
			    updated_at = now()
			WHERE account_id = $1::uuid AND id = $2::uuid
		`, accountID, mailboxID, folder); err != nil {
			return mailbox.Moved{}, false, fmt.Errorf("move mailbox message: %w", err)
		}
		return mailbox.Moved{ID: mailboxID, Folder: mailbox.Folder(folder)}, true, nil
	case err != nil:
		return mailbox.Moved{}, false, fmt.Errorf("check destination mailbox projection: %w", err)
	}
	// If another projection of this same physical message was already in
	// Trash, the user's latest delete restarts the retention window rather than
	// inheriting an old deletion timestamp and vanishing under the janitor.
	if _, err := tx.Exec(ctx, `
		UPDATE mailbox_messages
		SET is_read = is_read AND $2,
		    is_starred = is_starred OR $3,
		    delivery_address_id = COALESCE(delivery_address_id, NULLIF($4, '')::uuid),
		    envelope_recipient = COALESCE(envelope_recipient, NULLIF($5, '')),
		    sender_address_id = COALESCE(sender_address_id, NULLIF($6, '')::uuid),
		    previous_folder = $8,
		    is_spam = ($7 = 'spam'),
		    deleted_at = CASE WHEN $7 = 'trash' THEN now() ELSE NULL END,
		    updated_at = now()
		WHERE id = $1::uuid
	`, targetID, isRead, isStarred, deliveryAddressID, envelopeRecipient, senderAddressID, folder, currentFolder); err != nil {
		return mailbox.Moved{}, false, fmt.Errorf("merge mailbox projection: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM mailbox_messages WHERE account_id = $1::uuid AND id = $2::uuid`, accountID, mailboxID); err != nil {
		return mailbox.Moved{}, false, fmt.Errorf("remove redundant mailbox projection: %w", err)
	}
	return mailbox.Moved{ID: targetID, Folder: mailbox.Folder(folder)}, true, nil
}

// DeleteForever permanently removes projections that are in Trash; others are
// ignored. The underlying message row goes only when no mailbox or
// delivery-queue reference still needs it.
func (r *MailboxRepository) DeleteForever(ctx context.Context, accountID string, mailboxIDs []string) (int, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin permanent delete: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `
		DELETE FROM mailbox_messages
		WHERE account_id = $1::uuid AND id = ANY($2::uuid[]) AND folder = 'trash'
		RETURNING message_id::text
	`, accountID, uniqueSortedStrings(mailboxIDs))
	if err != nil {
		return 0, fmt.Errorf("permanently delete mailbox messages: %w", err)
	}
	messageIDs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, fmt.Errorf("collect deleted messages: %w", err)
	}
	for _, messageID := range uniqueSortedStrings(messageIDs) {
		if err := releaseMailboxReferenceTx(ctx, tx, accountID, messageID); err != nil {
			return 0, err
		}
	}
	for _, messageID := range uniqueSortedStrings(messageIDs) {
		if err := deleteOrphanMessageTx(ctx, tx, messageID); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("commit permanent delete: %w", err)
	}
	return len(messageIDs), nil
}

func (r *MailboxRepository) EmptyTrash(ctx context.Context, accountID string, limit int) (int, bool, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return 0, false, fmt.Errorf("begin empty trash: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx, `
		SELECT id::text, message_id::text
		FROM mailbox_messages
		WHERE account_id = $1::uuid AND folder = 'trash'
		ORDER BY deleted_at NULLS FIRST, id
		FOR UPDATE SKIP LOCKED
		LIMIT $2
	`, accountID, limit)
	if err != nil {
		return 0, false, fmt.Errorf("select trash batch: %w", err)
	}
	type candidate struct{ mailboxID, messageID string }
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.mailboxID, &c.messageID); err != nil {
			rows.Close()
			return 0, false, fmt.Errorf("scan trash batch: %w", err)
		}
		candidates = append(candidates, c)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, false, fmt.Errorf("iterate trash batch: %w", err)
	}
	rows.Close()

	for _, c := range candidates {
		if _, err := tx.Exec(ctx, `DELETE FROM mailbox_messages WHERE account_id = $1::uuid AND id = $2::uuid`, accountID, c.mailboxID); err != nil {
			return 0, false, fmt.Errorf("delete trash message: %w", err)
		}
	}
	messageIDs := make([]string, 0, len(candidates))
	for _, c := range candidates {
		messageIDs = append(messageIDs, c.messageID)
	}
	// One physical message can have multiple mailbox projections for the same
	// account (for example a self-send that creates Sent and Inbox copies).
	// Release the account-level charge once per account/message pair after all
	// selected projections are gone, never once per projection.
	for _, messageID := range uniqueSortedStrings(messageIDs) {
		if err := releaseMailboxReferenceTx(ctx, tx, accountID, messageID); err != nil {
			return 0, false, err
		}
	}
	for _, messageID := range uniqueSortedStrings(messageIDs) {
		if err := deleteOrphanMessageTx(ctx, tx, messageID); err != nil {
			return 0, false, err
		}
	}
	var more bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mailbox_messages WHERE account_id = $1::uuid AND folder = 'trash')`, accountID).Scan(&more); err != nil {
		return 0, false, fmt.Errorf("check remaining trash: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, false, fmt.Errorf("commit empty trash: %w", err)
	}
	return len(candidates), more, nil
}

func (r *MailboxRepository) StorageUsage(ctx context.Context, accountID string) (int64, error) {
	var used int64
	err := r.pool.QueryRow(ctx, `SELECT COALESCE((SELECT logical_bytes FROM mailbox_usage WHERE account_id = $1::uuid), 0)`, accountID).Scan(&used)
	if err != nil {
		return 0, fmt.Errorf("query mailbox storage usage: %w", err)
	}
	return used, nil
}
