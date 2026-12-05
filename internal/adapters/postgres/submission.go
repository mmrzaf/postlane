package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"postlane/internal/application/routing"
	appstorage "postlane/internal/application/storage"
	"postlane/internal/application/submission"
	"postlane/internal/domain/addressing"
)

var (
	_ submission.Repository       = (*SubmissionRepository)(nil)
	_ submission.SenderAuthorizer = (*SubmissionRepository)(nil)
)

type SubmissionRepository struct {
	pool   *pgxpool.Pool
	domain string
	limits appstorage.Limits
}

func NewSubmissionRepository(pool *pgxpool.Pool, domain string, limits appstorage.Limits) *SubmissionRepository {
	return &SubmissionRepository{pool: pool, domain: domain, limits: limits}
}

func (r *SubmissionRepository) ListSenders(ctx context.Context, accountID string) ([]submission.SenderIdentity, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT a.local_part, aa.is_default_sender
		FROM accounts ac
		JOIN account_addresses aa ON aa.account_id = ac.id
		JOIN addresses a ON a.id = aa.address_id
		WHERE ac.id = $1::uuid
		  AND ac.status = 'active'
		  AND a.enabled = TRUE
		  AND aa.can_send = TRUE
		ORDER BY aa.is_default_sender DESC, a.local_part
	`, accountID)
	if err != nil {
		return nil, fmt.Errorf("query sender identities: %w", err)
	}
	defer rows.Close()

	var senders []submission.SenderIdentity
	for rows.Next() {
		var sender submission.SenderIdentity
		if err := rows.Scan(&sender.LocalPart, &sender.Default); err != nil {
			return nil, fmt.Errorf("scan sender identity: %w", err)
		}
		sender.Address = sender.LocalPart + "@" + r.domain
		senders = append(senders, sender)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sender identities: %w", err)
	}
	return senders, nil
}

func (r *SubmissionRepository) AuthorizeSender(ctx context.Context, accountID, address string) (string, string, error) {
	localPart, canonical, err := addressing.ParseOwnedAddress(address, r.domain)
	if err != nil {
		return "", "", submission.ErrUnauthorizedSender
	}
	var addressID string
	err = r.pool.QueryRow(ctx, `
		SELECT a.id::text
		FROM accounts ac
		JOIN account_addresses aa ON aa.account_id = ac.id
		JOIN addresses a ON a.id = aa.address_id
		WHERE ac.id = $1::uuid
		  AND ac.status = 'active'
		  AND a.local_part = $2
		  AND a.enabled = TRUE
		  AND aa.can_send = TRUE
	`, accountID, localPart).Scan(&addressID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", submission.ErrUnauthorizedSender
	}
	if err != nil {
		return "", "", fmt.Errorf("authorize sender: %w", err)
	}
	return addressID, canonical, nil
}

func (r *SubmissionRepository) StoreOutbound(ctx context.Context, stored submission.StoredMessage) (submission.SubmitResult, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return submission.SubmitResult{}, fmt.Errorf("begin outbound storage: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := validateOutboundStateTx(ctx, tx, stored); err != nil {
		return submission.SubmitResult{}, err
	}
	if existing, found, err := r.findDuplicateTx(ctx, tx, stored); err != nil {
		return submission.SubmitResult{}, err
	} else if found {
		return existing, nil
	}

	var messageDate any
	if stored.Parsed.Date != nil {
		messageDate = *stored.Parsed.Date
	}
	attachmentBytes := make([]int, 0, len(stored.Parsed.Attachments))
	for _, attachment := range stored.Parsed.Attachments {
		attachmentBytes = append(attachmentBytes, len(attachment.Content))
	}
	storageBytes := appstorage.EstimateMessageBytes(
		len(stored.RawMessage), 0, len(stored.Parsed.TextBody), len(stored.Parsed.HTMLBody), attachmentBytes,
	)

	var messageID string
	err = tx.QueryRow(ctx, `
		INSERT INTO messages (
			trace_id, direction, internet_message_id, envelope_sender, from_header, reply_to_header,
			subject, text_body, html_body, raw_message, size_bytes, storage_bytes, parse_error,
			message_date, received_at, sent_at, submitted_by_account_id, sender_address_id, submission_fingerprint
		)
		VALUES (
			$1, 'outbound', NULLIF($2, ''), $3, $4, $5, $6, $7, $8, $9, $10, $11, '',
			$12, $13, $13, $14::uuid, $15::uuid, $16
		)
		RETURNING id::text
	`,
		stored.TraceID,
		stored.Parsed.InternetMessageID,
		stored.EnvelopeSender,
		stored.Parsed.FromHeader,
		stored.Parsed.ReplyToHeader,
		stored.Parsed.Subject,
		stored.Parsed.TextBody,
		stored.Parsed.HTMLBody,
		stored.RawMessage,
		int64(len(stored.RawMessage)),
		storageBytes,
		messageDate,
		stored.SubmittedAt,
		stored.SubmitterAccountID,
		stored.SenderAddressID,
		nullableBytes(stored.Fingerprint),
	).Scan(&messageID)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "messages_outbound_message_id_key" {
			// A concurrent identical submission committed first.
			_ = tx.Rollback(ctx)
			again, beginErr := r.pool.Begin(ctx)
			if beginErr != nil {
				return submission.SubmitResult{}, fmt.Errorf("begin duplicate lookup: %w", beginErr)
			}
			defer func() { _ = again.Rollback(ctx) }()
			if existing, found, lookupErr := r.findDuplicateTx(ctx, again, stored); lookupErr != nil {
				return submission.SubmitResult{}, lookupErr
			} else if found {
				return existing, nil
			}
		}
		return submission.SubmitResult{}, fmt.Errorf("insert outbound message: %w", err)
	}

	for _, address := range stored.EnvelopeRecipients {
		if err := insertRecipientTx(ctx, tx, messageID, "envelope", address); err != nil {
			return submission.SubmitResult{}, err
		}
	}
	for _, recipient := range stored.Parsed.Recipients {
		if recipient.Address == "" || len(recipient.Address) > 998 {
			continue
		}
		if err := insertRecipientTx(ctx, tx, messageID, string(recipient.Type), recipient.Address); err != nil {
			return submission.SubmitResult{}, err
		}
	}
	for _, address := range stored.HiddenRecipients {
		if err := insertRecipientTx(ctx, tx, messageID, "bcc", address); err != nil {
			return submission.SubmitResult{}, err
		}
	}

	for _, attachment := range stored.Parsed.Attachments {
		if _, err := tx.Exec(ctx, `
			INSERT INTO attachments (message_id, filename, content_type, content_id, disposition, size_bytes, content)
			VALUES ($1::uuid, $2, $3, $4, $5, $6, $7)
		`, messageID, attachment.Filename, attachment.ContentType, attachment.ContentID, attachment.Disposition, int64(len(attachment.Content)), attachment.Content); err != nil {
			return submission.SubmitResult{}, fmt.Errorf("insert outbound attachment: %w", err)
		}
	}

	// A person keeps a Sent copy. An application account has no mailbox anyone
	// reads, so a copy would only consume its quota until the backend could no
	// longer send; its record is the message row and the status API, which the
	// retention job removes once delivery history is purged.
	if !stored.SkipSentCopy {
		if _, err := tx.Exec(ctx, `
			INSERT INTO mailbox_messages (
				account_id, message_id, folder, delivery_address_id, envelope_recipient,
				sender_address_id, is_read
			)
			VALUES ($1::uuid, $2::uuid, 'sent', NULL, NULL, $3::uuid, TRUE)
		`, stored.SubmitterAccountID, messageID, stored.SenderAddressID); err != nil {
			return submission.SubmitResult{}, fmt.Errorf("insert sent mailbox copy: %w", err)
		}
	}

	for _, delivery := range stored.LocalDeliveries {
		var addressID any
		if delivery.DeliveryAddressID != "" {
			addressID = delivery.DeliveryAddressID
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO mailbox_messages (
				account_id, message_id, folder, delivery_address_id, envelope_recipient, is_read
			)
			VALUES ($1::uuid, $2::uuid, 'inbox', $3::uuid, $4, FALSE)
		`, delivery.AccountID, messageID, addressID, delivery.EnvelopeRecipient); err != nil {
			return submission.SubmitResult{}, fmt.Errorf("insert local mailbox delivery: %w", err)
		}
	}

	recipients := append([]string(nil), stored.ExternalRecipients...)
	sort.Slice(recipients, func(i, j int) bool { return strings.ToLower(recipients[i]) < strings.ToLower(recipients[j]) })
	if len(recipients) > 0 {
		if _, err := tx.Exec(ctx, `
			INSERT INTO delivery_jobs (message_id, recipient, status, next_attempt_at, priority, expires_at)
			SELECT $1::uuid, recipient, 'pending', $3::timestamptz, $4, $5::timestamptz
			FROM unnest($2::text[]) AS recipient
		`, messageID, recipients, stored.SubmittedAt, stored.Priority, stored.ExpiresAt); err != nil {
			return submission.SubmitResult{}, fmt.Errorf("insert delivery jobs: %w", err)
		}
	}

	var accountIDs []string
	if !stored.SkipSentCopy {
		accountIDs = append(accountIDs, stored.SubmitterAccountID)
	}
	for _, delivery := range stored.LocalDeliveries {
		accountIDs = append(accountIDs, delivery.AccountID)
	}
	if err := reserveMessageStorageTx(ctx, tx, accountIDs, storageBytes, r.limits); err != nil {
		return submission.SubmitResult{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return submission.SubmitResult{}, fmt.Errorf("commit outbound message: %w", err)
	}
	return submission.SubmitResult{MessageID: messageID, TraceID: stored.TraceID, RecipientCount: len(stored.EnvelopeRecipients)}, nil
}

// findDuplicateTx answers a resubmission with the original receipt. The same
// Message-ID with a different fingerprint is refused instead: the sender is
// reusing an identifier, and acknowledging it would drop the new message.
func (r *SubmissionRepository) findDuplicateTx(ctx context.Context, tx pgx.Tx, stored submission.StoredMessage) (submission.SubmitResult, bool, error) {
	if stored.Parsed.InternetMessageID == "" {
		return submission.SubmitResult{}, false, nil
	}
	var result submission.SubmitResult
	var fingerprint []byte
	err := tx.QueryRow(ctx, `
		SELECT m.id::text, m.trace_id, m.submission_fingerprint,
		       (SELECT count(*) FROM message_recipients WHERE message_id = m.id AND recipient_type = 'envelope')
		FROM messages m
		WHERE m.direction = 'outbound' AND m.submitted_by_account_id = $1::uuid AND m.internet_message_id = $2
	`, stored.SubmitterAccountID, stored.Parsed.InternetMessageID).Scan(&result.MessageID, &result.TraceID, &fingerprint, &result.RecipientCount)
	if errors.Is(err, pgx.ErrNoRows) {
		return submission.SubmitResult{}, false, nil
	}
	if err != nil {
		return submission.SubmitResult{}, false, fmt.Errorf("look up duplicate submission: %w", err)
	}
	if len(stored.Fingerprint) == 0 || !bytes.Equal(fingerprint, stored.Fingerprint) {
		return submission.SubmitResult{}, false, submission.ErrMessageIDReused
	}
	result.Duplicate = true
	return result, true, nil
}

type outboundAssignmentRequirement struct {
	accountID  string
	addressID  string
	canSend    bool
	canReceive bool
}

func validateOutboundStateTx(ctx context.Context, tx pgx.Tx, stored submission.StoredMessage) error {
	accountIDs := map[string]struct{}{stored.SubmitterAccountID: {}}
	addressIDs := map[string]struct{}{stored.SenderAddressID: {}}
	requirements := map[[2]string]outboundAssignmentRequirement{}

	senderKey := [2]string{stored.SubmitterAccountID, stored.SenderAddressID}
	requirements[senderKey] = outboundAssignmentRequirement{
		accountID: stored.SubmitterAccountID, addressID: stored.SenderAddressID, canSend: true,
	}
	for _, delivery := range stored.LocalDeliveries {
		accountIDs[delivery.AccountID] = struct{}{}
		if delivery.DeliveryAddressID == "" { // catch-all targets an account directly.
			continue
		}
		addressIDs[delivery.DeliveryAddressID] = struct{}{}
		key := [2]string{delivery.AccountID, delivery.DeliveryAddressID}
		requirement := requirements[key]
		requirement.accountID = delivery.AccountID
		requirement.addressID = delivery.DeliveryAddressID
		requirement.canReceive = true
		requirements[key] = requirement
	}

	for _, accountID := range sortedSet(accountIDs) {
		var active bool
		var credentialVersion int64
		if err := tx.QueryRow(ctx, `
			SELECT status = 'active', credential_version
			FROM accounts
			WHERE id = $1::uuid
			FOR SHARE
		`, accountID).Scan(&active, &credentialVersion); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				if accountID == stored.SubmitterAccountID {
					return submission.ErrUnauthorizedSender
				}
				return routing.ErrRecipientUnavailable
			}
			return fmt.Errorf("lock outbound account: %w", err)
		}
		if !active {
			if accountID == stored.SubmitterAccountID {
				return submission.ErrUnauthorizedSender
			}
			return routing.ErrRecipientUnavailable
		}
		switch {
		case accountID != stored.SubmitterAccountID:
		case stored.SubmitterAppCredentialID != "":
			if err := requireActiveAppCredentialTx(ctx, tx, accountID, stored.SubmitterAppCredentialID); err != nil {
				return err
			}
		case stored.SubmitterCredentialVersion != nil:
			if err := requireCurrentProtocolCredentialTx(ctx, tx, accountID, credentialVersion, *stored.SubmitterCredentialVersion); err != nil {
				return err
			}
		}
	}

	for _, addressID := range sortedSet(addressIDs) {
		var enabled bool
		if err := tx.QueryRow(ctx, `
			SELECT enabled
			FROM addresses
			WHERE id = $1::uuid
			FOR SHARE
		`, addressID).Scan(&enabled); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				if addressID == stored.SenderAddressID {
					return submission.ErrUnauthorizedSender
				}
				return routing.ErrRecipientUnavailable
			}
			return fmt.Errorf("lock outbound address: %w", err)
		}
		if !enabled {
			if addressID == stored.SenderAddressID {
				return submission.ErrUnauthorizedSender
			}
			return routing.ErrRecipientDisabled
		}
	}

	keys := make([][2]string, 0, len(requirements))
	for key := range requirements {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i][0] == keys[j][0] {
			return keys[i][1] < keys[j][1]
		}
		return keys[i][0] < keys[j][0]
	})
	for _, key := range keys {
		requirement := requirements[key]
		var canSend, canReceive bool
		if err := tx.QueryRow(ctx, `
			SELECT can_send, can_receive
			FROM account_addresses
			WHERE account_id = $1::uuid AND address_id = $2::uuid
			FOR SHARE
		`, requirement.accountID, requirement.addressID).Scan(&canSend, &canReceive); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				if requirement.canSend {
					return submission.ErrUnauthorizedSender
				}
				return routing.ErrRecipientUnavailable
			}
			return fmt.Errorf("lock outbound assignment: %w", err)
		}
		if requirement.canSend && !canSend {
			return submission.ErrUnauthorizedSender
		}
		if requirement.canReceive && !canReceive {
			return routing.ErrRecipientUnavailable
		}
	}
	return nil
}

// requireActiveAppCredentialTx ends the authority of an SMTP session whose
// application credential was revoked after AUTH. The share lock orders the
// check against a concurrent revocation.
func requireActiveAppCredentialTx(ctx context.Context, tx pgx.Tx, accountID, credentialID string) error {
	var active bool
	err := tx.QueryRow(ctx, `
		SELECT revoked_at IS NULL FROM app_credentials
		WHERE id = $1::uuid AND account_id = $2::uuid
		FOR SHARE
	`, credentialID, accountID).Scan(&active)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !active {
		return submission.ErrCredentialRevoked
	}
	if err != nil {
		return fmt.Errorf("check application credential: %w", err)
	}
	return nil
}

// requireCurrentProtocolCredentialTx ends the authority of an SMTP session
// whose credential was reset, or whose account enabled MFA, after AUTH. The
// account row is already share-locked, and MFA enablement takes the exclusive
// row lock, so the check below cannot interleave with a concurrent change. It
// is a separate statement on purpose: under READ COMMITTED each statement sees
// a fresh snapshot, whereas a subquery in the locking statement would not.
func requireCurrentProtocolCredentialTx(ctx context.Context, tx pgx.Tx, accountID string, current, authenticated int64) error {
	if current != authenticated {
		return submission.ErrCredentialRevoked
	}
	var mfaEnabled bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM account_mfa WHERE account_id = $1::uuid AND enabled_at IS NOT NULL)
	`, accountID).Scan(&mfaEnabled); err != nil {
		return fmt.Errorf("check submitter MFA state: %w", err)
	}
	if mfaEnabled {
		return submission.ErrCredentialRevoked
	}
	return nil
}

func sortedSet(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		if value != "" {
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}

func nullableBytes(value []byte) any {
	if len(value) == 0 {
		return nil
	}
	return value
}
