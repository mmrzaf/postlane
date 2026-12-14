package postgres

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"postlane/internal/application/inbound"
	"postlane/internal/application/routing"
	appstorage "postlane/internal/application/storage"
	domainmail "postlane/internal/domain/mail"
)

var (
	_ inbound.Store         = (*InboundRepository)(nil)
	_ inbound.CapacityStore = (*InboundRepository)(nil)
	_ routing.Directory     = (*InboundRepository)(nil)
)

type InboundRepository struct {
	pool   *pgxpool.Pool
	limits appstorage.Limits
}

func NewInboundRepository(pool *pgxpool.Pool, limits appstorage.Limits) *InboundRepository {
	return &InboundRepository{pool: pool, limits: limits}
}

func (r *InboundRepository) LookupAddressRoute(ctx context.Context, localPart string) (routing.AddressRoute, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT
			a.id::text,
			a.local_part,
			a.enabled,
			COALESCE(ac.id::text, ''),
			COALESCE(ac.username, ''),
			COALESCE(ac.status, '')
		FROM addresses a
		LEFT JOIN account_addresses aa
			ON aa.address_id = a.id
			AND aa.can_receive = TRUE
		LEFT JOIN accounts ac
			ON ac.id = aa.account_id
		WHERE a.local_part = $1
		ORDER BY ac.username
	`, localPart)
	if err != nil {
		return routing.AddressRoute{}, fmt.Errorf("query address route: %w", err)
	}
	defer rows.Close()

	var route routing.AddressRoute
	found := false
	for rows.Next() {
		var accountID, username, status string
		if err := rows.Scan(
			&route.AddressID,
			&route.LocalPart,
			&route.Enabled,
			&accountID,
			&username,
			&status,
		); err != nil {
			return routing.AddressRoute{}, fmt.Errorf("scan address route: %w", err)
		}
		found = true
		if accountID == "" {
			continue
		}
		route.Targets = append(route.Targets, routing.AccountRoute{
			ID:       accountID,
			Username: username,
			Active:   status == "active",
		})
	}
	if err := rows.Err(); err != nil {
		return routing.AddressRoute{}, fmt.Errorf("iterate address route: %w", err)
	}
	if !found {
		return routing.AddressRoute{}, routing.ErrDirectoryAddressNotFound
	}
	return route, nil
}

func (r *InboundRepository) LookupAccountRoute(ctx context.Context, username string) (routing.AccountRoute, error) {
	var route routing.AccountRoute
	var status string
	err := r.pool.QueryRow(ctx, `
		SELECT id::text, username, status
		FROM accounts
		WHERE username = $1
	`, username).Scan(&route.ID, &route.Username, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return routing.AccountRoute{}, routing.ErrDirectoryAccountNotFound
	}
	if err != nil {
		return routing.AccountRoute{}, fmt.Errorf("query account route: %w", err)
	}
	route.Active = status == "active"
	return route, nil
}

func (r *InboundRepository) CheckMailboxCapacity(ctx context.Context, accountIDs []string, minimumBytes int64) error {
	if minimumBytes < 0 {
		return fmt.Errorf("invalid negative storage preflight size")
	}
	if r.limits.SystemMaxBytes > 0 {
		var used int64
		if err := r.pool.QueryRow(ctx, `
			SELECT COALESCE((SELECT logical_bytes FROM mail_storage_usage WHERE singleton = TRUE), 0)
		`).Scan(&used); err != nil {
			return fmt.Errorf("check system mail storage capacity: %w", err)
		}
		if minimumBytes > r.limits.SystemMaxBytes-used {
			return appstorage.ErrSystemStorageExceeded
		}
	}
	if r.limits.MailboxQuotaBytes <= 0 {
		return nil
	}
	for _, accountID := range uniqueSortedStrings(accountIDs) {
		var used int64
		if err := r.pool.QueryRow(ctx, `
			SELECT COALESCE((SELECT logical_bytes FROM mailbox_usage WHERE account_id = $1::uuid), 0)
		`, accountID).Scan(&used); err != nil {
			return fmt.Errorf("check mailbox storage capacity: %w", err)
		}
		if minimumBytes > r.limits.MailboxQuotaBytes-used {
			return appstorage.ErrMailboxQuotaExceeded
		}
	}
	return nil
}

func (r *InboundRepository) StoreInbound(ctx context.Context, stored inbound.StoredMessage) (inbound.AcceptResult, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return inbound.AcceptResult{}, fmt.Errorf("begin inbound storage transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := validateDeliveriesTx(ctx, tx, stored.Deliveries); err != nil {
		return inbound.AcceptResult{}, err
	}

	var remoteIP any
	if stored.Envelope.RemoteIP != nil {
		remoteIP = stored.Envelope.RemoteIP.String()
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
		len(stored.RawMessage), len(stored.TransportHeaders), len(stored.Parsed.TextBody)+len(stored.Parsed.DerivedText), len(stored.Parsed.HTMLBody), attachmentBytes,
	)

	var messageID string
	threadKey, threadParent := domainmail.ThreadAnchor(stored.Parsed.References, stored.Parsed.InReplyTo, stored.Parsed.InternetMessageID)
	err = tx.QueryRow(ctx, `
		INSERT INTO messages (
			trace_id, direction, internet_message_id, in_reply_to, references_header, thread_key,
			envelope_sender, from_header, reply_to_header, subject, text_body, html_body, derived_text,
			raw_message, transport_headers, size_bytes, storage_bytes,
			remote_ip, helo_name, received_via_tls, tls_version, tls_cipher, parse_error, message_date, received_at
		)
		VALUES (
			@trace_id, 'inbound', NULLIF(@message_id, ''), @in_reply_to, @references, `+threadKeySQL+`,
			@envelope_sender, @from_header, @reply_to_header, @subject, @text_body, @html_body, @derived_text,
			@raw_message, @transport_headers, @size_bytes, @storage_bytes,
			@remote_ip::inet, @helo_name, @tls_enabled, @tls_version, @tls_cipher, @parse_error, @message_date, @received_at
		)
		RETURNING id::text
	`, pgx.NamedArgs{
		"trace_id":          stored.TraceID,
		"message_id":        stored.Parsed.InternetMessageID,
		"in_reply_to":       stored.Parsed.InReplyTo,
		"references":        stored.Parsed.References,
		"thread_key":        threadKey,
		"thread_parent":     threadParent,
		"envelope_sender":   stored.Envelope.Sender,
		"from_header":       stored.Parsed.FromHeader,
		"reply_to_header":   stored.Parsed.ReplyToHeader,
		"subject":           stored.Parsed.Subject,
		"text_body":         stored.Parsed.TextBody,
		"html_body":         stored.Parsed.HTMLBody,
		"derived_text":      stored.Parsed.DerivedText,
		"raw_message":       stored.RawMessage,
		"transport_headers": string(stored.TransportHeaders),
		"size_bytes":        int64(len(stored.RawMessage)),
		"storage_bytes":     storageBytes,
		"remote_ip":         remoteIP,
		"helo_name":         stored.Envelope.HeloName,
		"tls_enabled":       stored.Envelope.TLS.Enabled,
		"tls_version":       stored.Envelope.TLS.Version,
		"tls_cipher":        stored.Envelope.TLS.Cipher,
		"parse_error":       stored.ParseError,
		"message_date":      messageDate,
		"received_at":       stored.ReceivedAt,
	}).Scan(&messageID)
	if err != nil {
		return inbound.AcceptResult{}, fmt.Errorf("insert inbound message: %w", err)
	}

	verdict := "accept"
	folder := "inbox"
	if stored.Assessment.Action == "spam" {
		verdict = "spam"
		folder = "spam"
	}
	authn := stored.Assessment.Authentication
	if _, err := tx.Exec(ctx, `
		INSERT INTO message_security (
			message_id, verdict, spam_score, spam_reasons, dnsbl_hits,
			spf_result, spf_domain, spf_identity, spf_reason, dkim_result,
			dmarc_result, dmarc_from_domain, dmarc_policy_domain, dmarc_organizational_domain,
			dmarc_published_policy, dmarc_policy, dmarc_testing, dmarc_psd,
			dmarc_aligned_spf, dmarc_aligned_dkim, dmarc_reason, authentication_results
		) VALUES (
			$1::uuid, $2, $3,
			COALESCE($4::text[], '{}'::text[]),
			COALESCE($5::text[], '{}'::text[]),
			$6, $7, $8, $9, $10,
			$11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22
		)
	`, messageID, verdict, stored.Assessment.Score, stored.Assessment.Reasons, stored.Assessment.DNSBLHits,
		string(authn.SPF.Result), authn.SPF.Domain, authn.SPF.Identity, authn.SPF.Reason, string(authn.DKIM.Result),
		string(authn.DMARC.Result), authn.DMARC.FromDomain, authn.DMARC.PolicyDomain, authn.DMARC.OrganizationalDomain,
		authn.DMARC.PublishedPolicy, authn.DMARC.Policy, authn.DMARC.Testing, authn.DMARC.PSD,
		authn.DMARC.AlignedSPF, authn.DMARC.AlignedDKIM, authn.DMARC.Reason, authn.AuthenticationResults,
	); err != nil {
		return inbound.AcceptResult{}, fmt.Errorf("insert message security: %w", err)
	}
	for _, sig := range authn.DKIM.Signatures {
		if _, err := tx.Exec(ctx, `
			INSERT INTO message_dkim_results (message_id, result, signing_domain, identifier, reason)
			VALUES ($1::uuid, $2, $3, $4, $5)
		`, messageID, string(sig.Result), sig.Domain, sig.Identifier, sig.Reason); err != nil {
			return inbound.AcceptResult{}, fmt.Errorf("insert DKIM result: %w", err)
		}
	}

	for _, address := range stored.Envelope.Recipients {
		if err := insertRecipientTx(ctx, tx, messageID, "envelope", address); err != nil {
			return inbound.AcceptResult{}, err
		}
	}
	for _, recipient := range stored.Parsed.Recipients {
		if recipient.Address == "" || len(recipient.Address) > 998 {
			continue
		}
		if err := insertRecipientTx(ctx, tx, messageID, string(recipient.Type), recipient.Address); err != nil {
			return inbound.AcceptResult{}, err
		}
	}

	for _, attachment := range stored.Parsed.Attachments {
		if _, err := tx.Exec(ctx, `
			INSERT INTO attachments (
				message_id,
				filename,
				content_type,
				content_id,
				disposition,
				size_bytes,
				content
			)
			VALUES ($1::uuid, $2, $3, $4, $5, $6, $7)
		`,
			messageID,
			attachment.Filename,
			attachment.ContentType,
			attachment.ContentID,
			attachment.Disposition,
			int64(len(attachment.Content)),
			attachment.Content,
		); err != nil {
			return inbound.AcceptResult{}, fmt.Errorf("insert attachment: %w", err)
		}
	}

	accountIDs := make([]string, 0, len(stored.Deliveries))
	for _, delivery := range stored.Deliveries {
		accountIDs = append(accountIDs, delivery.AccountID)
		var addressID any
		if delivery.DeliveryAddressID != "" {
			addressID = delivery.DeliveryAddressID
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO mailbox_messages (
				account_id,
				message_id,
				folder,
				delivery_address_id,
				envelope_recipient,
				is_spam
			)
			VALUES ($1::uuid, $2::uuid, $3, $4::uuid, $5, $6)
		`, delivery.AccountID, messageID, folder, addressID, delivery.EnvelopeRecipient, folder == "spam"); err != nil {
			return inbound.AcceptResult{}, fmt.Errorf("insert mailbox delivery: %w", err)
		}
	}

	// Reserve quota at the end of the transaction so large raw/attachment
	// inserts do not hold the shared quota counter locks while PostgreSQL is
	// still writing BYTEA data. The reservation is still atomic with commit.
	if err := reserveMessageStorageTx(ctx, tx, accountIDs, storageBytes, r.limits); err != nil {
		return inbound.AcceptResult{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return inbound.AcceptResult{}, fmt.Errorf("commit inbound message: %w", err)
	}
	return inbound.AcceptResult{MessageID: messageID, TraceID: stored.TraceID}, nil
}

func validateDeliveriesTx(ctx context.Context, tx pgx.Tx, deliveries []routing.MailboxDelivery) error {
	if len(deliveries) == 0 {
		return routing.ErrRecipientUnavailable
	}

	accountIDs := uniqueSortedValues(deliveries, func(delivery routing.MailboxDelivery) string {
		return delivery.AccountID
	})
	for _, accountID := range accountIDs {
		var accountActive bool
		if err := tx.QueryRow(ctx, `
			SELECT status = 'active'
			FROM accounts
			WHERE id = $1::uuid
			FOR SHARE
		`, accountID).Scan(&accountActive); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return routing.ErrRecipientUnavailable
			}
			return fmt.Errorf("validate mailbox account: %w", err)
		}
		if !accountActive {
			return routing.ErrRecipientUnavailable
		}
	}

	addressIDs := uniqueSortedValues(deliveries, func(delivery routing.MailboxDelivery) string {
		return delivery.DeliveryAddressID
	})
	for _, addressID := range addressIDs {
		if addressID == "" {
			continue
		}
		var addressEnabled bool
		if err := tx.QueryRow(ctx, `
			SELECT enabled
			FROM addresses
			WHERE id = $1::uuid
			FOR SHARE
		`, addressID).Scan(&addressEnabled); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return routing.ErrRecipientUnavailable
			}
			return fmt.Errorf("validate delivery address: %w", err)
		}
		if !addressEnabled {
			return routing.ErrRecipientDisabled
		}
	}

	type assignmentKey struct {
		accountID string
		addressID string
	}
	assignments := make([]assignmentKey, 0, len(deliveries))
	seenAssignments := make(map[assignmentKey]struct{}, len(deliveries))
	for _, delivery := range deliveries {
		if delivery.DeliveryAddressID == "" {
			continue // catch-all delivery targets an account directly.
		}
		key := assignmentKey{accountID: delivery.AccountID, addressID: delivery.DeliveryAddressID}
		if _, exists := seenAssignments[key]; exists {
			continue
		}
		seenAssignments[key] = struct{}{}
		assignments = append(assignments, key)
	}
	sort.Slice(assignments, func(i, j int) bool {
		if assignments[i].accountID == assignments[j].accountID {
			return assignments[i].addressID < assignments[j].addressID
		}
		return assignments[i].accountID < assignments[j].accountID
	})
	for _, assignment := range assignments {
		var marker int
		if err := tx.QueryRow(ctx, `
			SELECT 1
			FROM account_addresses
			WHERE account_id = $1::uuid
			  AND address_id = $2::uuid
			  AND can_receive = TRUE
			FOR SHARE
		`, assignment.accountID, assignment.addressID).Scan(&marker); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return routing.ErrRecipientUnavailable
			}
			return fmt.Errorf("validate receiving assignment: %w", err)
		}
	}

	return nil
}

func uniqueSortedValues(deliveries []routing.MailboxDelivery, value func(routing.MailboxDelivery) string) []string {
	set := make(map[string]struct{}, len(deliveries))
	for _, delivery := range deliveries {
		v := value(delivery)
		if v == "" {
			continue
		}
		set[v] = struct{}{}
	}
	values := make([]string, 0, len(set))
	for v := range set {
		values = append(values, v)
	}
	sort.Strings(values)
	return values
}

func insertRecipientTx(ctx context.Context, tx pgx.Tx, messageID, recipientType, address string) error {
	if _, err := tx.Exec(ctx, `
		INSERT INTO message_recipients (message_id, recipient_type, address)
		VALUES ($1::uuid, $2, $3)
	`, messageID, recipientType, address); err != nil {
		return fmt.Errorf("insert %s recipient: %w", recipientType, err)
	}
	return nil
}
