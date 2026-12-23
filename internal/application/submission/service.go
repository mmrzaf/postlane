package submission

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"postlane/internal/application/abuse"
	"postlane/internal/application/mailtrace"
	"postlane/internal/application/routing"
	"postlane/internal/domain/addressing"
	domaindelivery "postlane/internal/domain/delivery"
	domainidentity "postlane/internal/domain/identity"
	domainmail "postlane/internal/domain/mail"
)

type Service struct {
	senders       SenderAuthorizer
	repo          Repository
	router        RecipientRouter
	builder       MessageBuilder
	parser        MessageParser
	signer        MessageSigner
	messageRate   *abuse.KeyRateGate
	appMessages   *abuse.KeyRateGate
	appRecipients *abuse.KeyRateGate
	recipientRate *abuse.KeyRateGate
	domain        string
	maxBytes      int64
	maxRecipients int
	now           func() time.Time
}

type Options struct {
	Domain                 string
	MaxBytes               int64
	MaxRecipients          int
	AccountMessageRate     int
	AccountMessageWindow   time.Duration
	AccountRecipientRate   int
	AccountRecipientWindow time.Duration
	// Application accounts send machine-generated mail (OTP, receipts) and get
	// their own, larger budgets over the same windows. They remain bounded so a
	// looping backend cannot flood the queue.
	ApplicationMessageRate   int
	ApplicationRecipientRate int
}

func NewService(senders SenderAuthorizer, repo Repository, router RecipientRouter, builder MessageBuilder, parser MessageParser, signer MessageSigner, opts Options) (*Service, error) {
	if senders == nil || repo == nil || router == nil || builder == nil || parser == nil {
		return nil, errors.New("submission dependencies are required")
	}
	domain, err := addressing.NormalizeDomain(opts.Domain)
	if err != nil {
		return nil, fmt.Errorf("submission domain: %w", err)
	}
	if opts.MaxBytes < 1024 {
		return nil, errors.New("submission max bytes must be at least 1024")
	}
	if opts.MaxRecipients <= 0 || opts.MaxRecipients > 10_000 {
		return nil, errors.New("submission max recipients must be between 1 and 10000")
	}
	if opts.AccountMessageRate <= 0 {
		opts.AccountMessageRate = 200
	}
	if opts.AccountMessageWindow <= 0 {
		opts.AccountMessageWindow = time.Hour
	}
	messageRate, err := abuse.NewKeyRateGate(opts.AccountMessageRate, opts.AccountMessageWindow)
	if err != nil {
		return nil, fmt.Errorf("create outbound account limiter: %w", err)
	}
	if opts.AccountRecipientRate <= 0 {
		opts.AccountRecipientRate = 500
	}
	if opts.AccountRecipientWindow <= 0 {
		opts.AccountRecipientWindow = time.Hour
	}
	recipientRate, err := abuse.NewKeyRateGate(opts.AccountRecipientRate, opts.AccountRecipientWindow)
	if err != nil {
		return nil, fmt.Errorf("create outbound account recipient limiter: %w", err)
	}
	if opts.ApplicationMessageRate <= 0 {
		opts.ApplicationMessageRate = 6000
	}
	if opts.ApplicationRecipientRate <= 0 {
		opts.ApplicationRecipientRate = 12000
	}
	appMessages, err := abuse.NewKeyRateGate(opts.ApplicationMessageRate, opts.AccountMessageWindow)
	if err != nil {
		return nil, fmt.Errorf("create application message limiter: %w", err)
	}
	appRecipients, err := abuse.NewKeyRateGate(opts.ApplicationRecipientRate, opts.AccountRecipientWindow)
	if err != nil {
		return nil, fmt.Errorf("create application recipient limiter: %w", err)
	}
	return &Service{
		appMessages: appMessages, appRecipients: appRecipients,
		senders: senders, repo: repo, router: router, builder: builder, parser: parser, signer: signer, messageRate: messageRate, recipientRate: recipientRate,
		domain: domain, maxBytes: opts.MaxBytes, maxRecipients: opts.MaxRecipients,
		now: func() time.Time { return time.Now().UTC() },
	}, nil
}

func (s *Service) ListSenders(ctx context.Context, accountID string) ([]SenderIdentity, error) {
	if strings.TrimSpace(accountID) == "" {
		return nil, ErrUnauthorizedSender
	}
	return s.senders.ListSenders(ctx, accountID)
}

func (s *Service) CheckSender(ctx context.Context, accountID, from string) (string, error) {
	sender, err := s.senders.AuthorizeSender(ctx, accountID, from)
	if err != nil {
		return "", err
	}
	return sender.Address, nil
}

// SetSenderName sets the name From shows when the account sends from address;
// an empty name falls back to the account's display name.
func (s *Service) SetSenderName(ctx context.Context, accountID, address, name string) error {
	name, err := domainidentity.NormalizeSenderName(name)
	if err != nil {
		return err
	}
	if _, err := s.senders.AuthorizeSender(ctx, accountID, address); err != nil {
		return err
	}
	return s.senders.SetSenderName(ctx, accountID, address, name)
}

func (s *Service) CheckRecipient(ctx context.Context, input string) (string, error) {
	canonical, err := addressing.NormalizeMailbox(input)
	if err != nil {
		return "", ErrInvalidRecipient
	}
	_, domain, _, err := addressing.ParseAddress(canonical)
	if err != nil {
		return "", ErrInvalidRecipient
	}
	if domain != s.domain {
		return canonical, nil
	}
	resolved, err := s.router.ResolveRecipient(ctx, canonical)
	if err != nil {
		if isRoutingRecipientError(err) {
			return "", ErrRecipientRejected
		}
		return "", fmt.Errorf("resolve local recipient: %w", err)
	}
	return resolved.EnvelopeAddress, nil
}

func (s *Service) SubmitCompose(ctx context.Context, input ComposeInput) (SubmitResult, error) {
	if strings.TrimSpace(input.AccountID) == "" {
		return SubmitResult{}, ErrUnauthorizedSender
	}
	if err := s.messageRate.Allow(input.AccountID); err != nil {
		return SubmitResult{}, ErrRateLimited
	}
	sender, err := s.senders.AuthorizeSender(ctx, input.AccountID, input.From)
	if err != nil {
		return SubmitResult{}, err
	}
	from := sender.Address

	toHeaders, toEnvelope, err := normalizeAddressValues(input.To)
	if err != nil {
		return SubmitResult{}, ErrInvalidRecipient
	}
	ccHeaders, ccEnvelope, err := normalizeAddressValues(input.CC)
	if err != nil {
		return SubmitResult{}, ErrInvalidRecipient
	}
	_, bccEnvelope, err := normalizeAddressValues(input.BCC)
	if err != nil {
		return SubmitResult{}, ErrInvalidRecipient
	}
	recipients := uniqueAddresses(append(append(toEnvelope, ccEnvelope...), bccEnvelope...))
	if len(recipients) == 0 {
		return SubmitResult{}, ErrNoRecipients
	}
	if len(recipients) > s.maxRecipients {
		return SubmitResult{}, ErrTooManyRecipients
	}
	if err := s.recipientRate.AllowN(input.AccountID, len(recipients)); err != nil {
		return SubmitResult{}, ErrRateLimited
	}
	if len(input.Subject) > 998 || len(input.InReplyTo) > 998 || len(input.References) > 4000 {
		return SubmitResult{}, ErrInvalidMessage
	}

	now := s.now()
	var messageID string
	var fingerprint []byte
	if key := strings.TrimSpace(input.SubmissionKey); key != "" {
		messageID = idempotentMessageID(s.domain, input.AccountID, key)
		fingerprint = composeFingerprint(input, from, recipients)
	} else if messageID, err = newInternetMessageID(s.domain); err != nil {
		return SubmitResult{}, fmt.Errorf("generate message id: %w", err)
	}
	buildAttachments := make([]domainmail.BuildAttachment, 0, len(input.Attachments))
	for _, attachment := range input.Attachments {
		buildAttachments = append(buildAttachments, domainmail.BuildAttachment{Filename: attachment.Filename, ContentType: attachment.ContentType, Content: attachment.Content})
	}
	raw, err := s.builder.Build(domainmail.BuildInput{
		From: sender.FromHeader(), To: toHeaders, CC: ccHeaders, Subject: input.Subject, TextBody: input.TextBody, HTMLBody: input.HTMLBody,
		Attachments: buildAttachments, MessageID: messageID, DateHeader: now.Format(time.RFC1123Z),
		InReplyTo: strings.TrimSpace(input.InReplyTo), References: strings.TrimSpace(input.References),
	})
	if err != nil {
		return SubmitResult{}, fmt.Errorf("build outbound message: %w", err)
	}
	if int64(len(raw)) > s.maxBytes {
		return SubmitResult{}, ErrMessageTooLarge
	}
	parsed, err := s.parser.Parse(raw)
	if err != nil {
		return SubmitResult{}, fmt.Errorf("parse generated outbound message: %w", err)
	}
	if input.HTMLBody != "" {
		parsed.HTMLBody = ""
	}
	external, local, err := s.classifyRecipients(ctx, recipients)
	if err != nil {
		return SubmitResult{}, err
	}
	traceID, err := newTraceID()
	if err != nil {
		return SubmitResult{}, fmt.Errorf("generate trace id: %w", err)
	}
	result, err := s.signAndStore(ctx, StoredMessage{
		TraceID:            traceID,
		SubmitterAccountID: input.AccountID,
		SenderAddressID:    sender.ID,
		EnvelopeSender:     from,
		Parsed:             parsed,
		RawMessage:         raw,
		EnvelopeRecipients: recipients,
		ExternalRecipients: external,
		LocalDeliveries:    local,
		HiddenRecipients:   append([]string(nil), bccEnvelope...),
		SubmittedAt:        now,
		Priority:           domaindelivery.PriorityStandard,
		Fingerprint:        fingerprint,
	})
	s.refundDuplicate(result, err, input.AccountID, false, len(recipients))
	return result, err
}

// queuePolicy derives queue behaviour from the submitting account.
func queuePolicy(input RawInput, now time.Time) (int, *time.Time) {
	if !input.Application {
		return domaindelivery.PriorityStandard, nil
	}
	if input.MessageTTL <= 0 {
		return domaindelivery.PriorityTransactional, nil
	}
	expiry := now.Add(input.MessageTTL)
	return domaindelivery.PriorityTransactional, &expiry
}

func (s *Service) messageGate(application bool) *abuse.KeyRateGate {
	if application {
		return s.appMessages
	}
	return s.messageRate
}

func (s *Service) recipientGate(application bool) *abuse.KeyRateGate {
	if application {
		return s.appRecipients
	}
	return s.recipientRate
}

// MessageBudgetAvailable lets a protocol adapter refuse an over-budget
// submitter before receiving the message body. It does not charge the budget.
func (s *Service) MessageBudgetAvailable(application bool, accountID string) bool {
	return s.messageGate(application).Available(accountID)
}

func (s *Service) SubmitRaw(ctx context.Context, input RawInput) (SubmitResult, error) {
	if strings.TrimSpace(input.AccountID) == "" {
		return SubmitResult{}, ErrUnauthorizedSender
	}
	if err := s.messageGate(input.Application).Allow(input.AccountID); err != nil {
		return SubmitResult{}, ErrRateLimited
	}
	if int64(len(input.RawMessage)) > s.maxBytes {
		return SubmitResult{}, ErrMessageTooLarge
	}
	recipients := make([]string, 0, len(input.Recipients))
	for _, recipient := range input.Recipients {
		canonical, err := addressing.NormalizeMailbox(recipient)
		if err != nil {
			return SubmitResult{}, ErrInvalidRecipient
		}
		recipients = append(recipients, canonical)
	}
	recipients = uniqueAddresses(recipients)
	if len(recipients) == 0 {
		return SubmitResult{}, ErrNoRecipients
	}
	if len(recipients) > s.maxRecipients {
		return SubmitResult{}, ErrTooManyRecipients
	}
	if err := s.recipientGate(input.Application).AllowN(input.AccountID, len(recipients)); err != nil {
		return SubmitResult{}, ErrRateLimited
	}

	now := s.now()
	raw, headerInfo, err := s.prepareRawSubmission(input.RawMessage, now)
	if err != nil {
		return SubmitResult{}, err
	}
	traceID, err := newTraceID()
	if err != nil {
		return SubmitResult{}, fmt.Errorf("generate trace id: %w", err)
	}
	if input.TransportReceived != nil {
		received := *input.TransportReceived
		received.TraceID = traceID
		raw = mailtrace.PrependSubmission(raw, received)
	}
	if int64(len(raw)) > s.maxBytes {
		return SubmitResult{}, ErrMessageTooLarge
	}
	parsed, err := s.parser.Parse(raw)
	if err != nil {
		return SubmitResult{}, fmt.Errorf("parse submitted message: %w", ErrInvalidMessage)
	}

	var senderID, envelopeSender string
	if strings.TrimSpace(input.EnvelopeSender) == "" {
		from := headerInfo.From
		sender, err := s.senders.AuthorizeSender(ctx, input.AccountID, from)
		if err != nil {
			return SubmitResult{}, err
		}
		senderID = sender.ID
		// Preserve the authenticated submission's null reverse-path. The From
		// header still has to name exactly one address authorized for the account.
		envelopeSender = ""
	} else {
		sender, err := s.senders.AuthorizeSender(ctx, input.AccountID, input.EnvelopeSender)
		if err != nil {
			return SubmitResult{}, err
		}
		senderID, envelopeSender = sender.ID, sender.Address
		if !strings.EqualFold(headerInfo.From, envelopeSender) {
			return SubmitResult{}, fmt.Errorf("%w: From header must match authenticated envelope sender", ErrUnauthorizedSender)
		}
	}

	external, local, err := s.classifyRecipients(ctx, recipients)
	if err != nil {
		return SubmitResult{}, err
	}
	priority, expiry := queuePolicy(input, now)
	result, err := s.signAndStore(ctx, StoredMessage{
		TraceID:                    traceID,
		SubmitterAccountID:         input.AccountID,
		SubmitterCredentialVersion: input.CredentialVersion,
		SubmitterAppCredentialID:   input.AppCredentialID,
		SenderAddressID:            senderID,
		EnvelopeSender:             envelopeSender,
		Parsed:                     parsed,
		RawMessage:                 raw,
		EnvelopeRecipients:         recipients,
		ExternalRecipients:         external,
		LocalDeliveries:            local,
		SubmittedAt:                now,
		SkipSentCopy:               input.Application,
		Priority:                   priority,
		ExpiresAt:                  expiry,
		Fingerprint:                submissionFingerprint(input.EnvelopeSender, recipients, input.RawMessage),
	})
	s.refundDuplicate(result, err, input.AccountID, input.Application, len(recipients))
	return result, err
}

// refundDuplicate gives back the budget a submission charged when storage
// recognised it as a retry of a message it already holds.
func (s *Service) refundDuplicate(result SubmitResult, err error, accountID string, application bool, recipients int) {
	if err != nil || !result.Duplicate {
		return
	}
	s.messageGate(application).Refund(accountID, 1)
	s.recipientGate(application).Refund(accountID, recipients)
}

func (s *Service) classifyRecipients(ctx context.Context, recipients []string) ([]string, []routing.MailboxDelivery, error) {
	external := make([]string, 0, len(recipients))
	resolvedLocal := make([]routing.ResolvedRecipient, 0, len(recipients))
	for _, recipient := range recipients {
		_, domain, _, err := addressing.ParseAddress(recipient)
		if err != nil {
			return nil, nil, ErrInvalidRecipient
		}
		if domain != s.domain {
			external = append(external, recipient)
			continue
		}
		resolved, err := s.router.ResolveRecipient(ctx, recipient)
		if err != nil {
			if isRoutingRecipientError(err) {
				return nil, nil, RejectedRecipientError{Address: recipient}
			}
			return nil, nil, fmt.Errorf("resolve local recipient %q: %w", recipient, err)
		}
		resolvedLocal = append(resolvedLocal, resolved)
	}
	return external, routing.BuildMailboxDeliveries(resolvedLocal), nil
}

func isRoutingRecipientError(err error) bool {
	return errors.Is(err, routing.ErrRecipientNotLocal) ||
		errors.Is(err, routing.ErrRecipientNotFound) ||
		errors.Is(err, routing.ErrRecipientDisabled) ||
		errors.Is(err, routing.ErrRecipientUnavailable)
}

func (s *Service) signAndStore(ctx context.Context, stored StoredMessage) (SubmitResult, error) {
	if s.signer != nil {
		var err error
		stored.RawMessage, err = s.signer.Sign(stored.RawMessage)
		if err != nil {
			return SubmitResult{}, fmt.Errorf("sign outbound message: %w", err)
		}
	}
	if int64(len(stored.RawMessage)) > s.maxBytes {
		return SubmitResult{}, ErrMessageTooLarge
	}
	result, err := s.repo.StoreOutbound(ctx, stored)
	if err != nil {
		return SubmitResult{}, fmt.Errorf("store outbound message: %w", err)
	}
	return result, nil
}

func normalizeAddressValues(values []string) ([]string, []string, error) {
	var headers []string
	var envelope []string
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		mailboxes, err := domainmail.ParseMailboxes(value)
		if err != nil {
			return nil, nil, err
		}
		for _, mailbox := range mailboxes {
			canonical, err := addressing.NormalizeMailbox(mailbox.Address)
			if err != nil {
				return nil, nil, err
			}
			mailbox.Address = canonical
			headers = append(headers, mailbox.Header())
			envelope = append(envelope, canonical)
		}
	}
	return headers, envelope, nil
}

func uniqueAddresses(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		key := strings.ToLower(value)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, value)
	}
	return out
}

func singleFromMailbox(fromHeader string) (string, error) {
	addresses, err := domainmail.ParseMailboxes(fromHeader)
	if err != nil || len(addresses) != 1 {
		return "", fmt.Errorf("%w: From header must contain exactly one mailbox", ErrInvalidSender)
	}
	from, err := addressing.NormalizeMailbox(addresses[0].Address)
	if err != nil {
		return "", fmt.Errorf("%w: invalid From mailbox", ErrInvalidSender)
	}
	return from, nil
}

// submissionFingerprint hashes exactly what the client sent, so a byte-identical
// retry matches and any change to sender, recipients or content does not. It
// uses the input before Postlane adds headers or a DKIM signature.
func submissionFingerprint(sender string, recipients []string, raw []byte) []byte {
	sorted := append([]string(nil), recipients...)
	sort.Strings(sorted)
	h := sha256.New()
	fmt.Fprintf(h, "%d:%s\n%d\n", len(sender), sender, len(sorted))
	for _, recipient := range sorted {
		fmt.Fprintf(h, "%d:%s\n", len(recipient), recipient)
	}
	h.Write(raw)
	return h.Sum(nil)
}

func newTraceID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "msg_" + hex.EncodeToString(raw), nil
}

// idempotentMessageID derives the Message-ID from the account and the form's
// key, so a repeated submission maps to the same stored message. Including the
// account keeps one user's key from ever colliding with another's.
func idempotentMessageID(domain, accountID, key string) string {
	sum := sha256.Sum256([]byte(accountID + "\x00" + key))
	return "<" + hex.EncodeToString(sum[:16]) + "@" + domain + ">"
}

func composeFingerprint(input ComposeInput, from string, recipients []string) []byte {
	h := sha256.New()
	field := func(value string) { fmt.Fprintf(h, "%d:%s\n", len(value), value) }
	field(from)
	sorted := append([]string(nil), recipients...)
	sort.Strings(sorted)
	for _, recipient := range sorted {
		field(recipient)
	}
	field(input.Subject)
	field(input.TextBody)
	field(input.InReplyTo)
	field(input.References)
	for _, attachment := range input.Attachments {
		field(attachment.Filename)
		field(attachment.ContentType)
		h.Write(attachment.Content)
	}
	return h.Sum(nil)
}

func newInternetMessageID(domain string) (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "<" + hex.EncodeToString(raw) + "@" + domain + ">", nil
}
