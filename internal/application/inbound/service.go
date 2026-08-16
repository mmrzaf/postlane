package inbound

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"postlane/internal/application/inboundpolicy"
	"postlane/internal/application/mailtrace"
	"postlane/internal/application/routing"
	domainmail "postlane/internal/domain/mail"
)

type Options struct {
	MaxMessageBytes int64
	Hostname        string
}

type Service struct {
	router          *routing.Service
	store           Store
	parser          Parser
	policy          *inboundpolicy.Service
	logger          *slog.Logger
	maxMessageBytes int64
	hostname        string
}

func NewService(router *routing.Service, store Store, parser Parser, policy *inboundpolicy.Service, logger *slog.Logger, opts Options) (*Service, error) {
	if router == nil {
		return nil, fmt.Errorf("recipient router is required")
	}
	if store == nil {
		return nil, fmt.Errorf("inbound store is required")
	}
	if parser == nil {
		return nil, fmt.Errorf("message parser is required")
	}
	if policy == nil {
		return nil, fmt.Errorf("inbound policy service is required")
	}
	if logger == nil {
		return nil, fmt.Errorf("logger is required")
	}
	if opts.MaxMessageBytes <= 0 {
		return nil, fmt.Errorf("max message bytes must be positive")
	}
	if strings.TrimSpace(opts.Hostname) == "" {
		return nil, fmt.Errorf("server hostname is required")
	}
	return &Service{router: router, store: store, parser: parser, policy: policy, logger: logger, maxMessageBytes: opts.MaxMessageBytes, hostname: strings.TrimSpace(opts.Hostname)}, nil
}

func (s *Service) Preflight(ctx context.Context) error { return s.router.Preflight(ctx) }
func (s *Service) CheckRecipient(ctx context.Context, address string) (string, error) {
	return s.router.CheckRecipient(ctx, address)
}

// CheckRecipientSize performs normal recipient validation and, when the SMTP
// client declared SIZE, cheaply rejects a mailbox/system that is already too
// full even for the raw wire bytes. This avoids receiving a large DATA body
// that cannot possibly fit. StoreInbound remains the authoritative check.
func (s *Service) CheckRecipientSize(ctx context.Context, address string, declaredSize int64) (string, error) {
	resolved, err := s.router.ResolveRecipient(ctx, address)
	if err != nil {
		return "", err
	}
	if declaredSize > 0 {
		if capacity, ok := s.store.(CapacityStore); ok {
			accountIDs := make([]string, 0, len(resolved.Targets))
			for _, target := range resolved.Targets {
				accountIDs = append(accountIDs, target.ID)
			}
			if err := capacity.CheckMailboxCapacity(ctx, accountIDs, declaredSize); err != nil {
				return "", err
			}
		}
	}
	return resolved.EnvelopeAddress, nil
}

func (s *Service) Accept(ctx context.Context, input AcceptInput) (AcceptResult, error) {
	if len(input.Envelope.Recipients) == 0 {
		return AcceptResult{}, ErrInvalidEnvelope
	}
	if int64(len(input.RawMessage)) > s.maxMessageBytes {
		return AcceptResult{}, ErrMessageTooLarge
	}
	resolved, err := s.router.ResolveRecipients(ctx, input.Envelope.Recipients)
	if err != nil {
		return AcceptResult{}, err
	}
	if len(resolved) == 0 {
		return AcceptResult{}, ErrInvalidEnvelope
	}

	parsed, parseErr := s.parser.Parse(input.RawMessage)
	parseErrorText := ""
	if parseErr != nil {
		parseErrorText = truncateError(parseErr, 2048)
		parsed = domainmail.Parsed{}
		s.logger.Warn("accepted message has unparseable MIME/RFC content", "error", parseErr, "remote_ip", input.Envelope.RemoteIP.String())
	}

	assessment, err := s.policy.Evaluate(ctx, inboundpolicy.Input{
		Auth: inboundpolicy.AuthInput{
			RemoteIP: input.Envelope.RemoteIP, HeloName: input.Envelope.HeloName,
			MailFrom: input.Envelope.Sender, RawMessage: input.RawMessage,
		},
		Parsed: parsed, ParseFailed: parseErr != nil,
	})
	if err != nil {
		return AcceptResult{}, fmt.Errorf("evaluate inbound policy: %w", err)
	}
	switch assessment.Action {
	case inboundpolicy.ActionReject:
		return AcceptResult{}, ErrPolicyRejected
	case inboundpolicy.ActionDefer:
		return AcceptResult{}, ErrPolicyTemporary
	}

	traceID, err := newTraceID()
	if err != nil {
		return AcceptResult{}, fmt.Errorf("generate message trace id: %w", err)
	}
	receivedAt := input.ReceivedAt.UTC()
	if input.ReceivedAt.IsZero() {
		receivedAt = time.Now().UTC()
	}
	deliveries := routing.BuildMailboxDeliveries(resolved)
	if len(deliveries) == 0 {
		return AcceptResult{}, routing.ErrRecipientUnavailable
	}
	protocol := "ESMTP"
	if input.Envelope.TLS.Enabled {
		protocol = "ESMTPS"
	}
	transportHeaders := mailtrace.InboundHeaders(mailtrace.Received{
		Hostname: s.hostname, HeloName: input.Envelope.HeloName, RemoteIP: input.Envelope.RemoteIP,
		Protocol: protocol, TraceID: traceID, At: receivedAt,
	}, input.Envelope.Sender, assessment.Authentication.AuthenticationResults)
	stored := StoredMessage{
		TraceID: traceID, Envelope: input.Envelope, Parsed: parsed, ParseError: parseErrorText,
		RawMessage: input.RawMessage, TransportHeaders: transportHeaders, Deliveries: deliveries, ReceivedAt: receivedAt, Assessment: assessment,
	}
	result, err := s.store.StoreInbound(ctx, stored)
	if err != nil {
		return AcceptResult{}, fmt.Errorf("store inbound message: %w", err)
	}
	return result, nil
}

func newTraceID() (string, error) {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return "", err
	}
	return "msg_" + hex.EncodeToString(bytes[:]), nil
}

func truncateError(err error, max int) string {
	value := strings.ReplaceAll(err.Error(), "\x00", "�")
	if len(value) <= max {
		return value
	}
	return value[:max]
}
