package smtp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"postlane/internal/application/inbound"
	"postlane/internal/application/routing"
	appstorage "postlane/internal/application/storage"
)

type Counter interface{ Inc(string) }

type ConnectionGate interface {
	AcquireConnection(net.IP) (func(), error)
}

type TrafficGate interface {
	ConnectionGate
	AllowMessage(net.IP) error
	RecordRecipientFailure(net.IP) bool
}

type Handler interface {
	CheckRecipient(ctx context.Context, address string) (string, error)
	Accept(ctx context.Context, input inbound.AcceptInput) (inbound.AcceptResult, error)
}

// SizedRecipientHandler lets inbound delivery reject known-over-quota
// recipients before DATA when the sender supplied a SIZE declaration.
type SizedRecipientHandler interface {
	CheckRecipientSize(ctx context.Context, address string, declaredSize int64) (string, error)
}

type Config struct {
	Hostname         string
	ListenAddress    string
	MaxConnections   int
	MaxRecipients    int
	MaxMessageBytes  int64
	MaxCommandBytes  int
	MaxDataLineBytes int
	IdleTimeout      time.Duration
	CommandTimeout   time.Duration
	DataTimeout      time.Duration
	TLSCertFile      string
	TLSKeyFile       string
	TrafficGate      TrafficGate
	Metrics          Counter
	// Memory is the global DATA budget shared with the submission listener.
	Memory *MemoryBudget
}

// Server is the public MX listener: anonymous senders, local recipients only.
type Server struct {
	cfg     Config
	handler Handler
	engine  *engine
}

func NewServer(cfg Config, handler Handler, logger *slog.Logger) (*Server, error) {
	if handler == nil {
		return nil, fmt.Errorf("SMTP handler is required")
	}
	if logger == nil {
		return nil, fmt.Errorf("logger is required")
	}
	if strings.TrimSpace(cfg.ListenAddress) == "" {
		return nil, fmt.Errorf("SMTP listen address is required")
	}
	if cfg.MaxConnections <= 0 {
		return nil, fmt.Errorf("SMTP limits must be positive")
	}
	limits := sessionLimits{
		hostname: cfg.Hostname, maxRecipients: cfg.MaxRecipients, maxMessageBytes: cfg.MaxMessageBytes,
		maxCommandBytes: cfg.MaxCommandBytes, maxDataLineBytes: cfg.MaxDataLineBytes,
		idleTimeout: cfg.IdleTimeout, commandTimeout: cfg.CommandTimeout, dataTimeout: cfg.DataTimeout,
		memory: cfg.Memory,
	}
	if err := limits.validate(); err != nil {
		return nil, err
	}

	var tlsConfig *tls.Config
	if cfg.TLSCertFile != "" || cfg.TLSKeyFile != "" {
		if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" {
			return nil, fmt.Errorf("SMTP TLS certificate and key must be configured together")
		}
		files, err := newCertificateFiles(cfg.TLSCertFile, cfg.TLSKeyFile, logger)
		if err != nil {
			return nil, fmt.Errorf("load SMTP TLS certificate: %w", err)
		}
		// Opportunistic TLS on port 25 (RFC 7435): a peer limited to TLS 1.0
		// would otherwise fall back to plaintext, which protects nothing.
		tlsConfig = files.serverConfig(tls.VersionTLS10)
	}

	server := &Server{cfg: cfg, handler: handler}
	var gate ConnectionGate
	if cfg.TrafficGate != nil {
		gate = cfg.TrafficGate
	}
	server.engine = &engine{
		limits: limits, tls: tlsConfig, gate: gate, metrics: cfg.Metrics, logger: logger,
		banner: "ESMTP postlane", metric: "smtp", component: "smtp", handshakeLevel: slog.LevelDebug,
		newPolicy: func() sessionPolicy { return &inboundPolicy{server: server} },
	}
	return server, nil
}

func (s *Server) ListenAndServe(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.cfg.ListenAddress)
	if err != nil {
		return fmt.Errorf("listen SMTP on %s: %w", s.cfg.ListenAddress, err)
	}
	return s.Serve(ctx, listener)
}

func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	if listener == nil {
		return fmt.Errorf("SMTP listener is required")
	}
	s.engine.logger.Info("SMTP receiver listening",
		"address", listener.Addr().String(),
		"hostname", s.cfg.Hostname,
		"starttls", s.engine.tls != nil,
	)
	return serveConnections(
		ctx, listener, s.cfg.MaxConnections, s.engine.logger,
		fmt.Sprintf("421 4.3.2 %s too many concurrent connections", s.cfg.Hostname),
		s.handleConnection,
	)
}

func (s *Server) handleConnection(ctx context.Context, conn net.Conn) {
	s.engine.handleConnection(ctx, conn)
}

// inboundPolicy admits anonymous mail for local recipients.
type inboundPolicy struct {
	server *Server
}

func (p *inboundPolicy) extensions(*session) []string { return nil }

func (p *inboundPolicy) command(s *session, cmd command) (bool, bool) {
	if cmd.verb == "AUTH" {
		return true, s.send(502, "5.5.1 AUTH is not available on the inbound SMTP listener") != nil
	}
	return false, false
}

func (p *inboundPolicy) mailAllowed(*session) *reply { return nil }

func (p *inboundPolicy) mailFrom(_ *session, path smtpPath) (string, *reply) {
	if path.mailbox != "" && !strings.Contains(path.mailbox, "@") {
		return "", &reply{501, "5.1.7 Sender address must be fully qualified"}
	}
	return path.mailbox, nil
}

func (p *inboundPolicy) rcptTo(s *session, path smtpPath) (string, *reply, bool) {
	ctx, cancel := s.commandContext(s.engine.limits.commandTimeout)
	defer cancel()
	var normalized string
	var err error
	if sized, ok := p.server.handler.(SizedRecipientHandler); ok && s.tx.hasDeclaredSize {
		normalized, err = sized.CheckRecipientSize(ctx, path.mailbox, s.tx.declaredSize)
	} else {
		normalized, err = p.server.handler.CheckRecipient(ctx, path.mailbox)
	}
	if err == nil {
		return normalized, nil, false
	}
	if traffic := p.server.cfg.TrafficGate; traffic != nil && recipientStrike(err) && traffic.RecordRecipientFailure(s.remoteIP) {
		return "", &reply{421, "4.7.0 Too many invalid recipients from this client"}, true
	}
	code, text := recipientErrorReply(err)
	return "", &reply{code, text}, false
}

func (p *inboundPolicy) admitData(s *session) (*reply, bool) {
	if traffic := p.server.cfg.TrafficGate; traffic != nil {
		if err := traffic.AllowMessage(s.remoteIP); err != nil {
			return &reply{451, "4.7.1 Message rate limit exceeded"}, true
		}
	}
	return nil, false
}

func (p *inboundPolicy) deliver(s *session, raw []byte) (reply, bool) {
	input := inbound.AcceptInput{
		Envelope: inbound.Envelope{
			Sender:     s.tx.mailFrom,
			Recipients: append([]string(nil), s.tx.recipients...),
			RemoteIP:   s.remoteIP,
			HeloName:   s.heloName,
			TLS:        s.tlsInfo,
		},
		RawMessage: raw,
		ReceivedAt: time.Now().UTC(),
	}
	ctx, cancel := s.commandContext(s.engine.limits.commandTimeout)
	result, err := p.server.handler.Accept(ctx, input)
	cancel()
	if err != nil {
		code, text := acceptErrorReply(err)
		s.engine.inc("messages_rejected_total")
		s.logger.Warn("SMTP message rejected after DATA", "error", err, "reply_code", code)
		return reply{code, text}, false
	}
	s.engine.inc("messages_accepted_total")
	s.logger.Info("SMTP message accepted", "trace_id", result.TraceID, "message_id", result.MessageID)
	return reply{250, "2.0.0 Accepted as " + result.TraceID}, false
}

func (p *inboundPolicy) tlsStarted(*session) {}

func recipientErrorReply(err error) (int, string) {
	switch {
	case errors.Is(err, routing.ErrRecipientNotLocal), errors.Is(err, routing.ErrRecipientNotFound):
		return 550, "5.1.1 Recipient address rejected: user unknown"
	case errors.Is(err, routing.ErrRecipientDisabled), errors.Is(err, routing.ErrRecipientUnavailable):
		return 550, "5.2.1 Recipient mailbox unavailable"
	case errors.Is(err, appstorage.ErrMailboxQuotaExceeded):
		return 552, "5.2.2 Recipient mailbox full"
	case errors.Is(err, appstorage.ErrSystemStorageExceeded):
		return 452, "4.3.1 Insufficient system storage"
	default:
		return 451, "4.3.0 Temporary local problem"
	}
}

func acceptErrorReply(err error) (int, string) {
	switch {
	case errors.Is(err, inbound.ErrMessageTooLarge):
		return 552, "5.3.4 Message size exceeds fixed maximum message size"
	case errors.Is(err, routing.ErrRecipientNotLocal), errors.Is(err, routing.ErrRecipientNotFound):
		return 550, "5.1.1 Recipient address no longer available"
	case errors.Is(err, routing.ErrRecipientDisabled), errors.Is(err, routing.ErrRecipientUnavailable):
		return 550, "5.2.1 Recipient mailbox unavailable"
	case errors.Is(err, inbound.ErrPolicyRejected):
		return 550, "5.7.1 Message rejected by domain authentication policy"
	case errors.Is(err, inbound.ErrPolicyTemporary):
		return 451, "4.7.5 Temporary authentication failure; try again later"
	case errors.Is(err, inbound.ErrInvalidEnvelope):
		return 554, "5.5.0 Invalid message envelope"
	case errors.Is(err, appstorage.ErrMailboxQuotaExceeded):
		return 552, "5.2.2 Recipient mailbox full"
	case errors.Is(err, appstorage.ErrSystemStorageExceeded):
		return 452, "4.3.1 Insufficient system storage"
	default:
		return 451, "4.3.0 Message could not be stored safely"
	}
}

func recipientStrike(err error) bool {
	return errors.Is(err, routing.ErrRecipientNotLocal) || errors.Is(err, routing.ErrRecipientNotFound) || errors.Is(err, routing.ErrRecipientDisabled) || errors.Is(err, routing.ErrRecipientUnavailable)
}
