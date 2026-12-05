package smtp

import (
	"bufio"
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

type Server struct {
	cfg       Config
	handler   Handler
	logger    *slog.Logger
	tlsConfig *tls.Config
	traffic   TrafficGate
	metrics   Counter
}

func NewServer(cfg Config, handler Handler, logger *slog.Logger) (*Server, error) {
	if handler == nil {
		return nil, fmt.Errorf("SMTP handler is required")
	}
	if logger == nil {
		return nil, fmt.Errorf("logger is required")
	}
	if strings.TrimSpace(cfg.Hostname) == "" {
		return nil, fmt.Errorf("SMTP hostname is required")
	}
	if strings.TrimSpace(cfg.ListenAddress) == "" {
		return nil, fmt.Errorf("SMTP listen address is required")
	}
	if cfg.MaxConnections <= 0 || cfg.MaxRecipients <= 0 || cfg.MaxMessageBytes <= 0 || cfg.MaxCommandBytes <= 0 || cfg.MaxDataLineBytes <= 0 {
		return nil, fmt.Errorf("SMTP limits must be positive")
	}
	if cfg.IdleTimeout <= 0 || cfg.CommandTimeout <= 0 || cfg.DataTimeout <= 0 {
		return nil, fmt.Errorf("SMTP timeouts must be positive")
	}
	if cfg.Memory == nil {
		return nil, fmt.Errorf("SMTP memory budget is required")
	}

	server := &Server{cfg: cfg, handler: handler, logger: logger, traffic: cfg.TrafficGate, metrics: cfg.Metrics}
	if cfg.TLSCertFile != "" || cfg.TLSKeyFile != "" {
		if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" {
			return nil, fmt.Errorf("SMTP TLS certificate and key must be configured together")
		}
		certificate, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("load SMTP TLS certificate: %w", err)
		}
		server.tlsConfig = &tls.Config{
			Certificates: []tls.Certificate{certificate},
			MinVersion:   tls.VersionTLS12,
		}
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
	s.logger.Info("SMTP receiver listening",
		"address", listener.Addr().String(),
		"hostname", s.cfg.Hostname,
		"starttls", s.tlsConfig != nil,
	)
	return serveConnections(
		ctx, listener, s.cfg.MaxConnections, s.logger,
		fmt.Sprintf("421 4.3.2 %s too many concurrent connections", s.cfg.Hostname),
		s.handleConnection,
	)
}

func (s *Server) handleConnection(ctx context.Context, initialConn net.Conn) {
	if s.metrics != nil {
		s.metrics.Inc("smtp_connections_total")
	}
	conn := initialConn
	reader := bufio.NewReaderSize(conn, 4096)
	writer := bufio.NewWriterSize(conn, 4096)
	remoteIP := remoteIP(conn.RemoteAddr())

	logger := s.logger.With(
		"component", "smtp",
		"remote", conn.RemoteAddr().String(),
	)

	if s.traffic != nil {
		release, err := s.traffic.AcquireConnection(remoteIP)
		if err != nil {
			if s.metrics != nil {
				s.metrics.Inc("smtp_connection_rejected_total")
			}
			_ = s.reply(conn, writer, 421, "4.7.0 Too many connections from this client")
			return
		}
		defer release()
	}

	if err := s.reply(conn, writer, 220, fmt.Sprintf("%s ESMTP postlane", s.cfg.Hostname)); err != nil {
		return
	}

	var state sessionState
	for {
		if err := conn.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout)); err != nil {
			return
		}
		cmd, err := readCommand(reader, s.cfg.MaxCommandBytes)
		if err != nil {
			if errors.Is(err, errLineTooLong) {
				if s.reply(conn, writer, 500, "5.5.2 Command line too long") != nil {
					return
				}
				continue
			}
			return
		}
		if cmd.verb == "" {
			if s.reply(conn, writer, 500, "5.5.2 Empty command") != nil {
				return
			}
			continue
		}

		switch cmd.verb {
		case "EHLO":
			if !validGreetingName(cmd.arg) {
				if s.reply(conn, writer, 501, "5.5.2 Invalid EHLO argument") != nil {
					return
				}
				continue
			}
			state.resetTransaction()
			state.greeted = true
			state.extended = true
			state.heloName = cmd.arg
			if err := s.replyEHLO(conn, writer, state.tlsActive); err != nil {
				return
			}

		case "HELO":
			if !validGreetingName(cmd.arg) {
				if s.reply(conn, writer, 501, "5.5.2 Invalid HELO argument") != nil {
					return
				}
				continue
			}
			state.resetTransaction()
			state.greeted = true
			state.extended = false
			state.heloName = cmd.arg
			if s.reply(conn, writer, 250, s.cfg.Hostname) != nil {
				return
			}

		case "MAIL":
			if !state.greeted {
				if s.reply(conn, writer, 503, "5.5.1 Send HELO/EHLO first") != nil {
					return
				}
				continue
			}
			// A new MAIL command starts a new transaction even when the new
			// sender command is rejected. Never leave stale recipients attached.
			state.resetTransaction()
			path, err := parseSMTPPath(cmd.arg, "FROM:", true)
			if err != nil {
				if s.reply(conn, writer, 501, "5.5.2 Invalid MAIL FROM") != nil {
					return
				}
				continue
			}
			if path.mailbox != "" && !strings.Contains(path.mailbox, "@") {
				if s.reply(conn, writer, 501, "5.1.7 Sender address must be fully qualified") != nil {
					return
				}
				continue
			}
			if err := validateMailParameters(path.params); err != nil {
				if s.reply(conn, writer, 555, "5.5.4 Unsupported or invalid MAIL parameter") != nil {
					return
				}
				continue
			}
			declaredSize, hasSize, err := parseDeclaredSize(path.params)
			if err != nil {
				if s.reply(conn, writer, 501, "5.5.4 Invalid SIZE parameter") != nil {
					return
				}
				continue
			}
			if hasSize && declaredSize > s.cfg.MaxMessageBytes {
				if s.reply(conn, writer, 552, "5.3.4 Message size exceeds fixed maximum message size") != nil {
					return
				}
				continue
			}
			state.mailFromSet = true
			state.mailFrom = path.mailbox
			state.declaredSize = declaredSize
			state.hasDeclaredSize = hasSize
			if s.reply(conn, writer, 250, "2.1.0 Sender OK") != nil {
				return
			}

		case "RCPT":
			if !state.mailFromSet {
				if s.reply(conn, writer, 503, "5.5.1 Need MAIL FROM first") != nil {
					return
				}
				continue
			}
			if len(state.recipients) >= s.cfg.MaxRecipients {
				if s.reply(conn, writer, 452, "4.5.3 Too many recipients") != nil {
					return
				}
				continue
			}
			path, err := parseSMTPPath(cmd.arg, "TO:", false)
			if err != nil || len(path.params) != 0 {
				if s.reply(conn, writer, 501, "5.5.2 Invalid RCPT TO") != nil {
					return
				}
				continue
			}

			callCtx, cancel := context.WithTimeout(ctx, s.cfg.CommandTimeout)
			var normalized string
			if sized, ok := s.handler.(SizedRecipientHandler); ok && state.hasDeclaredSize {
				normalized, err = sized.CheckRecipientSize(callCtx, path.mailbox, state.declaredSize)
			} else {
				normalized, err = s.handler.CheckRecipient(callCtx, path.mailbox)
			}
			cancel()
			if err != nil {
				if s.traffic != nil && recipientStrike(err) && s.traffic.RecordRecipientFailure(remoteIP) {
					_ = s.reply(conn, writer, 421, "4.7.0 Too many invalid recipients from this client")
					return
				}
				code, text := recipientErrorReply(err)
				if s.reply(conn, writer, code, text) != nil {
					return
				}
				continue
			}
			if _, exists := state.recipientSet[normalized]; !exists {
				state.recipientSet[normalized] = struct{}{}
				state.recipients = append(state.recipients, normalized)
			}
			if s.reply(conn, writer, 250, "2.1.5 Recipient OK") != nil {
				return
			}

		case "DATA":
			if cmd.arg != "" {
				if s.reply(conn, writer, 501, "5.5.2 DATA does not accept arguments") != nil {
					return
				}
				continue
			}
			if !state.mailFromSet || len(state.recipients) == 0 {
				if s.reply(conn, writer, 503, "5.5.1 Need MAIL FROM and RCPT TO first") != nil {
					return
				}
				continue
			}
			if s.traffic != nil {
				if err := s.traffic.AllowMessage(remoteIP); err != nil {
					state.resetTransaction()
					if s.reply(conn, writer, 451, "4.7.1 Message rate limit exceeded") != nil {
						return
					}
					continue
				}
			}
			// A declared SIZE is reserved in full before the client uploads
			// anything. Growing reservations chunk by chunk lets many clients
			// each hold part of the budget and starve one another.
			lease := s.cfg.Memory.NewLease()
			if state.declaredSize > 0 && !lease.Grow(state.declaredSize) {
				state.resetTransaction()
				if s.metrics != nil {
					s.metrics.Inc("smtp_data_memory_rejected_total")
				}
				if s.reply(conn, writer, 451, "4.3.1 Insufficient system resources; try again later") != nil {
					return
				}
				continue
			}
			if s.reply(conn, writer, 354, "End data with <CRLF>.<CRLF>") != nil {
				lease.Release()
				return
			}
			if err := conn.SetReadDeadline(time.Now().Add(s.cfg.DataTimeout)); err != nil {
				lease.Release()
				return
			}
			raw, err := readData(reader, s.cfg.MaxMessageBytes, s.cfg.MaxDataLineBytes, lease.Grow)
			if err != nil {
				lease.Release()
				state.resetTransaction()
				switch {
				case errors.Is(err, errDataNoMemory):
					if s.metrics != nil {
						s.metrics.Inc("smtp_data_memory_rejected_total")
					}
					if s.reply(conn, writer, 451, "4.3.1 Insufficient system resources; try again later") != nil {
						return
					}
					continue
				case errors.Is(err, errDataTooLarge):
					if s.reply(conn, writer, 552, "5.3.4 Message size exceeds fixed maximum message size") != nil {
						return
					}
					continue
				case errors.Is(err, errDataLineTooLong):
					if s.reply(conn, writer, 554, "5.6.0 Message contains an overlong line") != nil {
						return
					}
					continue
				default:
					return
				}
			}

			input := inbound.AcceptInput{
				Envelope: inbound.Envelope{
					Sender:     state.mailFrom,
					Recipients: append([]string(nil), state.recipients...),
					RemoteIP:   remoteIP,
					HeloName:   state.heloName,
					TLS:        state.tlsInfo,
				},
				RawMessage: raw,
				ReceivedAt: time.Now().UTC(),
			}
			callCtx, cancel := context.WithTimeout(ctx, s.cfg.CommandTimeout)
			result, acceptErr := s.handler.Accept(callCtx, input)
			cancel()
			lease.Release()
			state.resetTransaction()
			if acceptErr != nil {
				code, text := acceptErrorReply(acceptErr)
				if s.metrics != nil {
					s.metrics.Inc("smtp_messages_rejected_total")
				}
				logger.Warn("SMTP message rejected after DATA", "error", acceptErr, "reply_code", code)
				if s.reply(conn, writer, code, text) != nil {
					return
				}
				continue
			}
			if s.metrics != nil {
				s.metrics.Inc("smtp_messages_accepted_total")
			}
			logger.Info("SMTP message accepted",
				"trace_id", result.TraceID,
				"message_id", result.MessageID,
			)
			if s.reply(conn, writer, 250, "2.0.0 Accepted as "+result.TraceID) != nil {
				return
			}

		case "RSET":
			state.resetTransaction()
			if s.reply(conn, writer, 250, "2.0.0 Reset state") != nil {
				return
			}

		case "NOOP":
			if s.reply(conn, writer, 250, "2.0.0 OK") != nil {
				return
			}

		case "VRFY":
			if s.reply(conn, writer, 252, "2.5.2 Cannot VRFY user") != nil {
				return
			}

		case "HELP":
			if s.reply(conn, writer, 214, "2.0.0 Commands: EHLO HELO MAIL RCPT DATA RSET NOOP STARTTLS QUIT") != nil {
				return
			}

		case "STARTTLS":
			if cmd.arg != "" {
				if s.reply(conn, writer, 501, "5.5.2 STARTTLS does not accept arguments") != nil {
					return
				}
				continue
			}
			if s.tlsConfig == nil {
				if s.reply(conn, writer, 454, "4.7.0 TLS not available") != nil {
					return
				}
				continue
			}
			if state.tlsActive {
				if s.reply(conn, writer, 503, "5.5.1 TLS already active") != nil {
					return
				}
				continue
			}
			if !state.greeted || !state.extended {
				if s.reply(conn, writer, 503, "5.5.1 Send EHLO first") != nil {
					return
				}
				continue
			}
			if reader.Buffered() != 0 {
				_ = s.reply(conn, writer, 554, "5.5.0 STARTTLS must not be pipelined")
				return
			}
			if s.reply(conn, writer, 220, "2.0.0 Ready to start TLS") != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(s.cfg.CommandTimeout))
			tlsConn := tls.Server(conn, s.tlsConfig.Clone())
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				logger.Warn("SMTP TLS handshake failed", "error", err)
				return
			}
			_ = tlsConn.SetDeadline(time.Time{})
			conn = tlsConn
			reader = bufio.NewReaderSize(conn, 4096)
			writer = bufio.NewWriterSize(conn, 4096)
			connectionState := tlsConn.ConnectionState()
			state = sessionState{
				tlsActive: true,
				tlsInfo: inbound.TLSInfo{
					Enabled: true,
					Version: tls.VersionName(connectionState.Version),
					Cipher:  tls.CipherSuiteName(connectionState.CipherSuite),
				},
			}

		case "QUIT":
			_ = s.reply(conn, writer, 221, "2.0.0 Bye")
			return

		case "AUTH":
			if s.reply(conn, writer, 502, "5.5.1 AUTH is not available on the inbound SMTP listener") != nil {
				return
			}

		default:
			if s.reply(conn, writer, 500, "5.5.1 Command unrecognized") != nil {
				return
			}
		}
	}
}

func (s *Server) reply(conn net.Conn, writer *bufio.Writer, code int, text string) error {
	if err := conn.SetWriteDeadline(time.Now().Add(s.cfg.CommandTimeout)); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(writer, "%d %s\r\n", code, text); err != nil {
		return err
	}
	return writer.Flush()
}

func (s *Server) replyEHLO(conn net.Conn, writer *bufio.Writer, tlsActive bool) error {
	capabilities := []string{
		s.cfg.Hostname,
		fmt.Sprintf("SIZE %d", s.cfg.MaxMessageBytes),
		"8BITMIME",
		"ENHANCEDSTATUSCODES",
	}
	if s.tlsConfig != nil && !tlsActive {
		capabilities = append(capabilities, "STARTTLS")
	}
	if err := conn.SetWriteDeadline(time.Now().Add(s.cfg.CommandTimeout)); err != nil {
		return err
	}
	for i, capability := range capabilities {
		separator := "-"
		if i == len(capabilities)-1 {
			separator = " "
		}
		if _, err := fmt.Fprintf(writer, "250%s%s\r\n", separator, capability); err != nil {
			return err
		}
	}
	return writer.Flush()
}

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

func validateMailParameters(params map[string]string) error {
	for name, value := range params {
		switch name {
		case "SIZE":
			// Parsed separately so callers can return a precise SIZE error.
		case "BODY":
			if !strings.EqualFold(value, "7BIT") && !strings.EqualFold(value, "8BITMIME") {
				return fmt.Errorf("unsupported BODY parameter")
			}
		default:
			return fmt.Errorf("unsupported MAIL parameter %s", name)
		}
	}
	return nil
}

func validGreetingName(value string) bool {
	value = strings.TrimSpace(value)
	return value != "" && len(value) <= 255 && !strings.ContainsAny(value, "\r\n\x00")
}

func remoteIP(address net.Addr) net.IP {
	host, _, err := net.SplitHostPort(address.String())
	if err != nil {
		return nil
	}
	return net.ParseIP(host)
}

type sessionState struct {
	greeted         bool
	extended        bool
	heloName        string
	mailFromSet     bool
	mailFrom        string
	declaredSize    int64
	hasDeclaredSize bool
	recipients      []string
	recipientSet    map[string]struct{}
	tlsActive       bool
	tlsInfo         inbound.TLSInfo
}

func (s *sessionState) resetTransaction() {
	s.mailFromSet = false
	s.mailFrom = ""
	s.declaredSize = 0
	s.hasDeclaredSize = false
	s.recipients = nil
	s.recipientSet = make(map[string]struct{})
}

func recipientStrike(err error) bool {
	return errors.Is(err, routing.ErrRecipientNotLocal) || errors.Is(err, routing.ErrRecipientNotFound) || errors.Is(err, routing.ErrRecipientDisabled) || errors.Is(err, routing.ErrRecipientUnavailable)
}
