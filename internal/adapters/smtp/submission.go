package smtp

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"postlane/internal/application/abuse"
	appauth "postlane/internal/application/auth"
	"postlane/internal/application/mailtrace"
	appstorage "postlane/internal/application/storage"
	"postlane/internal/application/submission"
	domainidentity "postlane/internal/domain/identity"
)

type SubmissionConfig struct {
	Hostname         string
	ListenAddress    string
	MaxConnections   int
	MaxRecipients    int
	MaxMessageBytes  int64
	MaxCommandBytes  int
	MaxDataLineBytes int
	MaxAuthAttempts  int
	IdleTimeout      time.Duration
	CommandTimeout   time.Duration
	DataTimeout      time.Duration
	TLSCertFile      string
	TLSKeyFile       string
	TrafficGate      ConnectionGate
	Metrics          Counter
	// Memory is the global DATA budget shared with the inbound listener.
	Memory *MemoryBudget
}

type SubmissionServer struct {
	cfg         SubmissionConfig
	auth        *appauth.Service
	submission  *submission.Service
	credentials *abuse.CredentialGate
	traffic     ConnectionGate
	logger      *slog.Logger
	metrics     Counter
	tlsConfig   *tls.Config
}

func NewSubmissionServer(cfg SubmissionConfig, auth *appauth.Service, service *submission.Service, credentials *abuse.CredentialGate, logger *slog.Logger) (*SubmissionServer, error) {
	if auth == nil || service == nil || credentials == nil || logger == nil {
		return nil, errors.New("SMTP submission dependencies are required")
	}
	if strings.TrimSpace(cfg.Hostname) == "" || strings.TrimSpace(cfg.ListenAddress) == "" {
		return nil, errors.New("SMTP submission hostname and listen address are required")
	}
	if cfg.MaxConnections <= 0 || cfg.MaxRecipients <= 0 || cfg.MaxMessageBytes <= 0 || cfg.MaxCommandBytes <= 0 || cfg.MaxDataLineBytes <= 0 || cfg.MaxAuthAttempts <= 0 || cfg.Memory == nil {
		return nil, errors.New("SMTP submission limits must be positive")
	}
	if cfg.IdleTimeout <= 0 || cfg.CommandTimeout <= 0 || cfg.DataTimeout <= 0 {
		return nil, errors.New("SMTP submission timeouts must be positive")
	}
	if strings.TrimSpace(cfg.TLSCertFile) == "" || strings.TrimSpace(cfg.TLSKeyFile) == "" {
		return nil, errors.New("SMTP submission requires a TLS certificate and key")
	}
	certificate, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load SMTP submission TLS certificate: %w", err)
	}
	return &SubmissionServer{
		cfg: cfg, auth: auth, submission: service, credentials: credentials, traffic: cfg.TrafficGate, logger: logger, metrics: cfg.Metrics,
		tlsConfig: &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12},
	}, nil
}

func (s *SubmissionServer) ListenAndServe(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.cfg.ListenAddress)
	if err != nil {
		return fmt.Errorf("listen SMTP submission on %s: %w", s.cfg.ListenAddress, err)
	}
	s.logger.Info("SMTP submission listening", "address", listener.Addr().String(), "hostname", s.cfg.Hostname)
	return serveConnections(
		ctx, listener, s.cfg.MaxConnections, s.logger,
		fmt.Sprintf("421 4.3.2 %s too many concurrent connections", s.cfg.Hostname),
		s.handleConnection,
	)
}

type submissionState struct {
	greeted       bool
	extended      bool
	heloName      string
	tlsActive     bool
	authenticated bool
	account       domainidentity.Account
	credVersion   int64
	appCredential string
	mailFromSet   bool
	mailFrom      string
	declaredSize  int64
	recipients    []string
	recipientSet  map[string]struct{}
	authAttempts  int
}

func (s *submissionState) resetTransaction() {
	s.mailFromSet = false
	s.mailFrom = ""
	s.declaredSize = 0
	s.recipients = nil
	s.recipientSet = make(map[string]struct{})
}

func (s *SubmissionServer) handleConnection(ctx context.Context, initialConn net.Conn) {
	if s.metrics != nil {
		s.metrics.Inc("submission_connections_total")
	}
	conn := initialConn
	reader := bufio.NewReaderSize(conn, 4096)
	writer := bufio.NewWriterSize(conn, 4096)
	logger := s.logger.With("component", "smtp_submission", "remote", conn.RemoteAddr().String())

	if s.traffic != nil {
		release, err := s.traffic.AcquireConnection(remoteIP(conn.RemoteAddr()))
		if err != nil {
			if s.metrics != nil {
				s.metrics.Inc("submission_connection_rejected_total")
			}
			_ = s.reply(conn, writer, 421, "4.7.0 Too many connections from this client")
			return
		}
		defer release()
	}

	if s.reply(conn, writer, 220, fmt.Sprintf("%s ESMTP submission", s.cfg.Hostname)) != nil {
		return
	}
	state := submissionState{}
	state.resetTransaction()

	for {
		_ = conn.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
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
		switch cmd.verb {
		case "EHLO":
			if !validGreetingName(cmd.arg) {
				if s.reply(conn, writer, 501, "5.5.2 Invalid EHLO argument") != nil {
					return
				}
				continue
			}
			state.resetTransaction()
			state.greeted, state.extended, state.heloName = true, true, cmd.arg
			if s.replySubmissionEHLO(conn, writer, state.tlsActive) != nil {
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
			state.greeted, state.extended, state.heloName = true, false, cmd.arg
			if s.reply(conn, writer, 250, s.cfg.Hostname) != nil {
				return
			}

		case "STARTTLS":
			if cmd.arg != "" || !state.greeted || !state.extended || state.tlsActive {
				if s.reply(conn, writer, 503, "5.5.1 Send EHLO before STARTTLS") != nil {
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
				logger.Warn("SMTP submission TLS handshake failed", "error", err)
				return
			}
			_ = tlsConn.SetDeadline(time.Time{})
			conn = tlsConn
			reader = bufio.NewReaderSize(conn, 4096)
			writer = bufio.NewWriterSize(conn, 4096)
			state = submissionState{tlsActive: true, authAttempts: state.authAttempts}
			state.resetTransaction()

		case "AUTH":
			if !state.greeted || !state.extended {
				if s.reply(conn, writer, 503, "5.5.1 Send EHLO first") != nil {
					return
				}
				continue
			}
			if !state.tlsActive {
				if s.reply(conn, writer, 538, "5.7.11 Encryption required for requested authentication mechanism") != nil {
					return
				}
				continue
			}
			if state.authenticated {
				if s.reply(conn, writer, 503, "5.5.1 Already authenticated") != nil {
					return
				}
				continue
			}
			state.authAttempts++
			if state.authAttempts > s.cfg.MaxAuthAttempts {
				_ = s.reply(conn, writer, 421, "4.7.0 Too many authentication attempts")
				return
			}
			username, password, err := s.readAuth(reader, conn, writer, cmd.arg)
			if err != nil {
				if s.reply(conn, writer, 501, "5.5.2 Invalid AUTH exchange") != nil {
					return
				}
				continue
			}
			sourceKey := remoteIP(conn.RemoteAddr()).String()
			credentialKey := submissionCredentialKey(conn.RemoteAddr(), username)
			if gateErr := s.credentials.Allow(sourceKey, credentialKey); gateErr != nil {
				if errors.Is(gateErr, abuse.ErrBlocked) {
					_ = s.reply(conn, writer, 421, "4.7.0 Temporarily blocked after authentication failures")
					return
				}
				if s.reply(conn, writer, 454, "4.7.0 Too many authentication attempts; try again later") != nil {
					return
				}
				continue
			}

			callCtx, cancel := context.WithTimeout(ctx, s.cfg.CommandTimeout)
			identity, authErr := s.auth.AuthenticateProtocol(callCtx, username, password)
			cancel()
			if authErr != nil {
				if errors.Is(authErr, appauth.ErrSecondFactorRequired) {
					if s.metrics != nil {
						s.metrics.Inc("submission_auth_mfa_blocked_total")
					}
					if s.reply(conn, writer, 535, "5.7.8 SMTP AUTH is disabled for accounts protected by two-factor authentication") != nil {
						return
					}
					continue
				}
				if errors.Is(authErr, appauth.ErrInvalidCredentials) {
					blocked := s.credentials.RecordFailure(credentialKey)
					if s.metrics != nil {
						s.metrics.Inc("submission_auth_failure_total")
					}
					if blocked {
						_ = s.reply(conn, writer, 421, "4.7.0 Temporarily blocked after authentication failures")
						return
					}
					if s.reply(conn, writer, 535, "5.7.8 Authentication credentials invalid") != nil {
						return
					}
					continue
				}
				logger.Error("SMTP submission authentication failed", "error", authErr)
				if s.reply(conn, writer, 454, "4.7.0 Temporary authentication failure") != nil {
					return
				}
				continue
			}
			s.credentials.RecordSuccess(credentialKey)
			if s.metrics != nil {
				s.metrics.Inc("submission_auth_success_total")
			}
			state.authenticated, state.account, state.credVersion, state.appCredential = true, identity.Account, identity.CredentialVersion, identity.AppCredentialID
			if s.reply(conn, writer, 235, "2.7.0 Authentication successful") != nil {
				return
			}

		case "MAIL":
			if !state.authenticated {
				if s.reply(conn, writer, 530, "5.7.0 Authentication required") != nil {
					return
				}
				continue
			}
			state.resetTransaction()
			path, err := parseSMTPPath(cmd.arg, "FROM:", true)
			if err != nil || validateMailParameters(path.params) != nil {
				if s.reply(conn, writer, 501, "5.5.2 Invalid MAIL FROM") != nil {
					return
				}
				continue
			}
			declaredSize, hasSize, err := parseDeclaredSize(path.params)
			if err != nil || (hasSize && declaredSize > s.cfg.MaxMessageBytes) {
				if s.reply(conn, writer, 552, "5.3.4 Message size exceeds fixed maximum message size") != nil {
					return
				}
				continue
			}
			canonical := ""
			if path.mailbox != "" {
				callCtx, cancel := context.WithTimeout(ctx, s.cfg.CommandTimeout)
				canonical, err = s.submission.CheckSender(callCtx, state.account.ID, path.mailbox)
				cancel()
				if err != nil {
					if s.reply(conn, writer, 553, "5.7.1 Sender address not authorized") != nil {
						return
					}
					continue
				}
			}
			state.mailFromSet, state.mailFrom = true, canonical
			state.declaredSize = declaredSize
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
			canonical, recipientErr := s.submission.CheckRecipient(callCtx, path.mailbox)
			cancel()
			if recipientErr != nil {
				if errors.Is(recipientErr, submission.ErrInvalidRecipient) {
					if s.reply(conn, writer, 501, "5.1.3 Invalid recipient address") != nil {
						return
					}
				} else if errors.Is(recipientErr, submission.ErrRecipientRejected) {
					if s.reply(conn, writer, 550, "5.1.1 Recipient address rejected") != nil {
						return
					}
				} else {
					if s.reply(conn, writer, 451, "4.3.0 Temporary recipient lookup failure") != nil {
						return
					}
				}
				continue
			}
			if _, exists := state.recipientSet[strings.ToLower(canonical)]; !exists {
				state.recipientSet[strings.ToLower(canonical)] = struct{}{}
				state.recipients = append(state.recipients, canonical)
			}
			if s.reply(conn, writer, 250, "2.1.5 Recipient OK") != nil {
				return
			}

		case "DATA":
			if cmd.arg != "" || !state.mailFromSet || len(state.recipients) == 0 {
				if s.reply(conn, writer, 503, "5.5.1 Need MAIL FROM and RCPT TO first") != nil {
					return
				}
				continue
			}
			// The submission service charges the account budget. Checking it
			// here lets an over-budget client be refused before it uploads a
			// large body.
			if !s.submission.MessageBudgetAvailable(state.account.Kind == domainidentity.KindApplication, state.account.ID) {
				if s.metrics != nil {
					s.metrics.Inc("submission_message_rate_limited_total")
				}
				if s.reply(conn, writer, 451, "4.7.0 Submission rate limit exceeded; try again later") != nil {
					return
				}
				continue
			}
			// A declared SIZE is reserved in full before the client uploads
			// anything. Growing reservations chunk by chunk lets many clients
			// each hold part of the budget and starve one another.
			lease := s.cfg.Memory.NewLease()
			if state.declaredSize > 0 && !lease.Grow(state.declaredSize) {
				state.resetTransaction()
				if s.metrics != nil {
					s.metrics.Inc("submission_data_memory_rejected_total")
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
			_ = conn.SetReadDeadline(time.Now().Add(s.cfg.DataTimeout))
			raw, err := readData(reader, s.cfg.MaxMessageBytes, s.cfg.MaxDataLineBytes, lease.Grow)
			if err != nil {
				lease.Release()
				state.resetTransaction()
				if errors.Is(err, errDataNoMemory) {
					if s.metrics != nil {
						s.metrics.Inc("submission_data_memory_rejected_total")
					}
					if s.reply(conn, writer, 451, "4.3.1 Insufficient system resources; try again later") != nil {
						return
					}
					continue
				}
				if errors.Is(err, errDataTooLarge) {
					if s.reply(conn, writer, 552, "5.3.4 Message size exceeds fixed maximum message size") != nil {
						return
					}
					continue
				}
				if errors.Is(err, errDataLineTooLong) {
					if s.reply(conn, writer, 554, "5.6.0 Message contains an overlong line") != nil {
						return
					}
					continue
				}
				return
			}
			traceID, traceErr := newSubmissionTraceID()
			if traceErr != nil {
				lease.Release()
				state.resetTransaction()
				logger.Error("generate SMTP submission trace id", "error", traceErr)
				if s.reply(conn, writer, 451, "4.3.0 Temporary local problem") != nil {
					return
				}
				continue
			}
			received := mailtrace.Received{
				Hostname: s.cfg.Hostname, HeloName: state.heloName, RemoteIP: remoteIP(conn.RemoteAddr()),
				Protocol: "ESMTPSA", TraceID: traceID, At: time.Now().UTC(),
			}
			input := submission.RawInput{
				AccountID: state.account.ID, Application: state.account.Kind == domainidentity.KindApplication, MessageTTL: state.account.MessageTTL, CredentialVersion: &state.credVersion, AppCredentialID: state.appCredential, EnvelopeSender: state.mailFrom, Recipients: append([]string(nil), state.recipients...),
				RawMessage: raw, TransportReceived: &received,
			}
			callCtx, cancel := context.WithTimeout(ctx, s.cfg.DataTimeout)
			result, submitErr := s.submission.SubmitRaw(callCtx, input)
			cancel()
			lease.Release()
			state.resetTransaction()
			if submitErr != nil {
				if errors.Is(submitErr, submission.ErrCredentialRevoked) {
					// Close so the client re-authenticates and learns the real
					// state, instead of seeing a permanent per-message failure.
					_ = s.reply(conn, writer, 421, "4.7.0 Credentials changed; reconnect and authenticate again")
					return
				}
				code, text := submissionErrorReply(submitErr)
				logger.Warn("SMTP submission rejected after DATA", "error", submitErr, "reply_code", code)
				if s.reply(conn, writer, code, text) != nil {
					return
				}
				continue
			}
			if s.metrics != nil {
				s.metrics.Inc("submission_messages_accepted_total")
			}
			logger.Info("SMTP message queued", "trace_id", result.TraceID, "message_id", result.MessageID, "account_id", state.account.ID, "duplicate", result.Duplicate)
			if s.reply(conn, writer, 250, "2.0.0 Queued as "+result.TraceID) != nil {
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
		case "QUIT":
			_ = s.reply(conn, writer, 221, "2.0.0 Bye")
			return
		default:
			if s.reply(conn, writer, 500, "5.5.1 Command unrecognized") != nil {
				return
			}
		}
	}
}

func (s *SubmissionServer) readAuth(reader *bufio.Reader, conn net.Conn, writer *bufio.Writer, arg string) (string, string, error) {
	fields := strings.Fields(arg)
	if len(fields) == 0 || len(fields) > 2 {
		return "", "", errors.New("invalid AUTH arguments")
	}
	switch strings.ToUpper(fields[0]) {
	case "PLAIN":
		encoded := ""
		if len(fields) == 2 {
			encoded = fields[1]
		} else {
			if s.reply(conn, writer, 334, "") != nil {
				return "", "", errors.New("write AUTH challenge")
			}
			line, err := readAuthLine(reader, s.cfg.MaxCommandBytes)
			if err != nil {
				return "", "", err
			}
			encoded = line
		}
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(decoded) > 2048 {
			return "", "", errors.New("invalid AUTH PLAIN payload")
		}
		parts := strings.Split(string(decoded), "\x00")
		if len(parts) != 3 || parts[1] == "" {
			return "", "", errors.New("invalid AUTH PLAIN fields")
		}
		return parts[1], parts[2], nil

	case "LOGIN":
		usernameEncoded := ""
		if len(fields) == 2 {
			usernameEncoded = fields[1]
		}
		if usernameEncoded == "" {
			if s.reply(conn, writer, 334, base64.StdEncoding.EncodeToString([]byte("Username:"))) != nil {
				return "", "", errors.New("write login challenge")
			}
			line, err := readAuthLine(reader, s.cfg.MaxCommandBytes)
			if err != nil {
				return "", "", err
			}
			usernameEncoded = line
		}
		username, err := decodeAuthField(usernameEncoded)
		if err != nil {
			return "", "", err
		}
		if s.reply(conn, writer, 334, base64.StdEncoding.EncodeToString([]byte("Password:"))) != nil {
			return "", "", errors.New("write password challenge")
		}
		line, err := readAuthLine(reader, s.cfg.MaxCommandBytes)
		if err != nil {
			return "", "", err
		}
		password, err := decodeAuthField(line)
		if err != nil {
			return "", "", err
		}
		return username, password, nil
	default:
		return "", "", errors.New("unsupported AUTH mechanism")
	}
}

func readAuthLine(reader *bufio.Reader, maxBytes int) (string, error) {
	line, tooLong, err := readLine(reader, maxBytes)
	if err != nil || tooLong {
		if err != nil {
			return "", err
		}
		return "", errLineTooLong
	}
	return strings.TrimSpace(string(line)), nil
}

func decodeAuthField(encoded string) (string, error) {
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(decoded) > 1024 || strings.ContainsRune(string(decoded), '\x00') {
		return "", errors.New("invalid authentication field")
	}
	return string(decoded), nil
}

func submissionCredentialKey(address net.Addr, username string) string {
	peer := "unknown"
	if address != nil {
		if host, _, err := net.SplitHostPort(address.String()); err == nil {
			peer = host
		} else if value := strings.TrimSpace(address.String()); value != "" {
			peer = value
		}
	}
	return peer + "|" + strings.ToLower(strings.TrimSpace(username))
}

func (s *SubmissionServer) reply(conn net.Conn, writer *bufio.Writer, code int, text string) error {
	if err := conn.SetWriteDeadline(time.Now().Add(s.cfg.CommandTimeout)); err != nil {
		return err
	}
	if text == "" {
		_, _ = fmt.Fprintf(writer, "%d \r\n", code)
	} else {
		_, _ = fmt.Fprintf(writer, "%d %s\r\n", code, text)
	}
	return writer.Flush()
}

func (s *SubmissionServer) replySubmissionEHLO(conn net.Conn, writer *bufio.Writer, tlsActive bool) error {
	capabilities := []string{s.cfg.Hostname, fmt.Sprintf("SIZE %d", s.cfg.MaxMessageBytes), "8BITMIME", "ENHANCEDSTATUSCODES"}
	if !tlsActive {
		capabilities = append(capabilities, "STARTTLS")
	} else {
		capabilities = append(capabilities, "AUTH PLAIN LOGIN")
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

func submissionErrorReply(err error) (int, string) {
	switch {
	case errors.Is(err, submission.ErrUnauthorizedSender):
		return 553, "5.7.1 Sender address not authorized"
	case errors.Is(err, submission.ErrInvalidRecipient), errors.Is(err, submission.ErrNoRecipients):
		return 554, "5.1.3 Invalid recipient"
	case errors.Is(err, submission.ErrRecipientRejected):
		return 554, "5.1.1 Recipient address rejected"
	case errors.Is(err, submission.ErrTooManyRecipients):
		return 452, "4.5.3 Too many recipients"
	case errors.Is(err, submission.ErrMessageTooLarge):
		return 552, "5.3.4 Message size exceeds fixed maximum message size"
	case errors.Is(err, submission.ErrInvalidMessage), errors.Is(err, submission.ErrInvalidSender):
		return 554, "5.6.0 Invalid message content"
	case errors.Is(err, submission.ErrMessageIDReused):
		return 550, "5.6.0 Message-ID was already used for a different message"
	case errors.Is(err, submission.ErrRateLimited):
		return 451, "4.7.0 Submission rate limit exceeded; try again later"
	case errors.Is(err, appstorage.ErrMailboxQuotaExceeded):
		return 552, "5.2.2 Mailbox storage quota exceeded"
	case errors.Is(err, appstorage.ErrSystemStorageExceeded):
		return 452, "4.3.1 Insufficient system storage"
	default:
		return 451, "4.3.0 Message could not be queued safely"
	}
}

func newSubmissionTraceID() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "sub_" + hex.EncodeToString(raw[:]), nil
}
