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

// SubmissionServer is the authenticated submission listener (RFC 6409):
// STARTTLS first, then AUTH, then only the account's own sender identities.
type SubmissionServer struct {
	cfg         SubmissionConfig
	auth        *appauth.Service
	submission  *submission.Service
	credentials *abuse.CredentialGate
	engine      *engine
}

func NewSubmissionServer(cfg SubmissionConfig, auth *appauth.Service, service *submission.Service, credentials *abuse.CredentialGate, logger *slog.Logger) (*SubmissionServer, error) {
	if auth == nil || service == nil || credentials == nil || logger == nil {
		return nil, errors.New("SMTP submission dependencies are required")
	}
	if strings.TrimSpace(cfg.ListenAddress) == "" {
		return nil, errors.New("SMTP submission listen address is required")
	}
	if cfg.MaxConnections <= 0 || cfg.MaxAuthAttempts <= 0 {
		return nil, errors.New("SMTP submission limits must be positive")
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
	if strings.TrimSpace(cfg.TLSCertFile) == "" || strings.TrimSpace(cfg.TLSKeyFile) == "" {
		return nil, errors.New("SMTP submission requires a TLS certificate and key")
	}
	files, err := newCertificateFiles(cfg.TLSCertFile, cfg.TLSKeyFile, logger)
	if err != nil {
		return nil, fmt.Errorf("load SMTP submission TLS certificate: %w", err)
	}
	server := &SubmissionServer{cfg: cfg, auth: auth, submission: service, credentials: credentials}
	server.engine = &engine{
		limits: limits, tls: files.serverConfig(tls.VersionTLS12), gate: cfg.TrafficGate, metrics: cfg.Metrics, logger: logger,
		banner: "ESMTP submission", metric: "submission", component: "smtp_submission", handshakeLevel: slog.LevelWarn,
		newPolicy: func() sessionPolicy { return &submissionPolicy{server: server} },
	}
	return server, nil
}

func (s *SubmissionServer) ListenAndServe(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.cfg.ListenAddress)
	if err != nil {
		return fmt.Errorf("listen SMTP submission on %s: %w", s.cfg.ListenAddress, err)
	}
	s.engine.logger.Info("SMTP submission listening", "address", listener.Addr().String(), "hostname", s.cfg.Hostname)
	return serveConnections(
		ctx, listener, s.cfg.MaxConnections, s.engine.logger,
		fmt.Sprintf("421 4.3.2 %s too many concurrent connections", s.cfg.Hostname),
		s.handleConnection,
	)
}

func (s *SubmissionServer) handleConnection(ctx context.Context, conn net.Conn) {
	s.engine.handleConnection(ctx, conn)
}

// submissionPolicy holds one connection's authentication state.
type submissionPolicy struct {
	server        *SubmissionServer
	authenticated bool
	account       domainidentity.Account
	credVersion   int64
	appCredential string
	authAttempts  int
}

func (p *submissionPolicy) extensions(s *session) []string {
	if s.tlsActive {
		return []string{"AUTH PLAIN LOGIN"}
	}
	return nil
}

// tlsStarted keeps the attempt count: a client must not reset its AUTH budget
// by renegotiating.
func (p *submissionPolicy) tlsStarted(*session) {}

func (p *submissionPolicy) mailAllowed(*session) *reply {
	if !p.authenticated {
		return &reply{530, "5.7.0 Authentication required"}
	}
	return nil
}

func (p *submissionPolicy) mailFrom(s *session, path smtpPath) (string, *reply) {
	if path.mailbox == "" {
		// A null reverse-path is authorized against the visible From at DATA.
		return "", nil
	}
	ctx, cancel := s.commandContext(s.engine.limits.commandTimeout)
	defer cancel()
	canonical, err := p.server.submission.CheckSender(ctx, p.account.ID, path.mailbox)
	if err != nil {
		return "", &reply{553, "5.7.1 Sender address not authorized"}
	}
	return canonical, nil
}

func (p *submissionPolicy) rcptTo(s *session, path smtpPath) (string, *reply, bool) {
	ctx, cancel := s.commandContext(s.engine.limits.commandTimeout)
	defer cancel()
	canonical, err := p.server.submission.CheckRecipient(ctx, path.mailbox)
	switch {
	case err == nil:
		return canonical, nil, false
	case errors.Is(err, submission.ErrInvalidRecipient):
		return "", &reply{501, "5.1.3 Invalid recipient address"}, false
	case errors.Is(err, submission.ErrRecipientRejected):
		return "", &reply{550, "5.1.1 Recipient address rejected"}, false
	default:
		return "", &reply{451, "4.3.0 Temporary recipient lookup failure"}, false
	}
}

// admitData checks the account budget without charging it, so an over-budget
// client is refused before it uploads a large body. The submission service is
// the single place that charges.
func (p *submissionPolicy) admitData(s *session) (*reply, bool) {
	if !p.server.submission.MessageBudgetAvailable(p.account.Kind == domainidentity.KindApplication, p.account.ID) {
		s.engine.inc("message_rate_limited_total")
		return &reply{451, "4.7.0 Submission rate limit exceeded; try again later"}, false
	}
	return nil, false
}

func (p *submissionPolicy) deliver(s *session, raw []byte) (reply, bool) {
	traceID, err := newSubmissionTraceID()
	if err != nil {
		s.logger.Error("generate SMTP submission trace id", "error", err)
		return reply{451, "4.3.0 Temporary local problem"}, false
	}
	received := mailtrace.Received{
		Hostname: s.engine.limits.hostname, HeloName: s.heloName, RemoteIP: s.remoteIP,
		Protocol: "ESMTPSA", TraceID: traceID, At: time.Now().UTC(),
	}
	input := submission.RawInput{
		AccountID: p.account.ID, Application: p.account.Kind == domainidentity.KindApplication, MessageTTL: p.account.MessageTTL,
		CredentialVersion: &p.credVersion, AppCredentialID: p.appCredential,
		EnvelopeSender: s.tx.mailFrom, Recipients: append([]string(nil), s.tx.recipients...),
		RawMessage: raw, TransportReceived: &received,
	}
	ctx, cancel := s.commandContext(s.engine.limits.dataTimeout)
	result, err := p.server.submission.SubmitRaw(ctx, input)
	cancel()
	if err != nil {
		if errors.Is(err, submission.ErrCredentialRevoked) {
			// Close so the client re-authenticates and learns the real state,
			// instead of seeing a permanent per-message failure.
			return reply{421, "4.7.0 Credentials changed; reconnect and authenticate again"}, true
		}
		code, text := submissionErrorReply(err)
		s.logger.Warn("SMTP submission rejected after DATA", "error", err, "reply_code", code)
		return reply{code, text}, false
	}
	s.engine.inc("messages_accepted_total")
	s.logger.Info("SMTP message queued", "trace_id", result.TraceID, "message_id", result.MessageID, "account_id", p.account.ID, "duplicate", result.Duplicate)
	return reply{250, "2.0.0 Queued as " + result.TraceID}, false
}

func (p *submissionPolicy) command(s *session, cmd command) (bool, bool) {
	if cmd.verb != "AUTH" {
		return false, false
	}
	return true, p.authenticate(s, cmd.arg)
}

// authenticate runs AUTH and reports whether the connection must close.
func (p *submissionPolicy) authenticate(s *session, arg string) bool {
	failed := func(code int, text string) bool { return s.send(code, text) != nil }
	switch {
	case !s.greeted || !s.extended:
		return failed(503, "5.5.1 Send EHLO first")
	case !s.tlsActive:
		return failed(538, "5.7.11 Encryption required for requested authentication mechanism")
	case p.authenticated:
		return failed(503, "5.5.1 Already authenticated")
	case s.tx.active:
		return failed(503, "5.5.1 AUTH is not permitted during a mail transaction")
	}
	p.authAttempts++
	if p.authAttempts > p.server.cfg.MaxAuthAttempts {
		_ = s.final(421, "4.7.0 Too many authentication attempts")
		return true
	}
	username, password, err := p.readAuth(s, arg)
	if err != nil {
		if errors.Is(err, errAuthCancelled) {
			return failed(501, "5.0.0 Authentication cancelled")
		}
		return failed(501, "5.5.2 Invalid AUTH exchange")
	}
	sourceKey := s.remoteIP.String()
	credentialKey := submissionCredentialKey(s.conn.RemoteAddr(), username)
	if gateErr := p.server.credentials.Allow(sourceKey, credentialKey); gateErr != nil {
		if errors.Is(gateErr, abuse.ErrBlocked) {
			_ = s.final(421, "4.7.0 Temporarily blocked after authentication failures")
			return true
		}
		return failed(454, "4.7.0 Too many authentication attempts; try again later")
	}

	ctx, cancel := s.commandContext(s.engine.limits.commandTimeout)
	identity, authErr := p.server.auth.AuthenticateProtocol(ctx, username, password)
	cancel()
	switch {
	case authErr == nil:
	case errors.Is(authErr, appauth.ErrSecondFactorRequired):
		s.engine.inc("auth_mfa_blocked_total")
		return failed(535, "5.7.8 SMTP AUTH is disabled for accounts protected by two-factor authentication")
	case errors.Is(authErr, appauth.ErrInvalidCredentials):
		blocked := p.server.credentials.RecordFailure(credentialKey)
		s.engine.inc("auth_failure_total")
		if blocked {
			_ = s.final(421, "4.7.0 Temporarily blocked after authentication failures")
			return true
		}
		return failed(535, "5.7.8 Authentication credentials invalid")
	default:
		s.logger.Error("SMTP submission authentication failed", "error", authErr)
		return failed(454, "4.7.0 Temporary authentication failure")
	}
	p.server.credentials.RecordSuccess(credentialKey)
	s.engine.inc("auth_success_total")
	p.authenticated, p.account, p.credVersion, p.appCredential = true, identity.Account, identity.CredentialVersion, identity.AppCredentialID
	return failed(235, "2.7.0 Authentication successful")
}

var errAuthCancelled = errors.New("authentication cancelled")

// readAuth runs a PLAIN (RFC 4616) or LOGIN exchange. An initial response of
// "=" is an empty one (RFC 4954 4) and "*" cancels.
func (p *submissionPolicy) readAuth(s *session, arg string) (string, string, error) {
	fields := strings.Fields(arg)
	if len(fields) == 0 || len(fields) > 2 {
		return "", "", errors.New("invalid AUTH arguments")
	}
	maxBytes := s.engine.limits.maxCommandBytes
	challenge := func(prompt string) (string, error) {
		if s.send(334, prompt) != nil {
			return "", errors.New("write AUTH challenge")
		}
		line, err := readAuthLine(s.reader, maxBytes)
		if err != nil {
			return "", err
		}
		if line == "*" {
			return "", errAuthCancelled
		}
		return line, nil
	}
	initial, hasInitial := "", len(fields) == 2
	if hasInitial {
		initial = fields[1]
		if initial == "=" {
			initial = ""
		}
	}
	switch strings.ToUpper(fields[0]) {
	case "PLAIN":
		encoded := initial
		if !hasInitial {
			line, err := challenge("")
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
		// Acting as another identity is not supported, so an authorization
		// identity is accepted only when it names the authenticating user.
		if parts[0] != "" && !strings.EqualFold(parts[0], parts[1]) {
			return "", "", errors.New("AUTH PLAIN authorization identity differs")
		}
		return parts[1], parts[2], nil

	case "LOGIN":
		usernameEncoded := initial
		if !hasInitial || usernameEncoded == "" {
			line, err := challenge(base64.StdEncoding.EncodeToString([]byte("Username:")))
			if err != nil {
				return "", "", err
			}
			usernameEncoded = line
		}
		username, err := decodeAuthField(usernameEncoded)
		if err != nil {
			return "", "", err
		}
		line, err := challenge(base64.StdEncoding.EncodeToString([]byte("Password:")))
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
