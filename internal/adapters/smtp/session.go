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
)

// sessionLimits are the protocol bounds both listeners share.
type sessionLimits struct {
	hostname         string
	maxRecipients    int
	maxMessageBytes  int64
	maxCommandBytes  int
	maxDataLineBytes int
	idleTimeout      time.Duration
	commandTimeout   time.Duration
	dataTimeout      time.Duration
	memory           *MemoryBudget
}

func (l sessionLimits) validate() error {
	if strings.TrimSpace(l.hostname) == "" {
		return errors.New("SMTP hostname is required")
	}
	if l.maxRecipients <= 0 || l.maxMessageBytes <= 0 || l.maxCommandBytes <= 0 || l.maxDataLineBytes <= 0 {
		return errors.New("SMTP limits must be positive")
	}
	if l.idleTimeout <= 0 || l.commandTimeout <= 0 || l.dataTimeout <= 0 {
		return errors.New("SMTP timeouts must be positive")
	}
	if l.memory == nil {
		return errors.New("SMTP memory budget is required")
	}
	return nil
}

// reply is one SMTP response.
type reply struct {
	code int
	text string
}

// sessionPolicy is what distinguishes the public MX listener from submission.
// The engine owns command order, framing, STARTTLS, DATA and memory; a policy
// owns who may send what. A policy instance lives for one connection.
type sessionPolicy interface {
	// extensions returns listener-specific EHLO keywords.
	extensions(s *session) []string
	// command handles verbs the engine does not know, such as AUTH. It reports
	// whether it handled the verb and whether the connection must close.
	command(s *session, cmd command) (handled, closeConn bool)
	// mailAllowed gates MAIL before it is parsed (submission requires AUTH).
	mailAllowed(s *session) *reply
	// mailFrom authorizes a reverse-path and returns its canonical form.
	mailFrom(s *session, path smtpPath) (string, *reply)
	// rcptTo authorizes a recipient and returns its canonical form.
	rcptTo(s *session, path smtpPath) (canonical string, refusal *reply, closeConn bool)
	// admitData decides, before any upload, whether a message may follow.
	// A refusal that resets the transaction says so.
	admitData(s *session) (refusal *reply, resetTransaction bool)
	// deliver stores or queues a complete message.
	deliver(s *session, raw []byte) (response reply, closeConn bool)
	// tlsStarted runs after a successful STARTTLS, once the session is reset.
	tlsStarted(s *session)
}

// engine runs SMTP sessions for one listener.
type engine struct {
	limits    sessionLimits
	tls       *tls.Config
	gate      ConnectionGate
	metrics   Counter
	logger    *slog.Logger
	banner    string // text after the hostname in the 220 greeting
	metric    string // metric name prefix
	component string
	// handshakeLevel is the log level of a failed STARTTLS handshake. Public
	// MX traffic is full of scanners, so the inbound listener logs at debug.
	handshakeLevel slog.Level
	newPolicy      func() sessionPolicy
}

// transaction is the state between MAIL and the end of DATA.
type transaction struct {
	active          bool
	mailFrom        string
	declaredSize    int64
	hasDeclaredSize bool
	recipients      []string
	recipientSet    map[string]struct{}
}

const (
	// shutdownGrace is how long a session may take to finish the message it is
	// storing after the daemon was told to stop. A sender that never sees the
	// reply to a stored message sends it again.
	shutdownGrace = 15 * time.Second
	// spareCommands is how many commands beyond a full recipient list a client
	// may send without completing a message, before the session is closed. It
	// keeps idle chatter from occupying the limited connection slots.
	spareCommands = 100
)

// session is one SMTP connection.
type session struct {
	engine *engine
	// ctx bounds the work done for the client. It outlives stopping by at most
	// shutdownGrace.
	ctx      context.Context
	stopping <-chan struct{}
	conn     net.Conn
	reader   *bufio.Reader
	writer   *bufio.Writer
	logger   *slog.Logger
	remoteIP net.IP

	greeted   bool
	extended  bool
	heloName  string
	tlsActive bool
	tlsInfo   inbound.TLSInfo
	tx        transaction
	// commands counts commands since the last accepted message.
	commands int
}

func (e *engine) inc(name string) {
	if e.metrics != nil {
		e.metrics.Inc(e.metric + "_" + name)
	}
}

func (e *engine) handleConnection(ctx context.Context, conn net.Conn) {
	e.inc("connections_total")
	work, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	// Interrupt a read in progress on shutdown, so only a session that is busy
	// storing a message holds it up.
	defer context.AfterFunc(ctx, func() {
		_ = conn.SetReadDeadline(time.Now())
		grace := time.NewTimer(shutdownGrace)
		defer grace.Stop()
		select {
		case <-grace.C:
			cancel()
			_ = conn.Close()
		case <-work.Done():
		}
	})()
	s := &session{
		engine: e, ctx: work, stopping: ctx.Done(), conn: conn,
		reader:   bufio.NewReaderSize(conn, 4096),
		writer:   bufio.NewWriterSize(conn, 4096),
		logger:   e.logger.With("component", e.component, "remote", conn.RemoteAddr().String()),
		remoteIP: remoteIP(conn.RemoteAddr()),
	}
	if e.gate != nil {
		release, err := e.gate.AcquireConnection(s.remoteIP)
		if err != nil {
			e.inc("connection_rejected_total")
			_ = s.final(421, "4.7.0 Too many connections from this client")
			return
		}
		defer release()
	}
	if s.send(220, e.limits.hostname+" "+e.banner) != nil {
		return
	}
	policy := e.newPolicy()
	for {
		// The deadline is set before looking at stopping: a shutdown that comes
		// after the look replaces the deadline and interrupts the read.
		if err := conn.SetReadDeadline(time.Now().Add(e.limits.idleTimeout)); err != nil {
			return
		}
		if s.isStopping() {
			s.refuseStopping()
			return
		}
		cmd, err := readCommand(s.reader, e.limits.maxCommandBytes)
		if s.commands++; s.commands > e.limits.maxRecipients+spareCommands {
			e.inc("command_limit_total")
			_ = s.final(421, "4.7.0 Too many commands without a message")
			return
		}
		if err != nil {
			if errors.Is(err, errLineTooLong) {
				if s.send(500, "5.5.2 Command line too long") != nil {
					return
				}
				continue
			}
			switch {
			case errors.Is(err, errInvalidLineEnding):
				s.refuseBareLF()
			case s.isStopping():
				s.refuseStopping()
			case isTimeout(err):
				_ = s.final(421, "4.4.2 "+e.limits.hostname+" idle timeout, closing connection")
			}
			return
		}
		if !s.dispatch(policy, cmd) {
			return
		}
	}
}

// dispatch runs one command and reports whether the session continues.
func (s *session) dispatch(policy sessionPolicy, cmd command) bool {
	limits := s.engine.limits
	switch cmd.verb {
	case "":
		return s.send(500, "5.5.2 Empty command") == nil

	case "EHLO", "HELO":
		if !validGreetingName(cmd.arg) {
			return s.send(501, "5.5.2 Invalid "+cmd.verb+" argument") == nil
		}
		s.resetTransaction()
		s.greeted, s.extended, s.heloName = true, cmd.verb == "EHLO", cmd.arg
		if !s.extended {
			return s.send(250, limits.hostname) == nil
		}
		return s.sendLines(250, s.ehloLines(policy)) == nil

	case "STARTTLS":
		return s.startTLS(policy, cmd)

	case "MAIL":
		if !s.greeted {
			return s.send(503, "5.5.1 Send HELO/EHLO first") == nil
		}
		if refusal := policy.mailAllowed(s); refusal != nil {
			return s.send(refusal.code, refusal.text) == nil
		}
		// A new MAIL starts a new transaction even when it is refused, so
		// stale recipients never attach to a later sender.
		s.resetTransaction()
		path, err := parseSMTPPath(cmd.arg, "FROM:", true)
		if err != nil {
			return s.send(501, "5.5.2 Invalid MAIL FROM") == nil
		}
		if err := validateMailParameters(path.params); err != nil {
			return s.send(555, "5.5.4 Unsupported or invalid MAIL parameter") == nil
		}
		declaredSize, hasSize, err := parseDeclaredSize(path.params)
		if err != nil {
			return s.send(501, "5.5.4 Invalid SIZE parameter") == nil
		}
		if hasSize && declaredSize > limits.maxMessageBytes {
			return s.send(552, "5.3.4 Message size exceeds fixed maximum message size") == nil
		}
		canonical, refusal := policy.mailFrom(s, path)
		if refusal != nil {
			return s.send(refusal.code, refusal.text) == nil
		}
		s.tx.active, s.tx.mailFrom = true, canonical
		s.tx.declaredSize, s.tx.hasDeclaredSize = declaredSize, hasSize
		return s.send(250, "2.1.0 Sender OK") == nil

	case "RCPT":
		if !s.tx.active {
			return s.send(503, "5.5.1 Need MAIL FROM first") == nil
		}
		if len(s.tx.recipients) >= limits.maxRecipients {
			return s.send(452, "4.5.3 Too many recipients") == nil
		}
		path, err := parseSMTPPath(cmd.arg, "TO:", false)
		if err != nil {
			return s.send(501, "5.5.2 Invalid RCPT TO") == nil
		}
		if len(path.params) != 0 {
			return s.send(555, "5.5.4 Unsupported RCPT parameter") == nil
		}
		canonical, refusal, closeConn := policy.rcptTo(s, path)
		if refusal != nil {
			if closeConn {
				_ = s.final(refusal.code, refusal.text)
				return false
			}
			return s.send(refusal.code, refusal.text) == nil
		}
		key := strings.ToLower(canonical)
		if _, exists := s.tx.recipientSet[key]; !exists {
			s.tx.recipientSet[key] = struct{}{}
			s.tx.recipients = append(s.tx.recipients, canonical)
		}
		return s.send(250, "2.1.5 Recipient OK") == nil

	case "DATA":
		return s.data(policy, cmd)

	case "RSET":
		s.resetTransaction()
		return s.send(250, "2.0.0 Reset state") == nil
	case "NOOP":
		return s.send(250, "2.0.0 OK") == nil
	case "VRFY":
		return s.send(252, "2.5.2 Cannot VRFY user") == nil
	case "HELP":
		return s.send(214, "2.0.0 See RFC 5321") == nil
	case "QUIT":
		_ = s.final(221, "2.0.0 Bye")
		return false
	}
	if handled, closeConn := policy.command(s, cmd); handled {
		return !closeConn
	}
	return s.send(500, "5.5.1 Command unrecognized") == nil
}

func (s *session) ehloLines(policy sessionPolicy) []string {
	lines := []string{
		s.engine.limits.hostname,
		fmt.Sprintf("SIZE %d", s.engine.limits.maxMessageBytes),
		"8BITMIME",
		"PIPELINING",
		"ENHANCEDSTATUSCODES",
	}
	if s.engine.tls != nil && !s.tlsActive {
		lines = append(lines, "STARTTLS")
	}
	return append(lines, policy.extensions(s)...)
}

func (s *session) startTLS(policy sessionPolicy, cmd command) bool {
	switch {
	case cmd.arg != "":
		return s.send(501, "5.5.2 STARTTLS does not accept arguments") == nil
	case s.engine.tls == nil:
		return s.send(454, "4.7.0 TLS not available") == nil
	case s.tlsActive:
		return s.send(503, "5.5.1 TLS already active") == nil
	case !s.greeted || !s.extended:
		return s.send(503, "5.5.1 Send EHLO first") == nil
	}
	// Anything pipelined after STARTTLS was sent in plaintext and would be
	// executed as if it arrived over TLS (command injection, CVE-2011-0411).
	if s.reader.Buffered() != 0 {
		_ = s.final(554, "5.5.0 STARTTLS must not be pipelined")
		return false
	}
	if s.final(220, "2.0.0 Ready to start TLS") != nil {
		return false
	}
	_ = s.conn.SetDeadline(time.Now().Add(s.engine.limits.commandTimeout))
	tlsConn := tls.Server(s.conn, s.engine.tls)
	if err := tlsConn.HandshakeContext(s.ctx); err != nil {
		s.logger.Log(s.ctx, s.engine.handshakeLevel, "SMTP TLS handshake failed", "error", err)
		return false
	}
	_ = tlsConn.SetDeadline(time.Time{})
	state := tlsConn.ConnectionState()
	s.conn = tlsConn
	s.reader = bufio.NewReaderSize(tlsConn, 4096)
	s.writer = bufio.NewWriterSize(tlsConn, 4096)
	// RFC 3207 4.2: the session restarts; the client must greet again.
	s.greeted, s.extended, s.heloName = false, false, ""
	s.resetTransaction()
	s.tlsActive = true
	s.tlsInfo = inbound.TLSInfo{
		Enabled: true,
		Version: tls.VersionName(state.Version),
		Cipher:  tls.CipherSuiteName(state.CipherSuite),
	}
	policy.tlsStarted(s)
	return true
}

func (s *session) data(policy sessionPolicy, cmd command) bool {
	limits := s.engine.limits
	if cmd.arg != "" {
		return s.send(501, "5.5.2 DATA does not accept arguments") == nil
	}
	if !s.tx.active || len(s.tx.recipients) == 0 {
		return s.send(503, "5.5.1 Need MAIL FROM and RCPT TO first") == nil
	}
	if refusal, reset := policy.admitData(s); refusal != nil {
		if reset {
			s.resetTransaction()
		}
		return s.send(refusal.code, refusal.text) == nil
	}
	// A declared SIZE is reserved in full before the client uploads anything.
	// Growing reservations chunk by chunk lets many clients each hold part of
	// the budget and starve one another.
	lease := limits.memory.NewLease()
	defer lease.Release()
	if s.tx.declaredSize > 0 && !lease.Grow(s.tx.declaredSize) {
		s.resetTransaction()
		s.engine.inc("data_memory_rejected_total")
		return s.send(451, "4.3.1 Insufficient system resources; try again later") == nil
	}
	if s.send(354, "End data with <CRLF>.<CRLF>") != nil {
		return false
	}
	if err := s.conn.SetReadDeadline(time.Now().Add(limits.dataTimeout)); err != nil {
		return false
	}
	if s.isStopping() {
		s.refuseStopping()
		return false
	}
	raw, err := readData(s.reader, limits.maxMessageBytes, limits.maxDataLineBytes, lease.Grow)
	if err != nil {
		s.resetTransaction()
		switch {
		case errors.Is(err, errDataNoMemory):
			s.engine.inc("data_memory_rejected_total")
			return s.send(451, "4.3.1 Insufficient system resources; try again later") == nil
		case errors.Is(err, errDataTooLarge):
			return s.send(552, "5.3.4 Message size exceeds fixed maximum message size") == nil
		case errors.Is(err, errDataLineTooLong):
			return s.send(554, "5.6.0 Message contains an overlong line") == nil
		case errors.Is(err, errInvalidLineEnding):
			s.refuseBareLF()
		case s.isStopping():
			s.refuseStopping()
		case isTimeout(err):
			_ = s.final(421, "4.4.2 "+limits.hostname+" timeout while receiving the message")
		}
		return false
	}
	response, closeConn := policy.deliver(s, raw)
	s.resetTransaction()
	if response.code < 400 {
		s.commands = 0
	}
	if closeConn {
		_ = s.final(response.code, response.text)
		return false
	}
	return s.send(response.code, response.text) == nil
}

// refuseBareLF ends a session that sent a line without CR. Its framing is
// ambiguous from that point on (the SMTP smuggling vector), so the session
// cannot continue, but the client is told why before the connection closes.
func (s *session) refuseBareLF() {
	s.engine.inc("bare_lf_rejected_total")
	s.logger.Info("SMTP session closed: bare LF line ending")
	_ = s.final(521, "5.5.2 Bare LF received; SMTP lines must end with CRLF")
}

func (s *session) isStopping() bool {
	select {
	case <-s.stopping:
		return true
	default:
		return false
	}
}

// refuseStopping tells the client to come back, so it retries at once instead
// of treating a dropped connection as an unknown outcome.
func (s *session) refuseStopping() {
	_ = s.final(421, "4.3.2 "+s.engine.limits.hostname+" shutting down, try again later")
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func (s *session) resetTransaction() {
	s.tx = transaction{recipientSet: make(map[string]struct{})}
}

// send writes a reply. Under PIPELINING (RFC 2920) replies to a group of
// pipelined commands are batched: the buffer is flushed only once no further
// input is waiting, which is also exactly when the client may be waiting on us.
func (s *session) send(code int, text string) error {
	if err := s.write(code, text); err != nil {
		return err
	}
	if s.reader.Buffered() > 0 {
		return nil
	}
	return s.writer.Flush()
}

// final writes a reply and flushes at once, for replies the client must see
// before the connection closes or changes (STARTTLS).
func (s *session) final(code int, text string) error {
	if err := s.write(code, text); err != nil {
		return err
	}
	return s.writer.Flush()
}

func (s *session) write(code int, text string) error {
	if err := s.conn.SetWriteDeadline(time.Now().Add(s.engine.limits.commandTimeout)); err != nil {
		return err
	}
	if text == "" {
		_, err := fmt.Fprintf(s.writer, "%d \r\n", code)
		return err
	}
	_, err := fmt.Fprintf(s.writer, "%d %s\r\n", code, text)
	return err
}

func (s *session) sendLines(code int, lines []string) error {
	if err := s.conn.SetWriteDeadline(time.Now().Add(s.engine.limits.commandTimeout)); err != nil {
		return err
	}
	for i, line := range lines {
		separator := "-"
		if i == len(lines)-1 {
			separator = " "
		}
		if _, err := fmt.Fprintf(s.writer, "%d%s%s\r\n", code, separator, line); err != nil {
			return err
		}
	}
	if s.reader.Buffered() > 0 {
		return nil
	}
	return s.writer.Flush()
}

// commandContext bounds one call made on behalf of the client.
func (s *session) commandContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(s.ctx, timeout)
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
