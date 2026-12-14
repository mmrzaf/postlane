package smtpclient

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

type tlsPolicy uint8

const (
	maxResponseLineBytes = 64 * 1024

	// tlsVerifyPKIX is used when MTA-STS requires authenticated Web PKI TLS for
	// the selected MX hostname.
	tlsVerifyPKIX tlsPolicy = iota
	// tlsOpportunistic encrypts direct MTA-to-MTA SMTP without claiming peer
	// authentication. MTA-STS upgrades this policy to PKIX verification when an
	// enforcing destination policy is available; otherwise rejecting self-signed public MX certificates
	// would unnecessarily damage SMTP interoperability.
	tlsOpportunistic
)

type clientConfig struct {
	heloName       string
	connectTimeout time.Duration
	commandTimeout time.Duration
	dataTimeout    time.Duration
	tlsPolicy      tlsPolicy
}

type smtpClient struct {
	cfg    clientConfig
	conn   net.Conn
	reader *bufio.Reader
	writer *bufio.Writer
	host   string
	esmtp  bool
	// ext holds the capabilities from the most recent EHLO, so parameters are
	// only sent to servers that advertised them.
	ext map[string]string

	// ctx cancels the session; nil once the DATA terminator is on the wire.
	ctx     context.Context
	unwatch func() bool
	// cancelled is closed when the cancellation callback has finished.
	cancelled chan struct{}
}

type response struct {
	code  int
	lines []string
}

func dial(ctx context.Context, address, host string, cfg clientConfig) (*smtpClient, response, error) {
	dialer := net.Dialer{Timeout: cfg.connectTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, response{}, err
	}
	client := &smtpClient{
		cfg: cfg, conn: conn, reader: bufio.NewReaderSize(conn, 4096), writer: bufio.NewWriterSize(conn, 4096), host: host,
	}
	client.watch(ctx, conn)
	resp, err := client.readResponse(cfg.commandTimeout)
	if err != nil {
		client.close()
		return nil, response{}, err
	}
	if resp.code != 220 {
		client.close()
		return nil, resp, fmt.Errorf("unexpected SMTP banner: %d %s", resp.code, resp.text())
	}
	return client, resp, nil
}

func (c *smtpClient) close() {
	if c.unwatch != nil {
		c.unwatch()
	}
	_ = c.conn.Close()
}

// watch makes cancellation interrupt blocked I/O at once. The callback holds the
// raw connection rather than c.conn, which STARTTLS replaces; a deadline on the
// underlying connection also interrupts the TLS layer above it.
func (c *smtpClient) watch(ctx context.Context, raw net.Conn) {
	c.ctx = ctx
	c.cancelled = make(chan struct{})
	c.unwatch = context.AfterFunc(ctx, func() {
		defer close(c.cancelled)
		_ = raw.SetDeadline(time.Unix(1, 0))
	})
}

// ignoreCancellation is called once the DATA terminator is written. From then
// on the remote server decides the outcome, and abandoning the final reply
// would turn a probable success into a certain resend.
func (c *smtpClient) ignoreCancellation() {
	// A callback that already started must finish first, or its deadline could
	// land after the reply read arms its own and cut the read short.
	if c.unwatch != nil && !c.unwatch() {
		<-c.cancelled
	}
	c.ctx = nil
}

// armDeadline sets an I/O deadline and only then checks for cancellation. The
// order matters: a cancellation landing between the two is observed by the
// check, and one landing earlier is observed because it happened before the
// deadline was overwritten.
func (c *smtpClient) armDeadline(set func(time.Time) error, timeout time.Duration) error {
	if err := set(time.Now().Add(timeout)); err != nil {
		return err
	}
	if c.ctx != nil {
		if err := c.ctx.Err(); err != nil {
			_ = set(time.Unix(1, 0))
			return err
		}
	}
	return nil
}

func (c *smtpClient) hello() (map[string]string, response, error) {
	// hello may run again after STARTTLS. Never carry ESMTP capability state
	// across a fresh greeting exchange.
	c.esmtp = false
	c.ext = nil
	resp, err := c.command(c.cfg.commandTimeout, "EHLO %s", c.cfg.heloName)
	if err != nil {
		return nil, resp, err
	}
	if resp.code >= 500 && resp.code <= 599 {
		resp, err = c.command(c.cfg.commandTimeout, "HELO %s", c.cfg.heloName)
		if err != nil {
			return nil, resp, err
		}
		if resp.code != 250 {
			return nil, resp, fmt.Errorf("HELO rejected: %d %s", resp.code, resp.text())
		}
		return map[string]string{}, resp, nil
	}
	if resp.code != 250 {
		return nil, resp, fmt.Errorf("EHLO rejected: %d %s", resp.code, resp.text())
	}
	c.esmtp = true
	c.ext = parseExtensions(resp.lines)
	return c.ext, resp, nil
}

func (c *smtpClient) startTLS() (response, error) {
	resp, err := c.command(c.cfg.commandTimeout, "STARTTLS")
	if err != nil {
		return resp, err
	}
	if resp.code != 220 {
		return resp, fmt.Errorf("STARTTLS rejected: %d %s", resp.code, resp.text())
	}
	tlsConn := tls.Client(c.conn, tlsConfigForHost(c.host, c.cfg.tlsPolicy))
	if err := c.armDeadline(tlsConn.SetDeadline, c.cfg.commandTimeout); err != nil {
		return resp, err
	}
	if err := tlsConn.Handshake(); err != nil {
		return resp, fmt.Errorf("SMTP TLS handshake: %w", err)
	}
	_ = tlsConn.SetDeadline(time.Time{})
	c.conn = tlsConn
	c.reader = bufio.NewReaderSize(tlsConn, 4096)
	c.writer = bufio.NewWriterSize(tlsConn, 4096)
	return resp, nil
}

func tlsConfigForHost(host string, policy tlsPolicy) *tls.Config {
	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if policy == tlsOpportunistic {
		// Any encryption beats the plaintext fallback (RFC 7435), so an
		// unauthenticated session also accepts peers that stop at TLS 1.0.
		cfg.MinVersion = tls.VersionTLS10
		// Direct SMTP without an authenticated destination policy is
		// opportunistic transport security. We still encrypt when STARTTLS is
		// available, but do not misrepresent ordinary PKIX validation as proof
		// that an insecure-DNS MX lookup reached the intended server.
		cfg.InsecureSkipVerify = true // #nosec G402 -- intentional opportunistic MTA TLS; see comment above.
	}
	return cfg
}

func (c *smtpClient) send(envelopeSender, recipient string, raw []byte) (response, error) {
	mailCommand := "MAIL FROM:<%s>"
	args := []any{envelopeSender}
	if value, advertised := c.ext["SIZE"]; advertised {
		// RFC 1870: a non-zero advertised value is the largest message the
		// server will accept. Fail locally rather than transmit a body it has
		// already said it will refuse.
		if limit, err := strconv.ParseInt(value, 10, 64); err == nil && limit > 0 && int64(len(raw)) > limit {
			return response{code: 552, lines: []string{fmt.Sprintf("5.3.4 message size %d exceeds the remote limit of %d bytes", len(raw), limit)}},
				fmt.Errorf("message exceeds remote SIZE limit %d", limit)
		}
		mailCommand += " SIZE=%d"
		args = append(args, len(raw))
	}
	if hasEightBit(raw) {
		if _, advertised := c.ext["8BITMIME"]; !advertised {
			return response{code: 554, lines: []string{"5.6.1 message needs 8BITMIME, which the remote server does not support"}},
				errors.New("remote server does not support 8BITMIME")
		}
		mailCommand += " BODY=8BITMIME"
	}
	resp, err := c.command(c.cfg.commandTimeout, mailCommand, args...)
	if err != nil || resp.code < 200 || resp.code >= 300 {
		if err == nil {
			err = fmt.Errorf("MAIL FROM rejected: %d %s", resp.code, resp.text())
		}
		return resp, err
	}
	resp, err = c.command(c.cfg.commandTimeout, "RCPT TO:<%s>", recipient)
	if err != nil || resp.code < 200 || resp.code >= 300 {
		if err == nil {
			err = fmt.Errorf("RCPT TO rejected: %d %s", resp.code, resp.text())
		}
		return resp, err
	}
	resp, err = c.command(c.cfg.commandTimeout, "DATA")
	if err != nil || resp.code != 354 {
		if err == nil {
			err = fmt.Errorf("DATA rejected: %d %s", resp.code, resp.text())
		}
		return resp, err
	}
	if err := c.writeData(raw); err != nil {
		return response{}, err
	}
	resp, err = c.readResponse(c.cfg.dataTimeout)
	if err != nil {
		return resp, err
	}
	if resp.code < 200 || resp.code >= 300 {
		return resp, fmt.Errorf("message rejected after DATA: %d %s", resp.code, resp.text())
	}
	return resp, nil
}

func (c *smtpClient) quit() {
	_, _ = c.command(5*time.Second, "QUIT")
}

func (c *smtpClient) command(timeout time.Duration, format string, args ...any) (response, error) {
	if err := c.armDeadline(c.conn.SetWriteDeadline, timeout); err != nil {
		return response{}, err
	}
	line := fmt.Sprintf(format, args...)
	if strings.ContainsAny(line, "\r\n\x00") {
		return response{}, errors.New("invalid SMTP command")
	}
	if len(line) > 1000 {
		return response{}, errors.New("SMTP command too long")
	}
	if _, err := c.writer.WriteString(line + "\r\n"); err != nil {
		return response{}, err
	}
	if err := c.writer.Flush(); err != nil {
		return response{}, err
	}
	_ = c.conn.SetWriteDeadline(time.Time{})
	return c.readResponse(timeout)
}

func (c *smtpClient) readResponse(timeout time.Duration) (response, error) {
	if err := c.armDeadline(c.conn.SetReadDeadline, timeout); err != nil {
		return response{}, err
	}
	defer c.conn.SetReadDeadline(time.Time{})

	var result response
	for i := 0; i < 100; i++ {
		line, err := readBoundedResponseLine(c.reader, maxResponseLineBytes)
		if err != nil {
			return result, err
		}
		line = strings.TrimRight(line, "\r\n")
		if len(line) < 3 {
			return result, errors.New("malformed SMTP response")
		}
		code, err := strconv.Atoi(line[:3])
		if err != nil || code < 100 || code > 599 {
			return result, errors.New("malformed SMTP response code")
		}
		if result.code == 0 {
			result.code = code
		} else if result.code != code {
			return result, errors.New("inconsistent multiline SMTP response")
		}
		text := ""
		if len(line) > 4 {
			text = line[4:]
		}
		result.lines = append(result.lines, text)
		if len(line) == 3 || (len(line) >= 4 && line[3] == ' ') {
			return result, nil
		}
		if len(line) < 4 || line[3] != '-' {
			return result, errors.New("malformed multiline SMTP response")
		}
	}
	return result, errors.New("too many SMTP response lines")
}

func readBoundedResponseLine(reader *bufio.Reader, maxBytes int) (string, error) {
	if maxBytes <= 0 {
		return "", errors.New("invalid SMTP response line limit")
	}
	line := make([]byte, 0, min(maxBytes, 4096))
	for {
		fragment, err := reader.ReadSlice('\n')
		if len(line)+len(fragment) > maxBytes {
			// Drain the rest of this reply line without retaining attacker-controlled
			// bytes so a hostile peer cannot force an unbounded ReadString allocation.
			for err == bufio.ErrBufferFull {
				_, err = reader.ReadSlice('\n')
			}
			return "", errors.New("SMTP response line too long")
		}
		line = append(line, fragment...)
		switch {
		case err == nil:
			return string(line), nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return "", err
		}
	}
}

func (c *smtpClient) writeData(raw []byte) error {
	if err := c.armDeadline(c.conn.SetWriteDeadline, c.cfg.dataTimeout); err != nil {
		return err
	}
	defer c.conn.SetWriteDeadline(time.Time{})

	atLineStart := true
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if atLineStart && b == '.' {
			if err := c.writer.WriteByte('.'); err != nil {
				return err
			}
		}
		switch b {
		case '\r':
			if i+1 < len(raw) && raw[i+1] == '\n' {
				i++
			}
			if _, err := c.writer.WriteString("\r\n"); err != nil {
				return err
			}
			atLineStart = true
		case '\n':
			if _, err := c.writer.WriteString("\r\n"); err != nil {
				return err
			}
			atLineStart = true
		default:
			if err := c.writer.WriteByte(b); err != nil {
				return err
			}
			atLineStart = false
		}
	}
	if !atLineStart {
		if _, err := c.writer.WriteString("\r\n"); err != nil {
			return err
		}
	}
	// Past this point the terminator may reach the server at any moment, so the
	// final reply must be read whatever happens to the context.
	c.ignoreCancellation()
	if _, err := c.writer.WriteString(".\r\n"); err != nil {
		return err
	}
	return c.writer.Flush()
}

func parseExtensions(lines []string) map[string]string {
	ext := make(map[string]string)
	for i, line := range lines {
		if i == 0 {
			// The first EHLO line is the server's domain and greeting, never a
			// keyword (RFC 5321 4.1.1.1).
			continue
		}
		name, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		name = strings.ToUpper(strings.TrimSpace(name))
		if name != "" {
			ext[name] = strings.TrimSpace(value)
		}
	}
	return ext
}

func hasEightBit(raw []byte) bool {
	for _, b := range raw {
		if b >= 0x80 {
			return true
		}
	}
	return false
}

func (r response) text() string { return strings.Join(r.lines, " ") }
