package diagnostics

import (
	"bufio"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	appdiagnostics "postlane/internal/application/diagnostics"
	"postlane/internal/platform/dkim"
)

type Probe struct {
	dialer net.Dialer
}

const maxSMTPProbeLineBytes = 4096

func NewProbe(timeout time.Duration) *Probe {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &Probe{dialer: net.Dialer{Timeout: timeout, KeepAlive: -1}}
}

func (p *Probe) ProbeHTTPS(ctx context.Context, host string, port int) (appdiagnostics.TLSInfo, error) {
	address := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := tls.Dialer{NetDialer: &p.dialer, Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return appdiagnostics.TLSInfo{}, fmt.Errorf("connect %s: %w", address, err)
	}
	defer conn.Close()
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return appdiagnostics.TLSInfo{}, errors.New("TLS dial did not return TLS connection")
	}
	return tlsInfo(tlsConn.ConnectionState()), nil
}

func (p *Probe) ProbeSMTP(ctx context.Context, host string, port int) (appdiagnostics.TLSInfo, error) {
	address := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := p.dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return appdiagnostics.TLSInfo{}, fmt.Errorf("connect %s: %w", address, err)
	}
	defer conn.Close()
	deadline, ok := ctx.Deadline()
	if ok {
		_ = conn.SetDeadline(deadline)
	}
	reader := bufio.NewReaderSize(conn, maxSMTPProbeLineBytes)
	if code, _, err := readSMTPResponse(reader); err != nil || code != 220 {
		if err == nil {
			err = fmt.Errorf("unexpected SMTP banner %d", code)
		}
		return appdiagnostics.TLSInfo{}, err
	}
	if _, err := fmt.Fprintf(conn, "EHLO diagnostics.invalid\r\n"); err != nil {
		return appdiagnostics.TLSInfo{}, fmt.Errorf("write EHLO: %w", err)
	}
	code, lines, err := readSMTPResponse(reader)
	if err != nil {
		return appdiagnostics.TLSInfo{}, err
	}
	if code != 250 {
		return appdiagnostics.TLSInfo{}, fmt.Errorf("EHLO returned %d", code)
	}
	hasSTARTTLS := false
	for _, line := range lines {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(line)), "STARTTLS") {
			hasSTARTTLS = true
			break
		}
	}
	if !hasSTARTTLS {
		return appdiagnostics.TLSInfo{}, errors.New("server did not advertise STARTTLS")
	}
	if _, err := fmt.Fprintf(conn, "STARTTLS\r\n"); err != nil {
		return appdiagnostics.TLSInfo{}, fmt.Errorf("write STARTTLS: %w", err)
	}
	if code, _, err := readSMTPResponse(reader); err != nil || code != 220 {
		if err == nil {
			err = fmt.Errorf("STARTTLS returned %d", code)
		}
		return appdiagnostics.TLSInfo{}, err
	}
	tlsConn := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return appdiagnostics.TLSInfo{}, fmt.Errorf("SMTP TLS handshake: %w", err)
	}
	return tlsInfo(tlsConn.ConnectionState()), nil
}

func readSMTPResponse(reader *bufio.Reader) (int, []string, error) {
	var code int
	var lines []string
	for i := 0; i < 100; i++ {
		raw, err := reader.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			// Discard the remainder of an overlong response line without
			// accumulating attacker-controlled bytes in memory.
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = reader.ReadSlice('\n')
			}
			return 0, nil, errors.New("SMTP response line exceeded limit")
		}
		if err != nil {
			return 0, nil, fmt.Errorf("read SMTP response: %w", err)
		}
		line := strings.TrimRight(string(raw), "\r\n")
		if len(line) < 3 {
			return 0, nil, errors.New("short SMTP response")
		}
		current, err := strconv.Atoi(line[:3])
		if err != nil {
			return 0, nil, errors.New("invalid SMTP response code")
		}
		if code == 0 {
			code = current
		} else if current != code {
			return 0, nil, errors.New("inconsistent multiline SMTP response")
		}
		text := ""
		if len(line) > 4 {
			text = line[4:]
		}
		lines = append(lines, text)
		if len(line) == 3 || line[3] == ' ' {
			return code, lines, nil
		}
		if line[3] != '-' {
			return 0, nil, errors.New("invalid multiline SMTP response")
		}
	}
	return 0, nil, errors.New("SMTP response exceeded line limit")
}

func tlsInfo(state tls.ConnectionState) appdiagnostics.TLSInfo {
	info := appdiagnostics.TLSInfo{Version: tlsVersion(state.Version), Cipher: tls.CipherSuiteName(state.CipherSuite), ServerName: state.ServerName}
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		info.Issuer = cert.Issuer.String()
		info.NotAfter = cert.NotAfter
	}
	return info
}

func tlsVersion(version uint16) string {
	switch version {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	default:
		return fmt.Sprintf("TLS 0x%04x", version)
	}
}

type DKIMInspector struct{}

func (DKIMInspector) Inspect(path string) (appdiagnostics.DKIMKeyInfo, error) {
	data, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return appdiagnostics.DKIMKeyInfo{}, fmt.Errorf("read DKIM key: %w", err)
	}
	key, err := dkim.ParsePrivateKey(data)
	if err != nil {
		return appdiagnostics.DKIMKeyInfo{}, err
	}
	public, err := marshalPublic(&key.PublicKey)
	if err != nil {
		return appdiagnostics.DKIMKeyInfo{}, err
	}
	return appdiagnostics.DKIMKeyInfo{Bits: key.N.BitLen(), PublicRecord: dkim.PublicRecord(public)}, nil
}

func marshalPublic(key *rsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", fmt.Errorf("marshal DKIM public key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(der), nil
}
