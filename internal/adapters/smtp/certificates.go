package smtp

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

// certificateRecheck bounds how often a handshake looks at the files.
const certificateRecheck = 30 * time.Second

// certificateFiles serves a certificate pair from disk and reloads it when
// either file changes, so a renewed certificate takes effect without a
// restart. A pair that fails to load is logged and the last good one is kept.
type certificateFiles struct {
	certFile, keyFile string
	logger            *slog.Logger
	now               func() time.Time

	mu       sync.Mutex
	current  *tls.Certificate
	stamp    [2]fileStamp
	nextScan time.Time
}

type fileStamp struct {
	modified time.Time
	size     int64
}

func newCertificateFiles(certFile, keyFile string, logger *slog.Logger) (*certificateFiles, error) {
	c := &certificateFiles{certFile: certFile, keyFile: keyFile, logger: logger, now: time.Now}
	stamp, err := c.stamps()
	if err != nil {
		return nil, err
	}
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS certificate: %w", err)
	}
	c.current, c.stamp, c.nextScan = &certificate, stamp, c.now().Add(certificateRecheck)
	return c, nil
}

func (c *certificateFiles) stamps() ([2]fileStamp, error) {
	var out [2]fileStamp
	for i, name := range []string{c.certFile, c.keyFile} {
		info, err := os.Stat(name)
		if err != nil {
			return out, fmt.Errorf("stat TLS file: %w", err)
		}
		out[i] = fileStamp{modified: info.ModTime(), size: info.Size()}
	}
	return out, nil
}

func (c *certificateFiles) certificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if now.Before(c.nextScan) {
		return c.current, nil
	}
	c.nextScan = now.Add(certificateRecheck)
	stamp, err := c.stamps()
	if err != nil {
		c.logger.Error("TLS certificate files unreadable; keeping the loaded certificate", "error", err)
		return c.current, nil
	}
	if stamp == c.stamp {
		return c.current, nil
	}
	certificate, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
	if err != nil {
		// A renewal writes two files; a handshake between the writes sees a
		// mismatched pair. Keep serving the old one and try again next scan.
		c.logger.Warn("TLS certificate reload failed; keeping the loaded certificate", "error", err)
		return c.current, nil
	}
	c.current, c.stamp = &certificate, stamp
	c.logger.Info("TLS certificate reloaded", "file", c.certFile)
	return c.current, nil
}

func (c *certificateFiles) serverConfig(minVersion uint16) *tls.Config {
	return &tls.Config{MinVersion: minVersion, GetCertificate: c.certificate}
}
