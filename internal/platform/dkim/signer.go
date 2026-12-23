package dkim

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	domainmail "postlane/internal/domain/mail"
)

type Signer struct {
	domain   string
	selector string
	key      *rsa.PrivateKey
	now      func() time.Time
}

type Config struct {
	Domain         string
	Selector       string
	PrivateKeyFile string
}

func NewSigner(cfg Config) (*Signer, error) {
	domain := strings.ToLower(strings.TrimSpace(cfg.Domain))
	selector := strings.ToLower(strings.TrimSpace(cfg.Selector))
	if domain == "" || selector == "" || strings.ContainsAny(domain+selector, "\r\n;= \t") {
		return nil, errors.New("dkim domain and selector are required")
	}
	data, err := os.ReadFile(strings.TrimSpace(cfg.PrivateKeyFile))
	if err != nil {
		return nil, fmt.Errorf("read DKIM private key: %w", err)
	}
	key, err := ParsePrivateKey(data)
	if err != nil {
		return nil, err
	}
	if key.N.BitLen() < 2048 {
		return nil, errors.New("DKIM RSA key must be at least 2048 bits")
	}
	return &Signer{domain: domain, selector: selector, key: key, now: func() time.Time { return time.Now().UTC() }}, nil
}

func ParsePrivateKey(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("DKIM private key is not PEM")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		if err := key.Validate(); err != nil {
			return nil, fmt.Errorf("validate DKIM private key: %w", err)
		}
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("DKIM private key must be RSA PKCS#1 or PKCS#8")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("DKIM private key must be RSA")
	}
	if err := key.Validate(); err != nil {
		return nil, fmt.Errorf("validate DKIM private key: %w", err)
	}
	return key, nil
}

func (s *Signer) Sign(raw []byte) ([]byte, error) {
	headers, body, err := splitMessage(raw)
	if err != nil {
		return nil, err
	}
	fields, err := parseHeaderFields(headers)
	if err != nil {
		return nil, err
	}
	if !hasHeader(fields, "from") {
		return nil, errors.New("DKIM requires a From header")
	}

	bodyCanonical := relaxedBody(body)
	bodySum := sha256.Sum256(bodyCanonical)
	bodyHash := base64.StdEncoding.EncodeToString(bodySum[:])

	preferred := []string{"from", "to", "cc", "subject", "date", "message-id", "reply-to", "in-reply-to", "references", "mime-version", "content-type", "content-transfer-encoding"}
	signedNames := existingHeaderNames(fields, preferred)
	// Oversign identity/display-sensitive singleton fields. Listing a field one
	// more time than it is present means a later intermediary cannot prepend a
	// second From/Subject/etc. while leaving this DKIM signature valid.
	signedNames = append(signedNames, "from", "subject", "date", "message-id", "reply-to")
	hTag := strings.Join(signedNames, ":")
	valueWithoutSignature := fmt.Sprintf(
		"v=1; a=rsa-sha256; c=relaxed/relaxed; d=%s; s=%s; t=%d;\r\n\th=%s;\r\n\tbh=%s;\r\n\tb=",
		s.domain, s.selector, s.now().Unix(), hTag, bodyHash,
	)

	var signing bytes.Buffer
	selected := selectHeaders(fields, signedNames)
	for _, field := range selected {
		signing.WriteString(relaxedHeader(field.name, field.value))
		signing.WriteString("\r\n")
	}
	signing.WriteString(relaxedHeader("DKIM-Signature", valueWithoutSignature))

	hash := sha256.Sum256(signing.Bytes())
	signature, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, hash[:])
	if err != nil {
		return nil, fmt.Errorf("sign DKIM header hash: %w", err)
	}
	value := valueWithoutSignature + foldBase64(base64.StdEncoding.EncodeToString(signature))

	out := make([]byte, 0, len(raw)+len(value)+32)
	out = append(out, []byte("DKIM-Signature: "+value+"\r\n")...)
	out = append(out, normalizeCRLF(headers)...)
	out = append(out, '\r', '\n', '\r', '\n')
	out = append(out, normalizeCRLF(body)...)
	return out, nil
}

func GenerateRSA(bits int) ([]byte, string, error) {
	if bits < 2048 {
		return nil, "", errors.New("DKIM RSA key must be at least 2048 bits")
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, "", fmt.Errorf("generate DKIM key: %w", err)
	}
	privateDER := x509.MarshalPKCS1PrivateKey(key)
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: privateDER})
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, "", fmt.Errorf("marshal DKIM public key: %w", err)
	}
	return privatePEM, base64.StdEncoding.EncodeToString(publicDER), nil
}

type headerField struct {
	name  string
	value string
}

func splitMessage(raw []byte) ([]byte, []byte, error) {
	normalized := normalizeCRLF(raw)
	idx := bytes.Index(normalized, []byte("\r\n\r\n"))
	if idx < 0 {
		return nil, nil, errors.New("message has no header/body separator")
	}
	return normalized[:idx], normalized[idx+4:], nil
}

func parseHeaderFields(headers []byte) ([]headerField, error) {
	lines := strings.Split(string(normalizeCRLF(headers)), "\r\n")
	fields := make([]headerField, 0, len(lines))
	for _, line := range lines {
		if line == "" {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if len(fields) == 0 {
				return nil, errors.New("invalid folded header")
			}
			fields[len(fields)-1].value += "\r\n" + line
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || !domainmail.ValidFieldName(name) {
			return nil, errors.New("invalid message header")
		}
		fields = append(fields, headerField{name: name, value: value})
	}
	return fields, nil
}

func hasHeader(fields []headerField, name string) bool {
	for _, field := range fields {
		if strings.EqualFold(field.name, name) {
			return true
		}
	}
	return false
}

func existingHeaderNames(fields []headerField, preferred []string) []string {
	var out []string
	for _, name := range preferred {
		if hasHeader(fields, name) {
			out = append(out, name)
		}
	}
	return out
}

// selectHeaders follows DKIM's bottom-up header-instance selection rule.
func selectHeaders(fields []headerField, names []string) []headerField {
	used := make([]bool, len(fields))
	out := make([]headerField, 0, len(names))
	for _, name := range names {
		for i := len(fields) - 1; i >= 0; i-- {
			if used[i] || !strings.EqualFold(fields[i].name, name) {
				continue
			}
			used[i] = true
			out = append(out, fields[i])
			break
		}
	}
	return out
}

func relaxedHeader(name, value string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	value = strings.ReplaceAll(value, "\r\n", "\n")
	lines := strings.Split(value, "\n")
	value = strings.Join(lines, "")
	value = compressWSP(value)
	value = strings.Trim(value, " \t")
	return name + ":" + value
}

func relaxedBody(body []byte) []byte {
	normalized := normalizeCRLF(body)
	lines := strings.Split(string(normalized), "\r\n")
	for i, line := range lines {
		line = strings.TrimRight(line, " \t")
		lines[i] = compressWSP(line)
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		// RFC 6376 section 3.4.4: unlike "simple", "relaxed" hashes an empty
		// body as nothing at all.
		return nil
	}
	return []byte(strings.Join(lines, "\r\n") + "\r\n")
}

// foldBase64 keeps the header inside the 998-octet line limit for every key
// size. Verifiers ignore white space inside the b= tag.
func foldBase64(value string) string {
	const width = 72
	var out strings.Builder
	for len(value) > width {
		out.WriteString(value[:width])
		out.WriteString("\r\n\t")
		value = value[width:]
	}
	out.WriteString(value)
	return out.String()
}

// compressWSP works on bytes: a message in a legacy 8-bit charset is not valid
// UTF-8, and rewriting its bytes would break the signature.
func compressWSP(value string) string {
	var out strings.Builder
	out.Grow(len(value))
	inWSP := false
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b == ' ' || b == '\t' {
			if !inWSP {
				out.WriteByte(' ')
				inWSP = true
			}
			continue
		}
		inWSP = false
		out.WriteByte(b)
	}
	return out.String()
}

func normalizeCRLF(input []byte) []byte {
	input = bytes.ReplaceAll(input, []byte("\r\n"), []byte("\n"))
	input = bytes.ReplaceAll(input, []byte("\r"), []byte("\n"))
	return bytes.ReplaceAll(input, []byte("\n"), []byte("\r\n"))
}

// PublicRecord returns the DNS TXT payload for selector._domainkey.domain.
func PublicRecord(publicKeyBase64 string) string {
	return "v=DKIM1; k=rsa; p=" + strings.TrimSpace(publicKeyBase64)
}
