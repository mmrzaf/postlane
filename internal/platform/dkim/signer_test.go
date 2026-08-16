package dkim

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestSignerProducesVerifiableRelaxedSignature(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer := &Signer{domain: "example.com", selector: "mail", key: key, now: func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }}
	raw := []byte("From: support@example.com\r\nTo: bob@example.net\r\nSubject:  hello   world \r\nDate: Fri, 14 Aug 2026 12:00:00 +0000\r\nMessage-ID: <m@example.com>\r\n\r\nhello   world \t\r\n\r\n")
	signed, err := signer.Sign(raw)
	if err != nil {
		t.Fatal(err)
	}
	headers, body, err := splitMessage(signed)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := parseHeaderFields(headers)
	if err != nil {
		t.Fatal(err)
	}
	if len(fields) == 0 || !strings.EqualFold(fields[0].name, "DKIM-Signature") {
		t.Fatal("DKIM header not prepended")
	}
	value := strings.TrimSpace(fields[0].value)
	tags := parseDKIMTags(value)
	if tags["d"] != "example.com" || tags["s"] != "mail" || tags["a"] != "rsa-sha256" || tags["c"] != "relaxed/relaxed" {
		t.Fatalf("tags=%v", tags)
	}

	bodyHash := sha256.Sum256(relaxedBody(body))
	if got := base64.StdEncoding.EncodeToString(bodyHash[:]); got != tags["bh"] {
		t.Fatalf("bh=%q want=%q", tags["bh"], got)
	}

	hNames := strings.Split(tags["h"], ":")
	if strings.Count(tags["h"], "from") < 2 || strings.Count(tags["h"], "subject") < 2 {
		t.Fatalf("identity-sensitive headers were not oversigned: h=%q", tags["h"])
	}
	var canonical bytes.Buffer
	for _, field := range selectHeaders(fields[1:], hNames) {
		canonical.WriteString(relaxedHeader(field.name, field.value))
		canonical.WriteString("\r\n")
	}
	bIndex := strings.LastIndex(value, "b=")
	if bIndex < 0 {
		t.Fatal("missing b tag")
	}
	canonical.WriteString(relaxedHeader("DKIM-Signature", value[:bIndex+2]))
	hash := sha256.Sum256(canonical.Bytes())
	sig, err := base64.StdEncoding.DecodeString(tags["b"])
	if err != nil {
		t.Fatal(err)
	}
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, hash[:], sig); err != nil {
		t.Fatalf("signature verification failed: %v\ncanonical=%q", err, canonical.String())
	}
}

func TestGenerateRSAPublicRecordIsUsable(t *testing.T) {
	privatePEM, publicB64, err := GenerateRSA(2048)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParsePrivateKey(privatePEM)
	if err != nil {
		t.Fatal(err)
	}
	if key.N.BitLen() < 2048 {
		t.Fatalf("bits=%d", key.N.BitLen())
	}
	if !strings.HasPrefix(PublicRecord(publicB64), "v=DKIM1; k=rsa; p=") {
		t.Fatalf("record=%q", PublicRecord(publicB64))
	}
	if _, err := base64.StdEncoding.DecodeString(publicB64); err != nil {
		t.Fatalf("public key is not base64: %v", err)
	}
}

func parseDKIMTags(value string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(value, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}
