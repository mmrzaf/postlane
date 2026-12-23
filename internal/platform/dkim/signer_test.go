package dkim

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	msgauth "github.com/emersion/go-msgauth/dkim"
)

// The verifier is an independent implementation, so a mistake in this package's
// canonicalization cannot hide by being made twice.
func TestSignaturesVerifyIndependently(t *testing.T) {
	const headers = "From: support@example.com\r\nTo: bob@example.net\r\nSubject:  hello   world \r\n\tfolded\r\nDate: Fri, 14 Aug 2026 12:00:00 +0000\r\nMessage-ID: <m@example.com>\r\n"
	messages := map[string]string{
		"trailing space":    headers + "\r\nhello   world \t\r\n\r\n",
		"legacy charset":    headers + "\r\ncaf\xe9  \xe0 la carte\r\n",
		"8-bit header":      "Subject: caf\xe9\r\nFrom: support@example.com\r\n\r\nhello\r\n",
		"empty body":        headers + "\r\n",
		"only blank lines":  headers + "\r\n\r\n\r\n",
		"no final newline":  headers + "\r\nhello",
		"utf-8":             headers + "\r\nسلام\r\n",
		"bare LF submitted": "From: support@example.com\n\nhello\n",
		"bare CR in a line": headers + "\r\nhel\rlo\r\n",
	}
	for _, bits := range []int{2048, 4096} {
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		record := PublicRecord(base64.StdEncoding.EncodeToString(public))
		signer := &Signer{domain: "example.com", selector: "mail", key: key, now: func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }}
		for name, raw := range messages {
			signed, err := signer.Sign([]byte(raw))
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			for _, line := range strings.Split(string(signed), "\r\n") {
				if len(line) > 998 {
					t.Errorf("%d bits, %s: header line of %d octets", bits, name, len(line))
				}
			}
			results, err := msgauth.VerifyWithOptions(bytes.NewReader(signed), &msgauth.VerifyOptions{LookupTXT: func(string) ([]string, error) { return []string{record}, nil }})
			if err != nil || len(results) != 1 || results[0].Err != nil {
				t.Errorf("%d bits, %s: verification = %+v, %v", bits, name, results, err)
				continue
			}
			if results[0].Domain != "example.com" {
				t.Errorf("signing domain = %q", results[0].Domain)
			}
		}
	}
}

func TestSignatureCoversAddedIdentityHeaders(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer := &Signer{domain: "example.com", selector: "mail", key: key, now: time.Now}
	signed, err := signer.Sign([]byte("From: support@example.com\r\nSubject: hello\r\n\r\nhello\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	public, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	record := PublicRecord(base64.StdEncoding.EncodeToString(public))
	for _, added := range []string{"From: other@example.com\r\n", "Subject: other\r\n", "Reply-To: other@example.net\r\n"} {
		results, err := msgauth.VerifyWithOptions(strings.NewReader(added+string(signed)), &msgauth.VerifyOptions{LookupTXT: func(string) ([]string, error) { return []string{record}, nil }})
		if err == nil && len(results) == 1 && results[0].Err == nil {
			t.Errorf("signature survived the added header %q", added)
		}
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

func TestSignRefusesAFieldNameThatHidesAHeader(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer := &Signer{domain: "example.com", selector: "mail", key: key, now: time.Now}
	if _, err := signer.Sign([]byte("From: support@example.com\r\nFrom : other@example.com\r\n\r\nhi\r\n")); err == nil {
		t.Fatal("signed a message with a second From the signature does not cover")
	}
}
