package mailtrace

import (
	"net"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestInboundHeadersNeutralizeWhatTheClientSent(t *testing.T) {
	got := string(InboundHeaders(Received{
		Hostname: "mx.example.com", HeloName: "sender.example.net\r\nX-Evil: yes", RemoteIP: net.ParseIP("192.0.2.10"),
		Protocol: "ESMTPS", TraceID: "msg_abc123", At: time.Date(2026, 8, 16, 1, 2, 3, 0, time.UTC),
	}, "bounce@example.net", "mx.example.com; spf=pass; dkim=pass"))
	for _, want := range []string{"Return-Path: <bounce@example.net>\r\nReceived: from sender.example.netX-Evilyes ([192.0.2.10])", "by mx.example.com with ESMTPS id msg_abc123;", "Authentication-Results: mx.example.com;"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %q", want, got)
		}
	}
	if strings.Contains(got, "\r\nX-Evil:") {
		t.Fatal("untrusted HELO injected a header")
	}
}

func TestPrependSubmissionRemovesClientReturnPathAndKeepsTheRest(t *testing.T) {
	raw := []byte("Return-Path: <forged@example.net>\r\nFrom: sender@example.net\r\nX-Test: one\r\n\ttwo\r\n\r\nReturn-Path: body text\r\n")
	got := string(PrependSubmission(raw, Received{Hostname: "mx.example.com", HeloName: "client.example.net", TraceID: "msg_1", At: time.Date(2026, 8, 16, 1, 2, 3, 0, time.UTC)}))
	if strings.Contains(got, "forged") {
		t.Fatalf("submission trace kept forged Return-Path header: %q", got)
	}
	if !strings.HasPrefix(got, "Received:") || !strings.HasSuffix(got, "\r\nFrom: sender@example.net\r\nX-Test: one\r\n\ttwo\r\n\r\nReturn-Path: body text\r\n") {
		t.Fatalf("submission headers = %q", got)
	}
}

func TestSafeHeaderValueTruncatesOnUTF8Boundary(t *testing.T) {
	value := strings.Repeat("é", 300)
	got := safeHeaderValue(value, 511)
	if !strings.Contains(value, got) || len(got) > 511 || !utf8.ValidString(got) {
		t.Fatalf("invalid bounded header value: len=%d valid=%v", len(got), utf8.ValidString(got))
	}
}
