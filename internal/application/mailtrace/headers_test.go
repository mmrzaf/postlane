package mailtrace

import (
	"net"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestPrependInboundAddsAuthoritativeTraceAndStripsSpoofedTransportHeaders(t *testing.T) {
	raw := []byte("Return-Path: <forged@example.net>\r\nAuthentication-Results: mx.example.com; dkim=pass\r\n\tspf=pass\r\nFrom: sender@example.net\r\nSubject: hello\r\n\r\nbody\r\n")
	got := string(PrependInbound(raw, Received{
		Hostname: "mx.example.com", HeloName: "sender.example.net\r\nX-Evil: yes", RemoteIP: net.ParseIP("192.0.2.10"),
		Protocol: "ESMTPS", TraceID: "msg_abc123", At: time.Date(2026, 8, 16, 1, 2, 3, 0, time.UTC),
	}, "bounce@example.net", "mx.example.com; spf=pass; dkim=pass"))
	for _, want := range []string{"Return-Path: <bounce@example.net>", "Received: from sender.example.netX-Evilyes ([192.0.2.10])", "by mx.example.com with ESMTPS id msg_abc123;", "Authentication-Results: mx.example.com;", "From: sender@example.net", "\r\n\r\nbody\r\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %q", want, got)
		}
	}
	if strings.Count(got, "Return-Path:") != 1 {
		t.Fatalf("forged Return-Path survived: %q", got)
	}
	if strings.Count(got, "Authentication-Results:") != 1 {
		t.Fatalf("untrusted Authentication-Results survived: %q", got)
	}
	if strings.Contains(got, "\r\nX-Evil:") {
		t.Fatal("untrusted HELO injected a header")
	}
}

func TestSubmissionSanitizersRemoveClientReturnPathAndKeepBodyUntouched(t *testing.T) {
	raw := []byte("Return-Path: <forged@example.net>\r\nFrom: sender@example.net\r\nX-Test: one\r\n\ttwo\r\n\r\nReturn-Path: body text\r\n")
	clean := string(SanitizeSubmission(raw))
	if strings.Contains(clean, "Return-Path: <forged@example.net>") {
		t.Fatalf("submission Return-Path survived: %q", clean)
	}
	if !strings.Contains(clean, "X-Test: one\r\n\ttwo") || !strings.Contains(clean, "\r\n\r\nReturn-Path: body text\r\n") {
		t.Fatalf("sanitizer modified unrelated content: %q", clean)
	}

	got := string(PrependSubmission(raw, Received{Hostname: "mx.example.com", HeloName: "client.example.net", TraceID: "submit_1", At: time.Date(2026, 8, 16, 1, 2, 3, 0, time.UTC)}))
	if strings.Count(got, "Return-Path:") != 1 { // the only occurrence is body text
		t.Fatalf("submission trace kept forged Return-Path header: %q", got)
	}
	if !strings.HasPrefix(got, "Received:") {
		t.Fatalf("missing submission Received header: %q", got)
	}
}

func TestInboundHeadersCanBeStoredSeparatelyFromOriginalWireBytes(t *testing.T) {
	raw := []byte("Return-Path: <forged@example.net>\r\nFrom: sender@example.net\r\n\r\nbody\r\n")
	headers := InboundHeaders(Received{Hostname: "mx.example.com", HeloName: "sender.example.net", RemoteIP: net.ParseIP("192.0.2.10"), TraceID: "msg_1", At: time.Date(2026, 8, 16, 1, 2, 3, 0, time.UTC)}, "bounce@example.net", "mx.example.com; spf=pass")
	if !strings.HasPrefix(string(headers), "Return-Path: <bounce@example.net>\r\nReceived:") {
		t.Fatalf("headers = %q", headers)
	}
	if string(raw) != "Return-Path: <forged@example.net>\r\nFrom: sender@example.net\r\n\r\nbody\r\n" {
		t.Fatal("header generation mutated original wire bytes")
	}
	delivered := string(PrependInbound(raw, Received{Hostname: "mx.example.com", HeloName: "sender.example.net", RemoteIP: net.ParseIP("192.0.2.10"), TraceID: "msg_1", At: time.Date(2026, 8, 16, 1, 2, 3, 0, time.UTC)}, "bounce@example.net", "mx.example.com; spf=pass"))
	if strings.Count(delivered, "Return-Path:") != 1 {
		t.Fatalf("delivered representation retained forged Return-Path: %q", delivered)
	}
}

func TestSafeHeaderValueTruncatesOnUTF8Boundary(t *testing.T) {
	value := strings.Repeat("é", 300)
	got := safeHeaderValue(value, 511)
	if !strings.Contains(value, got) || len(got) > 511 || !utf8.ValidString(got) {
		t.Fatalf("invalid bounded header value: len=%d valid=%v", len(got), utf8.ValidString(got))
	}
}
