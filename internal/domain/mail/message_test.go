package mail

import (
	"errors"
	"testing"
)

func TestReadMessageKeepsGoodFieldsOfADamagedHeader(t *testing.T) {
	t.Parallel()
	raw := "From ada Mon Jan  1 00:00:00 2024\r\nFrom: ada@example.net\r\nthis is not a field\r\n and neither is this\r\nSubject: kept\r\n folded\r\n\r\nbody\r\n"
	header, body, err := ReadMessage([]byte(raw))
	if !errors.Is(err, ErrMalformedHeader) {
		t.Fatalf("err = %v, want ErrMalformedHeader", err)
	}
	if header.Get("From") != "ada@example.net" || header.Get("Subject") != "kept folded" || string(body) != "body\r\n" {
		t.Fatalf("header = %v, body = %q", header, body)
	}
}

func TestReadMessageLeavesAValidMessageAlone(t *testing.T) {
	t.Parallel()
	header, body, err := ReadMessage([]byte("From: ada@example.net\r\n\r\nnot: a header\r\n"))
	if err != nil || header.Get("From") != "ada@example.net" || string(body) != "not: a header\r\n" {
		t.Fatalf("header = %v, body = %q, err = %v", header, body, err)
	}
}
