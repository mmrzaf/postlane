package secretbox

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	box, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := box.Seal([]byte("totp-secret"))
	if err != nil {
		t.Fatal(err)
	}
	if string(sealed) == "totp-secret" {
		t.Fatal("ciphertext exposed plaintext")
	}
	opened, err := box.Open(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if string(opened) != "totp-secret" {
		t.Fatalf("opened=%q", opened)
	}
}

func TestRejectsWrongKeySize(t *testing.T) {
	if _, err := New(base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Fatal("expected invalid key error")
	}
}
