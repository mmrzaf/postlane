package smtp

import (
	"bufio"
	"bytes"
	"testing"
)

func FuzzParseSMTPPath(f *testing.F) {
	for _, seed := range []string{"FROM:<a@example.com>", "FROM:<>", "TO:<b@example.net>", "FROM:<a@example.com> SIZE=123 BODY=8BITMIME", "FROM:<a@example.com> SIZE=1 SIZE=2"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		_, _ = parseSMTPPath(input, "FROM:", true)
		_, _ = parseSMTPPath(input, "TO:", false)
	})
}

func FuzzReadDataBounded(f *testing.F) {
	for _, seed := range [][]byte{[]byte("hello\r\n"), []byte("..dot\r\n"), []byte("a\nb\n"), bytes.Repeat([]byte("x"), 2048)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 16*1024 {
			t.Skip()
		}
		wire := append(append([]byte(nil), input...), []byte("\r\n.\r\n")...)
		out, _ := readData(bufio.NewReaderSize(bytes.NewReader(wire), 64), 4096, 1024, nil)
		if len(out) > 4096 {
			t.Fatalf("output exceeded configured limit: %d", len(out))
		}
	})
}
