package smtp

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// smallReader makes every line span several buffer fragments.
func smallReader(wire string) *bufio.Reader {
	return bufio.NewReaderSize(strings.NewReader(wire), 16)
}

func TestReadLineKeepsTheStreamAlignedAfterAnOverlongLine(t *testing.T) {
	t.Parallel()
	// Lengths around the buffer size put the CR at the end of one fragment and
	// the LF at the start of the next.
	for length := 1; length <= 80; length++ {
		reader := smallReader(strings.Repeat("x", length) + "\r\nNOOP\r\n")
		line, tooLong, err := readLine(reader, 40)
		if err != nil || tooLong != (length > 40) || !tooLong && len(line) != length {
			t.Fatalf("length %d: line=%d tooLong=%v err=%v", length, len(line), tooLong, err)
		}
		if next, _, err := readLine(reader, 40); err != nil || string(next) != "NOOP" {
			t.Fatalf("length %d: next line = %q, %v", length, next, err)
		}
	}
}

func TestReadLineRefusesBareLFAtEveryLength(t *testing.T) {
	t.Parallel()
	for length := 0; length <= 80; length++ {
		if _, _, err := readLine(smallReader(strings.Repeat("x", length)+"\nNOOP\r\n"), 40); !errors.Is(err, errInvalidLineEnding) {
			t.Fatalf("length %d: err = %v", length, err)
		}
	}
}

func TestReadLineReportsAConnectionCutInsideALine(t *testing.T) {
	t.Parallel()
	for _, wire := range []string{"half", strings.Repeat("x", 16), strings.Repeat("x", 90)} {
		if _, _, err := readLine(smallReader(wire), 40); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("%d bytes: err = %v", len(wire), err)
		}
	}
	if _, _, err := readLine(smallReader(""), 40); !errors.Is(err, io.EOF) {
		t.Fatalf("closed connection: err = %v", err)
	}
}

func TestReadDataReportsAnOverlongLineAndKeepsTheSession(t *testing.T) {
	t.Parallel()
	reader := smallReader("Subject: x\r\n\r\n" + strings.Repeat("y", 200) + "\r\nend\r\n.\r\nQUIT\r\n")
	if _, err := readData(reader, 1024, 40, nil); !errors.Is(err, errDataLineTooLong) {
		t.Fatalf("err = %v", err)
	}
	if cmd, err := readCommand(reader, 512); err != nil || cmd.verb != "QUIT" {
		t.Fatalf("next command = %+v, %v", cmd, err)
	}
}

func FuzzReadLine(f *testing.F) {
	for _, seed := range []string{"a\r\n", "a\n", "\r\r\n", strings.Repeat("x", 15) + "\r\n", strings.Repeat("x", 100) + "\n"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, wire []byte) {
		reader := bufio.NewReaderSize(bytes.NewReader(wire), 16)
		rest := wire
		for {
			line, tooLong, err := readLine(reader, 40)
			end := bytes.IndexByte(rest, '\n')
			if err != nil {
				if end > 0 && rest[end-1] == '\r' {
					t.Fatalf("refused the CRLF line %q: %v", rest[:end], err)
				}
				return
			}
			if end < 1 || rest[end-1] != '\r' {
				t.Fatalf("accepted %q without CRLF", rest)
			}
			want := rest[:end-1]
			if tooLong != (len(want) > 40) || !tooLong && !bytes.Equal(line, want) {
				t.Fatalf("line = %q (tooLong %v), want %q", line, tooLong, want)
			}
			rest = rest[end+1:]
		}
	})
}
