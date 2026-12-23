package mail

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	stdmail "net/mail"
)

// ErrMalformedHeader reports a header block that could be read only by leaving
// out lines that are not header fields.
var ErrMalformedHeader = errors.New("message header is malformed")

// ReadMessage splits a message into its header and body. When the header block
// contains lines that are not fields, those are dropped and the rest is
// returned together with ErrMalformedHeader, so the sender and subject of a
// damaged message are still known. Any other error returns nothing.
func ReadMessage(raw []byte) (stdmail.Header, []byte, error) {
	header, body, err := readMessage(raw)
	if err == nil {
		return header, body, nil
	}
	if header, body, repairErr := readMessage(dropMalformedLines(raw)); repairErr == nil {
		return header, body, fmt.Errorf("%w: %v", ErrMalformedHeader, err)
	}
	return nil, nil, fmt.Errorf("read RFC 5322 message: %w", err)
}

func readMessage(raw []byte) (stdmail.Header, []byte, error) {
	message, err := stdmail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, nil, err
	}
	body, err := io.ReadAll(message.Body)
	if err != nil {
		return nil, nil, err
	}
	return message.Header, body, nil
}

// dropMalformedLines removes header lines that are neither a field nor the
// continuation of one. The body is untouched.
func dropMalformedLines(raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	keeping := false
	for len(raw) > 0 {
		end := bytes.IndexByte(raw, '\n') + 1
		if end == 0 {
			end = len(raw)
		}
		line := raw[:end]
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			return append(out, raw...)
		}
		raw = raw[end:]
		if line[0] != ' ' && line[0] != '\t' {
			keeping = isHeaderField(line)
		}
		if keeping {
			out = append(out, line...)
		}
	}
	return append(out, "\r\n"...)
}

func isHeaderField(line []byte) bool {
	name, _, found := bytes.Cut(line, []byte(":"))
	return found && ValidFieldName(string(name))
}

// ValidFieldName reports whether name follows RFC 5322 section 2.2: printable
// ASCII without a colon, and so without white space before the colon.
func ValidFieldName(name string) bool {
	for i := 0; i < len(name); i++ {
		if name[i] <= ' ' || name[i] >= 0x7f || name[i] == ':' {
			return false
		}
	}
	return name != ""
}
