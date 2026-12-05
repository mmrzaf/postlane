package smtp

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

type command struct {
	verb string
	arg  string
}

func readCommand(reader *bufio.Reader, maxBytes int) (command, error) {
	line, tooLong, err := readLine(reader, maxBytes)
	if err != nil {
		return command{}, err
	}
	if tooLong {
		return command{}, errLineTooLong
	}
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return command{}, nil
	}

	idx := bytes.IndexByte(line, ' ')
	if idx < 0 {
		return command{verb: strings.ToUpper(string(line))}, nil
	}
	return command{
		verb: strings.ToUpper(string(line[:idx])),
		arg:  strings.TrimSpace(string(line[idx+1:])),
	}, nil
}

// readData reads a dot-terminated message. grow, when set, is asked to cover
// the buffered size before it grows and may refuse; the rest of the message is
// then drained so the session stays in sync.
func readData(reader *bufio.Reader, maxMessageBytes int64, maxLineBytes int, grow func(int64) bool) ([]byte, error) {
	var output bytes.Buffer
	if maxMessageBytes > 0 && maxMessageBytes < int64(^uint(0)>>1) {
		capacity := int(maxMessageBytes)
		if capacity > 64*1024 {
			capacity = 64 * 1024
		}
		output.Grow(capacity)
	}

	tooLarge := false
	lineTooLong := false
	noMemory := false

	for {
		line, overLimit, err := readLine(reader, maxLineBytes)
		if err != nil {
			return nil, err
		}
		if overLimit {
			lineTooLong = true
			continue
		}

		if bytes.Equal(line, []byte(".")) {
			break
		}
		if len(line) > 0 && line[0] == '.' {
			line = line[1:]
		}

		if tooLarge || lineTooLong || noMemory {
			continue
		}
		needed := int64(len(line) + 2)
		if int64(output.Len())+needed > maxMessageBytes {
			tooLarge = true
			continue
		}
		if grow != nil && !grow(int64(output.Len())+needed) {
			noMemory = true
			output = bytes.Buffer{}
			continue
		}
		_, _ = output.Write(line)
		_, _ = output.WriteString("\r\n")
	}

	if lineTooLong {
		return nil, errDataLineTooLong
	}
	if tooLarge {
		return nil, errDataTooLarge
	}
	if noMemory {
		return nil, errDataNoMemory
	}
	return output.Bytes(), nil
}

// readLine returns a line without CRLF/LF. It drains the complete line even
// when the configured limit is exceeded so the SMTP stream remains aligned.
func readLine(reader *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var line []byte
	overLimit := false

	for {
		fragment, err := reader.ReadSlice('\n')
		if !overLimit {
			if len(line)+len(fragment) > maxBytes+2 {
				overLimit = true
				line = nil
			} else {
				line = append(line, fragment...)
			}
		}

		switch {
		case err == nil:
			// SMTP commands and DATA lines are CRLF framed. Accepting bare LF
			// creates parser differentials with downstream MTAs and has been a
			// recurring ingredient in SMTP-smuggling attacks. Fail the session
			// rather than normalizing an ambiguous wire representation.
			if !bytes.HasSuffix(line, []byte("\r\n")) {
				return nil, overLimit, errInvalidLineEnding
			}
			line = bytes.TrimSuffix(line, []byte("\r\n"))
			return line, overLimit, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(fragment) > 0:
			if overLimit {
				return nil, true, io.ErrUnexpectedEOF
			}
			return trimLineEnding(line), false, io.ErrUnexpectedEOF
		default:
			return nil, overLimit, err
		}
	}
}

func trimLineEnding(line []byte) []byte {
	line = bytes.TrimSuffix(line, []byte("\n"))
	line = bytes.TrimSuffix(line, []byte("\r"))
	return line
}

type smtpPath struct {
	mailbox string
	params  map[string]string
}

func parseSMTPPath(arg, prefix string, allowNull bool) (smtpPath, error) {
	if len(arg) < len(prefix) || !strings.EqualFold(arg[:len(prefix)], prefix) {
		return smtpPath{}, fmt.Errorf("expected %s", prefix)
	}
	rest := strings.TrimSpace(arg[len(prefix):])
	if !strings.HasPrefix(rest, "<") {
		return smtpPath{}, fmt.Errorf("path must start with <")
	}
	end := strings.IndexByte(rest, '>')
	if end < 0 {
		return smtpPath{}, fmt.Errorf("path missing >")
	}
	if end+1 < len(rest) && rest[end+1] != ' ' && rest[end+1] != '\t' {
		return smtpPath{}, fmt.Errorf("ESMTP parameters must be separated from path")
	}
	mailbox := rest[1:end]
	if mailbox == "" && !allowNull {
		return smtpPath{}, fmt.Errorf("null path not allowed")
	}
	if mailbox != "" {
		if len(mailbox) > 320 || strings.ContainsAny(mailbox, "\r\n<>\x00") {
			return smtpPath{}, fmt.Errorf("invalid mailbox path")
		}
	}

	params := make(map[string]string)
	for _, field := range strings.Fields(strings.TrimSpace(rest[end+1:])) {
		name, value, found := strings.Cut(field, "=")
		name = strings.ToUpper(strings.TrimSpace(name))
		if name == "" {
			return smtpPath{}, fmt.Errorf("invalid ESMTP parameter")
		}
		if !found {
			value = ""
		}
		if _, exists := params[name]; exists {
			return smtpPath{}, fmt.Errorf("duplicate ESMTP parameter %s", name)
		}
		params[name] = value
	}
	return smtpPath{mailbox: mailbox, params: params}, nil
}

func parseDeclaredSize(params map[string]string) (int64, bool, error) {
	raw, ok := params["SIZE"]
	if !ok {
		return 0, false, nil
	}
	if raw == "" {
		return 0, true, fmt.Errorf("SIZE requires a value")
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value < 0 {
		return 0, true, fmt.Errorf("invalid SIZE value")
	}
	return value, true, nil
}
