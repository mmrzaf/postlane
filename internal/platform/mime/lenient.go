package mime

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/url"
	"strings"

	"postlane/internal/domain/textutil"
)

// Mail in the wild breaks the MIME grammar in a few common ways. The functions
// here read it the way mail clients do instead of dropping the content.

// parseMediaType is mime.ParseMediaType with a fallback for the values it
// rejects or empties: unquoted values with spaces, repeated parameters, and
// RFC 2231 values in a charset other than UTF-8.
func parseMediaType(raw string) (string, map[string]string) {
	mediaType, params, err := mime.ParseMediaType(raw)
	if err != nil {
		mediaType, params = strings.ToLower(strings.TrimSpace(strings.SplitN(raw, ";", 2)[0])), nil
	}
	if params == nil {
		params = map[string]string{}
	}
	segments := splitParameters(raw)
	for _, segment := range segments[1:] {
		name, value, found := strings.Cut(segment, "=")
		if !found {
			continue
		}
		name, value = strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(value)
		if extended, ok := strings.CutSuffix(name, "*"); ok {
			name = extended
			value = decodeExtendedValue(value)
		} else if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			value = strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(value[1 : len(value)-1])
		}
		if _, exists := params[name]; !exists && name != "" && value != "" {
			params[name] = value
		}
	}
	return mediaType, params
}

// splitParameters splits at semicolons outside quoted strings. The first
// element is the media type itself.
func splitParameters(raw string) []string {
	var segments []string
	quoted, start := false, 0
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '\\':
			if quoted {
				i++
			}
		case '"':
			quoted = !quoted
		case ';':
			if !quoted {
				segments = append(segments, raw[start:i])
				start = i + 1
			}
		}
	}
	return append(segments, raw[start:])
}

// decodeExtendedValue decodes the RFC 2231 form charset'language'%XX.
func decodeExtendedValue(value string) string {
	fields := strings.SplitN(strings.Trim(value, `"`), "'", 3)
	if len(fields) != 3 {
		return ""
	}
	decoded, err := url.PathUnescape(fields[2])
	if err != nil {
		return ""
	}
	return textutil.DecodeBody([]byte(decoded), fields[0])
}

// decodeBase64 ignores bytes outside the alphabet, as RFC 2045 section 6.8
// asks, and decodes up to where a cut-off body ends. Padding ends a quantum, not
// the data: some senders join separately encoded chunks.
func decodeBase64(data []byte) []byte {
	out := make([]byte, base64.StdEncoding.DecodedLen(len(data)))
	if n, err := base64.StdEncoding.Decode(out, data); err == nil {
		return out[:n]
	}
	out = out[:0]
	var quantum [4]byte
	var decoded [3]byte
	filled := 0
	flush := func() {
		// One leftover character holds only six bits and is not a byte.
		if n, err := base64.RawStdEncoding.Decode(decoded[:], quantum[:filled]); err == nil {
			out = append(out, decoded[:n]...)
		}
		filled = 0
	}
	for _, b := range data {
		switch {
		case b >= 'A' && b <= 'Z', b >= 'a' && b <= 'z', b >= '0' && b <= '9', b == '+', b == '/':
			quantum[filled] = b
			filled++
			if filled == len(quantum) {
				flush()
			}
		case b == '=' && filled > 0:
			flush()
		}
	}
	if filled > 0 {
		flush()
	}
	return out
}

// decodeQuotedPrintable keeps an invalid "=" sequence as literal text.
func decodeQuotedPrintable(data []byte) []byte {
	if decoded, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(data))); err == nil {
		return decoded
	}
	out := make([]byte, 0, len(data))
	for len(data) > 0 {
		if data[0] != '=' {
			out, data = append(out, data[0]), data[1:]
			continue
		}
		end := 1
		for end < len(data) && (data[end] == ' ' || data[end] == '\t' || data[end] == '\r') {
			end++
		}
		if end == len(data) || data[end] == '\n' {
			// A soft line break.
			data = data[min(end+1, len(data)):]
			continue
		}
		if high, low := unhex(data, 1), unhex(data, 2); high >= 0 && low >= 0 {
			out, data = append(out, byte(high<<4|low)), data[3:]
			continue
		}
		out, data = append(out, '='), data[1:]
	}
	return out
}

func unhex(data []byte, at int) int {
	if at >= len(data) {
		return -1
	}
	switch b := data[at]; {
	case b >= '0' && b <= '9':
		return int(b - '0')
	case b >= 'a' && b <= 'f':
		return int(b-'a') + 10
	case b >= 'A' && b <= 'F':
		return int(b-'A') + 10
	}
	return -1
}
