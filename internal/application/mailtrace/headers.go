package mailtrace

import (
	"bytes"
	"net"
	"strings"
	"time"
	"unicode/utf8"
)

type Received struct {
	Hostname string
	HeloName string
	RemoteIP net.IP
	Protocol string
	TraceID  string
	At       time.Time
}

func InboundHeaders(received Received, envelopeSender, authenticationResults string) []byte {
	var headers []string
	returnPath := "<>"
	if sender := safeHeaderValue(envelopeSender, 512); sender != "" {
		returnPath = "<" + sender + ">"
	}
	headers = append(headers, "Return-Path: "+returnPath)
	headers = append(headers, formatReceived(received))
	if value := foldAuthenticationResults(authenticationResults); value != "" {
		headers = append(headers, "Authentication-Results: "+value)
	}
	return []byte(strings.Join(headers, "\r\n") + "\r\n")
}

func PrependInbound(raw []byte, received Received, envelopeSender, authenticationResults string) []byte {
	// Return-Path is created by the final delivery system, not trusted from the
	// sender. Authentication-Results from an untrusted SMTP peer is likewise not
	// authoritative for this receiver and could spoof our own authserv-id.
	raw = stripHeaderFields(raw, "return-path", "authentication-results")
	headers := InboundHeaders(received, envelopeSender, authenticationResults)
	out := make([]byte, 0, len(headers)+len(raw))
	out = append(out, headers...)
	out = append(out, raw...)
	return out
}

func PrependSubmission(raw []byte, received Received) []byte {
	// A message submission agent owns the envelope return path. Do not let a
	// client-supplied Return-Path survive into the outgoing message.
	raw = stripHeaderFields(raw, "return-path")
	return prepend(raw, formatReceived(received))
}

// SanitizeSubmission removes trace metadata that belongs to the transport
// envelope even when the submission did not arrive over the SMTP adapter (for
// example a message composed in webmail).
func SanitizeSubmission(raw []byte) []byte {
	return stripHeaderFields(raw, "return-path")
}

func formatReceived(info Received) string {
	helo := safeToken(info.HeloName, 255)
	if helo == "" {
		helo = "unknown"
	}
	hostname := safeHeaderValue(info.Hostname, 255)
	if hostname == "" {
		hostname = "unknown"
	}
	protocol := safeToken(info.Protocol, 16)
	if protocol == "" {
		protocol = "ESMTP"
	}
	traceID := safeToken(info.TraceID, 128)
	if traceID == "" {
		traceID = "unknown"
	}
	remote := ""
	if info.RemoteIP != nil {
		remote = info.RemoteIP.String()
	}
	at := info.At.UTC()
	if info.At.IsZero() {
		at = time.Now().UTC()
	}
	from := "Received: from " + helo
	if remote != "" {
		from += " ([" + remote + "])"
	}
	return from + "\r\n\tby " + hostname + " with " + protocol + " id " + traceID + ";\r\n\t" + at.Format(time.RFC1123Z)
}

func foldAuthenticationResults(value string) string {
	value = safeHeaderValue(value, 8192)
	if value == "" {
		return ""
	}
	return strings.ReplaceAll(value, "; ", ";\r\n\t")
}

func prepend(raw []byte, headers ...string) []byte {
	prefix := strings.Join(headers, "\r\n") + "\r\n"
	out := make([]byte, 0, len(prefix)+len(raw))
	out = append(out, prefix...)
	out = append(out, raw...)
	return out
}

func stripHeaderFields(raw []byte, names ...string) []byte {
	wanted := make(map[string]struct{}, len(names))
	for _, name := range names {
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "" {
			wanted[name] = struct{}{}
		}
	}
	if len(wanted) == 0 || len(raw) == 0 {
		return raw
	}

	separator := "\r\n"
	boundary := []byte("\r\n\r\n")
	index := bytes.Index(raw, boundary)
	if index < 0 {
		separator = "\n"
		boundary = []byte("\n\n")
		index = bytes.Index(raw, boundary)
	}
	if index < 0 {
		return raw
	}

	headerBlock := string(raw[:index])
	lines := strings.Split(headerBlock, separator)
	kept := make([]string, 0, len(lines))
	skip := false
	for _, line := range lines {
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			if !skip {
				kept = append(kept, line)
			}
			continue
		}

		skip = false
		if colon := strings.IndexByte(line, ':'); colon > 0 {
			name := strings.ToLower(strings.TrimSpace(line[:colon]))
			_, skip = wanted[name]
		}
		if !skip {
			kept = append(kept, line)
		}
	}

	prefix := strings.Join(kept, separator)
	out := make([]byte, 0, len(prefix)+len(boundary)+len(raw)-(index+len(boundary)))
	out = append(out, prefix...)
	out = append(out, boundary...)
	out = append(out, raw[index+len(boundary):]...)
	return out
}

func safeHeaderValue(value string, max int) string {
	value = strings.ToValidUTF8(strings.TrimSpace(value), "�")
	value = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 || r < 0x20 && r != '\t' || r == 0x7f {
			return ' '
		}
		return r
	}, value)
	value = strings.Join(strings.Fields(value), " ")
	if len(value) > max {
		limit := max
		for limit > 0 && !utf8.RuneStart(value[limit]) {
			limit--
		}
		value = value[:limit]
	}
	return value
}

func safeToken(value string, max int) string {
	value = safeHeaderValue(value, max)
	value = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._+-", r) {
			return r
		}
		return -1
	}, value)
	if len(value) > max {
		value = value[:max]
	}
	return value
}
