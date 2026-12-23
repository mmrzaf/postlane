package httpweb

import (
	"html/template"
	"strings"
)

// signatureSeparator is the line that sets a signature apart, by a convention
// mail clients recognise (RFC 3676 section 4.3).
const signatureSeparator = "-- "

// signOff is the block placed under new text: the account's signature, and the
// installation's own line when the operator named it. Without a signature of
// their own, people sign a branded message with their name.
func (s *Server) signOff(name, signature string) string {
	signature = strings.TrimSpace(strings.ReplaceAll(signature, "\r\n", "\n"))
	line := s.brandLine()
	if line == "" {
		return signature
	}
	if signature == "" {
		signature = strings.TrimSpace(name)
	}
	return strings.TrimSpace(signature + "\n" + line)
}

// brandLine closes outgoing mail with the installation's name and domain, or
// is empty while it still carries Postlane's default name.
func (s *Server) brandLine() string {
	if !s.cfg.Brand.Named {
		return ""
	}
	return s.cfg.Brand.Name + " · " + s.cfg.Domain
}

// withSignature lays out a new body: room to write, the sign-off under its
// separator, then any quoted text.
func withSignature(signOff, quoted string) string {
	body := "\n\n"
	if signOff != "" {
		body += signatureSeparator + "\n" + signOff + "\n"
	}
	if quoted != "" {
		body += "\n" + quoted
	}
	return body
}

// messageHTML lays the written text out for clients that show HTML. It adds no
// words, images or links of its own: the text part says the same. Styles are
// inline because mail clients drop style sheets, and colours are left to the
// reader's theme except for the muted sign-off and the accent mark above it.
func messageHTML(body, signOff, accent string) string {
	lines := strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
	var out strings.Builder
	out.WriteString(`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>` +
		`<body><div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:15px;line-height:1.6">`)
	at := signatureStart(lines, signOff)
	if at < 0 {
		writeBlocks(&out, lines)
	} else {
		writeBlocks(&out, lines[:at])
		end := signatureEnd(lines, at+1, signOff)
		out.WriteString(`<div dir="auto" style="margin:24px 0;color:#6b7280;font-size:14px;line-height:1.5">` +
			`<div style="width:32px;height:3px;margin:0 0 10px;background:` + template.HTMLEscapeString(accent) + `;font-size:0;line-height:0">&nbsp;</div>`)
		out.WriteString(joinLines(lines[at+1:end]) + `</div>`)
		writeBlocks(&out, lines[end:])
	}
	out.WriteString(`</div></body></html>`)
	return out.String()
}

// signatureStart finds the separator of the sign-off, or returns -1. Quoted
// text can hold the separator of an older message, so only an unquoted one
// counts, and the first of those.
func signatureStart(lines []string, signOff string) int {
	if signOff == "" {
		return -1
	}
	for i, line := range lines {
		if strings.TrimRight(line, " ") == "--" {
			return i
		}
	}
	return -1
}

// signatureEnd is the line after the sign-off. One the writer edited ends at
// the first blank line.
func signatureEnd(lines []string, start int, signOff string) int {
	signed := strings.Split(signOff, "\n")
	if end := start + len(signed); end <= len(lines) && strings.Join(lines[start:end], "\n") == signOff {
		return end
	}
	for i := start; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "" {
			return i
		}
	}
	return len(lines)
}

// writeBlocks turns blank-line separated text into paragraphs and ">" quotes
// into nested block quotes.
func writeBlocks(out *strings.Builder, lines []string) {
	for i := 0; i < len(lines); {
		if strings.TrimSpace(lines[i]) == "" {
			i++
			continue
		}
		start, quoted := i, isQuoted(lines[i])
		for i < len(lines) && isQuoted(lines[i]) == quoted && (quoted || strings.TrimSpace(lines[i]) != "") {
			i++
		}
		if !quoted {
			out.WriteString(`<p dir="auto" style="margin:0 0 1em">` + joinLines(lines[start:i]) + `</p>`)
			continue
		}
		inner := make([]string, 0, i-start)
		for _, line := range lines[start:i] {
			inner = append(inner, strings.TrimPrefix(strings.TrimPrefix(line, ">"), " "))
		}
		out.WriteString(`<blockquote style="margin:0 0 1em;padding:0 0 0 12px;border-left:2px solid #d1d5db;color:#6b7280">`)
		if quoteDepth(inner) < maxQuoteDepth {
			writeBlocks(out, inner)
		} else {
			out.WriteString(joinLines(inner))
		}
		out.WriteString(`</blockquote>`)
	}
}

// maxQuoteDepth bounds nesting, which a pasted line of ">" would otherwise set.
const maxQuoteDepth = 12

func quoteDepth(lines []string) int {
	deepest := 0
	for _, line := range lines {
		depth := 0
		for isQuoted(line) {
			line = strings.TrimPrefix(strings.TrimPrefix(line, ">"), " ")
			depth++
		}
		deepest = max(deepest, depth)
	}
	return deepest
}

func isQuoted(line string) bool { return strings.HasPrefix(line, ">") }

func joinLines(lines []string) string {
	html := make([]string, len(lines))
	for i, line := range lines {
		// Runs of spaces are kept: people line things up with them.
		html[i] = strings.ReplaceAll(string(linkify(strings.TrimRight(line, " "))), "  ", "&nbsp; ")
	}
	return strings.Join(html, "<br>\n")
}
