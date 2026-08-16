package inboundpolicy

import (
	"net"
	"net/mail"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	"postlane/internal/domain/authentication"
)

var httpURLPattern = regexp.MustCompile(`(?i)https?://[^\s<>'\"]+`)

var dangerousAttachmentExtensions = map[string]struct{}{
	".bat": {}, ".cmd": {}, ".com": {}, ".cpl": {}, ".exe": {}, ".hta": {}, ".img": {}, ".iso": {},
	".jar": {}, ".js": {}, ".jse": {}, ".lnk": {}, ".msi": {}, ".msp": {}, ".pif": {}, ".ps1": {},
	".reg": {}, ".scr": {}, ".vbe": {}, ".vbs": {}, ".wsf": {}, ".wsh": {},
}

var archiveAttachmentExtensions = map[string]struct{}{
	".7z": {}, ".gz": {}, ".rar": {}, ".tar": {}, ".tgz": {}, ".zip": {},
}

func nativeSpamScore(in Input, localDomain string, dmarc authentication.DMARC) (int, []string) {
	score := 0
	var reasons []string
	add := func(points int, reason string) {
		if points <= 0 {
			return
		}
		score += points
		reasons = append(reasons, reason)
	}

	if in.ParseFailed {
		add(6, "message structure could not be parsed")
		return score, reasons
	}
	parsed := in.Parsed
	if strings.TrimSpace(parsed.FromHeader) == "" {
		add(4, "missing From header")
	}
	if strings.TrimSpace(parsed.InternetMessageID) == "" {
		add(1, "missing Message-ID")
	}
	if parsed.Date == nil {
		add(1, "missing Date header")
	}

	fromDomain, fromDisplay := parsedFromIdentity(parsed.FromHeader)
	if fromDomain != "" && localDomain != "" && strings.EqualFold(fromDomain, localDomain) {
		// Mail claiming to be from our own domain should authenticate as our own
		// domain. This is a high-value deterministic anti-impersonation signal.
		if dmarc.Result != authentication.ResultPass || !strings.EqualFold(dmarc.FromDomain, localDomain) {
			add(6, "message claiming local domain did not pass aligned DMARC")
		}
	}
	if fromDomain != "" && localDomain != "" && !strings.EqualFold(fromDomain, localDomain) {
		name := strings.ToLower(fromDisplay)
		if strings.Contains(name, strings.ToLower(localDomain)) || strings.Contains(name, "@"+strings.ToLower(localDomain)) {
			add(3, "display name references local domain from an external sender")
		}
	}

	if replyDomain := parsedReplyToDomain(parsed.ReplyToHeader); replyDomain != "" && fromDomain != "" && !strings.EqualFold(replyDomain, fromDomain) {
		add(1, "Reply-To domain differs from From domain")
	}
	if strings.TrimSpace(parsed.HTMLBody) != "" && strings.TrimSpace(parsed.TextBody) == "" {
		add(1, "HTML-only message")
	}

	links := httpURLPattern.FindAllString(parsed.TextBody+"\n"+parsed.HTMLBody, -1)
	if len(links) >= 20 {
		add(2, "very high link count")
	} else if len(links) >= 8 {
		add(1, "high link count")
	}
	punycode := false
	ipLiteral := false
	for _, raw := range links {
		u, err := url.Parse(strings.TrimRight(raw, ".,);]"))
		if err != nil {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if strings.Contains(host, "xn--") {
			punycode = true
		}
		if net.ParseIP(host) != nil {
			ipLiteral = true
		}
	}
	if punycode {
		add(2, "message contains an internationalized punycode link")
	}
	if ipLiteral {
		add(2, "message contains a direct IP-address link")
	}

	dangerous := false
	archives := 0
	htmlAttachments := 0
	for _, attachment := range parsed.Attachments {
		ext := strings.ToLower(filepath.Ext(strings.TrimSpace(attachment.Filename)))
		if _, ok := dangerousAttachmentExtensions[ext]; ok {
			dangerous = true
		}
		if _, ok := archiveAttachmentExtensions[ext]; ok {
			archives++
		}
		ct := strings.ToLower(strings.TrimSpace(attachment.ContentType))
		if ct == "text/html" || ext == ".html" || ext == ".htm" {
			htmlAttachments++
		}
	}
	if dangerous {
		add(6, "message contains a high-risk executable or script attachment")
	}
	if htmlAttachments > 0 {
		add(2, "message contains an HTML attachment")
	}
	if archives >= 2 {
		add(1, "message contains multiple archive attachments")
	}
	return score, reasons
}

func parsedFromIdentity(value string) (domain, display string) {
	addresses, err := mail.ParseAddressList(strings.TrimSpace(value))
	if err != nil || len(addresses) != 1 {
		return "", ""
	}
	return addressDomain(addresses[0].Address), strings.TrimSpace(addresses[0].Name)
}

func parsedReplyToDomain(value string) string {
	addresses, err := mail.ParseAddressList(strings.TrimSpace(value))
	if err != nil || len(addresses) != 1 {
		return ""
	}
	return addressDomain(addresses[0].Address)
}

func addressDomain(address string) string {
	at := strings.LastIndexByte(strings.TrimSpace(address), '@')
	if at < 0 || at == len(address)-1 {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(address[at+1:])), ".")
}
