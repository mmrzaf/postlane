package httpweb

import (
	"cmp"
	"html/template"
	"path"
	"strconv"
	"strings"
)

// messageText lays out a plain-text message for reading. Quoted lines become a
// block with their ">" removed. History at the end of a reply is folded: the
// conversation around the message already shows it. A quote with an answer
// under it stays open, because the answer means nothing without it.
func messageText(text string) template.HTML {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var out strings.Builder
	writeText(&out, lines, true)
	return template.HTML(out.String())
}

func writeText(out *strings.Builder, lines []string, foldable bool) {
	history := len(lines)
	if foldable {
		history = historyStart(lines)
	}
	if history < len(lines) {
		writeText(out, trimBlank(lines[:history]), false)
		out.WriteString(`<details class="quoted"><summary><span>Earlier text</span></summary>`)
		writeText(out, lines[history:], false)
		out.WriteString(`</details>`)
		return
	}
	for i := 0; i < len(lines); {
		start, quoted := i, isQuoted(lines[i])
		for i < len(lines) && isQuoted(lines[i]) == quoted && (quoted || i == start || !isSignature(lines[i])) {
			i++
		}
		block := lines[start:i]
		switch {
		case quoted:
			inner := make([]string, len(block))
			for j, line := range block {
				inner[j] = strings.TrimPrefix(strings.TrimPrefix(line, ">"), " ")
			}
			out.WriteString(`<blockquote>`)
			if quoteDepth(inner) < maxQuoteDepth {
				writeText(out, inner, false)
			} else {
				writeLines(out, inner, "")
			}
			out.WriteString(`</blockquote>`)
		case isSignature(block[0]):
			writeLines(out, block[1:], ` class="signature"`)
		default:
			writeLines(out, block, "")
		}
	}
}

func writeLines(out *strings.Builder, lines []string, attributes string) {
	if lines = trimBlank(lines); len(lines) > 0 {
		out.WriteString(`<pre` + attributes + `>` + string(linkify(strings.Join(lines, "\n"))) + `</pre>`)
	}
}

// historyStart is where the quoted history that ends a reply begins, including
// the line that introduces it, or len(lines) when there is none. Only blank
// lines and a signature may follow it.
func historyStart(lines []string) int {
	end := len(lines)
	for i, line := range lines {
		if isSignature(line) {
			end = i
			break
		}
	}
	// A signature above the history belongs to the reply, not to the history.
	if end < len(lines) && !hasQuote(lines[:end]) {
		end = len(lines)
	}
	last := end - 1
	for last >= 0 && strings.TrimSpace(lines[last]) == "" {
		last--
	}
	if last < 0 || !isQuoted(lines[last]) {
		return len(lines)
	}
	start := last
	for start > 0 && isQuoted(lines[start-1]) {
		start--
	}
	introduction := start - 1
	for introduction >= 0 && strings.TrimSpace(lines[introduction]) == "" {
		introduction--
	}
	if introduction >= 0 && strings.HasSuffix(strings.TrimSpace(lines[introduction]), ":") {
		start = introduction
	}
	// A message that is nothing but a quote is shown.
	if len(trimBlank(lines[:start])) == 0 {
		return len(lines)
	}
	return start
}

func hasQuote(lines []string) bool {
	for _, line := range lines {
		if isQuoted(line) {
			return true
		}
	}
	return false
}

func isSignature(line string) bool { return strings.TrimRight(line, "\r") == "-- " || line == "--" }

func trimBlank(lines []string) []string {
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// attachmentKind sorts a file for its icon. The extension decides, because it is
// what picks the program that opens the file. The declared type is the sender's
// claim and only helps where there is no extension: "photo.exe" sent as an image
// must not look like one.
func attachmentKind(filename, contentType string) string {
	if extension := strings.ToLower(path.Ext(filename)); extension != "" {
		return cmp.Or(attachmentKinds[extension], "file")
	}
	switch family, _, _ := strings.Cut(contentType, "/"); family {
	case "image", "audio", "video":
		return family
	}
	return "file"
}

var attachmentKinds = map[string]string{
	".pdf": "pdf",
	".png": "image", ".jpg": "image", ".jpeg": "image", ".gif": "image", ".webp": "image", ".bmp": "image", ".svg": "image", ".heic": "image",
	".xls": "sheet", ".xlsx": "sheet", ".ods": "sheet", ".csv": "sheet",
	".doc": "text", ".docx": "text", ".odt": "text", ".rtf": "text", ".txt": "text", ".md": "text",
	".ppt": "slides", ".pptx": "slides", ".odp": "slides",
	".zip": "archive", ".rar": "archive", ".7z": "archive", ".gz": "archive", ".tar": "archive",
	".mp3": "audio", ".wav": "audio", ".ogg": "audio", ".m4a": "audio",
	".mp4": "video", ".mov": "video", ".webm": "video", ".mkv": "video",
	".ics": "calendar", ".eml": "mail",
}

// fileLabel is the short text on a file's icon: its extension when that is
// short enough to read there.
func fileLabel(filename, contentType string) string {
	kind := attachmentKind(filename, contentType)
	if extension := strings.TrimPrefix(path.Ext(filename), "."); extension != "" && len(extension) <= 4 && kind != "file" {
		return strings.ToUpper(extension)
	}
	return map[string]string{"image": "IMG", "audio": "AUD", "video": "VID"}[kind]
}

// maxThumbnailBytes bounds the image files shown in place. There is no smaller
// copy to send, so a page with many photos would load all of them whole.
const maxThumbnailBytes = 1 << 20

// hasThumbnail reports an attached image a browser can show in place.
func hasThumbnail(filename, contentType string, size int64) bool {
	if size <= 0 || size > maxThumbnailBytes || attachmentKind(filename, contentType) != "image" {
		return false
	}
	for _, mediaType := range rasterImageTypes {
		if strings.EqualFold(contentType, mediaType) {
			return true
		}
	}
	return false
}

// addresseeSummary names who a message went to in a few words. own is the
// address the message reached this account at.
func addresseeSummary(to, cc []string, own string) string {
	var names []string
	for _, address := range append(append([]string(nil), to...), cc...) {
		name := senderName(address)
		if own != "" && strings.EqualFold(mailboxAddress(address), own) {
			name = "me"
		}
		names = append(names, name)
	}
	switch {
	case len(names) == 0 && own != "":
		return "me"
	case len(names) == 0:
		return "nobody"
	case len(names) > 3:
		return strings.Join(names[:2], ", ") + " and " + strconv.Itoa(len(names)-2) + " more"
	}
	return strings.Join(names, ", ")
}
