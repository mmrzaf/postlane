package httpweb

import (
	"bytes"
	"cmp"
	"net/url"
	"strings"

	"golang.org/x/net/html"

	"postlane/internal/platform/mime"
)

// The CSP sandbox served with message HTML is the primary security boundary:
// no scripts, no network resources, no same-origin access. This sanitizer is
// the second layer. It re-serializes the document from tokens so that nothing
// active or navigation-controlling survives, and it makes links open in a new,
// unrelated browsing context instead of replacing the message frame. It is not
// a general-purpose HTML sanitizer.

// dropWithContent elements are removed together with everything inside them.
var dropWithContent = map[string]bool{
	"script": true, "iframe": true, "frameset": true, "object": true,
	"applet": true, "noscript": true, "template": true, "title": true,
	// Legacy raw-text elements: their content would re-parse differently.
	"xmp": true, "plaintext": true, "noembed": true, "noframes": true,
	// Inside svg and math a style element is ordinary markup to a browser but a
	// raw-text element to this tokenizer, so markup hidden in its text would
	// re-parse as live elements. Foreign content is dropped whole.
	"svg": true, "math": true,
}

// dropTag elements are removed but their text content is kept. Embed and frame
// have no end tag: what follows them is the message, not their content.
var dropTag = map[string]bool{
	"embed": true, "frame": true,
	"meta": true, "base": true, "link": true, "form": true, "input": true, "button": true,
	"select": true, "textarea": true, "head": true, "html": true, "body": true,
}

// inlineImageResolver returns a data: URL for the inline part a cid: URL names,
// or false when the part does not exist or is not a safe raster image.
type inlineImageResolver func(contentID string) (string, bool)

// isolatedMessage is message HTML made inert, with the sender's text direction
// and language, which come from html or body and are otherwise dropped.
type isolatedMessage struct{ dir, lang, body string }

// isolateMessageHTML makes message HTML inert. Inline images are embedded
// through resolve, which may be nil.
func isolateMessageHTML(value string, resolve inlineImageResolver) isolatedMessage {
	var out strings.Builder
	var dir, lang string
	z := html.NewTokenizer(strings.NewReader(mime.ExpandEmptyElements(value)))
	skipUntil := ""
	skipDepth := 0 // nesting of skipUntil elements, so an inner close does not end the skip early
	inStyle := false
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			if inStyle {
				// An unterminated style would swallow the closing markup as CSS.
				out.WriteString("</style>")
			}
			return isolatedMessage{dir, lang, out.String()}
		}
		switch tt {
		case html.TextToken:
			if skipUntil != "" {
				continue
			}
			if inStyle {
				// Raw text cannot contain a closing tag, but a literal "<" is
				// never needed in message CSS and is how markup would be smuggled.
				if text := z.Text(); !bytes.Contains(text, []byte("<")) {
					out.Write(text)
				}
			} else {
				out.WriteString(html.EscapeString(string(z.Text())))
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			tag := string(name)
			if skipUntil != "" {
				if tag == skipUntil && tt == html.StartTagToken {
					skipDepth++
				}
				continue
			}
			if dropWithContent[tag] {
				if tt == html.StartTagToken {
					skipUntil, skipDepth = tag, 1
				}
				continue
			}
			var attrs []html.Attribute
			for hasAttr {
				var key, val []byte
				key, val, hasAttr = z.TagAttr()
				attrs = append(attrs, html.Attribute{Key: strings.ToLower(string(key)), Val: string(val)})
			}
			if tag == "html" || tag == "body" {
				// body is more specific than html, so its values win.
				for _, attr := range attrs {
					switch {
					case attr.Key == "dir" && validDir(attr.Val) && (dir == "" || tag == "body"):
						dir = strings.ToLower(strings.TrimSpace(attr.Val))
					case attr.Key == "lang" && validLang(attr.Val) && (lang == "" || tag == "body"):
						lang = strings.TrimSpace(attr.Val)
					}
				}
			}
			if dropTag[tag] {
				continue
			}
			if tag == "style" && tt == html.StartTagToken {
				inStyle = true
			}
			writeStartTag(&out, tag, attrs, tt == html.SelfClosingTagToken, resolve)
		case html.EndTagToken:
			name, _ := z.TagName()
			tag := string(name)
			if skipUntil != "" {
				if tag == skipUntil {
					if skipDepth--; skipDepth == 0 {
						skipUntil = ""
					}
				}
				continue
			}
			if tag == "style" {
				inStyle = false
			}
			if dropTag[tag] || dropWithContent[tag] {
				continue
			}
			out.WriteString("</" + tag + ">")
		default:
			// Comments, doctypes and processing instructions carry nothing a
			// reader needs and are a classic vehicle for parser-differential tricks.
		}
	}
}

// document is the complete page, with css before anything the sender wrote.
// Without a direction, dir="auto" lets right-to-left mail align itself.
func (m isolatedMessage) document(css string) string {
	head := `<!doctype html><html dir="` + cmp.Or(m.dir, "auto") + `"`
	if m.lang != "" {
		head += ` lang="` + html.EscapeString(m.lang) + `"`
	}
	head += ">"
	if css != "" {
		head += "<head><style>" + css + "</style></head>"
	}
	return head + "<body>" + m.body + "</body></html>"
}

// messageBaseCSS is what a message looks like where the sender says nothing:
// readable text instead of the browser's serif default, and on a phone no fixed
// table widths, which would push half of a newsletter out of sight. It comes
// first, so the sender's own rules win except where a narrow screen needs it.
const messageBaseCSS = `body{margin:20px;font:15px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,"Noto Sans",sans-serif;color:#15171c;overflow-wrap:break-word}` +
	`img{max-width:100%}blockquote{margin:0 0 0 2px;padding-left:14px;border-left:2px solid #cfd4db}pre{white-space:pre-wrap}` +
	`@media(max-width:640px){body{margin:14px}img{height:auto!important}table,td,th{max-width:100%!important;min-width:0!important;box-sizing:border-box!important}` +
	`table[width],table[style*="width"],td[width],td[style*="width"],div[style*="width"]{width:auto!important}}`

func validDir(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "ltr", "rtl", "auto":
		return true
	}
	return false
}

// validLang accepts the BCP 47 tag shape (letters, digits, hyphens).
func validLang(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 35 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// imageSource rewrites an image URL. cid: references become embedded data:
// URLs when resolvable and are dropped otherwise; data: URLs survive only as
// raster images. Anything else is kept and left to the frame's CSP, which
// blocks every network image.
func imageSource(value string, resolve inlineImageResolver) (string, bool) {
	trimmed := strings.TrimSpace(value)
	lower := strings.ToLower(trimmed)
	switch {
	case strings.HasPrefix(lower, "cid:"):
		if resolve == nil {
			return "", false
		}
		id, err := url.PathUnescape(trimmed[len("cid:"):])
		if err != nil {
			return "", false
		}
		return resolve(id)
	case strings.HasPrefix(lower, "data:"):
		return trimmed, rasterDataURL(lower)
	}
	return value, true
}

var rasterImageTypes = []string{"image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp"}

func rasterDataURL(lower string) bool {
	for _, mediaType := range rasterImageTypes {
		if strings.HasPrefix(lower, "data:"+mediaType+";") || strings.HasPrefix(lower, "data:"+mediaType+",") {
			return true
		}
	}
	return false
}

func writeStartTag(out *strings.Builder, tag string, attrs []html.Attribute, selfClosing bool, resolve inlineImageResolver) {
	link := tag == "a" || tag == "area"
	out.WriteString("<" + tag)
	for _, attr := range attrs {
		key := attr.Key
		if !safeAttributeName(key) {
			continue
		}
		if strings.HasPrefix(key, "on") || key == "srcdoc" || key == "formaction" || key == "ping" {
			continue
		}
		if link && (key == "target" || key == "rel" || key == "download") {
			continue
		}
		if link && key == "href" {
			if !safeLinkTarget(attr.Val) {
				continue
			}
		}
		value := attr.Val
		if tag == "img" && key == "src" {
			var ok bool
			if value, ok = imageSource(value, resolve); !ok {
				continue
			}
		}
		out.WriteString(" " + key + `="` + html.EscapeString(value) + `"`)
	}
	if link {
		out.WriteString(` target="_blank" rel="noopener noreferrer nofollow"`)
	}
	if selfClosing {
		out.WriteString(" /")
	}
	out.WriteString(">")
}

// safeLinkTarget allows only absolute web and mail links. Relative URLs would
// resolve against the webmail origin, and javascript:/data: URLs are active.
func safeLinkTarget(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https", "mailto":
		return true
	}
	return false
}

func safeAttributeName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == ':') {
			return false
		}
	}
	return true
}

// inlineContentIDs returns the lowercased Content-IDs that message HTML shows
// through cid: image sources, so those parts need not be listed again as
// attachments.
func inlineContentIDs(value string) map[string]bool {
	ids := make(map[string]bool)
	z := html.NewTokenizer(strings.NewReader(mime.ExpandEmptyElements(value)))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return ids
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		name, hasAttr := z.TagName()
		if string(name) != "img" {
			continue
		}
		for hasAttr {
			var key, val []byte
			key, val, hasAttr = z.TagAttr()
			src := strings.TrimSpace(string(val))
			if string(key) == "src" && len(src) > 4 && strings.EqualFold(src[:4], "cid:") {
				if id, err := url.PathUnescape(src[4:]); err == nil {
					ids[strings.ToLower(id)] = true
				}
			}
		}
	}
}
