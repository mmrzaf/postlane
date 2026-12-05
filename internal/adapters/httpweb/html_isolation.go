package httpweb

import (
	"bytes"
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

// The CSP sandbox served with message HTML is the primary security boundary:
// no scripts, no network resources, no same-origin access. This sanitizer is
// the second layer. It re-serializes the document from tokens so that nothing
// active or navigation-controlling survives, and it makes links open in a new,
// unrelated browsing context instead of replacing the message frame. It is not
// a general-purpose HTML sanitizer.

// dropWithContent elements are removed together with everything inside them.
var dropWithContent = map[string]bool{
	"script": true, "iframe": true, "frame": true, "frameset": true, "object": true, "embed": true,
	"applet": true, "noscript": true, "template": true, "title": true,
	// Inside svg and math a style element is ordinary markup to a browser but a
	// raw-text element to this tokenizer, so markup hidden in its text would
	// re-parse as live elements. Foreign content is dropped whole.
	"svg": true, "math": true,
}

// dropTag elements are removed but their text content is kept.
var dropTag = map[string]bool{
	"meta": true, "base": true, "link": true, "form": true, "input": true, "button": true,
	"select": true, "textarea": true, "head": true, "html": true, "body": true,
}

func isolateMessageHTML(value string) string {
	var out strings.Builder
	z := html.NewTokenizer(strings.NewReader(value))
	skipUntil := ""
	skipDepth := 0 // nesting of skipUntil elements, so an inner close does not end the skip early
	inStyle := false
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return out.String()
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
			if dropTag[tag] {
				continue
			}
			var attrs []html.Attribute
			for hasAttr {
				var key, val []byte
				key, val, hasAttr = z.TagAttr()
				attrs = append(attrs, html.Attribute{Key: strings.ToLower(string(key)), Val: string(val)})
			}
			if tag == "style" && tt == html.StartTagToken {
				inStyle = true
			}
			writeStartTag(&out, tag, attrs, tt == html.SelfClosingTagToken)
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

func writeStartTag(out *strings.Builder, tag string, attrs []html.Attribute, selfClosing bool) {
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
		out.WriteString(" " + key + `="` + html.EscapeString(attr.Val) + `"`)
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
