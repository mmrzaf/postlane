package mime

import (
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// MaxDerivedTextBytes bounds the text derived from an HTML body. It feeds the
// list preview, search and reply quoting, none of which needs more.
const MaxDerivedTextBytes = 256 << 10

// maxDerivedHTMLBytes bounds the HTML that is parsed to derive text. The parse
// tree costs several times its input and runs at ingest, under concurrent
// sessions; the first 2 MiB of a message hold far more than the text bound.
const maxDerivedHTMLBytes = 2 << 20

// skippedHTMLElements carry no readable text.
var skippedHTMLElements = map[atom.Atom]bool{
	atom.Head: true, atom.Title: true, atom.Style: true, atom.Script: true,
	atom.Noscript: true, atom.Template: true, atom.Svg: true, atom.Math: true,
	atom.Iframe: true, atom.Object: true, atom.Select: true,
}

// blockHTMLElements start and end a line of text.
var blockHTMLElements = map[atom.Atom]bool{
	atom.P: true, atom.Div: true, atom.Section: true, atom.Article: true,
	atom.Header: true, atom.Footer: true, atom.Main: true, atom.Aside: true, atom.Nav: true,
	atom.H1: true, atom.H2: true, atom.H3: true, atom.H4: true, atom.H5: true, atom.H6: true,
	atom.Ul: true, atom.Ol: true, atom.Li: true, atom.Table: true, atom.Tr: true,
	atom.Blockquote: true, atom.Pre: true, atom.Hr: true, atom.Address: true,
	atom.Dl: true, atom.Dt: true, atom.Dd: true, atom.Center: true, atom.Figure: true,
}

// TextFromHTML renders an HTML body as plain text: blocks become lines, list
// items get a bullet, whitespace inside a line collapses, and only explicit
// <br> elements produce blank lines. It is a reading aid for HTML-only mail,
// not a faithful conversion. The document is parsed by the HTML5 algorithm,
// so unclosed elements end where a browser would end them.
func TextFromHTML(value string) string {
	if len(value) > maxDerivedHTMLBytes {
		cut := maxDerivedHTMLBytes
		for cut > 0 && !utf8.RuneStart(value[cut]) {
			cut--
		}
		value = value[:cut]
	}
	doc, err := html.Parse(strings.NewReader(ExpandEmptyElements(value)))
	if err != nil {
		return ""
	}
	w := textWriter{limit: MaxDerivedTextBytes}
	w.walk(doc)
	return strings.TrimSpace(w.out.String())
}

type textWriter struct {
	out          strings.Builder
	limit        int
	pendingSpace bool
	full         bool
}

func (w *textWriter) walk(n *html.Node) {
	for c := n.FirstChild; c != nil && !w.full; c = c.NextSibling {
		switch c.Type {
		case html.TextNode:
			w.text(c.Data)
		case html.ElementNode:
			switch {
			case skippedHTMLElements[c.DataAtom]:
			case c.DataAtom == atom.Br:
				w.pendingSpace = false
				w.write("\n")
			case c.DataAtom == atom.Td || c.DataAtom == atom.Th:
				w.pendingSpace = true
				w.walk(c)
				w.pendingSpace = true
			case blockHTMLElements[c.DataAtom]:
				w.newline()
				if c.DataAtom == atom.Li {
					w.write("• ")
				}
				w.walk(c)
				w.newline()
			default:
				w.walk(c)
			}
		default:
			w.walk(c)
		}
	}
}

func (w *textWriter) text(data string) {
	if data == "" {
		return
	}
	if isHTMLSpace(rune(data[0])) {
		w.pendingSpace = true
	}
	for _, field := range strings.FieldsFunc(data, isHTMLSpace) {
		if w.pendingSpace && !w.atLineStart() {
			w.write(" ")
		}
		w.write(field)
		w.pendingSpace = true
	}
	if last, _ := utf8.DecodeLastRuneInString(data); !isHTMLSpace(last) {
		w.pendingSpace = false
	}
}

// newline ends the current line; adjacent block boundaries share one.
func (w *textWriter) newline() {
	w.pendingSpace = false
	if !w.atLineStart() {
		w.write("\n")
	}
}

func (w *textWriter) atLineStart() bool {
	text := w.out.String()
	return text == "" || strings.HasSuffix(text, "\n")
}

// write appends s, cutting it at a rune boundary once the limit is reached.
func (w *textWriter) write(s string) {
	if room := w.limit - w.out.Len(); len(s) > room {
		for room > 0 && !utf8.RuneStart(s[room]) {
			room--
		}
		s = s[:room]
		w.full = true
	}
	w.out.WriteString(s)
}

func isHTMLSpace(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r', '\f', ' ':
		return true
	}
	return false
}
